// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	zaptransport "zap-proto.io/go/transport"
)

const (
	zapProtoDefault         = "ZAP/1.0"
	defaultMaxZAPOriginBody = 64 << 20
	maxNativeZAPFrameSize   = 64 << 20
	defaultDirectZAPPort    = "9653"
	zapOriginReadTimeout    = 30 * time.Second
	zapOriginWriteTimeout   = 15 * time.Second
	zapOriginMaxIdleConns   = 64
	zapOriginIdleTimeout    = 60 * time.Second

	// Native zero-copy binary PQ ZAP wire message types (upper byte of ZAP
	// message flags), bit-identical to hanzoai/ingress and hanzoai/cloud.
	zapMsgTypeOpRequest   uint16 = 0x82
	zapMsgTypeOpResponse  uint16 = 0x83
	zapMsgTypeStreamFrame uint16 = 0x84

	zapEdgeFlagStreaming uint32 = 1 << 2
	zapStreamFlagEnd     uint32 = 1 << 1

	zapWireMagic      = "ZAP\x00"
	zapWireVersion1   = uint16(1)
	zapWireVersion2   = uint16(2)
	zapWireHeaderSize = 16

	zapOpReqIsAdmin     = 0
	zapOpReqEdgeFlags   = 4
	zapOpReqPermissions = 8
	zapOpReqOpID        = 16
	zapOpReqTenantID    = 24
	zapOpReqUserID      = 32
	zapOpReqStreamID    = 40
	zapOpReqHeaders     = 48
	zapOpReqPayload     = 56
	zapOpReqSlotSize    = 64

	zapOpRespStatus    = 0
	zapOpRespEdgeFlags = 4
	zapOpRespHeaders   = 8
	zapOpRespPayload   = 16
	zapOpRespSlotSize  = 24

	zapSFSeq      = 0
	zapSFFlags    = 8
	zapSFStreamID = 16
	zapSFData     = 24
	zapSFSlotSize = 32
)

// NativeZAPHeaderPair is a single binary-framed ZAP header key/value pair.
type NativeZAPHeaderPair struct {
	Key   string
	Value string
}

// NativeZAPOpRequest is the canonical zero-JSON typed binary ZAP operation request (0x82).
type NativeZAPOpRequest struct {
	OpID        string
	TenantID    string
	UserID      string
	IsAdmin     bool
	Permissions int64
	EdgeFlags   uint32
	StreamID    string
	Headers     []NativeZAPHeaderPair
	Payload     []byte
}

// NativeZAPOpResponse is the canonical zero-JSON typed binary ZAP operation response (0x83).
type NativeZAPOpResponse struct {
	Status    uint32
	EdgeFlags uint32
	Headers   []NativeZAPHeaderPair
	Payload   []byte
}

// NativeZAPStreamFrame is the canonical binary ZAP incremental stream chunk (0x84).
type NativeZAPStreamFrame struct {
	Seq      uint64
	Flags    uint32
	StreamID string
	Data     []byte
}

type pooledZAPConn struct {
	conn       net.Conn
	br         *bufio.Reader
	returnedAt time.Time
}

type zapOriginPeer struct {
	targetURL    *url.URL
	idle         chan pooledZAPConn
	last503Close atomic.Int64 // unix nanos
}

// ZAPOriginRoundTripper sends HTTP requests to one or more zap:// / zap+pq:// /
// zap+purepq:// / zap+native+pq:// origins as Pure Native Binary PQ ZAP frames
// (0x82/0x83/0x84, NextProtos nil) over pooled Pure-PQ mTLS 1.3 (ML-KEM-1024 +
// ML-DSA) connections dialed either through ZTDialer (data plane) or direct
// private .zt DNS (control-plane IAM / ZT bootstrap).
type ZAPOriginRoundTripper struct {
	targetURL  *url.URL
	peers      []*zapOriginPeer
	pool       *OriginPeerPool
	dialer     *ZTDialer
	directDial func(ctx context.Context, network, addr string) (net.Conn, error)
	pqTLSMu    sync.RWMutex
	pqTLS      *tls.Config
	maxBody    int64
}

// NewZAPOriginRoundTripper creates a Pure Native Binary PQ ZAP RoundTripper for targetURL.
func NewZAPOriginRoundTripper(targetURL *url.URL, dialer *ZTDialer) *ZAPOriginRoundTripper {
	return NewZAPOriginPoolRoundTripper([]*url.URL{targetURL}, dialer, DefaultOriginEjectBackoff)
}

// NewZAPOriginPoolRoundTripper creates a Pure Native Binary PQ ZAP RoundTripper
// across one or more origin targets with automatic unhealthy-peer ejection and
// zero-blip failover.
func NewZAPOriginPoolRoundTripper(targets []*url.URL, dialer *ZTDialer, ejectBackoff time.Duration) *ZAPOriginRoundTripper {
	if dialer == nil {
		dialer = &ZTDialer{Timeout: defaultZTDialTimeout}
	}
	peers := make([]*zapOriginPeer, 0, len(targets))
	for _, u := range targets {
		peers = append(peers, &zapOriginPeer{
			targetURL: u,
			idle:      make(chan pooledZAPConn, zapOriginMaxIdleConns),
		})
	}
	var primary *url.URL
	if len(targets) > 0 {
		primary = targets[0]
	}
	return &ZAPOriginRoundTripper{
		targetURL: primary,
		peers:     peers,
		pool:      NewOriginPeerPool(len(peers), ejectBackoff),
		dialer:    dialer,
		maxBody:   defaultMaxZAPOriginBody,
	}
}

// Pool exposes the underlying peer health pool (for observability and tests).
func (z *ZAPOriginRoundTripper) Pool() *OriginPeerPool { return z.pool }

// NewDirectZAPRoundTripper creates a Pure Native Binary PQ ZAP (0x82/0x83/0x84,
// ML-KEM-1024 + ML-DSA, NextProtos nil) RoundTripper that dials private .zt DNS
// directly without going through hanzo.ai/fabric (eliminating circular bootstrap
// dependencies when dmz mints IAM tokens or talks to the ZT controller).
// Legacy zap-http:// schemes, non-ZAP schemes, and non-.zt targets are rejected fail-closed.
func NewDirectZAPRoundTripper(
	targetURL *url.URL,
	pqTLS *tls.Config,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (*ZAPOriginRoundTripper, error) {
	if targetURL == nil {
		return nil, errors.New("dmz/zap: nil target URL")
	}
	if IsLegacyZAPScheme(targetURL.Scheme) {
		return nil, fmt.Errorf("%w: %q", ErrLegacyZAPSchemeBlocked, targetURL.String())
	}
	if !IsZAPScheme(targetURL.Scheme) {
		return nil, fmt.Errorf("dmz/zap: unsupported scheme %q; expected zap+native+pq://", targetURL.Scheme)
	}
	if _, ok := ResolveZTTarget(targetURL.String()); !ok {
		return nil, fmt.Errorf("%w: zap target %q rejected", ErrNonZTOriginBlocked, targetURL.String())
	}
	if dialFn == nil {
		d := &net.Dialer{
			Timeout:   defaultZTDialTimeout,
			KeepAlive: 30 * time.Second,
		}
		dialFn = d.DialContext
	}
	var clonedTLS *tls.Config
	if pqTLS != nil {
		clonedTLS = pqTLS.Clone()
	}
	return &ZAPOriginRoundTripper{
		targetURL: targetURL,
		peers: []*zapOriginPeer{{
			targetURL: targetURL,
			idle:      make(chan pooledZAPConn, zapOriginMaxIdleConns),
		}},
		pool:       NewOriginPeerPool(1, DefaultOriginEjectBackoff),
		directDial: dialFn,
		pqTLS:      clonedTLS,
		maxBody:    defaultMaxZAPOriginBody,
	}, nil
}

// CloseIdleConnections closes all idle pooled Pure-PQ ZAP connections.
func (z *ZAPOriginRoundTripper) CloseIdleConnections() {
	for _, peer := range z.peers {
		closePeerIdleZAPConns(peer)
	}
}

func closePeerIdleZAPConns(peer *zapOriginPeer) {
	if peer == nil {
		return
	}
	for {
		select {
		case pc := <-peer.idle:
			_ = pc.conn.Close()
		default:
			return
		}
	}
}

func closePeerIdleZAPConnsOn503(peer *zapOriginPeer) {
	if peer == nil {
		return
	}
	now := time.Now().UnixNano()
	prev := peer.last503Close.Load()
	if prev > 0 && now-prev < DefaultStatus503RotateInterval.Nanoseconds() {
		return
	}
	if !peer.last503Close.CompareAndSwap(prev, now) {
		return
	}
	closePeerIdleZAPConns(peer)
}

func (z *ZAPOriginRoundTripper) currentPQTLS() *tls.Config {
	z.pqTLSMu.RLock()
	cfg := z.pqTLS
	z.pqTLSMu.RUnlock()
	if cfg == nil {
		return nil
	}
	return cfg.Clone()
}

func (z *ZAPOriginRoundTripper) setPQTLS(cfg *tls.Config) {
	z.pqTLSMu.Lock()
	if cfg != nil {
		z.pqTLS = cfg.Clone()
	} else {
		z.pqTLS = nil
	}
	z.pqTLSMu.Unlock()
}

func (z *ZAPOriginRoundTripper) dialPurePQDirect(ctx context.Context, addr string) (net.Conn, error) {
	rawConn, err := z.directDial(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	host := addr
	if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		host = h
	}
	tlsCfg, err := BuildPurePQTLSConfig(z.currentPQTLS(), host)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("dmz/zap: pure-pq tls handshake to %s: %w", addr, err)
	}
	st := tlsConn.ConnectionState()
	if err := zaptransport.VerifyPurePQTLSState(&st); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("dmz/zap: pure-pq verify failed for %s: %w", addr, err)
	}
	return tlsConn, nil
}

func (z *ZAPOriginRoundTripper) acquire(req *http.Request, peer *zapOriginPeer, addr string, forceFresh bool) (pooledZAPConn, bool, error) {
	if !forceFresh {
		for {
			select {
			case pc := <-peer.idle:
				if time.Since(pc.returnedAt) > zapOriginIdleTimeout {
					_ = pc.conn.Close()
					continue
				}
				return pc, true, nil
			default:
				goto dialFresh
			}
		}
	}
dialFresh:
	var (
		conn net.Conn
		err  error
	)
	if z.directDial != nil {
		conn, err = z.dialPurePQDirect(req.Context(), addr)
	} else {
		conn, err = z.dialer.DialPurePQContext(req.Context(), "tcp", addr)
	}
	if err != nil {
		return pooledZAPConn{}, false, wrapDialError(err)
	}
	return pooledZAPConn{
		conn: conn,
		br:   bufio.NewReaderSize(conn, 16<<10),
	}, false, nil
}

func (z *ZAPOriginRoundTripper) release(peer *zapOriginPeer, pc pooledZAPConn) {
	_ = pc.conn.SetDeadline(time.Time{})
	pc.returnedAt = time.Now()
	select {
	case peer.idle <- pc:
	default:
		_ = pc.conn.Close()
	}
}

func (z *ZAPOriginRoundTripper) resolvePeerAddr(target *url.URL, req *http.Request) (string, error) {
	if target == nil {
		return "", errors.New("dmz/zap: nil target URL")
	}
	if IsLegacyZAPScheme(target.Scheme) || (req.URL != nil && IsLegacyZAPScheme(req.URL.Scheme)) {
		return "", fmt.Errorf("%w: request %q rejected", ErrLegacyZAPSchemeBlocked, target.String())
	}
	dialTarget := target.String()
	svc, ok := ResolveZTTarget(dialTarget)
	if !ok {
		return "", fmt.Errorf("%w: zap origin %q rejected", ErrNonZTOriginBlocked, dialTarget)
	}
	addr := svc + ".zt"
	if port := target.Port(); port != "" {
		addr = net.JoinHostPort(addr, port)
	} else if z.directDial != nil {
		addr = net.JoinHostPort(addr, defaultDirectZAPPort)
	}
	return addr, nil
}

// RoundTrip encodes req into a Pure Native Binary PQ ZAP OpRequest (0x82) frame,
// sends it over a pooled Pure-PQ mTLS 1.3 connection via ZTDialer, and decodes
// the OpResponse (0x83) and any trailing StreamFrame (0x84) chunks.
//
// Zero-blip failover:
//   - Pure dial/handshake errors (before any frame bytes are written) eject the
//     failing peer and retry on another healthy peer / fresh circuit on ANY method.
//   - Post-write transport errors (EOF/reset/circuit drop) or transient
//     502/503/504 responses eject the peer and retry ONLY on idempotent methods
//     (GET, HEAD, OPTIONS), never double-submitting POST/PUT/PATCH/DELETE.
func (z *ZAPOriginRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	if len(z.peers) == 0 {
		if z.targetURL == nil {
			return nil, errors.New("dmz/zap: nil target URL")
		}
		return nil, errors.New("dmz/zap: no peers configured")
	}

	// Validate all peer targets up front so non-ZT / legacy schemes fail closed.
	addrs := make([]string, len(z.peers))
	for i, peer := range z.peers {
		addr, err := z.resolvePeerAddr(peer.targetURL, req)
		if err != nil {
			return nil, err
		}
		addrs[i] = addr
	}

	opReq, err := httpRequestToNativeZAP(req, z.maxBody)
	if err != nil {
		return nil, err
	}
	frame := EncodeNativeZAPOpRequest(opReq)

	n := len(z.peers)
	attempts := DefaultMaxFailoverAttempts
	if n > 1 && attempts > n {
		attempts = n
	}
	if isProbeDial(req.Context()) {
		attempts = 1
	}

	var tried []bool
	if n > 1 {
		tried = make([]bool, n)
	}

	var (
		lastResp      *http.Response
		lastErr       error
		statusRetries int
	)
	for attempt := 0; attempt < attempts; attempt++ {
		if err := req.Context().Err(); err != nil {
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, err
		}

		idx := 0
		if z.pool != nil {
			idx = z.pool.Pick(tried)
		}
		if tried != nil {
			tried[idx] = true
		}
		peer := z.peers[idx]

		pc, _, dialErr := z.acquire(req, peer, addrs[idx], attempt > 0 && n == 1)
		if dialErr != nil {
			if z.pool != nil {
				z.pool.Eject(idx)
			}
			closePeerIdleZAPConns(peer)
			lastErr = dialErr
			// Pure dial/handshake error before writing any frame bytes:
			// safe to retry on ANY method (including POST) on another peer
			// or fresh ZT circuit while caller ctx is still live.
			if attempt+1 < attempts && req.Context().Err() == nil && isRetryableTransportErr(req.Context(), dialErr) {
				continue
			}
			return nil, dialErr
		}

		resp, written, exchErr := z.exchange(req, pc, frame)
		if exchErr == nil && !isRetryableStatus(resp.StatusCode) {
			if z.pool != nil {
				z.pool.MarkHealthy(idx)
			}
			z.release(peer, pc)
			return resp, nil
		}

		// Close broken/unhealthy connection and eject this peer immediately.
		// Rate-limit full idle-pool eviction on HTTP 503 bursts to avoid ZT circuit churn.
		_ = pc.conn.Close()
		if z.pool != nil {
			z.pool.Eject(idx)
		}
		if exchErr == nil && resp.StatusCode == http.StatusServiceUnavailable {
			closePeerIdleZAPConnsOn503(peer)
		} else {
			closePeerIdleZAPConns(peer)
		}

		lastResp, lastErr = resp, exchErr
		if attempt+1 >= attempts || req.Context().Err() != nil {
			return lastResp, lastErr
		}

		if exchErr != nil {
			// Once frame bytes may have been written, ONLY idempotent methods may retry.
			if written && !isIdempotentMethod(req.Method) {
				return nil, exchErr
			}
			if !isRetryableTransportErr(req.Context(), exchErr) {
				return nil, exchErr
			}
			continue
		}

		// Strictly cap HTTP 502/503/504 status retries to max 1 retry (2 total attempts).
		if statusRetries >= DefaultMaxStatusRetries || !isIdempotentMethod(req.Method) {
			return resp, nil
		}
		statusRetries++
		_ = resp.Body.Close()
		lastResp = nil
	}
	return lastResp, lastErr
}

func (z *ZAPOriginRoundTripper) exchange(req *http.Request, pc pooledZAPConn, frame []byte) (*http.Response, bool, error) {
	if d, ok := req.Context().Deadline(); ok {
		_ = pc.conn.SetDeadline(d)
	} else {
		_ = pc.conn.SetWriteDeadline(time.Now().Add(zapOriginWriteTimeout))
	}
	if err := WriteZAPFrame(pc.conn, frame); err != nil {
		return nil, true, fmt.Errorf("dmz/zap: write request frame: %w", err)
	}

	if _, hasDeadline := req.Context().Deadline(); !hasDeadline {
		_ = pc.conn.SetReadDeadline(time.Now().Add(zapOriginReadTimeout))
	}
	respFrame, err := ReadZAPFrame(pc.br)
	if err != nil {
		return nil, true, fmt.Errorf("dmz/zap: read response frame: %w", err)
	}

	opResp, err := DecodeNativeZAPOpResponse(respFrame)
	if err != nil {
		return nil, true, fmt.Errorf("dmz/zap: decode op response: %w", err)
	}

	var body []byte
	if opResp.EdgeFlags&zapEdgeFlagStreaming != 0 {
		var buf bytes.Buffer
		if len(opResp.Payload) > 0 {
			buf.Write(opResp.Payload)
		}
		for {
			chunkFrame, rerr := ReadZAPFrame(pc.br)
			if rerr != nil {
				return nil, true, fmt.Errorf("dmz/zap: read stream chunk: %w", rerr)
			}
			sf, serr := DecodeNativeZAPStreamFrame(chunkFrame)
			if serr != nil {
				return nil, true, fmt.Errorf("dmz/zap: decode stream frame: %w", serr)
			}
			if len(sf.Data) > 0 {
				buf.Write(sf.Data)
			}
			if sf.Flags&zapStreamFlagEnd != 0 {
				break
			}
		}
		body = buf.Bytes()
	} else {
		body = append([]byte(nil), opResp.Payload...)
	}

	return nativeZAPResponseToHTTP(opResp, body, req), true, nil
}

// WriteZAPFrame writes a 4-byte big-endian length-prefixed native ZAP frame.
func WriteZAPFrame(w io.Writer, frame []byte) error {
	if len(frame) == 0 || len(frame) > maxNativeZAPFrameSize {
		return fmt.Errorf("invalid frame length %d", len(frame))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(frame)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err := w.Write(frame)
	return err
}

// ReadZAPFrame reads a 4-byte big-endian length-prefixed native ZAP frame.
func ReadZAPFrame(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxNativeZAPFrameSize {
		return nil, fmt.Errorf("invalid frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func httpRequestToNativeZAP(req *http.Request, maxBody int64) (NativeZAPOpRequest, error) {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	target := req.RequestURI
	if target == "" && req.URL != nil {
		target = req.URL.RequestURI()
	}
	if target == "" {
		target = "/"
	}
	host := req.Host
	if host == "" && req.URL != nil {
		host = req.URL.Host
	}
	pairs := make([]NativeZAPHeaderPair, 0, len(req.Header)+1)
	if host != "" {
		pairs = append(pairs, NativeZAPHeaderPair{Key: "Host", Value: host})
	}
	for name, vals := range req.Header {
		ck := textproto.CanonicalMIMEHeaderKey(name)
		if ck == "Host" && host != "" {
			continue
		}
		for _, v := range vals {
			pairs = append(pairs, NativeZAPHeaderPair{Key: ck, Value: v})
		}
	}
	var payload []byte
	if req.Body != nil {
		if maxBody <= 0 {
			maxBody = defaultMaxZAPOriginBody
		}
		b, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		_ = req.Body.Close()
		if err != nil {
			return NativeZAPOpRequest{}, err
		}
		if int64(len(b)) > maxBody {
			return NativeZAPOpRequest{}, fmt.Errorf("dmz/zap: request body exceeds %d bytes", maxBody)
		}
		payload = b
	}
	return NativeZAPOpRequest{
		OpID:    method + " " + target,
		Headers: pairs,
		Payload: payload,
	}, nil
}

func nativeZAPResponseToHTTP(opResp NativeZAPOpResponse, body []byte, req *http.Request) *http.Response {
	status := int(opResp.Status)
	if status == 0 {
		status = http.StatusOK
	}
	reason := http.StatusText(status)
	header := make(http.Header, len(opResp.Headers))
	for _, kv := range opResp.Headers {
		ck := textproto.CanonicalMIMEHeaderKey(kv.Key)
		if ck == "Content-Length" {
			continue
		}
		header.Add(ck, kv.Value)
	}
	if body == nil {
		body = []byte{}
	}
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, reason),
		Proto:         zapProtoDefault,
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}

func encodeZAPHeadersBinary(headers []NativeZAPHeaderPair) []byte {
	if len(headers) == 0 {
		return nil
	}
	count := len(headers)
	if count > 0xFFFF {
		count = 0xFFFF
	}
	dst := make([]byte, 0, 2+count*32)
	dst = binary.LittleEndian.AppendUint16(dst, uint16(count))
	for i := 0; i < count; i++ {
		k, v := headers[i].Key, headers[i].Value
		if len(k) > 0xFFFF {
			k = k[:0xFFFF]
		}
		if len(v) > 0xFFFF {
			v = v[:0xFFFF]
		}
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(k)))
		dst = append(dst, k...)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(len(v)))
		dst = append(dst, v...)
	}
	return dst
}

func decodeZAPHeadersBinary(src []byte) ([]NativeZAPHeaderPair, error) {
	if len(src) == 0 {
		return nil, nil
	}
	if len(src) < 2 {
		return nil, errors.New("dmz/zap: truncated binary headers count")
	}
	count := int(binary.LittleEndian.Uint16(src[:2]))
	off := 2
	out := make([]NativeZAPHeaderPair, 0, count)
	for i := 0; i < count; i++ {
		if off+2 > len(src) {
			return nil, errors.New("dmz/zap: truncated header key length")
		}
		kl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+kl+2 > len(src) {
			return nil, errors.New("dmz/zap: truncated header key")
		}
		k := string(src[off : off+kl])
		off += kl
		vl := int(binary.LittleEndian.Uint16(src[off : off+2]))
		off += 2
		if off+vl > len(src) {
			return nil, errors.New("dmz/zap: truncated header value")
		}
		v := string(src[off : off+vl])
		off += vl
		out = append(out, NativeZAPHeaderPair{Key: k, Value: v})
	}
	return out, nil
}

func zapSetBytes(buf []byte, rootPos, fieldOffset int, data []byte) []byte {
	if len(data) == 0 {
		return buf
	}
	dataPos := len(buf)
	buf = append(buf, data...)
	fieldAbs := rootPos + fieldOffset
	binary.LittleEndian.PutUint32(buf[fieldAbs:], uint32(int32(dataPos-fieldAbs)))
	binary.LittleEndian.PutUint32(buf[fieldAbs+4:], uint32(len(data)))
	return buf
}

func zapReadBytes(msg []byte, rootPos, fieldOffset int) []byte {
	pos := rootPos + fieldOffset
	if pos+8 > len(msg) {
		return nil
	}
	rel := binary.LittleEndian.Uint32(msg[pos:])
	if rel == 0 {
		return nil
	}
	n := binary.LittleEndian.Uint32(msg[pos+4:])
	abs := pos + int(rel)
	if abs < zapWireHeaderSize || abs+int(n) > len(msg) {
		return nil
	}
	return msg[abs : abs+int(n)]
}

func parseNativeZAPHeader(data []byte) (msgType uint16, rootPos int, slice []byte, err error) {
	if len(data) < zapWireHeaderSize {
		return 0, 0, nil, errors.New("dmz/zap: frame smaller than ZAP header")
	}
	if string(data[0:4]) != zapWireMagic {
		return 0, 0, nil, errors.New("dmz/zap: invalid ZAP magic")
	}
	ver := binary.LittleEndian.Uint16(data[4:6])
	if ver != zapWireVersion1 && ver != zapWireVersion2 {
		return 0, 0, nil, fmt.Errorf("dmz/zap: unsupported ZAP version %d", ver)
	}
	flags := binary.LittleEndian.Uint16(data[6:8])
	root := int(binary.LittleEndian.Uint32(data[8:12]))
	size := int(binary.LittleEndian.Uint32(data[12:16]))
	if size < zapWireHeaderSize || size > len(data) || root < zapWireHeaderSize || root > size {
		return 0, 0, nil, errors.New("dmz/zap: invalid ZAP frame bounds")
	}
	return flags >> 8, root, data[:size], nil
}

// EncodeNativeZAPOpRequest encodes req into wire-canonical lux.network/zap OpRequest (0x82) bytes.
func EncodeNativeZAPOpRequest(req NativeZAPOpRequest) []byte {
	hdrBytes := encodeZAPHeadersBinary(req.Headers)
	buf := make([]byte, zapWireHeaderSize+zapOpReqSlotSize,
		zapWireHeaderSize+zapOpReqSlotSize+len(req.OpID)+len(req.TenantID)+len(req.UserID)+len(req.StreamID)+len(hdrBytes)+len(req.Payload))
	copy(buf[0:4], zapWireMagic)
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], zapMsgTypeOpRequest<<8)
	root := zapWireHeaderSize
	if req.IsAdmin {
		buf[root+zapOpReqIsAdmin] = 1
	}
	binary.LittleEndian.PutUint32(buf[root+zapOpReqEdgeFlags:], req.EdgeFlags)
	binary.LittleEndian.PutUint64(buf[root+zapOpReqPermissions:], uint64(req.Permissions))
	buf = zapSetBytes(buf, root, zapOpReqOpID, []byte(req.OpID))
	buf = zapSetBytes(buf, root, zapOpReqTenantID, []byte(req.TenantID))
	buf = zapSetBytes(buf, root, zapOpReqUserID, []byte(req.UserID))
	buf = zapSetBytes(buf, root, zapOpReqStreamID, []byte(req.StreamID))
	buf = zapSetBytes(buf, root, zapOpReqHeaders, hdrBytes)
	buf = zapSetBytes(buf, root, zapOpReqPayload, req.Payload)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(root))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(buf)))
	return buf
}

// DecodeNativeZAPOpRequest decodes a native ZAP OpRequest (0x82) frame.
func DecodeNativeZAPOpRequest(raw []byte) (NativeZAPOpRequest, error) {
	mt, root, msg, err := parseNativeZAPHeader(raw)
	if err != nil {
		return NativeZAPOpRequest{}, err
	}
	if mt != zapMsgTypeOpRequest {
		return NativeZAPOpRequest{}, fmt.Errorf("dmz/zap: unexpected message type 0x%02x, want 0x%02x", mt, zapMsgTypeOpRequest)
	}
	if root+zapOpReqSlotSize > len(msg) {
		return NativeZAPOpRequest{}, errors.New("dmz/zap: truncated OpRequest object")
	}
	hdrs, err := decodeZAPHeadersBinary(zapReadBytes(msg, root, zapOpReqHeaders))
	if err != nil {
		return NativeZAPOpRequest{}, err
	}
	return NativeZAPOpRequest{
		IsAdmin:     msg[root+zapOpReqIsAdmin] != 0,
		EdgeFlags:   binary.LittleEndian.Uint32(msg[root+zapOpReqEdgeFlags:]),
		Permissions: int64(binary.LittleEndian.Uint64(msg[root+zapOpReqPermissions:])),
		OpID:        string(zapReadBytes(msg, root, zapOpReqOpID)),
		TenantID:    string(zapReadBytes(msg, root, zapOpReqTenantID)),
		UserID:      string(zapReadBytes(msg, root, zapOpReqUserID)),
		StreamID:    string(zapReadBytes(msg, root, zapOpReqStreamID)),
		Headers:     hdrs,
		Payload:     zapReadBytes(msg, root, zapOpReqPayload),
	}, nil
}

// EncodeNativeZAPOpResponse encodes resp into wire-canonical lux.network/zap OpResponse (0x83) bytes.
func EncodeNativeZAPOpResponse(resp NativeZAPOpResponse) []byte {
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	hdrBytes := encodeZAPHeadersBinary(resp.Headers)
	buf := make([]byte, zapWireHeaderSize+zapOpRespSlotSize,
		zapWireHeaderSize+zapOpRespSlotSize+len(hdrBytes)+len(resp.Payload))
	copy(buf[0:4], zapWireMagic)
	binary.LittleEndian.PutUint16(buf[4:6], zapWireVersion2)
	binary.LittleEndian.PutUint16(buf[6:8], zapMsgTypeOpResponse<<8)
	root := zapWireHeaderSize
	binary.LittleEndian.PutUint32(buf[root+zapOpRespStatus:], status)
	binary.LittleEndian.PutUint32(buf[root+zapOpRespEdgeFlags:], resp.EdgeFlags)
	buf = zapSetBytes(buf, root, zapOpRespHeaders, hdrBytes)
	buf = zapSetBytes(buf, root, zapOpRespPayload, resp.Payload)
	binary.LittleEndian.PutUint32(buf[8:12], uint32(root))
	binary.LittleEndian.PutUint32(buf[12:16], uint32(len(buf)))
	return buf
}

// DecodeNativeZAPOpResponse decodes a native ZAP OpResponse (0x83) frame.
func DecodeNativeZAPOpResponse(raw []byte) (NativeZAPOpResponse, error) {
	mt, root, msg, err := parseNativeZAPHeader(raw)
	if err != nil {
		return NativeZAPOpResponse{}, err
	}
	if mt != zapMsgTypeOpResponse {
		return NativeZAPOpResponse{}, fmt.Errorf("dmz/zap: unexpected message type 0x%02x, want 0x%02x", mt, zapMsgTypeOpResponse)
	}
	if root+zapOpRespSlotSize > len(msg) {
		return NativeZAPOpResponse{}, errors.New("dmz/zap: truncated OpResponse object")
	}
	hdrs, err := decodeZAPHeadersBinary(zapReadBytes(msg, root, zapOpRespHeaders))
	if err != nil {
		return NativeZAPOpResponse{}, err
	}
	return NativeZAPOpResponse{
		Status:    binary.LittleEndian.Uint32(msg[root+zapOpRespStatus:]),
		EdgeFlags: binary.LittleEndian.Uint32(msg[root+zapOpRespEdgeFlags:]),
		Headers:   hdrs,
		Payload:   zapReadBytes(msg, root, zapOpRespPayload),
	}, nil
}

// DecodeNativeZAPStreamFrame decodes a native ZAP StreamFrame (0x84) frame.
func DecodeNativeZAPStreamFrame(raw []byte) (NativeZAPStreamFrame, error) {
	mt, root, msg, err := parseNativeZAPHeader(raw)
	if err != nil {
		return NativeZAPStreamFrame{}, err
	}
	if mt != zapMsgTypeStreamFrame {
		return NativeZAPStreamFrame{}, fmt.Errorf("dmz/zap: unexpected message type 0x%02x, want 0x%02x", mt, zapMsgTypeStreamFrame)
	}
	if root+zapSFSlotSize > len(msg) {
		return NativeZAPStreamFrame{}, errors.New("dmz/zap: truncated StreamFrame object")
	}
	return NativeZAPStreamFrame{
		Seq:      binary.LittleEndian.Uint64(msg[root+zapSFSeq:]),
		Flags:    binary.LittleEndian.Uint32(msg[root+zapSFFlags:]),
		StreamID: string(zapReadBytes(msg, root, zapSFStreamID)),
		Data:     zapReadBytes(msg, root, zapSFData),
	}, nil
}
