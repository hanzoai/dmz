// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/valyala/fasthttp"
	zaphttp "zap-proto.io/http"
)

const (
	zapHTTPProtoDefault     = "ZAP-HTTP/1.0"
	defaultMaxZAPOriginBody = 64 << 20
	zapOriginReadTimeout    = 30 * time.Second
	zapOriginWriteTimeout   = 15 * time.Second
	zapOriginMaxIdleConns   = 64
	zapOriginIdleTimeout    = 60 * time.Second
)

type pooledZAPConn struct {
	conn       net.Conn
	br         *bufio.Reader
	returnedAt time.Time
}

// ZAPOriginRoundTripper sends HTTP requests to a zap:// / zap+pq:// / zap+purepq://
// origin over pooled Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA) connections dialed
// through ZTDialer (enforcing unconditional ZT-only fail-closed lockdown).
type ZAPOriginRoundTripper struct {
	targetURL *url.URL
	dialer    *ZTDialer
	maxBody   int64
	idle      chan pooledZAPConn
}

// NewZAPOriginRoundTripper creates a Pure-PQ ZAP-HTTP RoundTripper for targetURL.
func NewZAPOriginRoundTripper(targetURL *url.URL, dialer *ZTDialer) *ZAPOriginRoundTripper {
	if dialer == nil {
		dialer = &ZTDialer{Timeout: defaultZTDialTimeout}
	}
	return &ZAPOriginRoundTripper{
		targetURL: targetURL,
		dialer:    dialer,
		maxBody:   defaultMaxZAPOriginBody,
		idle:      make(chan pooledZAPConn, zapOriginMaxIdleConns),
	}
}

func (z *ZAPOriginRoundTripper) acquire(req *http.Request, addr string) (pooledZAPConn, bool, error) {
	for {
		select {
		case pc := <-z.idle:
			if time.Since(pc.returnedAt) > zapOriginIdleTimeout {
				_ = pc.conn.Close()
				continue
			}
			return pc, true, nil
		default:
			conn, err := z.dialer.DialPurePQContext(req.Context(), "tcp", addr)
			if err != nil {
				return pooledZAPConn{}, false, err
			}
			return pooledZAPConn{
				conn: conn,
				br:   bufio.NewReaderSize(conn, 16<<10),
			}, false, nil
		}
	}
}

func (z *ZAPOriginRoundTripper) release(pc pooledZAPConn) {
	_ = pc.conn.SetDeadline(time.Time{})
	pc.returnedAt = time.Now()
	select {
	case z.idle <- pc:
	default:
		_ = pc.conn.Close()
	}
}

func isIdempotentMethod(method string) bool {
	return method == "" || method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

// RoundTrip encodes req into a zap-proto.io/http binary frame, sends it over a
// pooled Pure-PQ mTLS 1.3 connection via ZTDialer, and decodes the ZAP-HTTP response.
func (z *ZAPOriginRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	dialTarget := z.targetURL.String()
	svc, ok := ResolveZTTarget(dialTarget)
	if !ok {
		return nil, fmt.Errorf("%w: zap origin %q rejected", ErrNonZTOriginBlocked, dialTarget)
	}

	freq := fasthttp.AcquireRequest()
	defer fasthttp.ReleaseRequest(freq)
	if err := httpRequestToFast(req, freq, z.maxBody); err != nil {
		return nil, err
	}
	frame, err := zaphttp.MarshalRequest(freq)
	if err != nil {
		return nil, fmt.Errorf("dmz/zap: marshal request: %w", err)
	}

	addr := svc + ".zt"
	if port := z.targetURL.Port(); port != "" {
		addr = net.JoinHostPort(addr, port)
	}

	attempts := 1
	if isIdempotentMethod(req.Method) {
		attempts = 2
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		pc, reused, err := z.acquire(req, addr)
		if err != nil {
			return nil, err
		}
		resp, err := z.exchange(req, pc, frame)
		if err == nil {
			z.release(pc)
			return resp, nil
		}
		_ = pc.conn.Close()
		lastErr = err
		if !reused || req.Context().Err() != nil {
			break
		}
	}
	return nil, lastErr
}

func (z *ZAPOriginRoundTripper) exchange(req *http.Request, pc pooledZAPConn, frame []byte) (*http.Response, error) {
	if d, ok := req.Context().Deadline(); ok {
		_ = pc.conn.SetDeadline(d)
	} else {
		_ = pc.conn.SetWriteDeadline(time.Now().Add(zapOriginWriteTimeout))
	}
	if err := writeZAPFrame(pc.conn, frame); err != nil {
		return nil, fmt.Errorf("dmz/zap: write request frame: %w", err)
	}

	if _, hasDeadline := req.Context().Deadline(); !hasDeadline {
		_ = pc.conn.SetReadDeadline(time.Now().Add(zapOriginReadTimeout))
	}
	respFrame, err := readZAPFrame(pc.br)
	if err != nil {
		return nil, fmt.Errorf("dmz/zap: read response frame: %w", err)
	}

	fresp := fasthttp.AcquireResponse()
	defer fasthttp.ReleaseResponse(fresp)

	ft, err := zaphttp.FrameTypeOf(respFrame)
	if err != nil {
		return nil, fmt.Errorf("dmz/zap: inspect frame: %w", err)
	}
	var body []byte
	if ft == zaphttp.FrameResponseHead {
		if err := zaphttp.UnmarshalResponseHead(respFrame, fresp); err != nil {
			return nil, fmt.Errorf("dmz/zap: unmarshal response head: %w", err)
		}
		var buf bytes.Buffer
		for {
			chunkFrame, rerr := readZAPFrame(pc.br)
			if rerr != nil {
				return nil, fmt.Errorf("dmz/zap: read stream chunk: %w", rerr)
			}
			cft, ferr := zaphttp.FrameTypeOf(chunkFrame)
			if ferr != nil {
				return nil, ferr
			}
			if cft == zaphttp.FrameEnd {
				break
			}
			if cft != zaphttp.FrameData {
				return nil, fmt.Errorf("dmz/zap: unexpected stream frame %#x", cft)
			}
			chunk, derr := zaphttp.DataChunkOf(chunkFrame)
			if derr != nil {
				return nil, derr
			}
			buf.Write(chunk)
		}
		body = buf.Bytes()
	} else {
		if err := zaphttp.UnmarshalResponse(respFrame, fresp); err != nil {
			return nil, fmt.Errorf("dmz/zap: unmarshal response: %w", err)
		}
		body = append([]byte(nil), fresp.Body()...)
	}

	return fastResponseToHTTP(fresp, body, req), nil
}

func writeZAPFrame(w io.Writer, frame []byte) error {
	if len(frame) == 0 || len(frame) > zaphttp.MaxFrameSize {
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

func readZAPFrame(r *bufio.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > zaphttp.MaxFrameSize {
		return nil, fmt.Errorf("invalid frame size %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func httpRequestToFast(req *http.Request, freq *fasthttp.Request, maxBody int64) error {
	method := req.Method
	if method == "" {
		method = http.MethodGet
	}
	freq.Header.SetMethod(method)
	target := req.RequestURI
	if target == "" && req.URL != nil {
		target = req.URL.RequestURI()
	}
	freq.SetRequestURI(target)
	if req.Proto != "" {
		freq.Header.SetProtocol(req.Proto)
	}
	if req.Host != "" {
		freq.Header.SetHost(req.Host)
	} else if req.URL != nil {
		freq.Header.SetHost(req.URL.Host)
	}
	for name, vals := range req.Header {
		for _, v := range vals {
			freq.Header.Add(name, v)
		}
	}
	if req.Body != nil {
		if maxBody <= 0 {
			maxBody = defaultMaxZAPOriginBody
		}
		b, err := io.ReadAll(io.LimitReader(req.Body, maxBody+1))
		_ = req.Body.Close()
		if err != nil {
			return err
		}
		if int64(len(b)) > maxBody {
			return fmt.Errorf("dmz/zap: request body exceeds %d bytes", maxBody)
		}
		freq.SetBody(b)
	}
	return nil
}

func fastResponseToHTTP(fresp *fasthttp.Response, body []byte, req *http.Request) *http.Response {
	status := fresp.StatusCode()
	if status == 0 {
		status = http.StatusOK
	}
	reason := strings.TrimSpace(string(fresp.Header.StatusMessage()))
	if reason == "" {
		reason = http.StatusText(status)
	}
	proto := string(fresp.Header.Protocol())
	if proto == "" {
		proto = zapHTTPProtoDefault
	}
	header := make(http.Header)
	fresp.Header.VisitAll(func(k, v []byte) {
		ck := textproto.CanonicalMIMEHeaderKey(string(k))
		if ck == "Content-Length" {
			return
		}
		header[ck] = append(header[ck], string(v))
	})
	return &http.Response{
		Status:        strconv.Itoa(status) + " " + reason,
		StatusCode:    status,
		Proto:         proto,
		ProtoMajor:    1,
		ProtoMinor:    0,
		Header:        header,
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: int64(len(body)),
		Request:       req,
	}
}
