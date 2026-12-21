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
)

// ZAPOriginRoundTripper sends HTTP requests to a zap:// / zap+pq:// / zap+purepq://
// origin over a Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA) connection dialed
// through ZTDialer (enforcing --zt-only fail-closed lockdown).
type ZAPOriginRoundTripper struct {
	targetURL *url.URL
	dialer    *ZTDialer
	maxBody   int64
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
	}
}

// RoundTrip encodes req into a zap-proto.io/http binary frame, sends it over
// Pure-PQ mTLS 1.3 via ZTDialer, and decodes the ZAP-HTTP response.
func (z *ZAPOriginRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		return nil, err
	}
	dialTarget := z.targetURL.String()
	if z.dialer.effectiveZTOnly() {
		if _, ok := ResolveZTTarget(dialTarget); !ok {
			return nil, fmt.Errorf("%w: zap origin %q rejected", ErrZTOnlyBlocked, dialTarget)
		}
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

	addr := z.targetURL.Host
	if svc, ok := ResolveZTTarget(dialTarget); ok {
		if port := z.targetURL.Port(); port != "" {
			addr = net.JoinHostPort(svc+".zt", port)
		} else {
			addr = svc + ".zt"
		}
	}
	conn, err := z.dialer.DialPurePQContext(req.Context(), "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()

	if d, ok := req.Context().Deadline(); ok {
		_ = conn.SetDeadline(d)
	} else {
		_ = conn.SetWriteDeadline(time.Now().Add(zapOriginWriteTimeout))
	}
	if err := writeZAPFrame(conn, frame); err != nil {
		return nil, fmt.Errorf("dmz/zap: write request frame: %w", err)
	}

	if _, hasDeadline := req.Context().Deadline(); !hasDeadline {
		_ = conn.SetReadDeadline(time.Now().Add(zapOriginReadTimeout))
	}
	br := bufio.NewReaderSize(conn, 16<<10)
	respFrame, err := readZAPFrame(br)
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
			chunkFrame, rerr := readZAPFrame(br)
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
