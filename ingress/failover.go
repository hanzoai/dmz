// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

const (
	// DefaultOriginEjectBackoff is the duration a failing origin peer is marked
	// unhealthy/ejected before being retried in the healthy rotation.
	DefaultOriginEjectBackoff = 5 * time.Second

	// DefaultMaxFailoverAttempts caps total upstream attempts per request
	// (initial try + up to 2 retries ONLY for pure dial/connect/transport errors).
	DefaultMaxFailoverAttempts = 3

	// DefaultMaxStatusRetries strictly caps HTTP 502/503/504 status retries to
	// at most 1 retry (2 total attempts) regardless of peer count to prevent
	// amplification storms during real upstream outages.
	DefaultMaxStatusRetries = 1

	// DefaultStatus503RotateInterval rate-limits pool rotation and idle-connection
	// eviction triggered by HTTP 503 responses so upstream 503 bursts never cause
	// a Pure-PQ ZT circuit handshake storm.
	DefaultStatus503RotateInterval = 2 * time.Second
)

// originDialError tags errors that happened strictly during TCP/ZT/TLS dialing
// before any HTTP request bytes were written to the origin connection.
type originDialError struct {
	err error
}

func (e *originDialError) Error() string { return e.err.Error() }
func (e *originDialError) Unwrap() error { return e.err }

func wrapDialError(err error) error {
	if err == nil {
		return nil
	}
	var existing *originDialError
	if errors.As(err, &existing) {
		return err
	}
	return &originDialError{err: err}
}

func isPureDialError(err error) bool {
	var de *originDialError
	return errors.As(err, &de)
}

func wrapTransportDialers(tr *http.Transport) {
	if tr == nil {
		return
	}
	if tr.DialContext != nil {
		base := tr.DialContext
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := base(ctx, network, addr)
			if err != nil {
				return nil, wrapDialError(err)
			}
			return conn, nil
		}
	}
	if tr.DialTLSContext != nil {
		baseTLS := tr.DialTLSContext
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			conn, err := baseTLS(ctx, network, addr)
			if err != nil {
				return nil, wrapDialError(err)
			}
			return conn, nil
		}
	}
}

func isIdempotentMethod(method string) bool {
	return method == "" || method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions
}

func isRetryableStatus(code int) bool {
	return code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

// isRetryableTransportErr reports whether err is a transient connection,
// dial, EOF, reset, or ZT circuit failure occurring before response headers
// arrive (never true once caller ctx is canceled or expired).
func isRetryableTransportErr(ctx context.Context, err error) bool {
	if err == nil || ctx.Err() != nil {
		return false
	}
	if isPureDialError(err) {
		return true
	}
	if errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"no edge forwarder found",
		"circuit",
		"connection reset",
		"broken pipe",
		"unexpected eof",
		"use of closed network connection",
		"connection refused",
		"eof",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.CopyN(io.Discard, body, 64<<10)
	_ = body.Close()
}

// deferredCloseBody wraps a request body across retry attempts so that:
//  1. We know with certainty whether any byte of the request body was read
//     (guaranteeing non-idempotent POST/PUT/PATCH/DELETE requests are NEVER
//     retried after body bytes have been read/sent).
//  2. http.Transport closing req.Body on a pure dial failure does not close
//     the underlying body before the failover retry sends it to a healthy peer.
type deferredCloseBody struct {
	inner io.ReadCloser
	read  atomic.Bool

	mu                sync.Mutex
	closedByTransport bool
	released          bool
	closedInner       bool
}

func newDeferredCloseBody(body io.ReadCloser) *deferredCloseBody {
	if body == nil || body == http.NoBody {
		return nil
	}
	return &deferredCloseBody{inner: body}
}

func (b *deferredCloseBody) Read(p []byte) (int, error) {
	b.read.Store(true)
	return b.inner.Read(p)
}

func (b *deferredCloseBody) Close() error {
	b.mu.Lock()
	b.closedByTransport = true
	shouldClose := b.released && !b.closedInner
	if shouldClose {
		b.closedInner = true
	}
	b.mu.Unlock()
	if shouldClose {
		return b.inner.Close()
	}
	return nil
}

func (b *deferredCloseBody) wasRead() bool {
	if b == nil {
		return false
	}
	return b.read.Load()
}

func (b *deferredCloseBody) resetForRetry() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.closedByTransport = false
	b.mu.Unlock()
}

func (b *deferredCloseBody) release() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.released = true
	shouldClose := b.closedByTransport && !b.closedInner
	if shouldClose {
		b.closedInner = true
	}
	b.mu.Unlock()
	if shouldClose {
		_ = b.inner.Close()
	}
}

func (b *deferredCloseBody) forceClose() {
	if b == nil {
		return
	}
	b.mu.Lock()
	b.released = true
	shouldClose := !b.closedInner
	if shouldClose {
		b.closedInner = true
	}
	b.mu.Unlock()
	if shouldClose {
		_ = b.inner.Close()
	}
}

func hasNoBody(req *http.Request) bool {
	if req.Body == nil || req.Body == http.NoBody {
		return true
	}
	return req.ContentLength == 0 && len(req.TransferEncoding) == 0 && req.Header.Get("Transfer-Encoding") == ""
}

func isProbeDial(ctx context.Context) bool {
	return ctx != nil && ctx.Value(probeKey{}) != nil
}

func canRetryAfterFailure(req *http.Request, bodyTracker *deferredCloseBody, err error, statusCode int) bool {
	if req.Context().Err() != nil || isProbeDial(req.Context()) {
		return false
	}
	bodyRead := bodyTracker.wasRead()

	// Pure dial/connect error before any request bytes were written is safe to
	// retry on ANY method (including POST/PUT/PATCH/DELETE), provided the body
	// is still unread or rewindable via GetBody.
	if err != nil && isPureDialError(err) {
		return !bodyRead || hasNoBody(req) || req.GetBody != nil
	}

	// Once bytes may have been written (or an upstream HTTP status was received),
	// ONLY idempotent methods with empty/unread/rewindable bodies may retry.
	if !isIdempotentMethod(req.Method) {
		return false
	}
	if bodyRead && !hasNoBody(req) && req.GetBody == nil {
		return false
	}
	if err != nil {
		return isRetryableTransportErr(req.Context(), err)
	}
	return isRetryableStatus(statusCode)
}

func prepareRetryRequest(orig *http.Request, bodyTracker *deferredCloseBody) (*http.Request, *deferredCloseBody, error) {
	reqCopy := orig.Clone(orig.Context())
	reqCopy.Host = orig.Host
	if bodyTracker == nil {
		return reqCopy, nil, nil
	}
	if !bodyTracker.wasRead() {
		bodyTracker.resetForRetry()
		reqCopy.Body = bodyTracker
		return reqCopy, bodyTracker, nil
	}
	if orig.GetBody == nil {
		return nil, nil, errors.New("dmz: request body cannot be rewound for retry")
	}
	fresh, err := orig.GetBody()
	if err != nil {
		return nil, nil, err
	}
	bodyTracker.forceClose()
	nextTracker := newDeferredCloseBody(fresh)
	if nextTracker != nil {
		reqCopy.Body = nextTracker
	} else {
		reqCopy.Body = fresh
	}
	return reqCopy, nextTracker, nil
}

// ParseOriginList splits a single or comma-separated origin list into validated
// Pure-PQ hanzozt / ZAP target URLs. Non-ZT origins are rejected fail-closed.
func ParseOriginList(raw string) ([]*url.URL, error) {
	parts := strings.Split(raw, ",")
	urls := make([]*url.URL, 0, len(parts))
	for _, p := range parts {
		s := strings.TrimSpace(p)
		if s == "" {
			continue
		}
		u, err := url.Parse(s)
		if err != nil || u.Scheme == "" || u.Hostname() == "" {
			return nil, fmt.Errorf("dmz: invalid origin URL %q", s)
		}
		if _, ok := ResolveZTTarget(s); !ok {
			return nil, fmt.Errorf("%w: origin %q rejected", ErrNonZTOriginBlocked, s)
		}
		urls = append(urls, u)
	}
	if len(urls) == 0 {
		return nil, fmt.Errorf("dmz: invalid origin URL %q", raw)
	}
	return urls, nil
}

type originPeerState struct {
	ejectedUntil atomic.Int64 // unix nanos; 0 means healthy
}

// OriginPeerPool tracks health ejection and round-robin selection across 1..N
// origin peers. All methods are lock-free and safe for concurrent use.
type OriginPeerPool struct {
	peers        []originPeerState
	ejectBackoff time.Duration
	rr           atomic.Uint64
	nowFn        func() time.Time
}

// NewOriginPeerPool creates a peer pool of size n with the given ejection backoff.
func NewOriginPeerPool(n int, ejectBackoff time.Duration) *OriginPeerPool {
	if n < 1 {
		n = 1
	}
	if ejectBackoff <= 0 {
		ejectBackoff = DefaultOriginEjectBackoff
	}
	return &OriginPeerPool{
		peers:        make([]originPeerState, n),
		ejectBackoff: ejectBackoff,
		nowFn:        time.Now,
	}
}

func (p *OriginPeerPool) Len() int { return len(p.peers) }

func (p *OriginPeerPool) nowUnixNano() int64 {
	if p.nowFn != nil {
		return p.nowFn().UnixNano()
	}
	return time.Now().UnixNano()
}

// Eject marks peer idx unhealthy for ejectBackoff so concurrent requests route
// immediately to healthy peers.
func (p *OriginPeerPool) Eject(idx int) {
	if idx < 0 || idx >= len(p.peers) {
		return
	}
	until := p.nowUnixNano() + p.ejectBackoff.Nanoseconds()
	p.peers[idx].ejectedUntil.Store(until)
}

// MarkHealthy clears any active ejection on peer idx.
func (p *OriginPeerPool) MarkHealthy(idx int) {
	if idx < 0 || idx >= len(p.peers) {
		return
	}
	if p.peers[idx].ejectedUntil.Load() != 0 {
		p.peers[idx].ejectedUntil.Store(0)
	}
}

// IsEjected reports whether peer idx is currently within its ejection backoff.
func (p *OriginPeerPool) IsEjected(idx int) bool {
	if idx < 0 || idx >= len(p.peers) {
		return false
	}
	until := p.peers[idx].ejectedUntil.Load()
	return until > 0 && p.nowUnixNano() < until
}

// Pick selects the next healthy peer not in tried. If all non-tried peers are
// currently ejected, it falls back to the non-tried peer whose ejection expires
// soonest so traffic can recover immediately.
func (p *OriginPeerPool) Pick(tried []bool) int {
	n := len(p.peers)
	if n <= 1 {
		return 0
	}
	start := int((p.rr.Add(1) - 1) % uint64(n))
	now := p.nowUnixNano()

	fallbackIdx := -1
	var fallbackUntil int64

	for offset := 0; offset < n; offset++ {
		idx := (start + offset) % n
		if idx < len(tried) && tried[idx] {
			continue
		}
		until := p.peers[idx].ejectedUntil.Load()
		if until == 0 || now >= until {
			return idx
		}
		if fallbackIdx == -1 || until < fallbackUntil {
			fallbackIdx = idx
			fallbackUntil = until
		}
	}
	if fallbackIdx >= 0 {
		return fallbackIdx
	}
	return start
}

type peerIdleCloser struct {
	closing      atomic.Bool
	last503Close atomic.Int64 // unix nanos
}

// FailoverOriginRoundTripper distributes HTTP requests across 1..N origin
// peers, immediately ejecting any peer that drops connections, fails dial, or
// returns 502/503/504, and safely retrying on healthy peers.
type FailoverOriginRoundTripper struct {
	pool                   *OriginPeerPool
	targets                []*url.URL
	transports             []http.RoundTripper
	peerClosers            []peerIdleCloser
	maxTries               int
	status503CloseInterval time.Duration
	nowFn                  func() time.Time
}

// NewFailoverOriginRoundTripper builds a failover RoundTripper over targets.
// build is called once per peer target to construct its dedicated RoundTripper.
func NewFailoverOriginRoundTripper(
	targets []*url.URL,
	build func(target *url.URL) http.RoundTripper,
	ejectBackoff time.Duration,
) *FailoverOriginRoundTripper {
	if len(targets) == 0 {
		return nil
	}
	trs := make([]http.RoundTripper, len(targets))
	cloned := make([]*url.URL, len(targets))
	for i, u := range targets {
		cu := *u
		cloned[i] = &cu
		rt := build(&cu)
		if ht, ok := rt.(*http.Transport); ok {
			wrapTransportDialers(ht)
		}
		trs[i] = rt
	}
	return &FailoverOriginRoundTripper{
		pool:                   NewOriginPeerPool(len(targets), ejectBackoff),
		targets:                cloned,
		transports:             trs,
		peerClosers:            make([]peerIdleCloser, len(targets)),
		maxTries:               DefaultMaxFailoverAttempts,
		status503CloseInterval: DefaultStatus503RotateInterval,
		nowFn:                  time.Now,
	}
}

// Pool exposes the underlying peer health pool (for observability and tests).
func (f *FailoverOriginRoundTripper) Pool() *OriginPeerPool { return f.pool }

// CloseIdleConnections closes idle connections on all peer transports.
func (f *FailoverOriginRoundTripper) CloseIdleConnections() {
	for _, rt := range f.transports {
		if ci, ok := rt.(interface{ CloseIdleConnections() }); ok {
			ci.CloseIdleConnections()
		}
	}
}

// closePeerIdleBounded triggers at most one in-flight CloseIdleConnections per
// peer (preventing unbounded goroutine bursts) and rate-limits HTTP 503 driven
// eviction to status503CloseInterval (default 2s).
func (f *FailoverOriginRoundTripper) closePeerIdleBounded(idx int, is503 bool) {
	ci, ok := f.transports[idx].(interface{ CloseIdleConnections() })
	if !ok {
		return
	}
	closer := &f.peerClosers[idx]
	if is503 {
		interval := f.status503CloseInterval
		if interval <= 0 {
			interval = DefaultStatus503RotateInterval
		}
		nowFn := f.nowFn
		if nowFn == nil {
			nowFn = time.Now
		}
		now := nowFn().UnixNano()
		prev := closer.last503Close.Load()
		if prev > 0 && now-prev < interval.Nanoseconds() {
			return
		}
		if !closer.last503Close.CompareAndSwap(prev, now) {
			return
		}
	}
	if !closer.closing.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer closer.closing.Store(false)
		ci.CloseIdleConnections()
	}()
}

func (f *FailoverOriginRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}

	n := len(f.targets)
	attempts := f.maxTries
	if attempts < 1 {
		attempts = 1
	}
	if n > 1 && attempts > n {
		attempts = n
	}

	var tried []bool
	if n > 1 {
		tried = make([]bool, n)
	}

	tracker := newDeferredCloseBody(req.Body)
	attemptReq := req.Clone(req.Context())
	attemptReq.Host = req.Host
	if tracker != nil {
		attemptReq.Body = tracker
	}

	var (
		lastResp      *http.Response
		lastErr       error
		statusRetries int
	)

	for attempt := 0; attempt < attempts; attempt++ {
		idx := f.pool.Pick(tried)
		if tried != nil {
			tried[idx] = true
		}

		target := f.targets[idx]
		attemptReq.URL.Scheme = target.Scheme
		attemptReq.URL.Host = target.Host

		resp, err := f.transports[idx].RoundTrip(attemptReq)
		if err == nil && !isRetryableStatus(resp.StatusCode) {
			f.pool.MarkHealthy(idx)
			tracker.release()
			return resp, nil
		}

		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
		}
		lastResp, lastErr = resp, err

		// Record failure and eject the unhealthy peer immediately.
		// Rate-limit idle pool eviction on HTTP 503 bursts to avoid ZT circuit churn.
		f.pool.Eject(idx)
		f.closePeerIdleBounded(idx, err == nil && statusCode == http.StatusServiceUnavailable)

		// Strictly cap HTTP 502/503/504 status retries to max 1 retry (2 total attempts)
		// regardless of peer count.
		if err == nil && statusRetries >= DefaultMaxStatusRetries {
			tracker.release()
			return lastResp, nil
		}

		if attempt+1 >= attempts || !canRetryAfterFailure(req, tracker, err, statusCode) {
			if err != nil {
				tracker.forceClose()
			} else {
				tracker.release()
			}
			return lastResp, lastErr
		}

		// Prepare retry request BEFORE closing resp.Body / clearing lastResp so a
		// failing GetBody() returns lastResp intact instead of (nil, nil).
		nextReq, nextTracker, prepErr := prepareRetryRequest(req, tracker)
		if prepErr != nil {
			if lastResp != nil {
				tracker.release()
				return lastResp, nil
			}
			tracker.forceClose()
			if lastErr != nil {
				return nil, lastErr
			}
			return nil, prepErr
		}

		if err == nil {
			statusRetries++
		}
		if resp != nil {
			// Close without draining so http.Transport drops the failing
			// backend's keep-alive connection instead of pooling it.
			_ = resp.Body.Close()
			lastResp = nil
		}
		attemptReq = nextReq
		tracker = nextTracker
	}

	if lastErr != nil {
		tracker.forceClose()
	} else {
		tracker.release()
	}
	return lastResp, lastErr
}
