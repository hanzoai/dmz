// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"time"
)

// The ingress Service removes a terminating endpoint before its 15s preStop
// sleep. Each existing fabric circuit still points at the selected backend.
// A busy HTTP pool can keep that circuit alive forever despite an idle limit.
const ingressMaxAge = 10 * time.Second

var ingressPoolID atomic.Uint64

type ingressTransport struct {
	ingressPool
	statusOnce sync.Once
	status     *statusTransport
}

type ingressPool struct {
	mu                      sync.Mutex
	current                 *http.Transport
	expires                 time.Time
	age                     time.Duration
	disableRetry            bool
	last503Rotate           time.Time
	status503RotateInterval time.Duration
	rotations               atomic.Int64
}

func withIngressDrain(origin *url.URL, tr *http.Transport) http.RoundTripper {
	if origin == nil {
		return tr
	}
	if name, ok := ResolveZTTarget(origin.String()); !ok || name != "ingress" {
		return tr
	}

	// Spread busy rules over 8–10s instead of redialing every tenant at
	// once. Idle rules need no goroutine, refresh timer or background dial.
	age := ingressMaxAge - time.Duration(ingressPoolID.Add(1)*37%101)*20*time.Millisecond
	if tr.IdleConnTimeout <= 0 || tr.IdleConnTimeout > age {
		tr.IdleConnTimeout = age
	}
	wrapTransportDialers(tr)
	return &ingressTransport{ingressPool: ingressPool{current: tr, age: age}}
}

func (t *ingressTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !isStatusRead(req) {
		return t.ingressPool.RoundTrip(req)
	}
	// Every public Host on a rule shares the same ingress.zt pool key.
	// Keep a healthy status circuit available while other hosts are busy.
	t.statusOnce.Do(func() {
		t.mu.Lock()
		tr := t.current.Clone()
		t.mu.Unlock()
		t.status = newStatusTransport(tr, t.age)
	})
	return t.status.RoundTrip(req)
}

func (t *ingressPool) transport() *http.Transport {
	t.mu.Lock()
	now := time.Now()
	if t.expires.IsZero() {
		t.expires = now.Add(t.age)
	} else if !now.Before(t.expires) {
		// A new pool preserves the same constrained ZT dialer and TLS policy.
		// Merely closing idle sockets on the old transport would allow a
		// late stream to return its connection to the pool of new requests.
		t.current = t.current.Clone()
		t.expires = now.Add(t.age)
	}
	tr := t.current
	t.mu.Unlock()
	return tr
}

// evictAndRotate immediately replaces a transport pool that hit a dead edge
// backend or broken ZT circuit so the retry (and concurrent callers) dial a
// fresh circuit without synchronously closing in-flight streams.
func (t *ingressPool) evictAndRotate(failed *http.Transport) bool {
	t.mu.Lock()
	rotated := false
	if t.current == failed {
		t.current = failed.Clone()
		t.expires = time.Now().Add(t.age)
		t.rotations.Add(1)
		rotated = true
	}
	t.mu.Unlock()
	return rotated
}

// evictAndRotateOn503 rate-limits pool rotation on HTTP 503 responses to at
// most once per status503RotateInterval (default 2s) so an upstream 503 outage
// cannot trigger a Pure-PQ ZT circuit handshake storm.
func (t *ingressPool) evictAndRotateOn503(failed *http.Transport) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.current != failed {
		return false
	}
	interval := t.status503RotateInterval
	if interval <= 0 {
		interval = DefaultStatus503RotateInterval
	}
	now := time.Now()
	if !t.last503Rotate.IsZero() && now.Sub(t.last503Rotate) < interval {
		return false
	}
	t.last503Rotate = now
	t.current = failed.Clone()
	t.expires = now.Add(t.age)
	t.rotations.Add(1)
	return true
}

func (t *ingressPool) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.disableRetry {
		return t.transport().RoundTrip(req)
	}
	if err := req.Context().Err(); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}

	tracker := newDeferredCloseBody(req.Body)
	attemptReq := req
	if tracker != nil {
		attemptReq = req.Clone(req.Context())
		attemptReq.Host = req.Host
		attemptReq.Body = tracker
	}

	var (
		lastResp      *http.Response
		lastErr       error
		statusRetries int
	)

	for attempt := 0; attempt < DefaultMaxFailoverAttempts; attempt++ {
		tr := t.transport()
		resp, err := tr.RoundTrip(attemptReq)
		if err == nil && !isRetryableStatus(resp.StatusCode) {
			tracker.release()
			return resp, nil
		}

		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
		}
		lastResp, lastErr = resp, err

		// Immediately rotate on transport/dial errors and 502/504; rate-limit
		// pool rotation on HTTP 503 bursts to avoid ZT circuit churn.
		if err == nil && statusCode == http.StatusServiceUnavailable {
			t.evictAndRotateOn503(tr)
		} else {
			t.evictAndRotate(tr)
		}

		// Strictly cap HTTP 502/503/504 status retries to max 1 retry (2 total attempts).
		if err == nil && statusRetries >= DefaultMaxStatusRetries {
			tracker.release()
			return lastResp, nil
		}

		if attempt+1 >= DefaultMaxFailoverAttempts || !canRetryAfterFailure(req, tracker, err, statusCode) {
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
			// Close without draining so http.Transport discards the failing
			// backend's keep-alive circuit instead of recycling it.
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
