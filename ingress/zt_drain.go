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
	mu           sync.Mutex
	current      *http.Transport
	expires      time.Time
	age          time.Duration
	disableRetry bool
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
func (t *ingressPool) evictAndRotate(failed *http.Transport) {
	t.mu.Lock()
	if t.current == failed {
		t.current = failed.Clone()
		t.expires = time.Now().Add(t.age)
	}
	t.mu.Unlock()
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

	var lastResp *http.Response
	var lastErr error

	for attempt := 0; attempt < DefaultMaxFailoverAttempts; attempt++ {
		tr := t.transport()
		resp, err := tr.RoundTrip(attemptReq)
		if err == nil && !isRetryableStatus(resp.StatusCode) {
			tracker.release()
			return resp, nil
		}

		// Immediately rotate off the broken circuit/pool so retries and
		// subsequent requests land on a healthy edge backend.
		t.evictAndRotate(tr)

		statusCode := 0
		if resp != nil {
			statusCode = resp.StatusCode
		}
		lastResp, lastErr = resp, err

		if attempt+1 >= DefaultMaxFailoverAttempts || !canRetryAfterFailure(req, tracker, err, statusCode) {
			if err != nil {
				tracker.forceClose()
			} else {
				tracker.release()
			}
			return lastResp, lastErr
		}

		if resp != nil {
			// Close without draining so http.Transport discards the failing
			// backend's keep-alive circuit instead of recycling it.
			_ = resp.Body.Close()
			lastResp = nil
		}

		nextReq, nextTracker, ok := prepareRetryRequest(req, tracker)
		if !ok {
			tracker.forceClose()
			return nil, lastErr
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
