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
	mu      sync.Mutex
	current *http.Transport
	expires time.Time
	age     time.Duration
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

func (t *ingressPool) RoundTrip(req *http.Request) (*http.Response, error) {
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
	// Let net/http expire each retired socket on its bounded idle timer.
	// A synchronous CloseIdleConnections here can stall the next request
	// behind a sequence of ZT close notifications (up to 5s apiece).
	// One dispatch. Never reissue a request on a new pool after an error.
	return tr.RoundTrip(req)
}
