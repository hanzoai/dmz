// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// All limits are per ingress rule. No circuit, timer or worker is kept
// running in anticipation of requests.
const (
	statusConnections = 8
	statusPending     = 2 * statusConnections
	statusDialWait    = 2 * time.Second
	statusHeaderWait  = 4 * time.Second
)

var errStatusBusy = errors.New("dmz: status ingress at capacity")

func isStatusRead(req *http.Request) bool {
	if req.Method != http.MethodGet && req.Method != http.MethodHead {
		return false
	}
	if !strings.EqualFold(req.Host, "status.hanzo.ai") && !strings.EqualFold(req.Host, "status.hanzo.ai:443") {
		return false
	}
	// QUIC marks a bodyless request with NoBody. For HTTP/2 the server
	// uses a non-nil body even with END_STREAM, and -1 for unknown length.
	return req.ContentLength == 0 && len(req.TransferEncoding) == 0 &&
		req.Header.Get("Transfer-Encoding") == "" && req.Header.Get("Upgrade") == "" &&
		(req.Body == nil || req.Body == http.NoBody || req.ProtoMajor == 2)
}

type statusTransport struct {
	pool    ingressPool
	pending chan struct{}
	dials   chan struct{}
}

func newStatusTransport(tr *http.Transport, age time.Duration) *statusTransport {
	t := &statusTransport{
		pool:    ingressPool{current: tr, age: age, disableRetry: true},
		pending: make(chan struct{}, statusPending),
		dials:   make(chan struct{}, statusConnections),
	}
	if tr.MaxConnsPerHost == 0 || tr.MaxConnsPerHost > statusConnections {
		tr.MaxConnsPerHost = statusConnections
	}
	tr.MaxIdleConnsPerHost = min(tr.MaxIdleConnsPerHost, statusConnections)
	tr.DialContext = t.boundedDial(tr.DialContext)
	if tr.DialTLSContext != nil {
		tr.DialTLSContext = t.boundedDial(tr.DialTLSContext)
	}
	return t
}

type statusDialKey struct{}

type statusDial func(context.Context, string, string) (net.Conn, error)

// net/http detaches the dial from request cancellation to allow speculative
// reuse. Restore the request budget on the existing authenticated ZT dial.
// Keep the dial slot across pool rotations until even a slow IAM call exits.
func (t *statusTransport) boundedDial(dial statusDial) statusDial {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		parent, ok := ctx.Value(statusDialKey{}).(context.Context)
		if !ok || dial == nil {
			return nil, ErrNonZTOriginBlocked
		}
		if err := parent.Err(); err != nil {
			return nil, err
		}
		select {
		case t.dials <- struct{}{}:
			defer func() { <-t.dials }()
		default:
			return nil, errStatusBusy
		}
		budget, cancel := context.WithTimeout(parent, statusDialWait)
		defer cancel()
		stop := context.AfterFunc(ctx, cancel)
		defer stop()
		conn, err := dial(budget, network, addr)
		if err == nil && budget.Err() != nil {
			_ = conn.Close()
			return nil, budget.Err()
		}
		return conn, err
	}
}

type statusResult struct {
	resp *http.Response
	err  error
}

// RoundTrip bounds the wait through the first response headers, leaving a
// successful body on the caller's original lifetime. ZT Close can itself wait
// 5s for a wire notification, so cancellation alone cannot bound the caller's
// wait. A stalled dispatch keeps its admission slot until it actually exits.
func (t *statusTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := req.Context().Err(); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	select {
	case t.pending <- struct{}{}:
	default:
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, errStatusBusy
	}

	wait, stop := context.WithTimeout(req.Context(), statusHeaderWait)
	defer stop()
	stream, cancel := context.WithCancel(req.Context())
	req = req.WithContext(context.WithValue(stream, statusDialKey{}, wait))
	done := make(chan statusResult)
	go func() {
		defer func() { <-t.pending }()
		resp, err := t.pool.RoundTrip(req)
		select {
		case done <- statusResult{resp, err}:
		case <-wait.Done():
			if resp != nil {
				_ = resp.Body.Close()
			}
		}
	}()
	select {
	case <-wait.Done():
		cancel()
		return nil, wait.Err()
	case result := <-done:
		if result.err != nil {
			cancel()
			return nil, result.err
		}
		if result.resp.Body == nil || result.resp.Body == http.NoBody {
			cancel()
		} else {
			result.resp.Body = &statusBody{ReadCloser: result.resp.Body, cancel: cancel}
		}
		return result.resp, nil
	}
}

type statusBody struct {
	io.ReadCloser
	cancel context.CancelFunc
}

func (b *statusBody) Close() error {
	defer b.cancel()
	return b.ReadCloser.Close()
}
