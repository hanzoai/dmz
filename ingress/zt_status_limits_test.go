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
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func statusRequest() *http.Request {
	req := httptestRequest("status.hanzo.ai", "/")
	req.URL.Host = "ingress.zt"
	return req
}

func TestZTIngressStatusSelection(t *testing.T) {
	t.Parallel()
	req := statusRequest()
	require.True(t, isStatusRead(req))
	req.Host = "STATUS.HANZO.AI:443"
	req.Method = http.MethodHead
	require.True(t, isStatusRead(req))
	req.Header.Set("X-Forwarded-Host", "status.hanzo.ai")
	for _, host := range []string{"api.hanzo.ai", "status.hanzo.ai.invalid", "status.hanzo.ai:8080", "notstatus.hanzo.ai"} {
		req.Host = host
		require.False(t, isStatusRead(req))
	}
	req = statusRequest()
	req.Header.Set("Upgrade", "websocket")
	require.False(t, isStatusRead(req))
	req = statusRequest()
	req.Method = http.MethodPost
	require.False(t, isStatusRead(req))
	req = statusRequest()
	req.Body = io.NopCloser(strings.NewReader("upload"))
	require.False(t, isStatusRead(req))
	req.ProtoMajor = 2
	req.ContentLength = -1
	require.False(t, isStatusRead(req))
	req.ContentLength = 6
	require.False(t, isStatusRead(req))
	req.ContentLength = 0
	req.TransferEncoding = []string{"chunked"}
	require.False(t, isStatusRead(req))
}

func TestZTIngressStatusDialPreservesCancellation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		started := make(chan time.Duration, 1)
		stopped := make(chan error, 1)
		tr := newStatusTransport(&http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			deadline, _ := ctx.Deadline()
			started <- time.Until(deadline)
			<-ctx.Done()
			stopped <- ctx.Err()
			return nil, ctx.Err()
		}}, ingressMaxAge)
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		done := make(chan error, 1)
		go func() {
			r, err := tr.RoundTrip(statusRequest().WithContext(ctx))
			if r != nil {
				_ = r.Body.Close()
			}
			done <- err
		}()
		require.Equal(t, time.Second, <-started)
		cancel()
		require.ErrorIs(t, <-done, context.Canceled)
		require.ErrorIs(t, <-stopped, context.Canceled)
		synctest.Wait()
		require.Empty(t, tr.dials)
		require.Empty(t, tr.pending)
	})
}

func TestZTIngressStatusDialHasItsOwnBudget(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		tr := newStatusTransport(&http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			<-ctx.Done()
			return nil, ctx.Err()
		}}, ingressMaxAge)
		start := time.Now()
		resp, err := tr.RoundTrip(statusRequest())
		require.Nil(t, resp)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, statusDialWait, time.Since(start))
	})
}

func TestZTIngressStatusAdmissionStaysBoundedAcrossRotation(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var dials atomic.Int32
		release := make(chan struct{})
		defer close(release)
		tr := newStatusTransport(&http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			<-release
			return nil, net.ErrClosed
		}}, ingressMaxAge)
		done := make(chan error, statusPending)
		for range statusPending {
			go func() {
				r, err := tr.RoundTrip(statusRequest())
				if r != nil {
					_ = r.Body.Close()
				}
				done <- err
			}()
		}
		synctest.Wait()
		require.Len(t, tr.pending, statusPending)
		require.EqualValues(t, statusConnections, dials.Load())
		resp, err := tr.RoundTrip(statusRequest())
		require.Nil(t, resp)
		require.ErrorIs(t, err, errStatusBusy)
		for range statusPending {
			require.ErrorIs(t, <-done, context.DeadlineExceeded)
		}
		time.Sleep(ingressMaxAge)
		synctest.Wait()
		require.Empty(t, tr.pending)
		resp, err = tr.RoundTrip(statusRequest())
		require.Nil(t, resp)
		require.ErrorIs(t, err, errStatusBusy)
		require.EqualValues(t, statusConnections, dials.Load(), "a new pool must not launch more stuck dials")
	})
}

type slowCloseConn struct {
	net.Conn
	release <-chan struct{}
}

func (c slowCloseConn) Close() error {
	<-c.release
	return c.Conn.Close()
}

func TestZTIngressStatusStalledHeaderAndSlowZTClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		client, server := net.Pipe()
		go func() {
			defer func() { _ = server.Close() }()
			_, _ = io.Copy(io.Discard, server)
		}()
		var dials atomic.Int32
		tr := newStatusTransport(&http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			dials.Add(1)
			return slowCloseConn{client, release}, nil
		}}, ingressMaxAge)
		start := time.Now()
		resp, err := tr.RoundTrip(statusRequest())
		require.Nil(t, resp)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.Equal(t, statusHeaderWait, time.Since(start))
		synctest.Wait()
		require.Len(t, tr.pending, 1, "blocked close retains its admission slot")
		require.EqualValues(t, 1, dials.Load())
	})
}

func TestZTIngressStatusPreservesHeadersAndSlowBody(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := newPipeListener()
		var calls atomic.Int32
		s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Retry-After", "12")
			w.WriteHeader(http.StatusServiceUnavailable)
			w.(http.Flusher).Flush()
			time.Sleep(ingressMaxAge + time.Second)
			_, _ = io.WriteString(w, "maintenance")
		}), ReadHeaderTimeout: time.Second}
		go func() {
			if err := s.Serve(l); !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("status origin: %v", err)
			}
		}()
		defer func() { _ = s.Close() }()
		tr := newStatusTransport(&http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			return l.DialPipe()
		}}, ingressMaxAge)
		resp, err := tr.RoundTrip(statusRequest())
		require.NoError(t, err)
		require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		require.Equal(t, "12", resp.Header.Get("Retry-After"))
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, resp.Body.Close())
		require.NoError(t, err)
		require.Equal(t, "maintenance", string(body))
		require.EqualValues(t, 1, calls.Load())
	})
}
