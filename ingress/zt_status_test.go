// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/config"
)

// This uses the process-wide test fabric hook and must run serially.
func TestZTIngressStatusKeepsWarmCircuitDuringOtherHostPressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		rules, err := ParseIngress(&config.Configuration{Ingress: []config.UnvalidatedIngressRule{{Service: "zt://ingress"}}})
		require.NoError(t, err)
		log := zerolog.Nop()
		stop := make(chan struct{})
		defer close(stop)
		require.NoError(t, rules.StartOrigins(&log, stop))
		service := rules.CatchAll().Service.(*httpService)

		l := newPipeListener()
		release := make(chan struct{})
		var requests atomic.Int32
		origin := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != "status.hanzo.ai" {
				<-release
				return
			}
			requests.Add(1)
			_, _ = io.WriteString(w, r.Host+r.URL.Path)
		}), ReadHeaderTimeout: time.Second}
		go func() { _ = origin.Serve(l) }()
		defer func() { _ = origin.Close() }()
		var dials atomic.Int32
		defer SetZTFabricDialerForTest(func(ctx context.Context, name string) (net.Conn, error) {
			if name != "ingress" {
				return nil, ErrNonZTOriginBlocked
			}
			if dials.Add(1) > 1 {
				select {
				case <-ctx.Done():
					return nil, ctx.Err()
				case <-release:
					return nil, net.ErrClosed
				}
			}
			return l.DialPipe()
		})()
		defer close(release)

		read := func(path string) {
			t.Helper()
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			req := httptestRequest("status.hanzo.ai", path).WithContext(ctx)
			req.Body = http.NoBody // QUIC tunnel's bodyless request representation
			resp, err := service.RoundTrip(req)
			require.NoError(t, err)
			b, err := io.ReadAll(resp.Body)
			require.NoError(t, resp.Body.Close())
			require.NoError(t, err)
			require.Equal(t, "status.hanzo.ai"+path, string(b))
		}
		read("/")
		// An API request occupies its circuit. The shared controller cannot
		// create a fresh circuit, but the original status circuit still works.
		go func() {
			r, _ := service.RoundTrip(httptestRequest("api.hanzo.ai", "/slow"))
			if r != nil {
				_ = r.Body.Close()
			}
		}()
		synctest.Wait()
		read("/v1/status/endpoints/statuses")
		require.EqualValues(t, 2, requests.Load())
		require.EqualValues(t, 2, dials.Load())
	})
}

func TestZTIngressStatusBoundsColdDial(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		u, err := url.Parse("zt://ingress")
		require.NoError(t, err)
		tr := withIngressDrain(u, &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			// Waiting inside an IAM refresh can outlive the dial context.
			<-release
			return nil, net.ErrClosed
		}})
		ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
		defer cancel()
		started := time.Now()
		resp, err := tr.RoundTrip(httptestRequest("status.hanzo.ai", "/").WithContext(ctx))
		require.Error(t, err)
		require.Nil(t, resp)
		require.Less(t, time.Since(started), 6*time.Second)
		require.NoError(t, ctx.Err())
	})
}
