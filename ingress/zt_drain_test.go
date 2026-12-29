// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/config"
)

func TestZTIngressDrain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// Real tunnel path: remote rule -> HTTP service -> fabric. Only
		// fresh dials see endpoint removal; old connections stay usable.
		rules, err := ParseIngress(&config.Configuration{Ingress: []config.UnvalidatedIngressRule{{Service: "zt://ingress"}}})
		require.NoError(t, err)
		log := zerolog.Nop()
		stop := make(chan struct{})
		defer close(stop)
		require.NoError(t, rules.StartOrigins(&log, stop))
		service := rules.CatchAll().Service.(*httpService)
		pool := service.transport.(*ingressTransport)
		require.GreaterOrEqual(t, pool.age, 8*time.Second)
		require.LessOrEqual(t, pool.age, 10*time.Second)
		var live atomic.Int32
		serve := func(name string) *pipeListener {
			l := newPipeListener()
			s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/stream" {
					w.(http.Flusher).Flush()
					time.Sleep(18 * time.Second)
				}
				_, _ = io.WriteString(w, name)
			})}
			s.ConnState = func(_ net.Conn, state http.ConnState) {
				switch state {
				case http.StateNew:
					live.Add(1)
				case http.StateClosed:
					live.Add(-1)
				}
			}
			go func() { _ = s.Serve(l) }()
			t.Cleanup(func() { _ = s.Close() })
			return l
		}
		old, next := serve("old"), serve("next")
		var target atomic.Pointer[pipeListener]
		target.Store(old)
		var dials atomic.Int32
		defer SetZTFabricDialerForTest(func(_ context.Context, name string) (net.Conn, error) {
			if name != "ingress" {
				return nil, ErrNonZTOriginBlocked
			}
			dials.Add(1)
			return target.Load().DialPipe()
		})()
		send := func(path string) *http.Response {
			r, err := service.RoundTrip(httptestRequest("api.hanzo.ai", path))
			require.NoError(t, err)
			return r
		}
		read := func(r *http.Response) string {
			b, err := io.ReadAll(r.Body)
			require.NoError(t, err)
			require.NoError(t, r.Body.Close())
			return string(b)
		}
		time.Sleep(time.Minute)
		require.Zero(t, dials.Load())
		stream := send("/stream")
		require.Equal(t, "old", read(send("/first")))
		target.Store(next)
		for range 7 {
			time.Sleep(time.Second)
			require.Equal(t, "old", read(send("/busy")))
		}
		require.EqualValues(t, 2, dials.Load())
		time.Sleep(3 * time.Second)
		require.Equal(t, "next", read(send("/rotated")))
		require.EqualValues(t, 3, live.Load(), "rotation must not close old circuits synchronously")
		require.EqualValues(t, 3, dials.Load())
		require.Equal(t, "old", read(stream))
		require.Equal(t, "next", read(send("/after-stream")))
		// Even with no new requests and no retirement loop the short idle
		// limit releases the last circuit.
		time.Sleep(time.Minute)
		synctest.Wait()
		require.Zero(t, live.Load(), "dormant circuits remained open")
		n := dials.Load()
		require.Equal(t, "next", read(send("/resumed")))
		require.Equal(t, n+1, dials.Load())
		pool.current.CloseIdleConnections()
	})
}

func TestZTIngressNoReplayAfterMutation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		l := newPipeListener()
		var accepted atomic.Int32
		s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				_, _ = io.Copy(io.Discard, r.Body)
				accepted.Add(1)
				c, _, _ := w.(http.Hijacker).Hijack()
				_ = c.Close() // commit followed by a lost reply
				return
			}
			w.WriteHeader(http.StatusNoContent)
		})}
		go func() { _ = s.Serve(l) }()
		defer func() { _ = s.Close() }()
		defer SetZTFabricDialerForTest(func(context.Context, string) (net.Conn, error) { return l.DialPipe() })()
		u, _ := url.Parse("zt://ingress")
		service := &httpService{url: u}
		log := zerolog.Nop()
		require.NoError(t, service.start(&log, nil, originRequestFromConfig(config.OriginRequestConfig{})))
		warm, err := service.RoundTrip(httptestRequest("api.hanzo.ai", "/warm"))
		require.NoError(t, err)
		require.NoError(t, warm.Body.Close())
		r, err := http.NewRequest(http.MethodPost, "http://api.hanzo.ai/submit", strings.NewReader("payload"))
		require.NoError(t, err)
		resp, err := service.RoundTrip(r)
		require.Error(t, err)
		require.Nil(t, resp)
		require.EqualValues(t, 1, accepted.Load())
	})
}

func TestZTIngressLimitsAreScoped(t *testing.T) {
	for _, target := range []string{"zt://ingress", "zt://ingress:8787", "http://ingress.zt:8787", "zt://other", "http://outside.example"} {
		tr := &http.Transport{IdleConnTimeout: time.Second}
		u, err := url.Parse(target)
		require.NoError(t, err)
		out := withIngressDrain(u, tr)
		if strings.Contains(target, "ingress") {
			require.IsType(t, &ingressTransport{}, out)
		} else {
			require.Same(t, tr, out)
		}
		require.Equal(t, time.Second, tr.IdleConnTimeout)
	}
}
