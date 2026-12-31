// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	hzfabric "hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"

	"github.com/cloudflare/cloudflared/config"
	dmztest "github.com/cloudflare/cloudflared/internal/test"
)

func TestParseOriginListFailClosed(t *testing.T) {
	urls, err := ParseOriginList("zt://edge-0, zt://edge-1, zt://edge-2")
	require.NoError(t, err)
	require.Len(t, urls, 3)

	_, err = ParseOriginList("zt://edge-0,http://10.0.0.19:6443")
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNonZTOriginBlocked))
}

func TestFailover100ConcurrentZeroBlipAcross3Origins(t *testing.T) {
	var origin0Drops atomic.Int32
	var origin1Hits atomic.Int32
	var origin2Hits atomic.Int32

	// Origin 0 simulates a dying/rolling edge pod: alternates between abrupt
	// TCP connection drop (EOF/reset) and transient 503 Service Unavailable.
	srv0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := origin0Drops.Add(1)
		if n%2 == 1 {
			if hj, ok := w.(http.Hijacker); ok {
				conn, _, err := hj.Hijack()
				if err == nil {
					_ = conn.Close()
					return
				}
			}
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = io.WriteString(w, "edge-0 terminating")
	}))
	defer srv0.Close()

	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin1Hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok:edge-1")
	}))
	defer srv1.Close()

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin2Hits.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok:edge-2")
	}))
	defer srv2.Close()

	u0, _ := url.Parse(srv0.URL)
	u1, _ := url.Parse(srv1.URL)
	u2, _ := url.Parse(srv2.URL)

	rt := NewFailoverOriginRoundTripper([]*url.URL{u0, u1, u2}, func(*url.URL) http.RoundTripper {
		return &http.Transport{
			DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		}
	}, 2*time.Second)
	defer rt.CloseIdleConnections()

	const total = 100
	var wg sync.WaitGroup
	var okCount atomic.Int32
	errs := make(chan error, total)

	methods := []string{http.MethodGet, http.MethodHead, http.MethodOptions}
	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			method := methods[i%len(methods)]
			req, err := http.NewRequestWithContext(context.Background(), method, "http://api.hanzo.ai/v1/health", nil)
			if err != nil {
				errs <- err
				return
			}
			req.Host = "api.hanzo.ai"
			resp, err := rt.RoundTrip(req)
			if err != nil {
				errs <- err
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- errors.New("unexpected status: " + resp.Status)
				return
			}
			okCount.Add(1)
		}(i)
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		t.Errorf("request failed during origin rollover: %v", err)
	}
	assert.EqualValues(t, total, okCount.Load(), "100/100 concurrent requests must return HTTP 200")
	assert.True(t, rt.Pool().IsEjected(0), "failing origin 0 must be marked ejected")
	assert.Greater(t, origin1Hits.Load()+origin2Hits.Load(), int32(0), "healthy origins must serve traffic")
	assert.EqualValues(t, total, origin1Hits.Load()+origin2Hits.Load(), "all 100 requests must complete on healthy peers")
}

func TestIngressPoolZeroBlipOnEdgeDropAnd503(t *testing.T) {
	// Tests the production zt://ingress ingressPool path with 3 edge backends
	// behind the fabric service while backend 0 drops connections / returns 503.
	rules, err := ParseIngress(&config.Configuration{Ingress: []config.UnvalidatedIngressRule{{Service: "zt://ingress"}}})
	require.NoError(t, err)
	log := zerolog.Nop()
	stop := make(chan struct{})
	defer close(stop)
	require.NoError(t, rules.StartOrigins(&log, stop))
	service := rules.CatchAll().Service.(*httpService)

	newBackend := func(fail bool) *pipeListener {
		l := newPipeListener()
		s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if fail {
				if r.URL.Query().Get("mode") == "503" {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, "rolling")
					return
				}
				if hj, ok := w.(http.Hijacker); ok {
					c, _, herr := hj.Hijack()
					if herr == nil {
						_ = c.Close()
						return
					}
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		})}
		go func() { _ = s.Serve(l) }()
		t.Cleanup(func() { _ = s.Close() })
		return l
	}

	b1 := newBackend(false)
	b2 := newBackend(false)

	// Simulate an edge-0 rolling upgrade behind zt://ingress:
	// First warm a live pooled circuit on b0, then flip b0 into rolling failure
	// while ZT endpoints converge (first few dials may still race to b0 before
	// new dials route to healthy b1/b2).
	var b0Failing atomic.Bool
	b0 := func() *pipeListener {
		l := newPipeListener()
		s := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if b0Failing.Load() {
				if r.URL.Query().Get("mode") == "503" {
					w.WriteHeader(http.StatusServiceUnavailable)
					_, _ = io.WriteString(w, "rolling")
					return
				}
				if hj, ok := w.(http.Hijacker); ok {
					c, _, herr := hj.Hijack()
					if herr == nil {
						_ = c.Close()
						return
					}
				}
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		})}
		go func() { _ = s.Serve(l) }()
		t.Cleanup(func() { _ = s.Close() })
		return l
	}()

	var dialSeq atomic.Uint64
	defer SetZTFabricDialerForTest(func(_ context.Context, name string) (net.Conn, error) {
		if name != "ingress" {
			return nil, ErrNonZTOriginBlocked
		}
		n := dialSeq.Add(1)
		if n == 1 {
			return b0.DialPipe()
		}
		if n%2 == 0 {
			return b1.DialPipe()
		}
		return b2.DialPipe()
	})()

	// Warm the pool with a live keep-alive circuit to b0.
	warm, err := service.RoundTrip(httptestRequest("api.hanzo.ai", "/warm"))
	require.NoError(t, err)
	_, _ = io.ReadAll(warm.Body)
	require.NoError(t, warm.Body.Close())

	// Now b0 starts rolling (abruptly drops / returns 503 on existing circuit).
	b0Failing.Store(true)

	const total = 100
	var wg sync.WaitGroup
	var okCount atomic.Int32
	errs := make(chan error, total)

	for i := 0; i < total; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			path := "/v1/models"
			if i%2 == 0 {
				path = "/v1/models?mode=503"
			}
			req := httptestRequest("api.hanzo.ai", path)
			resp, rerr := service.RoundTrip(req)
			if rerr != nil {
				errs <- rerr
				return
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				errs <- errors.New("unexpected status: " + resp.Status)
				return
			}
			okCount.Add(1)
		}(i)
	}
	wg.Wait()
	close(errs)

	for rerr := range errs {
		t.Errorf("ingress request failed during rollover: %v", rerr)
	}
	assert.EqualValues(t, total, okCount.Load(), "100/100 concurrent zt://ingress requests must succeed")
}

func TestFailoverPOSTNoDoubleSubmitAfterBodySent(t *testing.T) {
	for _, tc := range []struct {
		name     string
		dropConn bool
	}{
		{"eof_after_body_read", true},
		{"status_503_after_body_read", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var deliveries atomic.Int32

			srv0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				deliveries.Add(1)
				if tc.dropConn {
					c, _, err := w.(http.Hijacker).Hijack()
					if err == nil {
						_ = c.Close()
					}
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			}))
			defer srv0.Close()

			srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				deliveries.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer srv1.Close()

			u0, _ := url.Parse(srv0.URL)
			u1, _ := url.Parse(srv1.URL)

			rt := NewFailoverOriginRoundTripper([]*url.URL{u0, u1}, func(*url.URL) http.RoundTripper {
				return &http.Transport{
					DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
				}
			}, time.Second)
			defer rt.CloseIdleConnections()

			req, err := http.NewRequest(http.MethodPost, "http://api.hanzo.ai/v1/orders", strings.NewReader(`{"order":42}`))
			require.NoError(t, err)
			resp, err := rt.RoundTrip(req)
			if tc.dropConn {
				require.Error(t, err)
				require.Nil(t, resp)
			} else {
				require.NoError(t, err)
				require.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
				_ = resp.Body.Close()
			}
			assert.EqualValues(t, 1, deliveries.Load(), "non-idempotent POST must NEVER double-submit after body is sent")
		})
	}
}

func TestFailoverPOSTRetriesPureDialErrorBeforeWrite(t *testing.T) {
	// Reserve and immediately close a TCP port so origin 0 reliably fails pure
	// TCP dial BEFORE any request bytes are written.
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	deadAddr := deadLn.Addr().String()
	require.NoError(t, deadLn.Close())

	var deliveries atomic.Int32
	var receivedBody string
	var mu sync.Mutex
	healthySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		receivedBody = string(b)
		mu.Unlock()
		deliveries.Add(1)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "committed")
	}))
	defer healthySrv.Close()

	uDead, _ := url.Parse("http://" + deadAddr)
	uHealthy, _ := url.Parse(healthySrv.URL)

	rt := NewFailoverOriginRoundTripper([]*url.URL{uDead, uHealthy}, func(*url.URL) http.RoundTripper {
		return &http.Transport{
			DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		}
	}, time.Second)
	defer rt.CloseIdleConnections()

	// Use an io.NopCloser wrapping a plain reader (GetBody == nil) to simulate
	// a live streaming reverse-proxy POST body that cannot be rewound.
	rawReader := io.NopCloser(struct{ io.Reader }{strings.NewReader("critical-payload")})
	req, err := http.NewRequest(http.MethodPost, "http://api.hanzo.ai/v1/submit", rawReader)
	require.NoError(t, err)
	req.GetBody = nil

	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)

	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "committed", string(body))
	assert.EqualValues(t, 1, deliveries.Load(), "POST must be delivered exactly once after pure dial failover")
	mu.Lock()
	assert.Equal(t, "critical-payload", receivedBody, "POST body must arrive completely intact after dial failover")
	mu.Unlock()
	assert.True(t, rt.Pool().IsEjected(0), "dead origin 0 must be ejected")
}

func TestZAPOriginPoolZeroBlipFailoverAndPOSTSafety(t *testing.T) {
	caPool, serverCert, clientCert := dmztest.PurePQTestPKI(t, "edge-0.zt", "edge-1.zt", "edge-2.zt")
	serverTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})
	clientTLS := &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{clientCert},
		ServerName:   hzfabric.MeshInternalSNI,
	}

	var edge0Mode atomic.Int32 // 0 = alternate drop/503, 1 = dial error, 2 = drop after reading POST
	var postDeliveries atomic.Int32
	var edge0Calls atomic.Int32

	serveZAP := func(svc string) (net.Conn, error) {
		if svc == "edge-0" && edge0Mode.Load() == 1 {
			return nil, errors.New("no edge forwarder found for edge-0")
		}
		clientPipe, serverPipe := net.Pipe()
		go func() {
			defer func() { _ = serverPipe.Close() }()
			tlsSrv := tls.Server(serverPipe, serverTLS)
			if err := tlsSrv.Handshake(); err != nil {
				return
			}
			br := bufio.NewReader(tlsSrv)
			for {
				reqFrame, err := ReadZAPFrame(br)
				if err != nil {
					return
				}
				opReq, err := DecodeNativeZAPOpRequest(reqFrame)
				if err != nil {
					return
				}
				method, _, _ := strings.Cut(opReq.OpID, " ")
				if method == http.MethodPost {
					postDeliveries.Add(1)
				}
				if svc == "edge-0" {
					mode := edge0Mode.Load()
					if mode == 2 {
						return // drop after reading POST frame
					}
					if edge0Calls.Add(1)%2 == 1 {
						return // abrupt EOF
					}
					respFrame := EncodeNativeZAPOpResponse(NativeZAPOpResponse{
						Status:  http.StatusServiceUnavailable,
						Payload: []byte("edge-0 draining"),
					})
					_ = WriteZAPFrame(tlsSrv, respFrame)
					return
				}
				respFrame := EncodeNativeZAPOpResponse(NativeZAPOpResponse{
					Status:  http.StatusOK,
					Payload: []byte("ok:" + svc + ":" + string(opReq.Payload)),
				})
				if WriteZAPFrame(tlsSrv, respFrame) != nil {
					return
				}
			}
		}()
		return clientPipe, nil
	}

	defer SetZTFabricDialerForTest(func(_ context.Context, svc string) (net.Conn, error) {
		return serveZAP(svc)
	})()

	t.Run("100_concurrent_GET_zero_blip", func(t *testing.T) {
		edge0Mode.Store(0)
		urls, err := ParseOriginList("zap+pq://edge-0:9653,zap+pq://edge-1:9653,zap+pq://edge-2:9653")
		require.NoError(t, err)
		rt := NewZAPOriginPoolRoundTripper(urls, &ZTDialer{PQTLS: clientTLS, Timeout: 2 * time.Second}, 2*time.Second)
		defer rt.CloseIdleConnections()

		const total = 100
		var wg sync.WaitGroup
		var okCount atomic.Int32
		errs := make(chan error, total)

		for i := 0; i < total; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				resp, rerr := rt.RoundTrip(httptestRequest("api.hanzo.ai", "/v1/ping"))
				if rerr != nil {
					errs <- rerr
					return
				}
				_, _ = io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					errs <- errors.New("unexpected status: " + resp.Status)
					return
				}
				okCount.Add(1)
			}()
		}
		wg.Wait()
		close(errs)
		for rerr := range errs {
			t.Errorf("ZAP request failed during rollover: %v", rerr)
		}
		assert.EqualValues(t, total, okCount.Load())
		assert.True(t, rt.Pool().IsEjected(0))
	})

	t.Run("POST_no_double_submit_after_write", func(t *testing.T) {
		edge0Mode.Store(2)
		postDeliveries.Store(0)
		urls, err := ParseOriginList("zap+pq://edge-0:9653,zap+pq://edge-1:9653")
		require.NoError(t, err)
		rt := NewZAPOriginPoolRoundTripper(urls, &ZTDialer{PQTLS: clientTLS, Timeout: 2 * time.Second}, time.Second)
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodPost, "http://api.hanzo.ai/v1/charge", strings.NewReader("amt=10"))
		require.NoError(t, err)
		resp, err := rt.RoundTrip(req)
		require.Error(t, err)
		require.Nil(t, resp)
		assert.EqualValues(t, 1, postDeliveries.Load(), "ZAP POST must not retry after frame write")
	})

	t.Run("POST_retries_pure_dial_error_before_write", func(t *testing.T) {
		edge0Mode.Store(1)
		postDeliveries.Store(0)
		urls, err := ParseOriginList("zap+pq://edge-0:9653,zap+pq://edge-1:9653")
		require.NoError(t, err)
		rt := NewZAPOriginPoolRoundTripper(urls, &ZTDialer{PQTLS: clientTLS, Timeout: 2 * time.Second}, time.Second)
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodPost, "http://api.hanzo.ai/v1/charge", strings.NewReader("amt=25"))
		require.NoError(t, err)
		resp, err := rt.RoundTrip(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, _ := io.ReadAll(resp.Body)
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "ok:edge-1:amt=25", string(body))
		assert.EqualValues(t, 1, postDeliveries.Load())
	})
}

type countingIdleCloseRT struct {
	http.RoundTripper
	idleCloses atomic.Int32
}

func (c *countingIdleCloseRT) CloseIdleConnections() {
	c.idleCloses.Add(1)
	if ci, ok := c.RoundTripper.(interface{ CloseIdleConnections() }); ok {
		ci.CloseIdleConnections()
	}
}

func TestFailoverGetBodyFailureAfter503Returns503Intact(t *testing.T) {
	t.Run("FailoverOriginRoundTripper", func(t *testing.T) {
		srv0 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "upstream-503-body")
		}))
		defer srv0.Close()
		srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer srv1.Close()

		u0, _ := url.Parse(srv0.URL)
		u1, _ := url.Parse(srv1.URL)
		rt := NewFailoverOriginRoundTripper([]*url.URL{u0, u1}, func(*url.URL) http.RoundTripper {
			return &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext}
		}, time.Second)
		defer rt.CloseIdleConnections()

		req, err := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/query", strings.NewReader("query-body"))
		require.NoError(t, err)
		req.GetBody = func() (io.ReadCloser, error) {
			return nil, errors.New("simulated GetBody failure")
		}

		resp, err := rt.RoundTrip(req)
		require.NoError(t, err, "failing GetBody after 503 must return the intact 503 response, never (nil, nil)")
		require.NotNil(t, resp)
		defer func() { _ = resp.Body.Close() }()
		body, readErr := io.ReadAll(resp.Body)
		require.NoError(t, readErr)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.Equal(t, "upstream-503-body", string(body))
	})

	t.Run("ingressPool", func(t *testing.T) {
		l := newPipeListener()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "ingress-503-body")
		})}
		go func() { _ = srv.Serve(l) }()
		defer func() { _ = srv.Close() }()
		defer SetZTFabricDialerForTest(func(context.Context, string) (net.Conn, error) { return l.DialPipe() })()

		u, _ := url.Parse("zt://ingress")
		service := &httpService{url: u}
		log := zerolog.Nop()
		require.NoError(t, service.start(&log, nil, originRequestFromConfig(config.OriginRequestConfig{})))

		req, err := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/query", strings.NewReader("query-body"))
		require.NoError(t, err)
		req.GetBody = func() (io.ReadCloser, error) {
			return nil, errors.New("simulated GetBody failure")
		}

		resp, err := service.RoundTrip(req)
		require.NoError(t, err, "failing GetBody after 503 on ingressPool must return intact 503, never (nil, nil)")
		require.NotNil(t, resp)
		defer func() { _ = resp.Body.Close() }()
		body, readErr := io.ReadAll(resp.Body)
		require.NoError(t, readErr)
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.Equal(t, "ingress-503-body", string(body))
	})
}

func TestFailover503StatusRetriesCappedAtOneAndRateLimited(t *testing.T) {
	t.Run("FailoverOriginRoundTripper_4_origins_all_503", func(t *testing.T) {
		var totalUpstreamHits atomic.Int32
		servers := make([]*httptest.Server, 4)
		urls := make([]*url.URL, 4)
		for i := range servers {
			servers[i] = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				totalUpstreamHits.Add(1)
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, "outage")
			}))
			defer servers[i].Close()
			urls[i], _ = url.Parse(servers[i].URL)
		}

		var wrappers []*countingIdleCloseRT
		rt := NewFailoverOriginRoundTripper(urls, func(*url.URL) http.RoundTripper {
			w := &countingIdleCloseRT{
				RoundTripper: &http.Transport{DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext},
			}
			wrappers = append(wrappers, w)
			return w
		}, 50*time.Millisecond)
		defer rt.CloseIdleConnections()

		// Single request across 4 origins all returning 503 MUST execute strictly <= 2 attempts (max 1 retry).
		resp, err := rt.RoundTrip(httptestRequest("api.hanzo.ai", "/v1/outage"))
		require.NoError(t, err)
		require.NotNil(t, resp)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.EqualValues(t, 2, totalUpstreamHits.Load(), "HTTP 503 retries must be strictly capped at 1 retry (2 total attempts)")

		// Burst of 20 requests returning 503 MUST rate-limit CloseIdleConnections to at most 1 per peer within 2s.
		totalUpstreamHits.Store(0)
		for range 20 {
			r, rerr := rt.RoundTrip(httptestRequest("api.hanzo.ai", "/v1/outage"))
			require.NoError(t, rerr)
			require.NotNil(t, r)
			_ = r.Body.Close()
			assert.Equal(t, http.StatusServiceUnavailable, r.StatusCode)
		}
		assert.EqualValues(t, 40, totalUpstreamHits.Load(), "20 requests during 503 outage must make at most 2 attempts each (40 total)")
		// Wait briefly for any in-flight bounded idle-close goroutines to settle.
		require.Eventually(t, func() bool {
			for i := range rt.peerClosers {
				if rt.peerClosers[i].closing.Load() {
					return false
				}
			}
			return true
		}, time.Second, 5*time.Millisecond)
		for i, w := range wrappers {
			assert.LessOrEqual(t, w.idleCloses.Load(), int32(1), "peer %d CloseIdleConnections must be rate-limited during 503 burst", i)
		}
	})

	t.Run("ingressPool_503_capped_at_2_attempts_and_rotation_rate_limited", func(t *testing.T) {
		var hits atomic.Int32
		var dropMode atomic.Bool
		l := newPipeListener()
		srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			if dropMode.Load() {
				if hj, ok := w.(http.Hijacker); ok {
					c, _, herr := hj.Hijack()
					if herr == nil {
						_ = c.Close()
						return
					}
				}
			}
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "outage")
		})}
		go func() { _ = srv.Serve(l) }()
		defer func() { _ = srv.Close() }()
		defer SetZTFabricDialerForTest(func(context.Context, string) (net.Conn, error) { return l.DialPipe() })()

		rules, err := ParseIngress(&config.Configuration{Ingress: []config.UnvalidatedIngressRule{{Service: "zt://ingress"}}})
		require.NoError(t, err)
		log := zerolog.Nop()
		stop := make(chan struct{})
		defer close(stop)
		require.NoError(t, rules.StartOrigins(&log, stop))
		service := rules.CatchAll().Service.(*httpService)
		pool := service.transport.(*ingressTransport)

		// Burst of 10 requests during a 503 outage: strictly <= 2 attempts per
		// request (20 hits total) and at most 1 rotation within the 2s rate-limit window.
		for range 10 {
			resp, rerr := service.RoundTrip(httptestRequest("api.hanzo.ai", "/v1/outage"))
			require.NoError(t, rerr)
			require.NotNil(t, resp)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		}
		assert.EqualValues(t, 20, hits.Load(), "10 requests during 503 outage must make strictly 2 attempts each")
		assert.EqualValues(t, 1, pool.rotations.Load(), "503 burst must rate-limit evictAndRotate to 1 rotation per 2s window")

		// A transport/EOF drop must still rotate immediately without waiting for the 503 rate limit.
		dropMode.Store(true)
		resp, rerr := service.RoundTrip(httptestRequest("api.hanzo.ai", "/v1/drop"))
		require.Error(t, rerr)
		require.Nil(t, resp)
		assert.Greater(t, pool.rotations.Load(), int64(1), "transport/EOF error must rotate immediately")
	})

	t.Run("ZAPOriginPool_3_origins_all_503_capped_at_2_attempts", func(t *testing.T) {
		caPool, serverCert, clientCert := dmztest.PurePQTestPKI(t, "edge-0.zt", "edge-1.zt", "edge-2.zt")
		serverTLS := zaptransport.PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{serverCert},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    caPool,
		})
		clientTLS := &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{clientCert},
			ServerName:   hzfabric.MeshInternalSNI,
		}

		var hits atomic.Int32
		defer SetZTFabricDialerForTest(func(_ context.Context, _ string) (net.Conn, error) {
			clientPipe, serverPipe := net.Pipe()
			go func() {
				defer func() { _ = serverPipe.Close() }()
				tlsSrv := tls.Server(serverPipe, serverTLS)
				if err := tlsSrv.Handshake(); err != nil {
					return
				}
				br := bufio.NewReader(tlsSrv)
				if _, err := ReadZAPFrame(br); err != nil {
					return
				}
				hits.Add(1)
				respFrame := EncodeNativeZAPOpResponse(NativeZAPOpResponse{
					Status:  http.StatusServiceUnavailable,
					Payload: []byte("zap-503"),
				})
				_ = WriteZAPFrame(tlsSrv, respFrame)
			}()
			return clientPipe, nil
		})()

		urls, err := ParseOriginList("zap+pq://edge-0:9653,zap+pq://edge-1:9653,zap+pq://edge-2:9653")
		require.NoError(t, err)
		rt := NewZAPOriginPoolRoundTripper(urls, &ZTDialer{PQTLS: clientTLS, Timeout: 2 * time.Second}, time.Second)
		defer rt.CloseIdleConnections()

		resp, err := rt.RoundTrip(httptestRequest("api.hanzo.ai", "/v1/zap-outage"))
		require.NoError(t, err)
		require.NotNil(t, resp)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusServiceUnavailable, resp.StatusCode)
		assert.EqualValues(t, 2, hits.Load(), "ZAP 503 retries must be strictly capped at 1 retry (2 total attempts)")
	})
}
