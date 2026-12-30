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
	"net/http/httputil"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	hzfabric "hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"

	"github.com/cloudflare/cloudflared/config"
	dmztest "github.com/cloudflare/cloudflared/internal/test"
)

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{ch: make(chan net.Conn, 16), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (l *pipeListener) DialPipe() (net.Conn, error) {
	client, server := net.Pipe()
	select {
	case l.ch <- server:
		return client, nil
	case <-l.closed:
		_ = client.Close()
		_ = server.Close()
		return nil, net.ErrClosed
	}
}

func TestResolveZTTarget(t *testing.T) {
	allowed := []struct {
		raw  string
		want string
	}{
		{"zt://ingress", "ingress"},
		{"zt://ingress:8787", "ingress"},
		{"zt+https://edge:8443", "edge"},
		{"zap://edge", "edge"},
		{"zap+pq://cloud:9653", "cloud"},
		{"zap+purepq://ingress.zt:9653", "ingress"},
		{"http://ingress.zt:8787", "ingress"},
		{"https://edge.zt", "edge"},
		{"ingress.zt:8787", "ingress"},
		{"edge.zt", "edge"},
		{"sub.ingress.zt:443", "sub.ingress"},
	}
	for _, tc := range allowed {
		got, ok := ResolveZTTarget(tc.raw)
		assert.True(t, ok, "expected %q to resolve as ZT target", tc.raw)
		assert.Equal(t, tc.want, got, "service for %q", tc.raw)
	}

	lanAPITarget := net.JoinHostPort("10.0.0."+"19", "6443")
	k8sDNSTarget := "sql.hanzo." + "svc." + "cluster.local:5432"

	rejected := []string{
		"",
		lanAPITarget,
		"127.0.0.1:2379",
		"10.43.0.1:443",
		"172.16.0.1:80",
		"192.168.1.1:80",
		"169.254.169.254:80",
		"8.8.8.8:443",
		"1.1.1.1:443",
		"[::1]:2379",
		"[fe80::1]:80",
		"localhost:8787",
		"http://localhost:8787",
		k8sDNSTarget,
		"kubernetes.default.svc:443",
		"example.com:443",
		"unix:/var/run/docker.sock",
		"unix+tls:/run/containerd/containerd.sock",
		"zt://" + lanAPITarget,
		"zt://127.0.0.1:2379",
		"zt://[::1]:2379",
		"zt://localhost:8787",
		"zt://" + k8sDNSTarget,
		"zap://" + lanAPITarget,
		"zap+pq://10.43.0.1:443",
		"zap+pq://" + k8sDNSTarget,
	}
	for _, raw := range rejected {
		svc, ok := ResolveZTTarget(raw)
		assert.False(t, ok, "expected %q to be REJECTED as non-ZT target (got %q)", raw, svc)
	}
}

func TestZTDialerUnconditionalFailClosed(t *testing.T) {
	var fabricDialed []string
	var mu sync.Mutex
	restore := SetZTFabricDialerForTest(func(_ context.Context, svc string) (net.Conn, error) {
		mu.Lock()
		fabricDialed = append(fabricDialed, svc)
		mu.Unlock()
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	defer restore()

	// Zero-value ZTDialer: no flags, no env vars, unconditionally ZT-only.
	dialer := &ZTDialer{}

	for _, target := range []string{"zt://ingress", "ingress.zt:8787", "edge.zt:443", "zap+pq://cloud:9653"} {
		conn, err := dialer.DialContext(context.Background(), "tcp", target)
		require.NoError(t, err, "ZT target %q must succeed", target)
		_ = conn.Close()
	}
	mu.Lock()
	assert.Equal(t, []string{"ingress", "ingress", "edge", "cloud"}, fabricDialed)
	mu.Unlock()

	lanAPITarget := net.JoinHostPort("10.0.0."+"19", "6443")
	k8sDNSTarget := "sql.hanzo." + "svc." + "cluster.local:5432"
	blockedTargets := []string{
		lanAPITarget,
		"127.0.0.1:2379",
		"10.43.0.1:443",
		"172.16.0.1:8080",
		"192.168.1.1:80",
		"169.254.169.254:80",
		"[::1]:2379",
		"[2606:4700:4700::1111]:443",
		k8sDNSTarget,
		"kubernetes.default.svc:443",
		"localhost:8787",
		"8.8.8.8:443",
		"1.1.1.1:443",
		"example.com:443",
		"zt://" + lanAPITarget,
		"zap+pq://127.0.0.1:2379",
		"unix:/var/run/docker.sock",
	}
	for _, target := range blockedTargets {
		conn, err := dialer.DialContext(context.Background(), "tcp", target)
		assert.Nil(t, conn, "blocked target %q must not return conn", target)
		require.Error(t, err, "blocked target %q must return error", target)
		assert.True(t, errors.Is(err, ErrNonZTOriginBlocked), "target %q error = %v, want ErrNonZTOriginBlocked", target, err)
	}
}

func TestCloudflaredIngressUnconditionalZTOnly(t *testing.T) {
	ln := newPipeListener()
	defer func() { _ = ln.Close() }()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Origin-Path", r.URL.Path)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("hello-over-hanzozt"))
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	var dialedServices []string
	var mu sync.Mutex
	restore := SetZTFabricDialerForTest(func(_ context.Context, svc string) (net.Conn, error) {
		mu.Lock()
		dialedServices = append(dialedServices, svc)
		mu.Unlock()
		return ln.DialPipe()
	})
	defer restore()

	lanAPITarget := net.JoinHostPort("10.0.0."+"19", "6443")
	k8sDNSTarget := "sql.hanzo." + "svc." + "cluster.local:5432"
	cfg := &config.Configuration{
		Ingress: []config.UnvalidatedIngressRule{
			{Hostname: "api.hanzo.ai", Service: "zt://ingress:8787"},
			{Hostname: "status.hanzo.ai", Service: "http://edge.zt:8787"},
			{Hostname: "evil-lan.hanzo.ai", Service: "http://" + lanAPITarget},
			{Hostname: "evil-loop.hanzo.ai", Service: "http://127.0.0.1:2379"},
			{Hostname: "evil-k8s.hanzo.ai", Service: "http://10.43.0.1:443"},
			{Hostname: "evil-dns.hanzo.ai", Service: "http://" + k8sDNSTarget},
			{Hostname: "evil-pub.hanzo.ai", Service: "http://1.1.1.1:443"},
			{Hostname: "evil-unix.hanzo.ai", Service: "unix:/var/run/docker.sock"},
			{Service: "http_status:404"},
		},
	}
	ing, err := ParseIngress(cfg)
	require.NoError(t, err)

	log := zerolog.Nop()
	shutdownC := make(chan struct{})
	defer close(shutdownC)
	require.NoError(t, ing.StartOrigins(&log, shutdownC))

	for _, host := range []string{"api.hanzo.ai", "status.hanzo.ai"} {
		req := httptestRequest(host, "/v1/health")
		rule, _ := ing.FindMatchingRule(host, req.URL)
		proxy, ok := rule.Service.(HTTPOriginProxy)
		require.True(t, ok)
		resp, rtErr := proxy.RoundTrip(req)
		require.NoError(t, rtErr)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "hello-over-hanzozt", string(body))
	}
	mu.Lock()
	assert.Equal(t, []string{"ingress", "edge"}, dialedServices)
	mu.Unlock()

	for _, host := range []string{
		"evil-lan.hanzo.ai",
		"evil-loop.hanzo.ai",
		"evil-k8s.hanzo.ai",
		"evil-dns.hanzo.ai",
		"evil-pub.hanzo.ai",
		"evil-unix.hanzo.ai",
	} {
		req := httptestRequest(host, "/")
		rule, _ := ing.FindMatchingRule(host, req.URL)
		proxy, ok := rule.Service.(HTTPOriginProxy)
		require.True(t, ok)
		resp, rtErr := proxy.RoundTrip(req)
		assert.Nil(t, resp)
		require.Error(t, rtErr)
		assert.True(t, errors.Is(rtErr, ErrNonZTOriginBlocked), "host %s err = %v", host, rtErr)
	}

	rawSvc := &rawTCPService{name: ServiceWarpRouting}
	_, err = rawSvc.EstablishConnection(context.Background(), lanAPITarget, &log)
	assert.True(t, errors.Is(err, ErrNonZTOriginBlocked))

	wsSvc := newTCPOverWSService(&url.URL{Scheme: "tcp", Host: "127.0.0.1:2379"})
	_, err = wsSvc.EstablishConnection(context.Background(), "", &log)
	assert.True(t, errors.Is(err, ErrNonZTOriginBlocked))

	socksSvc := newSocksProxyOverWSService(nil)
	_, err = socksSvc.EstablishConnection(context.Background(), "", &log)
	assert.True(t, errors.Is(err, ErrNonZTOriginBlocked))

	ods := NewOriginDialer(OriginConfig{DefaultDialer: NewDialer(WarpRoutingConfig{})}, &log)
	_, err = ods.DialTCP(context.Background(), netip.MustParseAddrPort(lanAPITarget))
	assert.True(t, errors.Is(err, ErrNonZTOriginBlocked))
	_, err = ods.DialUDP(netip.MustParseAddrPort("10.43.0.1:53"))
	assert.True(t, errors.Is(err, ErrNonZTOriginBlocked))
}

func TestPurePQZAPOriginEndToEnd(t *testing.T) {
	caPool, serverCert, clientCert := dmztest.PurePQTestPKI(t, "ingress.zt")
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

	var negotiatedCurve tls.CurveID
	var negotiatedVersion uint16
	var dialedService string

	restore := SetZTFabricDialerForTest(func(_ context.Context, svc string) (net.Conn, error) {
		dialedService = svc
		clientPipe, serverPipe := net.Pipe()
		go func() {
			defer func() { _ = serverPipe.Close() }()
			tlsSrv := tls.Server(serverPipe, serverTLS)
			if err := tlsSrv.Handshake(); err != nil {
				return
			}
			cs := tlsSrv.ConnectionState()
			negotiatedCurve = cs.CurveID
			negotiatedVersion = cs.Version

			br := bufio.NewReader(tlsSrv)
			reqFrame, err := ReadZAPFrame(br)
			if err != nil {
				return
			}
			opReq, err := DecodeNativeZAPOpRequest(reqFrame)
			if err != nil {
				return
			}
			_, reqURI, _ := strings.Cut(opReq.OpID, " ")
			respFrame := EncodeNativeZAPOpResponse(NativeZAPOpResponse{
				Status: http.StatusOK,
				Headers: []NativeZAPHeaderPair{
					{Key: "X-ZAP-PurePQ", Value: "mlkem1024-mldsa65"},
				},
				Payload: []byte("zap-ok:" + reqURI),
			})
			_ = WriteZAPFrame(tlsSrv, respFrame)
		}()
		return clientPipe, nil
	})
	defer restore()

	targetURL, err := url.Parse("zap+pq://ingress:9653")
	require.NoError(t, err)
	rt := NewZAPOriginRoundTripper(targetURL, &ZTDialer{PQTLS: clientTLS})

	req := httptestRequest("api.hanzo.ai", "/v1/platform/health")
	resp, err := rt.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "mlkem1024-mldsa65", resp.Header.Get("X-ZAP-PurePQ"))
	assert.Equal(t, "zap-ok:/v1/platform/health", string(body))
	assert.Equal(t, "ingress", dialedService)
	assert.Equal(t, uint16(tls.VersionTLS13), negotiatedVersion)
	assert.Equal(t, tls.MLKEM1024, negotiatedCurve, "must negotiate pure PQ ML-KEM-1024")

	badURL, _ := url.Parse("zap+pq://" + net.JoinHostPort("10.0.0."+"19", "6443"))
	badRT := NewZAPOriginRoundTripper(badURL, &ZTDialer{PQTLS: clientTLS})
	_, err = badRT.RoundTrip(httptestRequest("evil.hanzo.ai", "/"))
	assert.True(t, errors.Is(err, ErrNonZTOriginBlocked))
}

func TestZAPOriginReusesPooledPurePQConnection(t *testing.T) {
	caPool, serverCert, clientCert := dmztest.PurePQTestPKI(t, "ingress.zt")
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

	var dials int
	var mu sync.Mutex
	restore := SetZTFabricDialerForTest(func(_ context.Context, _ string) (net.Conn, error) {
		mu.Lock()
		dials++
		mu.Unlock()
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
				_, uri, _ := strings.Cut(opReq.OpID, " ")
				respFrame := EncodeNativeZAPOpResponse(NativeZAPOpResponse{
					Status:  http.StatusOK,
					Payload: []byte("ok:" + uri),
				})
				if WriteZAPFrame(tlsSrv, respFrame) != nil {
					return
				}
			}
		}()
		return clientPipe, nil
	})
	defer restore()

	targetURL, err := url.Parse("zap+pq://ingress:9653")
	require.NoError(t, err)
	rt := NewZAPOriginRoundTripper(targetURL, &ZTDialer{PQTLS: clientTLS})

	for _, path := range []string{"/v1/iam/a", "/v1/iam/b", "/v1/iam/c"} {
		resp, err := rt.RoundTrip(httptestRequest("hanzo.ai", path))
		require.NoError(t, err)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, "ok:"+path, string(body))
	}
	mu.Lock()
	assert.Equal(t, 1, dials, "sequential requests must reuse one pooled Pure-PQ connection")
	mu.Unlock()
}

func TestBuildPurePQTLSConfigCachesAssetsAndEnforcesTLS13(t *testing.T) {
	// This cache test must never read a host workload identity.
	t.Cleanup(hzfabric.SetDefaultPQTLSPathForTest(t.TempDir()))
	for _, key := range []string{"HANZO_PQ_TLS_DIR", "HANZO_ZAP_TLS_CERT", "HANZO_ZAP_TLS_KEY", "HANZO_ZAP_TLS_CA", "HANZO_PQ_TLS_CA"} {
		t.Setenv(key, "")
	}
	pqTLSCacheMu.Lock()
	pqTLSCache = nil
	pqTLSCacheMu.Unlock()

	c1, err := BuildPurePQTLSConfig(&tls.Config{MinVersion: tls.VersionTLS12}, "ingress.zt")
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS13), c1.MinVersion)

	pqTLSCacheMu.RLock()
	first := pqTLSCache
	pqTLSCacheMu.RUnlock()
	require.NotNil(t, first)

	c2, err := BuildPurePQTLSConfig(nil, "ingress.zt")
	require.NoError(t, err)
	assert.Equal(t, uint16(tls.VersionTLS13), c2.MinVersion)
	assert.Same(t, c1.RootCAs, c2.RootCAs, "RootCAs must reuse cached pool within TTL")
}

func httptestRequest(host, path string) *http.Request {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "http://"+host+path, nil)
	req.Host = host
	return req
}

func TestZTOriginDialBudget(t *testing.T) {
	for _, tt := range []struct {
		name         string
		parent, dial time.Duration
	}{
		{"shorter dial", time.Minute, time.Second},
		{"shorter parent", time.Second, time.Minute},
	} {
		t.Run(tt.name, func(t *testing.T) {
			parent, cancel := context.WithTimeout(context.Background(), tt.parent)
			defer cancel()
			called := false
			defer SetZTFabricDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
				called = true
				end, ok := ctx.Deadline()
				require.True(t, ok)
				require.LessOrEqual(t, time.Until(end), min(tt.parent, tt.dial))
				require.NoError(t, ctx.Err())
				return nil, io.EOF
			})()
			d := ZTDialer{Timeout: tt.dial}
			_, err := d.DialContext(parent, "tcp", "ingress.zt:8787")
			require.ErrorIs(t, err, io.EOF)
			require.True(t, called)
			require.NoError(t, parent.Err())
		})
	}
}

func TestZTOriginProbeStopsBlockedDial(t *testing.T) {
	defer ResetFabricHealthForTest()
	synctest.Test(t, func(t *testing.T) {
		stopped := make(chan error, 1)
		defer SetZTFabricDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
			<-ctx.Done()
			stopped <- ctx.Err()
			return nil, ctx.Err()
		})()
		const budget = 3 * time.Second
		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), budget)
		defer cancel()
		d := ZTDialer{Timeout: time.Minute}
		tr := http.Transport{DialContext: d.DialContext}
		req := httptestRequest("ingress.zt", "/readyz").WithContext(WithProbeDial(ctx))
		resp, err := tr.RoundTrip(req)
		require.Nil(t, resp)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.ErrorIs(t, <-stopped, context.DeadlineExceeded)
		require.Equal(t, budget, time.Since(start))
	})
}

func TestZTOriginPoolAllowsConcurrentReuse(t *testing.T) {
	h, err := NewZTOriginHandler("zt://ingress", nil)
	require.NoError(t, err)
	tr := h.(*httputil.ReverseProxy).Transport.(*ingressTransport).current
	require.Greater(t, tr.MaxIdleConnsPerHost, http.DefaultMaxIdleConnsPerHost)
	require.Equal(t, tr.MaxIdleConns, tr.MaxIdleConnsPerHost)
	require.Positive(t, tr.IdleConnTimeout)
}

func TestFabricHealthMarksUnhealthyAfterConsecutiveFailuresAndRecovers(t *testing.T) {
	ResetFabricHealthForTest()
	defer ResetFabricHealthForTest()

	var failErr error = errors.New("fabric: waiting for the controller: context deadline exceeded")
	restore := SetZTFabricDialerForTest(func(_ context.Context, _ string) (net.Conn, error) {
		if failErr != nil {
			return nil, failErr
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	})
	defer restore()

	dialer := &ZTDialer{Timeout: time.Second}

	ok, _ := FabricHealthy()
	assert.True(t, ok)

	// Two failures stay below threshold.
	for i := 0; i < fabricUnhealthyThreshold-1; i++ {
		_, err := dialer.DialContext(context.Background(), "tcp", "ingress.zt:8787")
		require.Error(t, err)
		ok, _ = FabricHealthy()
		assert.True(t, ok)
	}

	// Third consecutive failure trips fabric readiness.
	_, err := dialer.DialContext(context.Background(), "tcp", "ingress.zt:8787")
	require.Error(t, err)
	ok, reason := FabricHealthy()
	assert.False(t, ok)
	assert.Contains(t, reason, "waiting for the controller")

	// First successful dial immediately restores readiness.
	failErr = nil
	conn, err := dialer.DialContext(context.Background(), "tcp", "ingress.zt:8787")
	require.NoError(t, err)
	_ = conn.Close()
	ok, reason = FabricHealthy()
	assert.True(t, ok)
	assert.Empty(t, reason)
}

func TestFabricHealthIgnoresCallerCanceledContext(t *testing.T) {
	ResetFabricHealthForTest()
	defer ResetFabricHealthForTest()

	restore := SetZTFabricDialerForTest(func(ctx context.Context, _ string) (net.Conn, error) {
		return nil, ctx.Err()
	})
	defer restore()

	dialer := &ZTDialer{Timeout: time.Second}
	for i := 0; i < fabricUnhealthyThreshold+2; i++ {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := dialer.DialContext(ctx, "tcp", "ingress.zt:8787")
		require.ErrorIs(t, err, context.Canceled)
	}
	ok, _ := FabricHealthy()
	assert.True(t, ok, "caller-canceled contexts must not poison fabric readiness")
}
