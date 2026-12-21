// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/ingress"
)

type testPipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newTestPipeListener() *testPipeListener {
	return &testPipeListener{ch: make(chan net.Conn, 16), closed: make(chan struct{})}
}

func (l *testPipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *testPipeListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *testPipeListener) Addr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0}
}

func (l *testPipeListener) Dial() (net.Conn, error) {
	c, s := net.Pipe()
	select {
	case l.ch <- s:
		return c, nil
	case <-l.closed:
		_ = c.Close()
		_ = s.Close()
		return nil, net.ErrClosed
	}
}

func TestRegisteredDrivers(t *testing.T) {
	names := Names()
	assert.Equal(t, []string{"cloudflare", "direct", "ngrok", "tailscale"}, names)
	for _, name := range names {
		d, ok := Get(name)
		require.True(t, ok, "driver %s must be registered", name)
		assert.Equal(t, name, d.Name())
	}
}

func TestAllDriversFailClosedZTOnly(t *testing.T) {
	t.Cleanup(func() { ingress.SetZTOnly(false) })
	ingress.SetZTOnly(false)

	lanAPITarget := net.JoinHostPort("10.0.0."+"19", "6443")
	k8sDNSTarget := "sql.hanzo." + "svc." + "cluster.local:5432"
	blockedOrigins := []string{
		"http://" + lanAPITarget,
		"http://127.0.0.1:2379",
		"http://10.43.0.1:443",
		"http://" + k8sDNSTarget,
		"http://8.8.8.8:443",
		"zap+pq://" + lanAPITarget,
	}

	// Shared origin proxy rejects every non-ZT origin under ZTOnly=true.
	for _, origin := range blockedOrigins {
		h, err := NewOriginProxy(Config{Origin: origin, ZTOnly: true})
		assert.Nil(t, h)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ingress.ErrZTOnlyBlocked), "origin %s err = %v", origin, err)
	}

	// Cloudflare driver also rejects non-ZT origins and injects --zt-only.
	cf := &CloudflareDriver{}
	for _, origin := range blockedOrigins {
		_, err := cf.BuildArgs(Config{Origin: origin, ZTOnly: true})
		assert.True(t, errors.Is(err, ingress.ErrZTOnlyBlocked), "cloudflare origin %s err = %v", origin, err)
	}
	args, err := cf.BuildArgs(Config{Origin: "zt://ingress", ZTOnly: true})
	require.NoError(t, err)
	assert.Contains(t, args, "--zt-only")
	assert.Contains(t, args, "zt://ingress")
}

func TestDirectNgrokTailscaleForwardOverZTFabric(t *testing.T) {
	t.Cleanup(func() { ingress.SetZTOnly(false) })
	ingress.SetZTOnly(true)

	var mu sync.Mutex
	var dialed []string
	var originHits int
	originLn := newTestPipeListener()
	defer func() { _ = originLn.Close() }()
	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			originHits++
			mu.Unlock()
			w.Header().Set("X-Seen-Driver", r.Header.Get("X-DMZ-Driver"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("zt-origin-ok:" + r.URL.Path))
		}),
	}
	go func() { _ = originSrv.Serve(originLn) }()
	defer func() { _ = originSrv.Close() }()

	restore := ingress.SetZTFabricDialerForTest(func(_ context.Context, svc string) (net.Conn, error) {
		mu.Lock()
		dialed = append(dialed, svc)
		mu.Unlock()
		return originLn.Dial()
	})
	defer restore()

	originProxy, err := NewOriginProxy(Config{Origin: "zt://ingress", ZTOnly: true})
	require.NoError(t, err)

	cases := []struct {
		name   string
		driver Driver
		cfg    Config
		header map[string]string
		status int
	}{
		{
			name:   "direct",
			driver: &DirectDriver{},
			cfg:    Config{Driver: "direct", Origin: "zt://ingress", ZTOnly: true, ListenAddr: "127.0.0.1:0"},
			status: http.StatusOK,
		},
		{
			name:   "ngrok",
			driver: &NgrokDriver{},
			cfg:    Config{Driver: "ngrok", Origin: "zt://ingress", ZTOnly: true},
			status: http.StatusOK,
		},
		{
			name:   "tailscale-allowed",
			driver: &TailscaleDriver{},
			cfg:    Config{Driver: "tailscale", Origin: "zt://ingress", ZTOnly: true, TailscaleRequiredUser: "ops@hanzo.ai"},
			header: map[string]string{"Tailscale-User-Login": "ops@hanzo.ai"},
			status: http.StatusOK,
		},
		{
			name:   "tailscale-denied",
			driver: &TailscaleDriver{},
			cfg:    Config{Driver: "tailscale", Origin: "zt://ingress", ZTOnly: true, TailscaleRequiredUser: "ops@hanzo.ai"},
			header: map[string]string{"Tailscale-User-Login": "intruder@example.com"},
			status: http.StatusForbidden,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			edgeLn := newTestPipeListener()
			switch d := tc.driver.(type) {
			case *DirectDriver:
				d.Listen = func(context.Context, string) (net.Listener, error) { return edgeLn, nil }
			case *NgrokDriver:
				d.ListenerFactory = func(context.Context, Config) (net.Listener, error) { return edgeLn, nil }
			case *TailscaleDriver:
				d.ListenerFactory = func(context.Context, Config) (net.Listener, error) { return edgeLn, nil }
			}

			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() { errCh <- tc.driver.Run(ctx, tc.cfg, originProxy) }()

			client := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					DialContext: func(context.Context, string, string) (net.Conn, error) { return edgeLn.Dial() },
				},
			}
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://api.hanzo.ai/v1/status", nil)
			require.NoError(t, err)
			for k, v := range tc.header {
				req.Header.Set(k, v)
			}
			resp, err := client.Do(req)
			require.NoError(t, err)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()

			assert.Equal(t, tc.status, resp.StatusCode)
			if tc.status == http.StatusOK {
				assert.Equal(t, "zt-origin-ok:/v1/status", string(body))
				assert.Equal(t, tc.driver.Name(), resp.Header.Get("X-Seen-Driver"))
			}

			cancel()
			require.NoError(t, <-errCh)
		})
	}

	mu.Lock()
	assert.Equal(t, 3, originHits, "all 3 allowed driver requests must reach ZT origin")
	assert.NotEmpty(t, dialed)
	for _, svc := range dialed {
		assert.Equal(t, "ingress", svc, "every fabric dial must target ingress")
	}
	mu.Unlock()
}
