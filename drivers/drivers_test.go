// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"bufio"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	hzfabric "hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"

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

func buildProxyV2IPv4(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) []byte {
	hdr := make([]byte, 16+12)
	copy(hdr[0:12], proxyV2Sig[:])
	hdr[12] = 0x21
	hdr[13] = 0x11
	binary.BigEndian.PutUint16(hdr[14:16], 12)
	copy(hdr[16:20], srcIP.To4())
	copy(hdr[20:24], dstIP.To4())
	binary.BigEndian.PutUint16(hdr[24:26], srcPort)
	binary.BigEndian.PutUint16(hdr[26:28], dstPort)
	return hdr
}

func buildProxyV2IPv6(srcIP net.IP, srcPort uint16, dstIP net.IP, dstPort uint16) []byte {
	hdr := make([]byte, 16+36)
	copy(hdr[0:12], proxyV2Sig[:])
	hdr[12] = 0x21
	hdr[13] = 0x21
	binary.BigEndian.PutUint16(hdr[14:16], 36)
	copy(hdr[16:32], srcIP.To16())
	copy(hdr[32:48], dstIP.To16())
	binary.BigEndian.PutUint16(hdr[48:50], srcPort)
	binary.BigEndian.PutUint16(hdr[50:52], dstPort)
	return hdr
}

func TestDriversAndPresetsRegistry(t *testing.T) {
	assert.Equal(t, []string{"aws", "azure", "cloudflare", "digitalocean", "gcp", "ngrok", "tailscale", "vpc"}, Names())
	assert.Equal(t, []string{"aws", "azure", "digitalocean", "gcp", "vpc"}, PresetNames())
}

func TestGateCombinators(t *testing.T) {
	gate := AllowHealth("/healthz", Compose(
		RequireHeader("X-Origin-Secret", "s3cr3t"),
		RequireHeaderPresent("X-Request-Id"),
		RequireCompactJWT("X-Assertion"),
	))

	reqHealth, _ := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/healthz", nil)
	assert.NoError(t, gate(reqHealth), "health probe bypasses inner gates")

	reqBad, _ := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/models", nil)
	reqBad.Header.Set("X-Origin-Secret", "wrong")
	assert.Error(t, gate(reqBad))

	reqNoJWT, _ := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/models", nil)
	reqNoJWT.Header.Set("X-Origin-Secret", "s3cr3t")
	reqNoJWT.Header.Set("X-Request-Id", "req-1")
	reqNoJWT.Header.Set("X-Assertion", "not-jwt")
	assert.Error(t, gate(reqNoJWT))

	reqOK, _ := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/models", nil)
	reqOK.Header.Set("X-Origin-Secret", "s3cr3t")
	reqOK.Header.Set("X-Request-Id", "req-1")
	reqOK.Header.Set("X-Assertion", "hdr.payload.sig")
	assert.NoError(t, gate(reqOK))
}

func TestWithProxyProtocolV2(t *testing.T) {
	t.Run("ipv4", func(t *testing.T) {
		c, s := net.Pipe()
		defer func() { _ = c.Close(); _ = s.Close() }()
		go func() {
			_, _ = c.Write(append(buildProxyV2IPv4(net.ParseIP("203.0.113.42"), 54321, net.ParseIP("198.51.100.1"), 443), []byte("GET / HTTP/1.1\r\n")...))
		}()
		wrapped, err := wrapProxyProtoV2Conn(s)
		require.NoError(t, err)
		assert.Equal(t, "203.0.113.42:54321", wrapped.RemoteAddr().String())
		buf := make([]byte, 16)
		_, err = io.ReadFull(wrapped, buf)
		require.NoError(t, err)
		assert.Equal(t, "GET / HTTP/1.1\r\n", string(buf))
	})

	t.Run("ipv6", func(t *testing.T) {
		c, s := net.Pipe()
		defer func() { _ = c.Close(); _ = s.Close() }()
		go func() {
			_, _ = c.Write(append(buildProxyV2IPv6(net.ParseIP("2001:db8::99"), 44321, net.ParseIP("2001:db8::1"), 443), []byte("PING")...))
		}()
		wrapped, err := wrapProxyProtoV2Conn(s)
		require.NoError(t, err)
		assert.Equal(t, "[2001:db8::99]:44321", wrapped.RemoteAddr().String())
		buf := make([]byte, 4)
		_, err = io.ReadFull(wrapped, buf)
		require.NoError(t, err)
		assert.Equal(t, "PING", string(buf))
	})

	t.Run("truncated_v2_rejected", func(t *testing.T) {
		c, s := net.Pipe()
		defer func() { _ = c.Close(); _ = s.Close() }()
		bad := make([]byte, 16+4)
		copy(bad[0:12], proxyV2Sig[:])
		bad[12] = 0x21
		bad[13] = 0x11
		binary.BigEndian.PutUint16(bad[14:16], 4)
		go func() { _, _ = c.Write(bad) }()
		_, err := wrapProxyProtoV2Conn(s)
		require.Error(t, err)
	})
}

func TestUnconditionalFailClosedAcrossAllOrigins(t *testing.T) {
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
	for _, origin := range blockedOrigins {
		h, err := NewOriginProxy(origin, nil)
		assert.Nil(t, h)
		assert.True(t, errors.Is(err, ingress.ErrNonZTOriginBlocked), "origin %s err = %v", origin, err)
		_, err = BuildCloudflareArgs(Config{Origin: origin})
		assert.True(t, errors.Is(err, ingress.ErrNonZTOriginBlocked), "cloudflare origin %s err = %v", origin, err)
	}
	args, err := BuildCloudflareArgs(Config{Origin: "zt://ingress"})
	require.NoError(t, err)
	assert.Contains(t, args, "zt://ingress")
}

func TestAllCloudPresetsAndTunnelsComposeOntoServeAndZTFabric(t *testing.T) {
	var mu sync.Mutex
	var dialed []string
	var hits int
	originLn := newTestPipeListener()
	defer func() { _ = originLn.Close() }()
	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			w.Header().Set("X-Seen-Driver", r.Header.Get("X-DMZ-Driver"))
			w.Header().Set("X-Seen-XFF", r.Header.Get("X-Forwarded-For"))
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("zt-ok:" + r.URL.Path))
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

	ppv2True := true
	cases := []struct {
		name       string
		cfg        Config
		sendPPv2   bool
		badHeaders map[string]string
		okHeaders  map[string]string
	}{
		{
			name:       "aws",
			cfg:        Config{Driver: "aws", Origin: "zt://ingress", Secret: "cf-secret-1"},
			sendPPv2:   true,
			badHeaders: map[string]string{"X-CloudFront-Secret": "wrong"},
			okHeaders:  map[string]string{"X-CloudFront-Secret": "cf-secret-1", "X-Amzn-Trace-Id": "Root=1-abc"},
		},
		{
			name:       "gcp",
			cfg:        Config{Driver: "gcp", Origin: "zt://ingress", RequireJWT: true},
			sendPPv2:   true,
			badHeaders: map[string]string{"X-Goog-IAP-JWT-Assertion": "bad"},
			okHeaders:  map[string]string{"X-Goog-IAP-JWT-Assertion": "eyJ.eyJ.sig", "X-Cloud-Trace-Context": "trace/1;o=1"},
		},
		{
			name:       "azure",
			cfg:        Config{Driver: "azure", Origin: "zt://ingress", Secret: "11111111-2222-3333-4444-555555555555"},
			sendPPv2:   true,
			badHeaders: map[string]string{"X-Azure-FDID": "99999999-9999-9999-9999-999999999999"},
			okHeaders:  map[string]string{"X-Azure-FDID": "11111111-2222-3333-4444-555555555555"},
		},
		{
			name:       "digitalocean",
			cfg:        Config{Driver: "digitalocean", Origin: "zt://ingress", Secret: "do-lb-secret"},
			sendPPv2:   true,
			badHeaders: map[string]string{"X-DO-Origin-Secret": "wrong"},
			okHeaders:  map[string]string{"X-DO-Origin-Secret": "do-lb-secret"},
		},
		{
			name:       "vpc",
			cfg:        Config{Driver: "vpc", Origin: "zt://ingress", ProxyProtocolV2: &ppv2True, Secret: "vpc-key", SecretHeader: "X-Custom-VPC-Key"},
			sendPPv2:   true,
			badHeaders: map[string]string{"X-Custom-VPC-Key": "nope"},
			okHeaders:  map[string]string{"X-Custom-VPC-Key": "vpc-key"},
		},
		{
			name:      "ngrok",
			cfg:       Config{Driver: "ngrok", Origin: "zt://ingress"},
			okHeaders: map[string]string{},
		},
		{
			name:       "tailscale",
			cfg:        Config{Driver: "tailscale", Origin: "zt://ingress", TailscaleRequiredUser: "ops@hanzo.ai"},
			badHeaders: map[string]string{"Tailscale-User-Login": "intruder@example.com"},
			okHeaders:  map[string]string{"Tailscale-User-Login": "ops@hanzo.ai"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			edgeLn := newTestPipeListener()
			cfg := tc.cfg
			cfg.Listener = ListenerFunc(func(context.Context) (net.Listener, error) { return edgeLn, nil })

			ctx, cancel := context.WithCancel(context.Background())
			errCh := make(chan error, 1)
			go func() { errCh <- Run(ctx, cfg) }()

			plainClient := &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					DialContext: func(context.Context, string, string) (net.Conn, error) { return edgeLn.Dial() },
				},
			}

			// 1. /healthz probe succeeds without gate headers.
			resp, err := plainClient.Get("http://api.hanzo.ai/healthz")
			require.NoError(t, err)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)

			// 2. Gate rejects unauthorized bypass attempts with 403.
			if tc.badHeaders != nil {
				reqBad, _ := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/status", nil)
				for k, v := range tc.badHeaders {
					reqBad.Header.Set(k, v)
				}
				resp, err = plainClient.Do(reqBad)
				require.NoError(t, err)
				_ = resp.Body.Close()
				assert.Equal(t, http.StatusForbidden, resp.StatusCode)
			}

			// 3. Valid request (with PROXY Protocol v2 for cloud/VPC presets) reaches ZT origin.
			reqClient := plainClient
			if tc.sendPPv2 {
				reqClient = &http.Client{
					Timeout: 5 * time.Second,
					Transport: &http.Transport{
						DialContext: func(context.Context, string, string) (net.Conn, error) {
							conn, derr := edgeLn.Dial()
							if derr != nil {
								return nil, derr
							}
							if _, werr := conn.Write(buildProxyV2IPv4(net.ParseIP("198.51.100.77"), 40001, net.ParseIP("203.0.113.10"), 443)); werr != nil {
								_ = conn.Close()
								return nil, werr
							}
							return conn, nil
						},
					},
				}
			}
			reqOK, _ := http.NewRequest(http.MethodGet, "http://api.hanzo.ai/v1/status", nil)
			for k, v := range tc.okHeaders {
				reqOK.Header.Set(k, v)
			}
			resp, err = reqClient.Do(reqOK)
			require.NoError(t, err)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			assert.Equal(t, http.StatusOK, resp.StatusCode)
			assert.Equal(t, "zt-ok:/v1/status", string(body))
			assert.Equal(t, tc.name, resp.Header.Get("X-Seen-Driver"))
			if tc.sendPPv2 {
				assert.Contains(t, resp.Header.Get("X-Seen-XFF"), "198.51.100.77")
			}

			cancel()
			require.NoError(t, <-errCh)
		})
	}

	mu.Lock()
	assert.Equal(t, len(cases), hits)
	assert.NotEmpty(t, dialed)
	for _, svc := range dialed {
		assert.Equal(t, "ingress", svc)
	}
	mu.Unlock()
}

func TestCloudPresetsPurePQZAPEndToEnd(t *testing.T) {
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "dmz-preset-pq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	require.NoError(t, err)
	caCert, _ := x509.ParseCertificate(caDER)
	caPool := x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, eku x509.ExtKeyUsage) tls.Certificate {
		k, _ := mldsa.GenerateKey(mldsa.MLDSA65())
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: hzfabric.MeshInternalSNI},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     []string{hzfabric.MeshInternalSNI, "ingress.zt"},
		}
		der, _ := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		leaf, _ := x509.ParseCertificate(der)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	}
	serverTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{signLeaf(2, x509.ExtKeyUsageServerAuth)},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})
	clientTLS := &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{signLeaf(3, x509.ExtKeyUsageClientAuth)},
		ServerName:   hzfabric.MeshInternalSNI,
	}

	var curves []tls.CurveID
	var mu sync.Mutex
	restore := ingress.SetZTFabricDialerForTest(func(_ context.Context, svc string) (net.Conn, error) {
		assert.Equal(t, "ingress", svc)
		cPipe, sPipe := net.Pipe()
		go func() {
			defer func() { _ = sPipe.Close() }()
			ts := tls.Server(sPipe, serverTLS)
			if ts.Handshake() != nil {
				return
			}
			mu.Lock()
			curves = append(curves, ts.ConnectionState().CurveID)
			mu.Unlock()
			br := bufio.NewReader(ts)
			var hdr [4]byte
			if _, err := io.ReadFull(br, hdr[:]); err != nil {
				return
			}
			frame := make([]byte, binary.BigEndian.Uint32(hdr[:]))
			if _, err := io.ReadFull(br, frame); err != nil {
				return
			}
			freq := fasthttp.AcquireRequest()
			defer fasthttp.ReleaseRequest(freq)
			if zaphttp.UnmarshalRequest(frame, freq) != nil {
				return
			}
			fresp := fasthttp.AcquireResponse()
			defer fasthttp.ReleaseResponse(fresp)
			fresp.SetStatusCode(http.StatusOK)
			fresp.SetBodyString("pure-pq-zap:" + string(freq.Header.Peek("X-DMZ-Driver")))
			respFrame, _ := zaphttp.MarshalResponse(fresp)
			var rh [4]byte
			binary.BigEndian.PutUint32(rh[:], uint32(len(respFrame)))
			_, _ = ts.Write(rh[:])
			_, _ = ts.Write(respFrame)
		}()
		return cPipe, nil
	})
	defer restore()

	for _, presetName := range PresetNames() {
		edgeLn := newTestPipeListener()
		ctx, cancel := context.WithCancel(context.Background())
		errCh := make(chan error, 1)
		go func() {
			errCh <- Run(ctx, Config{
				Driver:   presetName,
				Origin:   "zap+pq://ingress:9653",
				PQTLS:    clientTLS,
				Listener: ListenerFunc(func(context.Context) (net.Listener, error) { return edgeLn, nil }),
			})
		}()
		client := &http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				DialContext: func(context.Context, string, string) (net.Conn, error) { return edgeLn.Dial() },
			},
		}
		resp, reqErr := client.Get("http://api.hanzo.ai/v1/health")
		require.NoError(t, reqErr)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		assert.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Equal(t, "pure-pq-zap:"+presetName, string(body))
		cancel()
		require.NoError(t, <-errCh)
	}

	mu.Lock()
	require.Len(t, curves, len(PresetNames()))
	for _, curve := range curves {
		assert.Equal(t, tls.MLKEM1024, curve)
	}
	mu.Unlock()
}
