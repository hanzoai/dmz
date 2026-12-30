package ingress

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	zaptransport "zap-proto.io/go/transport"

	dmztest "github.com/cloudflare/cloudflared/internal/test"
)

func TestAddPortIfMissing(t *testing.T) {
	testCases := []struct {
		input    string
		expected string
	}{
		{"ssh://[::1]", "[::1]:22"},
		{"ssh://[::1]:38", "[::1]:38"},
		{"ssh://abc:38", "abc:38"},
		{"ssh://127.0.0.1:38", "127.0.0.1:38"},
		{"ssh://127.0.0.1", "127.0.0.1:22"},
	}

	for _, tc := range testCases {
		t.Run(tc.input, func(t *testing.T) {
			url1, _ := url.Parse(tc.input)
			addPortIfMissing(url1, 22)
			require.Equal(t, tc.expected, url1.Host)
		})
	}
}

// A real Pure-PQ handshake over an in-memory fabric connection. Tests using
// the dial hook and credential cache run serially and restore both.
func startPQOrigin(t *testing.T, cfg OriginRequestConfig, handler http.HandlerFunc) *httpService {
	t.Helper()
	roots, server, client := dmztest.PurePQTestPKI(t, "ingress.zt")
	serverTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
	})
	ln := newPipeListener()
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if assert.NotNil(t, r.TLS) {
			assert.Equal(t, uint16(tls.VersionTLS13), r.TLS.Version)
			assert.Equal(t, tls.MLKEM1024, r.TLS.CurveID)
			assert.NotEmpty(t, r.TLS.VerifiedChains)
		}
		handler(w, r)
	})}
	go func() {
		if err := srv.Serve(tls.NewListener(ln, serverTLS)); !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("test ZT origin: %v", err)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	t.Cleanup(SetZTFabricDialerForTest(func(_ context.Context, svc string) (net.Conn, error) {
		if svc != "ingress" {
			return nil, ErrNonZTOriginBlocked
		}
		return ln.DialPipe()
	}))
	pqTLSCacheMu.Lock()
	old := pqTLSCache
	pqTLSCache = &pqTLSCacheEntry{loadedAt: time.Now(), roots: roots, cert: client, hasCert: true}
	pqTLSCacheMu.Unlock()
	t.Cleanup(func() {
		pqTLSCacheMu.Lock()
		pqTLSCache = old
		pqTLSCacheMu.Unlock()
	})
	cfg.OriginServerName = "ingress.zt"
	service := &httpService{url: &url.URL{Scheme: "zt+https", Host: "ingress"}}
	require.NoError(t, service.start(TestLogger, t.Context().Done(), cfg))
	// Trust only the test CA, leaving every generated transport setting intact.
	tr := service.transport.(*ingressTransport).current
	tr.TLSClientConfig.RootCAs = roots
	t.Cleanup(tr.CloseIdleConnections)
	return service
}

func TestZTOriginHTTPTransportRequiresPurePQ(t *testing.T) {
	log := zerolog.Nop()
	transport, err := newHTTPTransport(&httpService{}, OriginRequestConfig{NoTLSVerify: true}, &log)
	require.NoError(t, err)
	require.Nil(t, transport.Proxy)
	require.False(t, transport.TLSClientConfig.InsecureSkipVerify)
	require.Equal(t, uint16(tls.VersionTLS13), transport.TLSClientConfig.MinVersion)
	for _, scheme := range []string{"http", "https"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, scheme+"://127.0.0.1:443/", nil)
		require.NoError(t, err)
		resp, err := transport.RoundTrip(req)
		require.Nil(t, resp)
		require.ErrorIs(t, err, ErrNonZTOriginBlocked)
	}
	service := startPQOrigin(t, OriginRequestConfig{}, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	conf := service.transport.(*ingressTransport).current.TLSClientConfig
	require.Equal(t, uint16(tls.VersionTLS13), conf.MinVersion)
	require.Equal(t, []tls.CurveID{tls.MLKEM1024}, conf.CurvePreferences)
	require.False(t, conf.InsecureSkipVerify)
	t.Run("reject TLS 1.2 only", func(t *testing.T) {
		// No network or reusable identity. The isolated legacy peer must
		// fail protocol negotiation before certificate exchange.
		left, right := net.Pipe()
		defer func() { _ = left.Close() }()
		defer func() { _ = right.Close() }()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		serverErr := make(chan error, 1)
		go func() {
			server := tls.Server(right, &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12})
			serverErr <- server.HandshakeContext(ctx)
		}()
		err := tls.Client(left, conf.Clone()).HandshakeContext(ctx)
		require.ErrorContains(t, err, "protocol version")
		require.Error(t, <-serverErr)
		require.NoError(t, ctx.Err())
	})
	resp, err := service.RoundTrip(httptestRequest("status.hanzo.ai", "/"))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.NotNil(t, resp.TLS)
	require.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	require.Equal(t, tls.MLKEM1024, resp.TLS.CurveID)
	require.NotEmpty(t, resp.TLS.VerifiedChains)
}
