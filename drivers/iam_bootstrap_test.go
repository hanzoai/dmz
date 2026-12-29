// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/valyala/fasthttp"
	"hanzo.ai/fabric"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"

	"github.com/cloudflare/cloudflared/ingress"
	dmztest "github.com/cloudflare/cloudflared/internal/test"
)

// No ambient network or IAM identity. Exchange real native stream frames
// over an authenticated Pure-PQ TLS connection backed by net.Pipe.
func iamPeerForTest(t *testing.T, alpn bool, mutual bool, handler transport.StreamHandler) iamDial {
	t.Helper()
	roots, srv, cli := dmztest.PurePQTestPKI(t)
	server := &tls.Config{ClientCAs: roots, Certificates: []tls.Certificate{srv}}
	if mutual {
		server.ClientAuth = tls.RequireAndVerifyClientCert
	}
	if alpn {
		server.NextProtos = []string{"zap-stream/1"}
	}
	pipes := newTestPipeListener()
	listener := tls.NewListener(pipes, transport.PurePQTLSConfig(server))
	s := transport.ServeStream(listener, nil, handler)
	t.Cleanup(func() { _ = s.Close() })
	return func(ctx context.Context) (transport.Conn, error) {
		c, err := pipes.Dial()
		if err != nil {
			return nil, err
		}
		tc := tls.Client(c, transport.PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{cli}, RootCAs: roots, ServerName: fabric.MeshInternalSNI, NextProtos: []string{"zap-stream/1"},
		}))
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = c.Close()
			return nil, err
		}
		return transport.NewStreamConn(tc, nil, nil), nil
	}
}

func TestIAMBootstrapPurePQ(t *testing.T) {
	t.Cleanup(ingress.SetZTFabricDialerForTest(func(context.Context, string) (net.Conn, error) {
		t.Error("cold IAM auth must not call a fabric origin")
		return nil, errors.New("no fabric session")
	}))
	t.Setenv("HTTPS_PROXY", "http://invalid.example")
	for _, streamed := range []bool{false, true} {
		t.Run(fmt.Sprintf("streamed=%t", streamed), func(t *testing.T) {
			var calls atomic.Int32
			dial := iamPeerForTest(t, true, true, func(method uint32, frame []byte, s transport.Stream) {
				calls.Add(1)
				assert.Equal(t, uint32(1), method)
				var req fasthttp.Request
				if !assert.NoError(t, zaphttp.UnmarshalRequest(frame, &req)) {
					return
				}
				assert.Equal(t, "POST", string(req.Header.Method()))
				assert.Equal(t, "hanzo.ai", string(req.Header.Host()))
				assert.Equal(t, "/v1/iam/oauth/token", string(req.RequestURI()))
				assert.Equal(t, "application/x-www-form-urlencoded", string(req.Header.ContentType()))
				vals, err := url.ParseQuery(string(req.Body()))
				assert.NoError(t, err)
				assert.Equal(t, url.Values{"scope": {"openid"}, "grant_type": {"client_credentials"}, "client_id": {"fixture"}, "client_secret": {"test+only"}}, vals)
				var resp fasthttp.Response
				resp.Header.SetContentType("application/json")
				body := []byte(`{"access_token":"test-only","expires_in":300,"token_type":"Bearer"}`)
				if streamed {
					head, err := zaphttp.MarshalResponseHead(&resp)
					assert.NoError(t, err)
					_ = s.Send(head)
					_ = s.Send(zaphttp.MarshalData(body[:9]))
					_ = s.Send(zaphttp.MarshalData(body[9:]))
					_ = s.Send(zaphttp.MarshalEnd(nil))
				} else {
					resp.SetBodyRaw(body)
					data, err := zaphttp.MarshalResponse(&resp)
					assert.NoError(t, err)
					_ = s.Send(data)
				}
			})
			provider, err := prepareIAMBootstrap(iamEndpoint, "fixture", "test+only", dial)
			require.NoError(t, err)
			src := provider()
			for range 2 {
				token, err := src.Token()
				require.NoError(t, err)
				require.Equal(t, "test-only", token.AccessToken)
			}
			require.Equal(t, int32(1), calls.Load(), "preflight token must be reused")
			_, err = provider().Token()
			require.NoError(t, err)
			require.Equal(t, int32(2), calls.Load(), "a reset session must get a fresh grant")
		})
	}
}

func TestIAMBootstrapRejectsOtherTargets(t *testing.T) {
	dial := func(context.Context) (transport.Conn, error) {
		t.Error("unexpected dial")
		return nil, errors.New("unexpected dial")
	}
	for _, ep := range []string{"http://iam.zt.hanzo.ai:8000" + iamPath, "zap+pq://cloud.zt:9653" + iamPath, iamEndpoint + "?arg=1", iamEndpoint + "#x", iamEndpoint + "/extra", strings.Replace(iamEndpoint, "9653", "443", 1), strings.Replace(iamEndpoint, "//", "//user@", 1)} {
		src, err := prepareIAMBootstrap(ep, "fixture", "test", dial)
		require.Error(t, err)
		require.Nil(t, src)
	}
	_, err := prepareIAMBootstrap(iamEndpoint, "fixture", "", dial)
	require.ErrorContains(t, err, "missing IAM")
	for _, change := range []func(*http.Request){
		func(r *http.Request) { r.Host = "invalid.example" },
		func(r *http.Request) { r.URL.Path = "/v1/other" },
		func(r *http.Request) { r.Method = http.MethodGet },
		func(r *http.Request) { r.Header.Set("Content-Type", "application/json") },
	} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, iamEndpoint, strings.NewReader("test"))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		change(req)
		_, err = (iamTransport{dial: dial}).RoundTrip(req)
		require.ErrorContains(t, err, "unexpected IAM")
	}
}

func TestIAMBootstrapRequiresMutualPQStream(t *testing.T) {
	for _, tc := range []struct{ alpn, mutual bool }{{false, true}, {true, false}} {
		dial := iamPeerForTest(t, tc.alpn, tc.mutual, func(uint32, []byte, transport.Stream) { t.Error("sent a grant without authenticated stream") })
		src, err := prepareIAMBootstrap(iamEndpoint, "fixture", "test", dial)
		require.Error(t, err)
		require.Nil(t, src)
	}
}

func TestIAMBootstrapRejectsRedirectsAndFailures(t *testing.T) {
	for _, code := range []int{302, 307, 401, 503, 200} {
		var calls atomic.Int32
		dial := iamPeerForTest(t, true, true, func(_ uint32, _ []byte, s transport.Stream) {
			calls.Add(1)
			var resp fasthttp.Response
			resp.SetStatusCode(code)
			resp.Header.Set("Location", "https://invalid.example/v1/iam/oauth/token")
			resp.Header.SetContentType("application/json")
			resp.SetBodyString(`{"error":"private-response"}`)
			data, err := zaphttp.MarshalResponse(&resp)
			assert.NoError(t, err)
			_ = s.Send(data)
		})
		src, err := prepareIAMBootstrap(iamEndpoint, "fixture", "test", dial)
		require.Nil(t, src)
		require.Error(t, err)
		require.NotContains(t, err.Error(), "private-response")
		if code != 200 {
			require.ErrorContains(t, err, fmt.Sprint(code))
		}
		require.Equal(t, int32(1), calls.Load())
	}
}

func TestIAMBootstrapCancellation(t *testing.T) {
	started := make(chan struct{})
	ended := make(chan struct{})
	dial := iamPeerForTest(t, true, true, func(_ uint32, _ []byte, s transport.Stream) {
		close(started)
		<-s.Context().Done()
		close(ended)
	})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, iamEndpoint, strings.NewReader("fixture"))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	done := make(chan error, 1)
	go func() { _, err := (iamTransport{dial: dial}).RoundTrip(req); done <- err }()
	select {
	case <-started:
		cancel()
	case <-time.After(time.Second):
		t.Fatal("request never reached IAM")
	}
	select {
	case err := <-done:
		require.Error(t, err)
	case <-time.After(time.Second):
		t.Fatal("cancellation did not interrupt Recv")
	}
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("peer still waiting after cancellation")
	}
}

func TestIAMBootstrapMissingIdentityDoesNotFallback(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(fabric.SetDefaultPQTLSPathForTest(dir))
	for _, key := range []string{"HANZO_ZAP_TLS_CERT", "HANZO_ZAP_TLS_KEY", "HANZO_ZAP_TLS_CA", "HANZO_PQ_TLS_DIR", "HANZO_ZAP_TLS_SERVER_NAME"} {
		t.Setenv(key, "")
	}
	t.Setenv("IAM_TOKEN_URL", iamEndpoint)
	t.Setenv("IAM_CLIENT_ID", "test-only")
	t.Setenv("IAM_CLIENT_SECRET", "test-only")
	t.Setenv("IAM_URL", "https://invalid.example")
	require.ErrorContains(t, ConfigureIAMBootstrap(), "complete mesh TLS")
	t.Setenv("IAM_TOKEN_URL", "zap+pq://other:9653"+iamPath)
	require.ErrorContains(t, ConfigureIAMBootstrap(), "unsupported IAM bootstrap")
	t.Setenv("IAM_TOKEN_URL", "")
	require.NoError(t, ConfigureIAMBootstrap())
}

func TestIAMBootstrapRefusesIncompleteAndOversizeReplies(t *testing.T) {
	for _, oversized := range []bool{false, true} {
		dial := iamPeerForTest(t, true, true, func(_ uint32, _ []byte, s transport.Stream) {
			var resp fasthttp.Response
			resp.Header.SetContentType("application/json")
			head, err := zaphttp.MarshalResponseHead(&resp)
			assert.NoError(t, err)
			_ = s.Send(head)
			_ = s.Send(zaphttp.MarshalData([]byte(`{"access_token":"partial","expires_in":300}`)))
			if oversized {
				_ = s.Send(zaphttp.MarshalData([]byte(strings.Repeat(" ", iamMaxBody))))
				_ = s.Send(zaphttp.MarshalEnd(nil))
			}
		})
		provider, err := prepareIAMBootstrap(iamEndpoint, "fixture", "test", dial)
		require.Nil(t, provider)
		require.Error(t, err)
	}
}
