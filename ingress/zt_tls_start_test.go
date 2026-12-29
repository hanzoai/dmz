// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
	hzfabric "hanzo.ai/fabric"
)

// An explicitly incomplete TLS identity must stop both constructors before a
// connection is opened. The environment and cache are process-wide.
func TestZTOriginTLSStartupRejectsIncompleteIdentity(t *testing.T) {
	dir := t.TempDir()
	t.Cleanup(hzfabric.SetDefaultPQTLSPathForTest(dir))
	for _, k := range []string{"HANZO_PQ_TLS_DIR", "HANZO_ZAP_TLS_KEY", "HANZO_ZAP_TLS_CA", "HANZO_PQ_TLS_CA", "HANZO_ZAP_TLS_SERVER_NAME"} {
		t.Setenv(k, "")
	}
	t.Setenv("HANZO_ZAP_TLS_CERT", filepath.Join(dir, "missing.crt"))
	pqTLSCacheMu.Lock()
	saved := pqTLSCache
	pqTLSCache = nil
	pqTLSCacheMu.Unlock()
	t.Cleanup(func() {
		pqTLSCacheMu.Lock()
		pqTLSCache = saved
		pqTLSCacheMu.Unlock()
	})

	for _, target := range []string{"zt+https://ingress", "https://ingress.zt:443", "wss://ingress.zt"} {
		t.Run(target, func(t *testing.T) {
			u, err := url.Parse(target)
			require.NoError(t, err)
			svc := &httpService{url: u}
			err = svc.start(TestLogger, t.Context().Done(), OriginRequestConfig{})
			require.ErrorContains(t, err, "partial client keypair")
			require.Nil(t, svc.transport)
		})
		t.Run("handler/"+target, func(t *testing.T) {
			h, err := NewZTOriginHandler(target, nil)
			require.ErrorContains(t, err, "partial client keypair")
			require.Nil(t, h)
		})
	}

	// Plain zt:// uses the authenticated fabric identity and no second TLS
	// handshake. Its startup does not consult optional origin TLS files.
	u, err := url.Parse("zt://ingress")
	require.NoError(t, err)
	svc := &httpService{url: u}
	require.NoError(t, svc.start(TestLogger, t.Context().Done(), OriginRequestConfig{}))
	_, err = NewZTOriginHandler(u.String(), nil)
	require.NoError(t, err)
}

func TestZTOriginTLSHandlerPreservesConfiguredIdentity(t *testing.T) {
	service := startPQOrigin(t, OriginRequestConfig{}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Status-Host", r.Host)
		w.WriteHeader(http.StatusNoContent)
	})
	cfg := service.transport.(*ingressTransport).current.TLSClientConfig.Clone()
	handler, err := NewZTOriginHandler("zt+https://ingress", cfg)
	require.NoError(t, err)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "https://status.hanzo.ai/", nil))
	require.Equal(t, http.StatusNoContent, rr.Code)
	require.Equal(t, "status.hanzo.ai", rr.Header().Get("X-Status-Host"))
}
