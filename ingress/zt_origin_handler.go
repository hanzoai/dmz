// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	zaptransport "zap-proto.io/go/transport"
)

// NewZTOriginHandler builds the unconditional Pure-PQ hanzozt / ZAP reverse
// proxy http.Handler shared by every DMZ transport and cloud preset.
// Non-ZT origin URLs are rejected fail-closed with ErrNonZTOriginBlocked.
func NewZTOriginHandler(originURL string, pqTLS *tls.Config) (http.Handler, error) {
	u, err := url.Parse(strings.TrimSpace(originURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("dmz: invalid origin URL %q", originURL)
	}
	if _, ok := ResolveZTTarget(originURL); !ok {
		return nil, fmt.Errorf("%w: origin %q rejected", ErrNonZTOriginBlocked, originURL)
	}
	dialer := &ZTDialer{PQTLS: pqTLS, Timeout: defaultZTDialTimeout}
	var rt http.RoundTripper
	target := u
	if IsZAPScheme(u.Scheme) {
		rt = NewZAPOriginRoundTripper(u, dialer)
		target = &url.URL{Scheme: "http", Host: u.Host}
	} else {
		target, err = NormalizeZTOriginURL(u)
		if err != nil {
			return nil, err
		}
		tr := &http.Transport{
			DialContext:         dialer.DialContext,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        defaultKeepAliveConnections,
			MaxIdleConnsPerHost: defaultKeepAliveConnections,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		if target.Scheme == "https" {
			tr.TLSClientConfig, err = BuildPurePQTLSConfig(pqTLS, u.Hostname())
			if err != nil {
				return nil, fmt.Errorf("dmz: configure Pure-PQ origin TLS: %w", err)
			}
		} else if pqTLS != nil {
			tr.TLSClientConfig = zaptransport.PurePQTLSConfig(pqTLS)
		}
		rt = withIngressDrain(u, tr)
	}
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = rt
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origHost := req.Host
		origDirector(req)
		if origHost != "" {
			req.Host = origHost
		}
	}
	return rp, nil
}
