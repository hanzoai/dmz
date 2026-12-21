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

// NewZTOriginHandler builds a shared reverse-proxy http.Handler backed by the
// canonical ZTDialer (and ZAPOriginRoundTripper for zap*:// schemes). All DMZ
// drivers (cloudflare, direct, ngrok, tailscale) share this single origin plane.
func NewZTOriginHandler(originURL string, ztOnly bool, pqTLS *tls.Config) (http.Handler, error) {
	u, err := url.Parse(strings.TrimSpace(originURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("dmz: invalid origin URL %q", originURL)
	}
	effectiveZTOnly := ztOnly || IsZTOnly()
	if effectiveZTOnly {
		if _, ok := ResolveZTTarget(originURL); !ok {
			return nil, fmt.Errorf("%w: origin %q rejected", ErrZTOnlyBlocked, originURL)
		}
	}
	dialer := &ZTDialer{ZTOnly: effectiveZTOnly, PQTLS: pqTLS, Timeout: defaultZTDialTimeout}
	var rt http.RoundTripper
	target := u
	if IsZAPScheme(u.Scheme) {
		rt = NewZAPOriginRoundTripper(u, dialer)
		target = &url.URL{Scheme: "http", Host: u.Host}
	} else {
		if IsZTScheme(u.Scheme) {
			target, err = NormalizeZTOriginURL(u)
			if err != nil {
				return nil, err
			}
		}
		tr := &http.Transport{
			DialContext:         dialer.DialContext,
			ForceAttemptHTTP2:   true,
			MaxIdleConns:        100,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		}
		if pqTLS != nil {
			tr.TLSClientConfig = zaptransport.PurePQTLSConfig(pqTLS)
		}
		rt = tr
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
