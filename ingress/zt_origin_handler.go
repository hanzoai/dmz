// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	zaptransport "zap-proto.io/go/transport"
)

// NewZTOriginHandler builds the unconditional Pure-PQ hanzozt / ZAP reverse
// proxy http.Handler shared by every DMZ transport and cloud preset.
// Comma-separated origin URLs (e.g. "zt://edge-0,zt://edge-1,zt://edge-2")
// enable multi-origin zero-blip failover with automatic unhealthy-peer ejection.
// Non-ZT origin URLs are rejected fail-closed with ErrNonZTOriginBlocked.
func NewZTOriginHandler(originURL string, pqTLS *tls.Config) (http.Handler, error) {
	origins, err := ParseOriginList(originURL)
	if err != nil {
		return nil, err
	}
	dialer := &ZTDialer{PQTLS: pqTLS, Timeout: defaultZTDialTimeout}
	var rt http.RoundTripper
	var primaryTarget *url.URL

	allZAP := true
	anyZAP := false
	for _, u := range origins {
		if IsZAPScheme(u.Scheme) {
			anyZAP = true
		} else {
			allZAP = false
		}
	}
	if anyZAP && !allZAP {
		return nil, fmt.Errorf("dmz: cannot mix ZAP and HTTP/ZT origins in %q", originURL)
	}

	if allZAP {
		if len(origins) == 1 {
			rt = NewZAPOriginRoundTripper(origins[0], dialer)
		} else {
			rt = NewZAPOriginPoolRoundTripper(origins, dialer, DefaultOriginEjectBackoff)
		}
		primaryTarget = &url.URL{Scheme: "http", Host: origins[0].Host}
	} else if len(origins) == 1 {
		u := origins[0]
		primaryTarget, err = NormalizeZTOriginURL(u)
		if err != nil {
			return nil, err
		}
		tr, trErr := buildZTOriginHTTPTransport(u, primaryTarget, dialer, pqTLS)
		if trErr != nil {
			return nil, trErr
		}
		rt = withIngressDrain(u, tr)
		if _, isIngress := rt.(*ingressTransport); !isIngress {
			rt = NewFailoverOriginRoundTripper([]*url.URL{primaryTarget}, func(*url.URL) http.RoundTripper {
				return tr
			}, DefaultOriginEjectBackoff)
		}
	} else {
		normTargets := make([]*url.URL, len(origins))
		for i, u := range origins {
			nt, nerr := NormalizeZTOriginURL(u)
			if nerr != nil {
				return nil, nerr
			}
			normTargets[i] = nt
		}
		primaryTarget = normTargets[0]
		var buildErr error
		rt = NewFailoverOriginRoundTripper(normTargets, func(nt *url.URL) http.RoundTripper {
			orig := nt
			for i, candidate := range normTargets {
				if candidate.String() == nt.String() {
					orig = origins[i]
					break
				}
			}
			tr, trErr := buildZTOriginHTTPTransport(orig, nt, dialer, pqTLS)
			if trErr != nil && buildErr == nil {
				buildErr = trErr
			}
			return tr
		}, DefaultOriginEjectBackoff)
		if buildErr != nil {
			return nil, buildErr
		}
	}

	rp := httputil.NewSingleHostReverseProxy(primaryTarget)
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

func buildZTOriginHTTPTransport(orig, normalized *url.URL, dialer *ZTDialer, pqTLS *tls.Config) (*http.Transport, error) {
	tr := &http.Transport{
		DialContext:         dialer.DialContext,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        defaultKeepAliveConnections,
		MaxIdleConnsPerHost: defaultKeepAliveConnections,
		IdleConnTimeout:     90 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	var err error
	if normalized.Scheme == "https" {
		tr.TLSClientConfig, err = BuildPurePQTLSConfig(pqTLS, orig.Hostname())
		if err != nil {
			return nil, fmt.Errorf("dmz: configure Pure-PQ origin TLS: %w", err)
		}
	} else if pqTLS != nil {
		tr.TLSClientConfig = zaptransport.PurePQTLSConfig(pqTLS)
	}
	return tr, nil
}
