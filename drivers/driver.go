// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

// Package drivers provides the pluggable ingress tunnel driver interface for
// hanzoai/dmz. Every driver (cloudflare, direct, ngrok, tailscale) terminates
// public edge traffic and forwards exclusively through ONE shared, fail-closed
// Pure-PQ hanzozt (zt:// / zap+pq:// / *.zt) origin proxy.
package drivers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/cloudflare/cloudflared/ingress"
)

// Config configures a DMZ driver and its shared fail-closed ZT origin plane.
type Config struct {
	Driver      string
	Origin      string
	ZTOnly      bool
	ListenAddr  string
	MetricsAddr string
	TLSCertFile string
	TLSKeyFile  string
	PQTLS       *tls.Config

	// Ngrok options.
	NgrokAuthToken string
	NgrokDomain    string
	NgrokBin       string

	// Tailscale options.
	TailscaleHostname     string
	TailscaleRequiredUser string
	TailscaleStateDir     string

	// Cloudflare tunnel passthrough args.
	CloudflareArgs []string
}

// Driver terminates public edge connections and dispatches HTTP traffic into
// the shared fail-closed ZT origin handler.
type Driver interface {
	Name() string
	Run(ctx context.Context, cfg Config, origin http.Handler) error
}

var (
	regMu   sync.RWMutex
	drivers = map[string]Driver{}
)

// Register registers a DMZ tunnel driver by name.
func Register(d Driver) {
	if d == nil || strings.TrimSpace(d.Name()) == "" {
		return
	}
	regMu.Lock()
	drivers[strings.ToLower(strings.TrimSpace(d.Name()))] = d
	regMu.Unlock()
}

// Get looks up a registered DMZ driver by name.
func Get(name string) (Driver, bool) {
	regMu.RLock()
	d, ok := drivers[strings.ToLower(strings.TrimSpace(name))]
	regMu.RUnlock()
	return d, ok
}

// Names returns all registered driver names in sorted order.
func Names() []string {
	regMu.RLock()
	out := make([]string, 0, len(drivers))
	for name := range drivers {
		out = append(out, name)
	}
	regMu.RUnlock()
	sort.Strings(out)
	return out
}

// NewOriginProxy constructs the canonical fail-closed ZT/ZAP origin reverse
// proxy shared by every DMZ driver.
func NewOriginProxy(cfg Config) (http.Handler, error) {
	ztOnly := cfg.ZTOnly || ingress.IsZTOnly() || ingress.ZTOnlyFromEnv()
	if ztOnly {
		ingress.SetZTOnly(true)
	}
	return ingress.NewZTOriginHandler(cfg.Origin, ztOnly, cfg.PQTLS)
}

// serveHTTPListener serves handler on ln (with optional TLS 1.3) until ctx is
// cancelled, then performs a bounded graceful shutdown.
func serveHTTPListener(ctx context.Context, ln net.Listener, driverName string, handler http.Handler, tlsCfg *tls.Config) error {
	if handler == nil {
		return fmt.Errorf("dmz/%s: nil origin handler", driverName)
	}
	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" && r.Header.Get("X-DMZ-Health") == "1" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
			return
		}
		r2 := r.Clone(r.Context())
		r2.Header.Set("X-DMZ-Driver", driverName)
		if r2.Header.Get("X-Forwarded-Proto") == "" {
			if r.TLS != nil {
				r2.Header.Set("X-Forwarded-Proto", "https")
			} else {
				r2.Header.Set("X-Forwarded-Proto", "http")
			}
		}
		handler.ServeHTTP(w, r2)
	})
	srv := &http.Server{
		Handler:           wrapped,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		var err error
		if tlsCfg != nil {
			err = srv.ServeTLS(ln, "", "")
		} else {
			err = srv.Serve(ln)
		}
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()
	select {
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}
