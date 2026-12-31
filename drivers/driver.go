// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

// Package drivers composes public DMZ edge transports (cloudflare, ngrok,
// tailscale, TCP/TLS) and declarative cloud/VPC presets (aws, gcp, azure,
// digitalocean, vpc) onto ONE unconditional Pure-PQ hanzozt (zt:// / zap*:// /
// *.zt) origin plane.
package drivers

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/cloudflare/cloudflared/ingress"
)

// DefaultDrainDelay is the default duration DMZ holds active/in-flight traffic
// after flipping /ready to 503 on SIGTERM/SIGINT before calling Server.Shutdown.
const DefaultDrainDelay = 15 * time.Second

// DrainDelayFromEnv parses DMZ_DRAIN_DELAY (default 15s; "0" disables delay).
func DrainDelayFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("DMZ_DRAIN_DELAY"))
	if raw == "" {
		return DefaultDrainDelay
	}
	if raw == "0" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return DefaultDrainDelay
	}
	return d
}

// Config configures a DMZ transport or cloud/VPC preset. Origin dialing is
// unconditionally Pure-PQ hanzozt (zt:// / zap*:// / *.zt) with zero escape hatch.
type Config struct {
	Driver          string
	Origin          string
	ListenAddr      string
	TLSCertFile     string
	TLSKeyFile      string
	PQTLS           *tls.Config
	ProxyProtocolV2 *bool
	HealthPath      string
	Secret          string
	SecretHeader    string
	RequireJWT      bool
	ExtraGates      []Gate

	// Optional transport-specific config.
	NgrokAuthToken        string
	NgrokDomain           string
	NgrokBin              string
	TailscaleRequiredUser string
	CloudflareArgs        []string

	// Optional custom Listener override (for custom VPC transports or unit tests).
	Listener Listener

	// Optional DrainDelay override (when nil, DrainDelayFromEnv() is used; default 15s).
	DrainDelay *time.Duration
}

// Names returns all built-in DMZ drivers and cloud/VPC presets in sorted order.
func Names() []string {
	seen := map[string]struct{}{
		"cloudflare": {},
		"ngrok":      {},
		"tailscale":  {},
	}
	for name := range Presets {
		seen[name] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// NewOriginProxy constructs the unconditional Pure-PQ hanzozt / ZAP reverse
// proxy shared by every DMZ transport and cloud/VPC preset.
func NewOriginProxy(originURL string, pqTLS *tls.Config) (http.Handler, error) {
	return ingress.NewZTOriginHandler(originURL, pqTLS)
}

// Serve runs the single generic DMZ pipeline:
// Listener (+ optional TLS 1.3) -> Health/Ready probes -> Composable Gate -> Pure-PQ ZT Origin.
// On ctx cancellation (SIGTERM/SIGINT), /ready immediately flips to 503 while
// active/in-flight requests continue for DrainDelayFromEnv() (default 15s)
// before calling Server.Shutdown.
func Serve(ctx context.Context, name string, ln Listener, gate Gate, origin http.Handler, tlsCfg *tls.Config, healthPath string) error {
	return ServeWithDrain(ctx, name, ln, gate, origin, tlsCfg, healthPath, DrainDelayFromEnv())
}

// ServeWithDrain runs the generic DMZ pipeline with an explicit drain delay
// between flipping /ready to 503 on shutdown and calling Server.Shutdown.
func ServeWithDrain(ctx context.Context, name string, ln Listener, gate Gate, origin http.Handler, tlsCfg *tls.Config, healthPath string, drainDelay time.Duration) error {
	if ln == nil {
		return fmt.Errorf("dmz/%s: nil listener", name)
	}
	if origin == nil {
		return fmt.Errorf("dmz/%s: nil origin handler", name)
	}
	rawLn, err := ln.Listen(ctx)
	if err != nil {
		return fmt.Errorf("dmz/%s: listen: %w", name, err)
	}
	defer func() { _ = rawLn.Close() }()

	hp := strings.TrimSpace(healthPath)
	if hp == "" {
		hp = "/healthz"
	}
	healthBody := []byte(fmt.Sprintf(`{"ok":true,"driver":%q}`, name))
	readyOKBody := []byte(fmt.Sprintf(`{"ready":true,"draining":false,"driver":%q}`, name))
	readyDrainingBody := []byte(fmt.Sprintf(`{"ready":false,"draining":true,"driver":%q}`, name))

	var draining atomic.Bool

	gated := ApplyGate(gate, origin)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("Content-Type", "application/json")
			if draining.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				if r.Method == http.MethodGet {
					_, _ = w.Write(readyDrainingBody)
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(readyOKBody)
			}
			return
		}
		if r.URL.Path == hp && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			if r.Method == http.MethodGet {
				_, _ = w.Write(healthBody)
			}
			return
		}
		r2 := r.Clone(r.Context())
		r2.Header.Set("X-DMZ-Driver", name)
		if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil && host != "" {
			if prev := r2.Header.Get("X-Forwarded-For"); prev != "" {
				r2.Header.Set("X-Forwarded-For", prev+", "+host)
			} else {
				r2.Header.Set("X-Forwarded-For", host)
			}
		}
		if r2.Header.Get("X-Forwarded-Proto") == "" {
			if r.TLS != nil {
				r2.Header.Set("X-Forwarded-Proto", "https")
			} else {
				r2.Header.Set("X-Forwarded-Proto", "http")
			}
		}
		gated.ServeHTTP(w, r2)
	})

	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       90 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		var serveErr error
		if tlsCfg != nil {
			serveErr = srv.ServeTLS(rawLn, "", "")
		} else {
			serveErr = srv.Serve(rawLn)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()
	select {
	case <-ctx.Done():
		// Step 1: immediately flip /ready to 503 so LB/CDN removes this node.
		draining.Store(true)
		// Step 2: continue serving active/in-flight traffic for drainDelay.
		if drainDelay > 0 {
			timer := time.NewTimer(drainDelay)
			select {
			case <-timer.C:
			case err := <-errCh:
				timer.Stop()
				return err
			}
		}
		// Step 3: gracefully drain remaining active handlers and close listener.
		shutCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-errCh
	case err := <-errCh:
		return err
	}
}

// Run resolves a transport or cloud/VPC preset from cfg and runs it against
// the unconditional Pure-PQ hanzozt origin proxy.
func Run(ctx context.Context, cfg Config) error {
	name := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if name == "" {
		name = "cloudflare"
	}
	if name == "cloudflare" {
		return RunCloudflare(ctx, cfg)
	}

	origin, err := NewOriginProxy(cfg.Origin, cfg.PQTLS)
	if err != nil {
		return err
	}
	tlsCfg, err := LoadTLS13(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return err
	}

	if preset, ok := GetPreset(name); ok {
		addr := cfg.ListenAddr
		if addr == "" {
			if tlsCfg != nil {
				addr = ":8443"
			} else {
				addr = preset.DefaultListen
			}
		}
		ln := cfg.Listener
		if ln == nil {
			ln = TCPListener(addr)
		}
		usePPv2 := preset.ProxyProtoV2
		if cfg.ProxyProtocolV2 != nil {
			usePPv2 = *cfg.ProxyProtocolV2
		}
		if usePPv2 {
			base := ln
			ln = ListenerFunc(func(c context.Context) (net.Listener, error) {
				raw, lerr := base.Listen(c)
				if lerr != nil {
					return nil, lerr
				}
				return WithProxyProtocolV2(raw), nil
			})
		}
		secret := strings.TrimSpace(cfg.Secret)
		if secret == "" {
			secret = strings.TrimSpace(os.Getenv("DMZ_SECRET"))
		}
		hp := cfg.HealthPath
		if hp == "" {
			hp = preset.HealthPath
		}
		gate := preset.Gate(secret, cfg.SecretHeader, cfg.RequireJWT, cfg.ExtraGates...)
		drainDelay := DrainDelayFromEnv()
		if cfg.DrainDelay != nil {
			drainDelay = *cfg.DrainDelay
		}
		return ServeWithDrain(ctx, preset.Name, ln, gate, origin, tlsCfg, hp, drainDelay)
	}

	switch name {
	case "ngrok":
		return runNgrok(ctx, cfg, origin)
	case "tailscale":
		return runTailscale(ctx, cfg, origin)
	default:
		return fmt.Errorf("dmz: unknown driver %q (available: %s)", name, strings.Join(Names(), ", "))
	}
}
