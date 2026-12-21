// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
)

// TailscaleDriver terminates public or tailnet traffic via Tailscale Funnel /
// Serve (or an injected tsnet ListenerFactory) and forwards exclusively into
// the shared fail-closed Pure-PQ ZT/ZAP origin proxy.
type TailscaleDriver struct {
	// ListenerFactory optionally opens a tsnet.Server Funnel/TLS net.Listener.
	ListenerFactory func(ctx context.Context, cfg Config) (net.Listener, error)
}

func init() {
	Register(&TailscaleDriver{})
}

func (d *TailscaleDriver) Name() string { return "tailscale" }

func (d *TailscaleDriver) Run(ctx context.Context, cfg Config, origin http.Handler) error {
	if origin == nil {
		return fmt.Errorf("dmz/tailscale: nil origin handler")
	}

	guarded := origin
	if required := strings.TrimSpace(cfg.TailscaleRequiredUser); required != "" {
		guarded = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			login := strings.TrimSpace(r.Header.Get("Tailscale-User-Login"))
			if !strings.EqualFold(login, required) {
				http.Error(w, "dmz/tailscale: unauthorized tailnet identity", http.StatusForbidden)
				return
			}
			origin.ServeHTTP(w, r)
		})
	}

	var (
		ln  net.Listener
		err error
	)
	if d.ListenerFactory != nil {
		ln, err = d.ListenerFactory(ctx, cfg)
		if err != nil {
			return fmt.Errorf("dmz/tailscale: open listener: %w", err)
		}
	} else {
		addr := cfg.ListenAddr
		if addr == "" {
			addr = "127.0.0.1:8443"
		}
		ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
		if err != nil {
			return fmt.Errorf("dmz/tailscale: listen %s: %w", addr, err)
		}
	}
	defer func() { _ = ln.Close() }()

	return serveHTTPListener(ctx, ln, d.Name(), guarded, nil)
}
