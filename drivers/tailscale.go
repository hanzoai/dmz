// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"net/http"
)

// runTailscale composes a Tailscale Funnel/Serve (or injected tsnet) Listener
// with optional Tailscale-User-Login identity gating onto the shared Serve pipeline.
func runTailscale(ctx context.Context, cfg Config, origin http.Handler) error {
	ln := cfg.Listener
	if ln == nil {
		addr := cfg.ListenAddr
		if addr == "" {
			addr = "127.0.0.1:8443"
		}
		ln = TCPListener(addr)
	}
	gates := append([]Gate{RequireHeaderCI("Tailscale-User-Login", cfg.TailscaleRequiredUser)}, cfg.ExtraGates...)
	gate := AllowHealth(cfg.HealthPath, Compose(gates...))
	return Serve(ctx, "tailscale", ln, gate, origin, nil, cfg.HealthPath)
}
