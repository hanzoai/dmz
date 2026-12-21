// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"fmt"
	"net/http"
	"slices"

	"github.com/cloudflare/cloudflared/ingress"
)

// CloudflareDriver is the primary production DMZ driver backed by Hanzo's
// hardened Apache-2.0 cloudflared tunnel engine with fail-closed --zt-only
// Pure-PQ hanzozt + ZAP origin dialing.
type CloudflareDriver struct {
	// RunTunnel executes the cloudflared CLI/runtime with normalized args.
	// Set by cmd/dmz at startup (or mocked in unit tests).
	RunTunnel func(ctx context.Context, args []string) error
}

func init() {
	Register(&CloudflareDriver{})
}

func (d *CloudflareDriver) Name() string { return "cloudflare" }

// BuildArgs returns normalized cloudflared arguments ensuring --zt-only is
// present whenever cfg.ZTOnly is enabled and --url is populated when Origin is set.
func (d *CloudflareDriver) BuildArgs(cfg Config) ([]string, error) {
	ztOnly := cfg.ZTOnly || ingress.IsZTOnly() || ingress.ZTOnlyFromEnv()
	if ztOnly && cfg.Origin != "" {
		if _, ok := ingress.ResolveZTTarget(cfg.Origin); !ok {
			return nil, fmt.Errorf("%w: cloudflare origin %q rejected", ingress.ErrZTOnlyBlocked, cfg.Origin)
		}
	}
	args := append([]string(nil), cfg.CloudflareArgs...)
	if len(args) == 0 {
		args = []string{"tunnel", "--no-autoupdate", "--protocol", "quic", "run"}
		if cfg.Origin != "" {
			args = append(args, "--url", cfg.Origin)
		}
	}
	if ztOnly && !slices.Contains(args, "--zt-only") {
		if len(args) > 0 && args[0] == "tunnel" {
			args = append([]string{"tunnel", "--zt-only"}, args[1:]...)
		} else {
			args = append([]string{"--zt-only"}, args...)
		}
	}
	return args, nil
}

func (d *CloudflareDriver) Run(ctx context.Context, cfg Config, _ http.Handler) error {
	if cfg.ZTOnly || ingress.ZTOnlyFromEnv() {
		ingress.SetZTOnly(true)
	}
	args, err := d.BuildArgs(cfg)
	if err != nil {
		return err
	}
	if d.RunTunnel == nil {
		return fmt.Errorf("dmz/cloudflare: tunnel runner not initialized")
	}
	return d.RunTunnel(ctx, args)
}
