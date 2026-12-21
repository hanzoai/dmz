// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"fmt"

	"github.com/cloudflare/cloudflared/ingress"
)

// CloudflareRunner executes the hardened embedded cloudflared tunnel CLI.
// Set by cmd/dmz at startup (or mocked in unit tests).
var CloudflareRunner func(ctx context.Context, args []string) error

// BuildCloudflareArgs validates any explicit origin against the unconditional
// hanzozt policy and constructs tunnel CLI arguments.
func BuildCloudflareArgs(cfg Config) ([]string, error) {
	if cfg.Origin != "" {
		if _, ok := ingress.ResolveZTTarget(cfg.Origin); !ok {
			return nil, fmt.Errorf("%w: cloudflare origin %q rejected", ingress.ErrNonZTOriginBlocked, cfg.Origin)
		}
	}
	args := append([]string(nil), cfg.CloudflareArgs...)
	if len(args) == 0 {
		args = []string{"tunnel", "--no-autoupdate", "--protocol", "quic", "run"}
		if cfg.Origin != "" {
			args = append(args, "--url", cfg.Origin)
		}
	}
	return args, nil
}

// RunCloudflare starts the primary Cloudflare QUIC/HTTP2 tunnel transport.
// Origin dialing is unconditionally Pure-PQ hanzozt + ZAP with zero flags.
func RunCloudflare(ctx context.Context, cfg Config) error {
	args, err := BuildCloudflareArgs(cfg)
	if err != nil {
		return err
	}
	if CloudflareRunner == nil {
		return fmt.Errorf("dmz/cloudflare: tunnel runner not initialized")
	}
	return CloudflareRunner(ctx, args)
}
