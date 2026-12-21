// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
)

// DirectDriver exposes a direct TLS 1.3 / HTTP reverse listener for VPS, BGP,
// or external load-balancer deployments forwarding exclusively through the
// shared fail-closed Pure-PQ ZT/ZAP origin proxy.
type DirectDriver struct {
	// Listen optionally overrides net.Listen for tests or custom sockets.
	Listen func(ctx context.Context, addr string) (net.Listener, error)
}

func init() {
	Register(&DirectDriver{})
}

func (d *DirectDriver) Name() string { return "direct" }

func (d *DirectDriver) Run(ctx context.Context, cfg Config, origin http.Handler) error {
	addr := cfg.ListenAddr
	if addr == "" {
		if cfg.TLSCertFile != "" {
			addr = ":8443"
		} else {
			addr = ":8080"
		}
	}

	var tlsCfg *tls.Config
	if cfg.TLSCertFile != "" || cfg.TLSKeyFile != "" {
		if cfg.TLSCertFile == "" || cfg.TLSKeyFile == "" {
			return fmt.Errorf("dmz/direct: both tls-cert and tls-key are required for TLS")
		}
		cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if err != nil {
			return fmt.Errorf("dmz/direct: load TLS keypair: %w", err)
		}
		tlsCfg = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{cert},
		}
	}

	var (
		ln  net.Listener
		err error
	)
	if d.Listen != nil {
		ln, err = d.Listen(ctx, addr)
	} else {
		ln, err = (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("dmz/direct: listen %s: %w", addr, err)
	}
	defer func() { _ = ln.Close() }()

	return serveHTTPListener(ctx, ln, d.Name(), origin, tlsCfg)
}
