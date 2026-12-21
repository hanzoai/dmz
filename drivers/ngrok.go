// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

// NgrokDriver terminates public traffic via ngrok and forwards exclusively into
// the shared fail-closed Pure-PQ ZT/ZAP origin proxy.
//
// Two lean modes keep binary size minimal:
//  1. Embedded ListenerFactory (for callers plugging in golang.ngrok.com/ngrok).
//  2. Native loopback bridge + optional ngrok agent supervision (NGROK_AUTHTOKEN).
type NgrokDriver struct {
	// ListenerFactory optionally opens an ngrok tunnel net.Listener directly.
	ListenerFactory func(ctx context.Context, cfg Config) (net.Listener, error)
}

func init() {
	Register(&NgrokDriver{})
}

func (d *NgrokDriver) Name() string { return "ngrok" }

func (d *NgrokDriver) Run(ctx context.Context, cfg Config, origin http.Handler) error {
	if d.ListenerFactory != nil {
		ln, err := d.ListenerFactory(ctx, cfg)
		if err != nil {
			return fmt.Errorf("dmz/ngrok: open listener: %w", err)
		}
		defer func() { _ = ln.Close() }()
		return serveHTTPListener(ctx, ln, d.Name(), origin, nil)
	}

	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = "127.0.0.1:0"
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("dmz/ngrok: listen loopback %s: %w", listenAddr, err)
	}
	defer func() { _ = ln.Close() }()

	token := strings.TrimSpace(cfg.NgrokAuthToken)
	if token == "" {
		token = strings.TrimSpace(os.Getenv("NGROK_AUTHTOKEN"))
	}
	domain := strings.TrimSpace(cfg.NgrokDomain)
	if domain == "" {
		domain = strings.TrimSpace(os.Getenv("NGROK_DOMAIN"))
	}

	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	// If an ngrok binary is available and an authtoken is configured, supervise
	// `ngrok http <loopback>` alongside the fail-closed ZT reverse proxy.
	var cmdErrCh chan error
	if token != "" {
		bin := cfg.NgrokBin
		if bin == "" {
			bin = "ngrok"
		}
		if binPath, lookErr := exec.LookPath(bin); lookErr == nil {
			args := []string{"http", "http://" + ln.Addr().String(), "--log=stdout"}
			if domain != "" {
				args = append(args, "--domain", domain)
			}
			cmd := exec.CommandContext(runCtx, binPath, args...)
			cmd.Env = append(os.Environ(), "NGROK_AUTHTOKEN="+token)
			if err := cmd.Start(); err != nil {
				return fmt.Errorf("dmz/ngrok: start agent: %w", err)
			}
			cmdErrCh = make(chan error, 1)
			go func() {
				cmdErrCh <- cmd.Wait()
				cancel()
			}()
		}
	}

	serveErr := serveHTTPListener(runCtx, ln, d.Name(), origin, nil)
	if cmdErrCh != nil {
		if cmdErr := <-cmdErrCh; cmdErr != nil && ctx.Err() == nil {
			return fmt.Errorf("dmz/ngrok: agent exited: %w", cmdErr)
		}
	}
	return serveErr
}
