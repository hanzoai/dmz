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

// runNgrok serves the unconditional Pure-PQ hanzozt origin proxy on a custom
// ngrok Listener (e.g. golang.ngrok.com/ngrok) or on a loopback TCP listener
// supervised alongside the ngrok CLI agent when NGROK_AUTHTOKEN is set.
func runNgrok(ctx context.Context, cfg Config, origin http.Handler) error {
	gate := AllowHealth(cfg.HealthPath, Compose(cfg.ExtraGates...))
	if cfg.Listener != nil {
		return Serve(ctx, "ngrok", cfg.Listener, gate, origin, nil, cfg.HealthPath)
	}

	addr := cfg.ListenAddr
	if addr == "" {
		addr = "127.0.0.1:0"
	}
	rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("dmz/ngrok: listen %s: %w", addr, err)
	}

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

	var cmdErrCh chan error
	if token != "" {
		bin := cfg.NgrokBin
		if bin == "" {
			bin = "ngrok"
		}
		if binPath, lookErr := exec.LookPath(bin); lookErr == nil {
			args := []string{"http", "http://" + rawLn.Addr().String(), "--log=stdout"}
			if domain != "" {
				args = append(args, "--domain", domain)
			}
			cmd := exec.CommandContext(runCtx, binPath, args...)
			cmd.Env = append(os.Environ(), "NGROK_AUTHTOKEN="+token)
			if err := cmd.Start(); err != nil {
				_ = rawLn.Close()
				return fmt.Errorf("dmz/ngrok: start agent: %w", err)
			}
			cmdErrCh = make(chan error, 1)
			go func() {
				cmdErrCh <- cmd.Wait()
				cancel()
			}()
		}
	}

	ln := ListenerFunc(func(context.Context) (net.Listener, error) { return rawLn, nil })
	serveErr := Serve(runCtx, "ngrok", ln, gate, origin, nil, cfg.HealthPath)
	if cmdErrCh != nil {
		if cmdErr := <-cmdErrCh; cmdErr != nil && ctx.Err() == nil {
			return fmt.Errorf("dmz/ngrok: agent exited: %w", cmdErr)
		}
	}
	return serveErr
}
