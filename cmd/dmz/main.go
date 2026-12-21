// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

// Command dmz is Hanzo's hardened public DMZ plane speaking native Pure-PQ
// hanzozt (zt:// / zap+pq:// / *.zt) into hanzo-edge / hanzo-ingress with
// pluggable edge drivers (cloudflare, direct, ngrok, tailscale) and fail-closed
// --zt-only lockdown (zero LAN/K8s/loopback origin dialing).
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/urfave/cli/v2"
	"go.uber.org/automaxprocs/maxprocs"

	"github.com/cloudflare/cloudflared/cmd/cloudflared/access"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/cliutil"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/management"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/tail"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/tunnel"
	"github.com/cloudflare/cloudflared/cmd/cloudflared/updater"
	"github.com/cloudflare/cloudflared/drivers"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/metrics"
	"github.com/cloudflare/cloudflared/token"
	"github.com/cloudflare/cloudflared/tracing"
)

var (
	Version   = "2026.12.3"
	BuildTime = "unknown"
	BuildType = "hanzo-dmz"
)

func main() {
	os.Setenv("QUIC_GO_DISABLE_ECN", "1")
	if ingress.ZTOnlyFromEnv() {
		ingress.SetZTOnly(true)
	}

	// Wire the primary cloudflare driver to the embedded hardened tunnel CLI.
	if d, ok := drivers.Get("cloudflare"); ok {
		if cf, ok := d.(*drivers.CloudflareDriver); ok {
			cf.RunTunnel = runCloudflareCLI
		}
	}

	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "run":
			if err := runDMZCommand(args[1:]); err != nil {
				fmt.Fprintf(os.Stderr, "dmz: %v\n", err)
				os.Exit(1)
			}
			return
		case "drivers":
			for _, name := range drivers.Names() {
				fmt.Println(name)
			}
			return
		case "version", "--version", "-v":
			fmt.Printf("hanzo-dmz %s (built %s; drivers: %s)\n", Version, BuildTime, strings.Join(drivers.Names(), ","))
			return
		}
	}

	// Default / drop-in compatibility path: run the hardened cloudflared tunnel CLI
	// (e.g. `dmz tunnel --no-autoupdate --protocol quic --zt-only run`).
	if err := runCloudflareCLI(context.Background(), args); err != nil {
		fmt.Fprintf(os.Stderr, "dmz: %v\n", err)
		os.Exit(1)
	}
}

func runDMZCommand(args []string) error {
	fs := flag.NewFlagSet("dmz run", flag.ContinueOnError)
	var cfg drivers.Config
	defaultDriver := strings.TrimSpace(os.Getenv("DMZ_DRIVER"))
	if defaultDriver == "" {
		defaultDriver = strings.TrimSpace(os.Getenv("EDGE_PROVIDER"))
	}
	if defaultDriver == "" {
		defaultDriver = "cloudflare"
	}
	fs.StringVar(&cfg.Driver, "driver", defaultDriver, "DMZ edge driver: cloudflare, direct, ngrok, tailscale")
	fs.StringVar(&cfg.Origin, "origin", strings.TrimSpace(os.Getenv("DMZ_ORIGIN")), "Origin URL (e.g. zt://ingress, zap+pq://edge:9653)")
	fs.BoolVar(&cfg.ZTOnly, "zt-only", ingress.ZTOnlyFromEnv(), "Fail-closed lockdown: allow only zt://, zap*://, and *.zt origins")
	fs.StringVar(&cfg.ListenAddr, "listen", strings.TrimSpace(os.Getenv("DMZ_LISTEN")), "Listen address for direct/ngrok/tailscale drivers")
	fs.StringVar(&cfg.TLSCertFile, "tls-cert", strings.TrimSpace(os.Getenv("DMZ_TLS_CERT")), "TLS certificate path for direct driver")
	fs.StringVar(&cfg.TLSKeyFile, "tls-key", strings.TrimSpace(os.Getenv("DMZ_TLS_KEY")), "TLS private key path for direct driver")
	fs.StringVar(&cfg.NgrokAuthToken, "ngrok-authtoken", "", "ngrok authtoken (or NGROK_AUTHTOKEN)")
	fs.StringVar(&cfg.NgrokDomain, "ngrok-domain", "", "ngrok custom domain (or NGROK_DOMAIN)")
	fs.StringVar(&cfg.TailscaleHostname, "tailscale-hostname", "", "Tailscale Funnel/Serve hostname")
	fs.StringVar(&cfg.TailscaleRequiredUser, "tailscale-required-user", "", "Optional required Tailscale-User-Login identity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg.CloudflareArgs = fs.Args()

	drv, ok := drivers.Get(cfg.Driver)
	if !ok {
		return fmt.Errorf("unknown driver %q (available: %s)", cfg.Driver, strings.Join(drivers.Names(), ", "))
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	if cfg.Driver == "cloudflare" {
		return drv.Run(ctx, cfg, nil)
	}
	originHandler, err := drivers.NewOriginProxy(cfg)
	if err != nil {
		return err
	}
	return drv.Run(ctx, cfg, originHandler)
}

func runCloudflareCLI(ctx context.Context, args []string) error {
	metrics.RegisterBuildInfo(BuildType, BuildTime, Version)
	_, _ = maxprocs.Set()
	bInfo := cliutil.GetBuildInfo(BuildType, Version)

	graceShutdownC := make(chan struct{})
	go func() {
		<-ctx.Done()
		select {
		case <-graceShutdownC:
		default:
			close(graceShutdownC)
		}
	}()

	app := &cli.App{
		Name:    "dmz",
		Usage:   "Hanzo hardened public DMZ plane with native Pure-PQ hanzozt + ZAP origin dialing",
		Version: fmt.Sprintf("%s (built %s)", Version, BuildTime),
		Flags:   append(tunnel.Flags(), access.Flags()...),
		Action:  cliutil.ConfiguredAction(tunnel.TunnelCommand),
	}
	cmds := append([]*cli.Command{}, tunnel.Commands()...)
	cmds = append(cmds, access.Commands()...)
	cmds = append(cmds, tail.Command())
	cmds = append(cmds, management.Command())
	app.Commands = cmds

	tunnel.Init(bInfo, graceShutdownC)
	access.Init(graceShutdownC, Version)
	updater.Init(bInfo)
	tracing.Init(Version)
	token.Init(Version)
	tail.Init(bInfo)
	management.Init(bInfo)

	return app.Run(append([]string{"dmz"}, args...))
}
