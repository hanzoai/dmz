// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

// Command dmz is Hanzo's hardened public DMZ plane speaking Pure-PQ hanzozt
// (zt:// / zap*:// / *.zt) unconditionally into hanzo-edge / hanzo-ingress.
// Edge transports (cloudflare, ngrok, tailscale) and declarative cloud/VPC
// presets (aws, gcp, azure, digitalocean, vpc) compose onto one Serve pipeline.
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
	Version   = "2026.12.10"
	BuildTime = "unknown"
	BuildType = "hanzo-dmz"
)

func main() {
	os.Setenv("QUIC_GO_DISABLE_ECN", "1")
	ingress.InstallFabricZAPBootstrap()
	drivers.CloudflareRunner = runCloudflareCLI

	args := os.Args[1:]
	// Check the same fabric identity that serves public traffic.
	if len(args) > 0 && (args[0] == "run" || args[0] == "tunnel" || (args[0] == "check" && len(args) == 1)) {
		if err := drivers.ConfigureIAMBootstrap(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if len(args) > 0 {
		switch args[0] {
		case "check":
			if len(args) != 1 || !checkOrigin(context.Background(), os.Getenv("DMZ_ORIGIN")) {
				fmt.Fprintln(os.Stderr, "dmz: origin check failed")
				os.Exit(1)
			}
			fmt.Println(`{"originReady":true}`)
			return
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

	// Drop-in compatibility path: run the hardened cloudflared tunnel CLI
	// (origin dialing is unconditionally Pure-PQ hanzozt + ZAP).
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
	var ppv2Flag string
	fs.StringVar(&cfg.Driver, "driver", defaultDriver, "DMZ edge driver or cloud preset: "+strings.Join(drivers.Names(), ", "))
	fs.StringVar(&cfg.Origin, "origin", strings.TrimSpace(os.Getenv("DMZ_ORIGIN")), "Pure-PQ ZT/ZAP origin URL (e.g. zt://ingress, zap+pq://ingress:9653)")
	fs.StringVar(&cfg.ListenAddr, "listen", strings.TrimSpace(os.Getenv("DMZ_LISTEN")), "Listen address for cloud/vpc/ngrok/tailscale listeners")
	fs.StringVar(&cfg.TLSCertFile, "tls-cert", strings.TrimSpace(os.Getenv("DMZ_TLS_CERT")), "TLS 1.3 certificate path")
	fs.StringVar(&cfg.TLSKeyFile, "tls-key", strings.TrimSpace(os.Getenv("DMZ_TLS_KEY")), "TLS 1.3 private key path")
	fs.StringVar(&ppv2Flag, "proxy-protocol-v2", "", "Override PROXY Protocol v2 (true|false; defaults to preset)")
	fs.StringVar(&cfg.HealthPath, "health-path", strings.TrimSpace(os.Getenv("DMZ_HEALTH_PATH")), "LB/CDN health probe path (default /healthz)")
	fs.StringVar(&cfg.Secret, "secret", strings.TrimSpace(os.Getenv("DMZ_SECRET")), "Expected edge origin secret header value (e.g. CloudFront secret, Azure FDID, DO/VPC secret)")
	fs.StringVar(&cfg.SecretHeader, "secret-header", strings.TrimSpace(os.Getenv("DMZ_SECRET_HEADER")), "Override header name checked for --secret")
	fs.BoolVar(&cfg.RequireJWT, "require-jwt", false, "Require compact JWT assertion header (e.g. GCP X-Goog-IAP-JWT-Assertion)")
	fs.StringVar(&cfg.NgrokAuthToken, "ngrok-authtoken", "", "ngrok authtoken (or NGROK_AUTHTOKEN)")
	fs.StringVar(&cfg.NgrokDomain, "ngrok-domain", "", "ngrok custom domain (or NGROK_DOMAIN)")
	fs.StringVar(&cfg.TailscaleRequiredUser, "tailscale-required-user", "", "Optional required Tailscale-User-Login identity")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if ppv2Flag != "" {
		v := strings.EqualFold(ppv2Flag, "true") || ppv2Flag == "1"
		cfg.ProxyProtocolV2 = &v
	}
	cfg.CloudflareArgs = fs.Args()

	if strings.EqualFold(strings.TrimSpace(cfg.Driver), "cloudflare") {
		// Let tunnel.waitForSignalWithDrain own SIGTERM/SIGINT so /ready flips
		// to 503 immediately and holds DMZ_DRAIN_DELAY before unregistering.
		return drivers.Run(context.Background(), cfg)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return drivers.Run(ctx, cfg)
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
		Usage:   "Hanzo hardened public DMZ plane speaking unconditional Pure-PQ hanzozt + ZAP",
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
