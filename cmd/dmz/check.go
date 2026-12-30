package main

import (
	"context"
	"time"

	"github.com/rs/zerolog"

	"github.com/cloudflare/cloudflared/config"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/metrics"
	"github.com/cloudflare/cloudflared/proxy"
)

// checkOrigin verifies cold fabric authentication and the API route without
// opening a listener, joining a public tunnel or reading a tunnel credential.
func checkOrigin(parent context.Context, origin string) bool {
	if origin != "zt://ingress" || parent.Err() != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	rules, err := ingress.ParseIngress(&config.Configuration{
		Ingress: []config.UnvalidatedIngressRule{
			{Hostname: "api.hanzo.ai", Service: origin},
			{Service: "http_status:404"},
		},
	})
	if err != nil {
		return false
	}
	log := zerolog.Nop()
	if rules.StartOrigins(&log, ctx.Done()) != nil {
		return false
	}
	return metrics.CheckOrigin(ctx, proxy.NewOriginProxy(rules, nil, nil, nil, &log))
}
