// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/hello"
	"github.com/cloudflare/cloudflared/ingress"
	dmztest "github.com/cloudflare/cloudflared/internal/test"
)

func serveZTHTTP(t *testing.T, name string, handler http.Handler) *dmztest.ZTEndpoint {
	t.Helper()
	endpoint := dmztest.NewZTEndpoint(t, name)
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		if err := srv.Serve(endpoint); !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve test origin: %v", err)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return endpoint
}

func serveZTHello(t *testing.T) *dmztest.ZTEndpoint {
	t.Helper()
	endpoint := dmztest.NewZTEndpoint(t, "hello")
	log := zerolog.Nop()
	stop := make(chan struct{})
	done := make(chan error, 1)
	go func() { done <- hello.StartHelloWorldServer(&log, endpoint, stop) }()
	t.Cleanup(func() {
		close(stop)
		require.ErrorIs(t, <-done, http.ErrServerClosed)
	})
	return endpoint
}

// Only the fixed test service is reachable. The production IP dialer is
// exercised separately and must always reject the same destination.
type streamTestDialer struct {
	ingress.OriginUDPDialer
	endpoint *dmztest.ZTEndpoint
}

func (d streamTestDialer) DialTCP(ctx context.Context, dest netip.AddrPort) (net.Conn, error) {
	if dest.String() != d.endpoint.Addr().String() {
		return nil, ingress.ErrNonZTOriginBlocked
	}
	return d.endpoint.Dial(ctx, "echo")
}
