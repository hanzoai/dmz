package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cloudflare/cloudflared/ingress"
	dmztest "github.com/cloudflare/cloudflared/internal/test"
)

func TestReadinessBeforeRegistration(t *testing.T) {
	origin := dmztest.NewZTEndpoint(t, "ingress")
	srv := &http.Server{
		ReadHeaderTimeout: 3 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || r.Method != http.MethodGet ||
				r.Host != "api.hanzo.ai" || r.RequestURI != "/readyz" || r.Header.Get("Authorization") != "" {
				http.Error(w, "unexpected origin request", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Connection", "close")
			_, _ = io.WriteString(w, `{"status":"ok"}`)
		}),
	}
	go func() {
		if err := srv.Serve(origin); !errors.Is(err, http.ErrServerClosed) {
			t.Errorf("serve test origin: %v", err)
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	want, _ := ctx.Deadline()
	var attempts atomic.Int32
	t.Cleanup(ingress.SetZTFabricDialerForTest(func(ctx context.Context, service string) (net.Conn, error) {
		if deadline, ok := ctx.Deadline(); !ok || deadline.After(want) {
			return nil, errors.New("lost the probe deadline")
		}
		if attempts.Add(1) != 1 {
			return nil, errors.New("fabric unavailable")
		}
		return origin.Dial(ctx, service)
	}))

	for _, invalid := range []string{"", "http://ingress.zt", "zt://other", "zt://ingress/path"} {
		if checkOrigin(ctx, invalid) {
			t.Fatal("accepted a different origin")
		}
	}
	if attempts.Load() != 0 || !checkOrigin(ctx, "zt://ingress") || attempts.Load() != 1 {
		t.Fatal("expected one successful request over the fabric")
	}
	if checkOrigin(ctx, "zt://ingress") || attempts.Load() != 2 {
		t.Fatal("expected one failed dial")
	}
	cancel()
	if checkOrigin(ctx, "zt://ingress") || attempts.Load() != 2 {
		t.Fatal("dialed after cancellation")
	}
}
