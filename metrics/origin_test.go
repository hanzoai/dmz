package metrics_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/metrics"
	"github.com/cloudflare/cloudflared/proxy"
	"github.com/cloudflare/cloudflared/tunnelstate"
)

type originFunc func(*http.Request) (*http.Response, error)

func (f originFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestReadinessOrigin(t *testing.T) {
	log := zerolog.Nop()
	tracker := tunnelstate.NewConnTracker(&log)
	var current connection.OriginProxy
	checks := 0
	fabric := true
	rs := metrics.NewReadyServer(uuid.Nil, tracker, func() (bool, string) {
		return fabric, ""
	}, func() (connection.OriginProxy, error) {
		checks++
		if current == nil {
			return nil, errors.New("no active proxy")
		}
		return current, nil
	})
	check := func(t *testing.T, ctx context.Context, path string, want int, origin bool) {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
		req.Header.Set("Authorization", "must-stay-local")
		req.Header.Set("Cookie", "must-stay-local")
		rec := httptest.NewRecorder()
		rs.ServeHTTP(rec, req)
		var result struct {
			Status      int
			OriginReady *bool
		}
		if json.Unmarshal(rec.Body.Bytes(), &result) != nil || result.Status != want || rec.Code != want ||
			(result.OriginReady != nil && *result.OriginReady) != origin ||
			(path == "/ready" && result.OriginReady != nil) || strings.Contains(rec.Body.String(), "private") {
			t.Fatalf("%s returned %d %s", path, rec.Code, rec.Body.String())
		}
	}
	const probe = "/ready?origin=1"
	check(t, t.Context(), probe, 503, false)
	tracker.OnTunnelEvent(connection.Event{Index: 1, EventType: connection.Connected})
	check(t, t.Context(), "/ready", 200, false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	check(t, ctx, probe, 503, false)
	if checks != 0 {
		t.Fatal("liveness, disconnected or canceled checks requested an origin")
	}
	check(t, t.Context(), probe, 503, false)
	for _, tc := range []struct {
		name, kind, data string
		code, want       int
	}{
		{"no session", "", "", 0, 503},
		{"upstream unavailable", "application/json", `{"status":"ok"}`, 502, 503},
		{"redirect", "application/json", `{"status":"ok"}`, 302, 503},
		{"html", "text/html", `{"status":"ok"}`, 200, 503},
		{"degraded", "application/json", `{"status":"degraded"}`, 200, 503},
		{"duplicate", "application/json", `{"status":"ok","status":"ok"}`, 200, 503},
		{"mixed case", "application/json", `{"Status":"draining","status":"ok"}`, 200, 503},
		{"missing", "application/json", `{"nested":{"status":"ok"}}`, 200, 503},
		{"trailing data", "application/json", `{"status":"ok"}{}`, 200, 503},
		{"oversize", "application/json", `{"status":"ok"}` + strings.Repeat(" ", 64<<10), 200, 503},
		{"disconnected during request", "application/json", `{"status":"ok"}`, 200, 503},
		{"fabric failed during request", "application/json", `{"status":"ok"}`, 200, 503},
		{"fabric recovered", "application/json", `{"status":"ok"}`, 200, 200},
		{"healthy", "application/json; charset=utf-8", `{"status":"ok","detail":"private"}`, 200, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fabric = tc.name != "fabric recovered"
			calls := 0
			rt := originFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				deadline, ok := r.Context().Deadline()
				if !ok || time.Until(deadline) > 3*time.Second || r.URL.String() != "https://api.hanzo.ai/readyz" ||
					r.Host != "api.hanzo.ai" || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
					t.Fatal("unexpected origin request")
				}
				// No second request while this one is in flight.
				check(t, t.Context(), probe, 503, false)
				if tc.name == "disconnected during request" {
					tracker.OnTunnelEvent(connection.Event{Index: 1, EventType: connection.Disconnected})
				}
				fabric = tc.name != "fabric failed during request"
				if tc.code == 0 {
					return nil, errors.New("private transport failure")
				}
				return &http.Response{
					StatusCode: tc.code,
					Header:     http.Header{"Content-Type": {tc.kind}},
					Body:       io.NopCloser(strings.NewReader(tc.data)),
				}, nil
			})
			current = proxy.NewOriginProxy(ingress.Ingress{Rules: []ingress.Rule{
				{Service: ingress.MockOriginHTTPService{Transport: rt}},
			}}, nil, nil, nil, &log)
			check(t, t.Context(), probe+"&host=ignored.invalid", tc.want, tc.want == 200)
			if tc.name == "disconnected during request" {
				tracker.OnTunnelEvent(connection.Event{Index: 1, EventType: connection.Connected})
			}
			passive := http.StatusOK
			if !fabric {
				passive = http.StatusServiceUnavailable
			}
			check(t, t.Context(), "/ready", passive, false)
			if calls != 1 {
				t.Fatalf("origin round trips = %d, want one", calls)
			}
		})
	}
}
