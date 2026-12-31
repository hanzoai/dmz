// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/ingress"
)

func TestDrainDelayFromEnv(t *testing.T) {
	t.Setenv("DMZ_DRAIN_DELAY", "")
	assert.Equal(t, DefaultDrainDelay, DrainDelayFromEnv())
	assert.Equal(t, 15*time.Second, DrainDelayFromEnv())

	t.Setenv("DMZ_DRAIN_DELAY", "50ms")
	assert.Equal(t, 50*time.Millisecond, DrainDelayFromEnv())

	t.Setenv("DMZ_DRAIN_DELAY", "0")
	assert.Equal(t, time.Duration(0), DrainDelayFromEnv())

	t.Setenv("DMZ_DRAIN_DELAY", "-5s")
	assert.Equal(t, DefaultDrainDelay, DrainDelayFromEnv())

	t.Setenv("DMZ_DRAIN_DELAY", "not-a-duration")
	assert.Equal(t, DefaultDrainDelay, DrainDelayFromEnv())
}

func TestServeGracefulDrainFlipsReady503AndCompletesInFlight(t *testing.T) {
	t.Setenv("DMZ_DRAIN_DELAY", "120ms")

	inFlightStarted := make(chan struct{})
	releaseInFlight := make(chan struct{})

	originLn := newTestPipeListener()
	defer func() { _ = originLn.Close() }()
	originSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/slow" {
				close(inFlightStarted)
				<-releaseInFlight
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "done:"+r.URL.Path)
		}),
	}
	go func() { _ = originSrv.Serve(originLn) }()
	defer func() { _ = originSrv.Close() }()

	restore := ingress.SetZTFabricDialerForTest(func(context.Context, string) (net.Conn, error) {
		return originLn.Dial()
	})
	defer restore()

	edgeLn := newTestPipeListener()
	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- Run(ctx, Config{
			Driver:   "vpc",
			Origin:   "zt://ingress",
			Listener: ListenerFunc(func(context.Context) (net.Listener, error) { return edgeLn, nil }),
		})
	}()

	client := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: func(context.Context, string, string) (net.Conn, error) { return edgeLn.Dial() },
		},
	}

	// 1. Before shutdown, /ready returns 200 OK with draining=false.
	resp, err := client.Get("http://api.hanzo.ai/ready")
	require.NoError(t, err)
	var readyBody struct {
		Ready    bool   `json:"ready"`
		Draining bool   `json:"draining"`
		Driver   string `json:"driver"`
	}
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&readyBody))
	_ = resp.Body.Close()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.True(t, readyBody.Ready)
	assert.False(t, readyBody.Draining)

	// 2. Start an in-flight request before SIGTERM/cancel.
	type slowResult struct {
		status int
		body   string
		err    error
	}
	slowCh := make(chan slowResult, 1)
	go func() {
		r, rerr := client.Get("http://api.hanzo.ai/slow")
		if rerr != nil {
			slowCh <- slowResult{err: rerr}
			return
		}
		b, _ := io.ReadAll(r.Body)
		_ = r.Body.Close()
		slowCh <- slowResult{status: r.StatusCode, body: string(b)}
	}()
	<-inFlightStarted

	// 3. Trigger shutdown (SIGTERM -> ctx cancel).
	shutdownAt := time.Now()
	cancel()

	// 4. /ready MUST immediately flip to 503 Service Unavailable with draining=true.
	require.Eventually(t, func() bool {
		r, rerr := client.Get("http://api.hanzo.ai/ready")
		if rerr != nil {
			return false
		}
		defer func() { _ = r.Body.Close() }()
		if r.StatusCode != http.StatusServiceUnavailable {
			return false
		}
		var rb struct {
			Ready    bool `json:"ready"`
			Draining bool `json:"draining"`
		}
		if json.NewDecoder(r.Body).Decode(&rb) != nil {
			return false
		}
		return !rb.Ready && rb.Draining
	}, 100*time.Millisecond, 5*time.Millisecond, "/ready must immediately flip to 503 during drain")

	// 5. Active traffic continues to be served during the drain window.
	midResp, err := client.Get("http://api.hanzo.ai/during-drain")
	require.NoError(t, err)
	midBody, _ := io.ReadAll(midResp.Body)
	_ = midResp.Body.Close()
	assert.Equal(t, http.StatusOK, midResp.StatusCode)
	assert.Equal(t, "done:/during-drain", string(midBody))

	// 6. Release the in-flight request; it must complete with HTTP 200.
	close(releaseInFlight)
	slowRes := <-slowCh
	require.NoError(t, slowRes.err)
	assert.Equal(t, http.StatusOK, slowRes.status)
	assert.Equal(t, "done:/slow", slowRes.body)

	// 7. Server shuts down cleanly only AFTER DMZ_DRAIN_DELAY has elapsed.
	require.NoError(t, <-errCh)
	assert.GreaterOrEqual(t, time.Since(shutdownAt), 100*time.Millisecond, "Server.Shutdown must wait for DMZ_DRAIN_DELAY")
}
