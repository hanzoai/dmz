//go:build !windows

package tunnel

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/metrics"
	"github.com/cloudflare/cloudflared/tunnelstate"
)

const tick = 100 * time.Millisecond

var (
	serverErr        = fmt.Errorf("server error")
	shutdownErr      = fmt.Errorf("receive shutdown")
	graceShutdownErr = fmt.Errorf("receive grace shutdown")
)

func channelClosed(c chan struct{}) bool {
	select {
	case <-c:
		return true
	default:
		return false
	}
}

func TestSignalShutdown(t *testing.T) {
	log := zerolog.Nop()

	// Test handling SIGTERM & SIGINT
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGINT} {
		graceShutdownC := make(chan struct{})

		go func(sig syscall.Signal) {
			// sleep for a tick to prevent sending signal before calling waitForSignal
			time.Sleep(tick)
			_ = syscall.Kill(syscall.Getpid(), sig)
		}(sig)

		time.AfterFunc(time.Second, func() {
			select {
			case <-graceShutdownC:
			default:
				close(graceShutdownC)
				t.Fatal("waitForSignal timed out")
			}
		})

		waitForSignal(graceShutdownC, &log)
		assert.True(t, channelClosed(graceShutdownC))
	}
}

func TestWaitForShutdown(t *testing.T) {
	log := zerolog.Nop()

	errC := make(chan error)
	graceShutdownC := make(chan struct{})
	const gracePeriod = 5 * time.Second

	contextCancelled := false
	cancel := func() {
		contextCancelled = true
	}
	var wg sync.WaitGroup

	// on, error stop immediately
	contextCancelled = false
	startTime := time.Now()
	go func() {
		errC <- serverErr
	}()
	err := waitToShutdown(&wg, cancel, errC, graceShutdownC, gracePeriod, &log)
	assert.Equal(t, serverErr, err)
	assert.True(t, contextCancelled)
	assert.False(t, channelClosed(graceShutdownC))
	assert.True(t, time.Now().Sub(startTime) < time.Second) // check that wait ended early

	// on graceful shutdown, ignore error but stop as soon as an error arrives
	contextCancelled = false
	startTime = time.Now()
	go func() {
		close(graceShutdownC)
		time.Sleep(tick)
		errC <- serverErr
	}()
	err = waitToShutdown(&wg, cancel, errC, graceShutdownC, gracePeriod, &log)
	assert.Nil(t, err)
	assert.True(t, contextCancelled)
	assert.True(t, time.Now().Sub(startTime) < time.Second) // check that wait ended early

	// with graceShutdownC closed stop right away without grace period
	contextCancelled = false
	startTime = time.Now()
	err = waitToShutdown(&wg, cancel, errC, graceShutdownC, 0, &log)
	assert.Nil(t, err)
	assert.True(t, contextCancelled)
	assert.True(t, time.Now().Sub(startTime) < time.Second) // check that wait ended early
}

func TestDrainDelayFromEnv(t *testing.T) {
	t.Setenv("DMZ_DRAIN_DELAY", "")
	assert.Equal(t, DefaultDrainDelay, DrainDelayFromEnv())
	assert.Equal(t, 15*time.Second, DrainDelayFromEnv())

	t.Setenv("DMZ_DRAIN_DELAY", "50ms")
	assert.Equal(t, 50*time.Millisecond, DrainDelayFromEnv())

	t.Setenv("DMZ_DRAIN_DELAY", "0")
	assert.Equal(t, time.Duration(0), DrainDelayFromEnv())

	t.Setenv("DMZ_DRAIN_DELAY", "invalid")
	assert.Equal(t, DefaultDrainDelay, DrainDelayFromEnv())
}

func TestSignalDrainFlipsReady503BeforeClosingShutdown(t *testing.T) {
	t.Setenv("DMZ_DRAIN_DELAY", "100ms")
	log := zerolog.Nop()
	tracker := tunnelstate.NewConnTracker(&log)
	tracker.OnTunnelEvent(connection.Event{Index: 0, EventType: connection.Connected})
	rs := metrics.NewReadyServer(uuid.Nil, tracker, func() (bool, string) { return true, "" }, nil)

	// Confirm /ready starts 200 OK.
	rec := httptest.NewRecorder()
	rs.ServeHTTP(rec, nil)
	require.Equal(t, http.StatusOK, rec.Code)

	graceShutdownC := make(chan struct{})
	drainStarted := make(chan time.Time, 1)
	done := make(chan time.Time, 1)

	go func() {
		waitForSignalWithDrain(graceShutdownC, DrainDelayFromEnv(), func() {
			rs.SetDraining(true)
			drainStarted <- time.Now()
		}, &log)
		done <- time.Now()
	}()

	time.Sleep(30 * time.Millisecond)
	require.NoError(t, syscall.Kill(syscall.Getpid(), syscall.SIGTERM))

	// /ready flips to 503 IMMEDIATELY on SIGTERM while graceShutdownC stays open.
	tStart := <-drainStarted
	rec = httptest.NewRecorder()
	rs.ServeHTTP(rec, nil)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)
	assert.False(t, channelClosed(graceShutdownC), "graceShutdownC must remain open during DMZ_DRAIN_DELAY")

	// graceShutdownC closes only after DMZ_DRAIN_DELAY elapses.
	tEnd := <-done
	assert.True(t, channelClosed(graceShutdownC))
	assert.GreaterOrEqual(t, tEnd.Sub(tStart), 85*time.Millisecond)
}
