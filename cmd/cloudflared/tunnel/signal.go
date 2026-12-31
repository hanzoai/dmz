package tunnel

import (
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
)

// DefaultDrainDelay is the default grace window between flipping /ready to 503
// on SIGTERM/SIGINT and closing active connections / tunnel registrations.
const DefaultDrainDelay = 15 * time.Second

// DrainDelayFromEnv parses DMZ_DRAIN_DELAY (default 15s; "0" disables delay).
func DrainDelayFromEnv() time.Duration {
	raw := strings.TrimSpace(os.Getenv("DMZ_DRAIN_DELAY"))
	if raw == "" {
		return DefaultDrainDelay
	}
	if raw == "0" {
		return 0
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return DefaultDrainDelay
	}
	return d
}

// waitForSignal closes graceShutdownC to indicate that we should start graceful shutdown sequence
func waitForSignal(graceShutdownC chan struct{}, logger *zerolog.Logger) {
	waitForSignalWithDrain(graceShutdownC, 0, nil, logger)
}

// waitForSignalWithDrain catches SIGTERM/SIGINT, immediately invokes
// onDrainStart (flipping /ready to 503), holds active traffic for drainDelay
// (unless interrupted by a second signal), and only then closes graceShutdownC.
func waitForSignalWithDrain(graceShutdownC chan struct{}, drainDelay time.Duration, onDrainStart func(), logger *zerolog.Logger) {
	signals := make(chan os.Signal, 10)
	signal.Notify(signals, syscall.SIGTERM, syscall.SIGINT)
	defer signal.Stop(signals)

	closeOnce := func() {
		select {
		case <-graceShutdownC:
		default:
			close(graceShutdownC)
		}
	}

	select {
	case s := <-signals:
		if onDrainStart != nil {
			onDrainStart()
		}
		if drainDelay > 0 {
			logger.Info().
				Str("signal", s.String()).
				Dur("drainDelay", drainDelay).
				Msg("SIGTERM/SIGINT received: /ready flipped to 503, draining in-flight connections before shutdown")
			timer := time.NewTimer(drainDelay)
			defer timer.Stop()
			select {
			case <-timer.C:
			case s2 := <-signals:
				logger.Warn().Str("signal", s2.String()).Msg("Second shutdown signal received during drain; terminating drain window early")
			case <-graceShutdownC:
				return
			}
		} else {
			logger.Info().Msgf("Initiating graceful shutdown due to signal %s ...", s)
		}
		closeOnce()
	case <-graceShutdownC:
		if onDrainStart != nil {
			onDrainStart()
		}
	}
}
