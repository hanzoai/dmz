package metrics_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/metrics"
	"github.com/cloudflare/cloudflared/tunnelstate"
)

func mockRequest(t *testing.T, readyServer *metrics.ReadyServer) (int, uint) {
	t.Helper()

	var readyreadyConnections struct {
		Status           int       `json:"status"`
		ReadyConnections uint      `json:"readyConnections"`
		ConnectorID      uuid.UUID `json:"connectorId"`
	}
	rec := httptest.NewRecorder()
	readyServer.ServeHTTP(rec, nil)

	decoder := json.NewDecoder(rec.Body)
	err := decoder.Decode(&readyreadyConnections)
	require.NoError(t, err)
	return rec.Code, readyreadyConnections.ReadyConnections
}

func TestReadinessEventHandling(t *testing.T) {
	nopLogger := zerolog.Nop()
	tracker := tunnelstate.NewConnTracker(&nopLogger)
	rs := metrics.NewReadyServer(uuid.Nil, tracker, nil, nil)

	// start not ok
	code, readyConnections := mockRequest(t, rs)
	assert.NotEqualValues(t, http.StatusOK, code)
	assert.Zero(t, readyConnections)

	// one connected => ok
	tracker.OnTunnelEvent(connection.Event{
		Index:     1,
		EventType: connection.Connected,
	})
	code, readyConnections = mockRequest(t, rs)
	assert.EqualValues(t, http.StatusOK, code)
	assert.EqualValues(t, 1, readyConnections)

	// another connected => still ok
	tracker.OnTunnelEvent(connection.Event{
		Index:     2,
		EventType: connection.Connected,
	})
	code, readyConnections = mockRequest(t, rs)
	assert.EqualValues(t, http.StatusOK, code)
	assert.EqualValues(t, 2, readyConnections)

	// one reconnecting => still ok
	tracker.OnTunnelEvent(connection.Event{
		Index:     2,
		EventType: connection.Reconnecting,
	})
	code, readyConnections = mockRequest(t, rs)
	assert.EqualValues(t, http.StatusOK, code)
	assert.EqualValues(t, 1, readyConnections)

	// Regression test for TUN-3777
	tracker.OnTunnelEvent(connection.Event{
		Index:     1,
		EventType: connection.RegisteringTunnel,
	})
	code, readyConnections = mockRequest(t, rs)
	assert.NotEqualValues(t, http.StatusOK, code)
	assert.Zero(t, readyConnections)

	// other connected then unregistered  => not ok
	tracker.OnTunnelEvent(connection.Event{
		Index:     1,
		EventType: connection.Connected,
	})
	code, readyConnections = mockRequest(t, rs)
	assert.EqualValues(t, http.StatusOK, code)
	assert.EqualValues(t, 1, readyConnections)
	tracker.OnTunnelEvent(connection.Event{
		Index:     1,
		EventType: connection.Unregistering,
	})
	code, readyConnections = mockRequest(t, rs)
	assert.NotEqualValues(t, http.StatusOK, code)
	assert.Zero(t, readyConnections)

	// other disconnected => not ok
	tracker.OnTunnelEvent(connection.Event{
		Index:     1,
		EventType: connection.Disconnected,
	})
	code, readyConnections = mockRequest(t, rs)
	assert.NotEqualValues(t, http.StatusOK, code)
	assert.Zero(t, readyConnections)
}

func TestReadinessFailsWhenFabricUnhealthy(t *testing.T) {
	nopLogger := zerolog.Nop()
	tracker := tunnelstate.NewConnTracker(&nopLogger)
	healthy := false
	rs := metrics.NewReadyServer(uuid.Nil, tracker, func() (bool, string) {
		if !healthy {
			return false, "fabric: waiting for the controller: context deadline exceeded"
		}
		return true, ""
	}, nil)

	tracker.OnTunnelEvent(connection.Event{
		Index:     1,
		EventType: connection.Connected,
	})

	rec := httptest.NewRecorder()
	rs.ServeHTTP(rec, nil)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var resp struct {
		Status           int    `json:"status"`
		ReadyConnections uint   `json:"readyConnections"`
		FabricReady      bool   `json:"fabricReady"`
		FabricError      string `json:"fabricError"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, http.StatusServiceUnavailable, resp.Status)
	assert.EqualValues(t, 1, resp.ReadyConnections)
	assert.False(t, resp.FabricReady)
	assert.Contains(t, resp.FabricError, "waiting for the controller")

	healthy = true
	rec = httptest.NewRecorder()
	rs.ServeHTTP(rec, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
}

func TestReadinessFlips503ImmediatelyWhenDraining(t *testing.T) {
	nopLogger := zerolog.Nop()
	tracker := tunnelstate.NewConnTracker(&nopLogger)
	rs := metrics.NewReadyServer(uuid.Nil, tracker, func() (bool, string) {
		return true, ""
	}, nil)

	tracker.OnTunnelEvent(connection.Event{
		Index:     1,
		EventType: connection.Connected,
	})

	rec := httptest.NewRecorder()
	rs.ServeHTTP(rec, nil)
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.False(t, rs.IsDraining())

	// Flipping draining immediately returns 503 even while tunnel connections are active.
	rs.SetDraining(true)
	assert.True(t, rs.IsDraining())

	rec = httptest.NewRecorder()
	rs.ServeHTTP(rec, nil)
	assert.Equal(t, http.StatusServiceUnavailable, rec.Code)

	var resp struct {
		Status           int  `json:"status"`
		ReadyConnections uint `json:"readyConnections"`
		Draining         bool `json:"draining"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &resp))
	assert.Equal(t, http.StatusServiceUnavailable, resp.Status)
	assert.EqualValues(t, 1, resp.ReadyConnections)
	assert.True(t, resp.Draining)
}
