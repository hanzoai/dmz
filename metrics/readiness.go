package metrics

import (
	"encoding/json"
	"net/http"
	"sync/atomic"

	"github.com/google/uuid"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/tunnelstate"
)

// ReadyServer combines active tunnels and the most recent fabric dial outcomes.
type ReadyServer struct {
	clientID    uuid.UUID
	tracker     *tunnelstate.ConnTracker
	fabricCheck func() (bool, string)
	proxy       func() (connection.OriginProxy, error)
	checking    atomic.Bool
}

func NewReadyServer(
	clientID uuid.UUID,
	tracker *tunnelstate.ConnTracker,
	fabricCheck func() (bool, string),
	proxy func() (connection.OriginProxy, error),
) *ReadyServer {
	return &ReadyServer{clientID: clientID, tracker: tracker, fabricCheck: fabricCheck, proxy: proxy}
}

type body struct {
	Status           int       `json:"status"`
	ReadyConnections uint      `json:"readyConnections"`
	ConnectorID      uuid.UUID `json:"connectorId"`
	FabricReady      bool      `json:"fabricReady"`
	FabricError      string    `json:"fabricError,omitempty"`
	OriginReady      bool      `json:"originReady,omitempty"`
}

func (rs *ReadyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	result := body{
		Status:           http.StatusServiceUnavailable,
		ConnectorID:      rs.clientID,
		ReadyConnections: rs.tracker.CountActiveConns(),
		FabricReady:      true,
	}
	// An explicit probe may restore fabric health after a failed dial.
	// Read both signals after it returns. Ordinary probes never dial.
	probe := r != nil && r.URL != nil && r.URL.RawQuery != "" && r.URL.Query().Get("origin") == "1"
	if probe && r.Method == http.MethodGet && result.ReadyConnections > 0 {
		result.OriginReady = rs.checkOrigin(r.Context())
		result.ReadyConnections = rs.tracker.CountActiveConns()
	}
	if rs.fabricCheck != nil {
		result.FabricReady, result.FabricError = rs.fabricCheck()
	}
	if result.ReadyConnections > 0 && result.FabricReady && (!probe || result.OriginReady) {
		result.Status = http.StatusOK
	} else {
		result.OriginReady = false
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(result.Status)
	_ = json.NewEncoder(w).Encode(result)
}
