package metrics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync"

	"github.com/google/uuid"

	"github.com/cloudflare/cloudflared/tunnelstate"
)

// ReadyServer serves HTTP 200 if the tunnel can serve traffic. Intended for k8s readiness checks.
type ReadyServer struct {
	clientID    uuid.UUID
	tracker     *tunnelstate.ConnTracker
	mu          sync.RWMutex
	fabricCheck func() (bool, string)
}

// NewReadyServer initializes a ReadyServer and starts listening for dis/connection events.
func NewReadyServer(
	clientID uuid.UUID,
	tracker *tunnelstate.ConnTracker,
) *ReadyServer {
	return &ReadyServer{
		clientID: clientID,
		tracker:  tracker,
	}
}

// SetFabricHealthCheck registers an origin ZT fabric health probe evaluated on /ready.
// When fn returns false, /ready answers 503 even if Cloudflare QUIC connections are up,
// preventing an unauthenticated DMZ pod from blackholing public traffic.
func (rs *ReadyServer) SetFabricHealthCheck(fn func() (bool, string)) {
	rs.mu.Lock()
	rs.fabricCheck = fn
	rs.mu.Unlock()
}

type body struct {
	Status           int       `json:"status"`
	ReadyConnections uint      `json:"readyConnections"`
	ConnectorID      uuid.UUID `json:"connectorId"`
	FabricReady      bool      `json:"fabricReady"`
	FabricError      string    `json:"fabricError,omitempty"`
}

// ServeHTTP responds with HTTP 200 if the tunnel is connected to the edge and
// the origin ZT fabric session is healthy.
func (rs *ReadyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	statusCode, readyConnections, fabricReady, fabricErr := rs.makeResponse()
	w.WriteHeader(statusCode)
	body := body{
		Status:           statusCode,
		ReadyConnections: readyConnections,
		ConnectorID:      rs.clientID,
		FabricReady:      fabricReady,
		FabricError:      fabricErr,
	}
	msg, err := json.Marshal(body)
	if err != nil {
		_, _ = fmt.Fprintf(w, `{"error": "%s"}`, err)
	}
	_, _ = w.Write(msg)
}

// This is the bulk of the logic for ServeHTTP, broken into its own pure function
// to make unit testing easy.
func (rs *ReadyServer) makeResponse() (statusCode int, readyConnections uint, fabricReady bool, fabricErr string) {
	readyConnections = rs.tracker.CountActiveConns()
	fabricReady = true
	rs.mu.RLock()
	check := rs.fabricCheck
	rs.mu.RUnlock()
	if check != nil {
		fabricReady, fabricErr = check()
	}
	if readyConnections > 0 && fabricReady {
		return http.StatusOK, readyConnections, true, ""
	}
	return http.StatusServiceUnavailable, readyConnections, fabricReady, fabricErr
}
