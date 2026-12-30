package metrics

import (
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"

	"github.com/google/uuid"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/tunnelstate"
)

// ReadyServer reports connected tunnels. Operator checks also verify the origin.
type ReadyServer struct {
	clientID uuid.UUID
	tracker  *tunnelstate.ConnTracker
	proxy    func() (connection.OriginProxy, error)
	checking atomic.Bool
}

// NewReadyServer initializes a ReadyServer and starts listening for dis/connection events.
func NewReadyServer(
	clientID uuid.UUID,
	tracker *tunnelstate.ConnTracker,
	proxy func() (connection.OriginProxy, error),
) *ReadyServer {
	return &ReadyServer{clientID: clientID, tracker: tracker, proxy: proxy}
}

type body struct {
	Status           int       `json:"status"`
	ReadyConnections uint      `json:"readyConnections"`
	ConnectorID      uuid.UUID `json:"connectorId"`
	OriginReady      bool      `json:"originReady,omitempty"`
}

// Ordinary liveness checks must never restart the tunnel during an IAM outage.
func (rs *ReadyServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	statusCode, readyConnections := rs.makeResponse()
	originReady := false
	if statusCode == http.StatusOK && r != nil && r.URL != nil && r.URL.RawQuery != "" && r.URL.Query().Get("origin") == "1" {
		originReady = r.Method == http.MethodGet && rs.checkOrigin(r.Context())
		statusCode, readyConnections = rs.makeResponse()
		if !originReady || statusCode != http.StatusOK {
			originReady = false
			statusCode = http.StatusServiceUnavailable
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	body := body{
		Status:           statusCode,
		ReadyConnections: readyConnections,
		ConnectorID:      rs.clientID,
		OriginReady:      originReady,
	}
	msg, err := json.Marshal(body)
	if err != nil {
		_, _ = fmt.Fprintf(w, `{"error": "%s"}`, err)
	}
	_, _ = w.Write(msg)
}

// This is the bulk of the logic for ServeHTTP, broken into its own pure function
// to make unit testing easy.
func (rs *ReadyServer) makeResponse() (statusCode int, readyConnections uint) {
	readyConnections = rs.tracker.CountActiveConns()
	if readyConnections > 0 {
		return http.StatusOK, readyConnections
	} else {
		return http.StatusServiceUnavailable, readyConnections
	}
}
