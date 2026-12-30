package metrics

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog"

	"github.com/cloudflare/cloudflared/connection"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/tracing"
)

// checkOrigin uses the current tunnel rules and the normal request authorizer.
// The caller supplies no destination, headers or credentials. Concurrent checks
// cannot add work while the first request is waiting for a fabric session.
func (rs *ReadyServer) checkOrigin(parent context.Context) bool {
	if rs.proxy == nil || parent.Err() != nil || !rs.checking.CompareAndSwap(false, true) {
		return false
	}
	defer rs.checking.Store(false)
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()
	origin, err := rs.proxy()
	return err == nil && CheckOrigin(ctx, origin)
}

// CheckOrigin sends one real request through the supplied ingress. It is also
// used before registration by an isolated, non-serving copy of the binary.
func CheckOrigin(ctx context.Context, origin connection.OriginProxy) bool {
	if ctx.Err() != nil || origin == nil {
		return false
	}
	req, err := http.NewRequestWithContext(ingress.WithProbeDial(ctx), http.MethodGet, "https://api.hanzo.ai/readyz", http.NoBody)
	if err != nil {
		return false
	}
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Accept", "application/json")
	log := zerolog.Nop()
	out := &originResponse{header: make(http.Header)}
	if err := origin.ProxyHTTP(out, tracing.NewTracedHTTPRequest(req, 0, &log), false); err != nil || ctx.Err() != nil {
		return false
	}
	return out.ok && healthy(out.data)
}

// Cloud also returns component details. Only one unambiguous, top-level
// status qualifies, regardless of field order.
func healthy(data []byte) bool {
	d := json.NewDecoder(bytes.NewReader(data))
	if start, err := d.Token(); err != nil || start != json.Delim('{') {
		return false
	}
	found := false
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return false
		}
		if !strings.EqualFold(name, "status") {
			var other json.RawMessage
			if d.Decode(&other) != nil {
				return false
			}
			continue
		}
		var status string
		if found || name != "status" || d.Decode(&status) != nil || status != "ok" {
			return false
		}
		found = true
	}
	end, err := d.Token()
	return found && err == nil && end == json.Delim('}') && d.Decode(new(any)) == io.EOF
}

// Only a bounded JSON response from the origin can confirm the route. A local
// authorization response or a protocol upgrade must never count as success.
type originResponse struct {
	header http.Header
	data   []byte
	ok     bool
}

func (r *originResponse) Header() http.Header       { return r.header }
func (r *originResponse) WriteHeader(int)           { r.ok = false }
func (r *originResponse) AddTrailer(string, string) {}
func (r *originResponse) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, http.ErrNotSupported
}

func (r *originResponse) WriteRespHeaders(status int, header http.Header) error {
	kind, _, err := mime.ParseMediaType(header.Get("Content-Type"))
	if status != http.StatusOK || err != nil || kind != "application/json" {
		return http.ErrNotSupported
	}
	r.ok = true
	return nil
}

func (r *originResponse) Write(p []byte) (int, error) {
	if !r.ok || len(p) > (64<<10)-len(r.data) {
		r.ok = false
		return 0, io.ErrShortWrite
	}
	r.data = append(r.data, p...)
	return len(p), nil
}
