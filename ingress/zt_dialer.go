// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	hzfabric "hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"
)

const (
	defaultZTDialTimeout     = 8 * time.Second
	pqTLSCacheTTL            = 30 * time.Second
	fabricUnhealthyThreshold = 3
)

var (
	fabricHealthMu       sync.RWMutex
	fabricConsecFailures int
	fabricLastErr        string
)

func recordFabricDialOutcome(callerCtx context.Context, err error) {
	if err == nil {
		fabricHealthMu.Lock()
		fabricConsecFailures = 0
		fabricLastErr = ""
		fabricHealthMu.Unlock()
		return
	}
	// Caller-aborted requests do not indicate an unhealthy ZT fabric.
	if errors.Is(err, context.Canceled) && callerCtx.Err() != nil {
		return
	}
	fabricHealthMu.Lock()
	fabricConsecFailures++
	fabricLastErr = err.Error()
	fabricHealthMu.Unlock()
}

// FabricHealthy reports whether the ZT fabric origin dialer is healthy enough to
// serve public traffic. After consecutive fabric dial/authentication failures
// without a succeeding dial, it returns false so /ready fails with HTTP 503 and
// Kubernetes stops routing or recycles an unauthenticated DMZ replica.
func FabricHealthy() (bool, string) {
	fabricHealthMu.RLock()
	failures := fabricConsecFailures
	lastErr := fabricLastErr
	fabricHealthMu.RUnlock()
	if failures >= fabricUnhealthyThreshold {
		return false, lastErr
	}
	return true, ""
}

// ResetFabricHealthForTest clears recorded fabric dial health state between tests.
func ResetFabricHealthForTest() {
	fabricHealthMu.Lock()
	fabricConsecFailures = 0
	fabricLastErr = ""
	fabricHealthMu.Unlock()
}

type pqTLSCacheEntry struct {
	loadedAt time.Time
	roots    *x509.CertPool
	files    hzfabric.PQTLSFiles
	cert     tls.Certificate
	hasCert  bool
}

var (
	pqTLSCacheMu sync.RWMutex
	pqTLSCache   *pqTLSCacheEntry
)

func cachedPurePQTLSAssets(now time.Time) (*pqTLSCacheEntry, error) {
	pqTLSCacheMu.RLock()
	entry := pqTLSCache
	pqTLSCacheMu.RUnlock()
	if entry != nil && now.Sub(entry.loadedAt) < pqTLSCacheTTL {
		return entry, nil
	}

	roots, err := hzfabric.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("dmz: load dual-trust cert pool: %w", err)
	}
	files, err := hzfabric.ResolvePQTLSFiles(hzfabric.PQTLSFiles{})
	if err != nil {
		return nil, err
	}
	next := &pqTLSCacheEntry{
		loadedAt: now,
		roots:    roots,
		files:    files,
	}
	if files.CertFile != "" && files.KeyFile != "" {
		cert, loadErr := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
		if loadErr != nil {
			return nil, fmt.Errorf("dmz: load pure-pq client keypair: %w", loadErr)
		}
		next.cert = cert
		next.hasCert = true
	}

	pqTLSCacheMu.Lock()
	pqTLSCache = next
	pqTLSCacheMu.Unlock()
	return next, nil
}

// ErrNonZTOriginBlocked is returned unconditionally whenever an origin dial
// targets anything outside the Hanzo Zero Trust fabric (raw IPv4/IPv6, RFC1918
// LAN, loopback, K8s CIDRs, non-.zt DNS, unix sockets, SOCKS, or Warp routing).
var ErrNonZTOriginBlocked = errors.New("dmz: non-zt origin dial blocked; hanzoai/dmz dials hanzozt (zt://, zap*://, *.zt) exclusively")

// ErrLegacyZAPSchemeBlocked is returned unconditionally whenever legacy ZAP-HTTP
// (zap-http://, zap+http://) is configured instead of Pure Native Binary PQ ZAP
// (zap+native+pq://).
var ErrLegacyZAPSchemeBlocked = errors.New("dmz: legacy zap-http scheme blocked; use zap+native+pq://")

var (
	ztDialMu   sync.RWMutex
	ztDialFunc = hzfabric.DialContext
)

// SetZTFabricDialerForTest overrides the hanzo.ai/fabric dialer for unit tests
// and returns a restore function. Production always uses hanzo.ai/fabric.DialContext.
func SetZTFabricDialerForTest(fn func(context.Context, string) (net.Conn, error)) func() {
	ztDialMu.Lock()
	prev := ztDialFunc
	if fn != nil {
		ztDialFunc = fn
	} else {
		ztDialFunc = hzfabric.DialContext
	}
	ztDialMu.Unlock()
	return func() {
		ztDialMu.Lock()
		ztDialFunc = prev
		ztDialMu.Unlock()
	}
}

func currentFabricDial() func(context.Context, string) (net.Conn, error) {
	ztDialMu.RLock()
	fn := ztDialFunc
	ztDialMu.RUnlock()
	return fn
}

// IsZTScheme reports whether scheme explicitly selects the Hanzo ZT or ZAP origin plane.
func IsZTScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "zt", "zt+http", "zt+https",
		"zap", "zap+pq", "zap+purepq", "zap+native", "zap+native+pq",
		"zap+zt", "zap+pq+zt", "zap+purepq+zt", "zap+native+pq+zt":
		return true
	default:
		return false
	}
}

// IsLegacyZAPScheme reports whether scheme names retired ZAP-HTTP framing, which
// is unconditionally rejected fail-closed.
func IsLegacyZAPScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "zap-http", "zap+http", "zap-http+zt", "zap+http+zt":
		return true
	default:
		return false
	}
}

// IsZAPScheme reports whether scheme speaks Pure Native Binary PQ ZAP origin framing.
func IsZAPScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "zap", "zap+pq", "zap+purepq", "zap+native", "zap+native+pq",
		"zap+zt", "zap+pq+zt", "zap+purepq+zt", "zap+native+pq+zt":
		return true
	default:
		return false
	}
}

// ResolveZTTarget extracts the canonical logical hanzozt service name from a
// URL, host:port, or hostname. It unconditionally rejects IPv4/IPv6 literals,
// localhost, unix sockets, and any non-.zt dotted DNS name so compromised
// configs can never smuggle a LAN, loopback, or cluster IP through zt:// or zap://.
func ResolveZTTarget(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "unix:") || strings.HasPrefix(lower, "unix+tls:") {
		return "", false
	}

	explicitZTOrZAP := false
	hostPort := s
	if idx := strings.Index(s, "://"); idx >= 0 {
		scheme := strings.ToLower(strings.TrimSpace(s[:idx]))
		if IsLegacyZAPScheme(scheme) {
			return "", false
		}
		explicitZTOrZAP = IsZTScheme(scheme)
		hostPort = s[idx+3:]
	}
	if i := strings.IndexAny(hostPort, "/?#"); i >= 0 {
		hostPort = hostPort[:i]
	}
	if at := strings.LastIndexByte(hostPort, '@'); at >= 0 {
		hostPort = hostPort[at+1:]
	}

	host := hostPort
	if h, _, err := net.SplitHostPort(hostPort); err == nil {
		host = h
	}
	host = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(host), "]"), "[")
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if host == "" || host == "localhost" {
		return "", false
	}
	if net.ParseIP(host) != nil {
		return "", false
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", false
	}

	if hzfabric.IsHost(host) {
		svc := strings.TrimSuffix(host, hzfabric.Suffix)
		if svc == "" || svc == "localhost" || net.ParseIP(svc) != nil {
			return "", false
		}
		return svc, true
	}

	if explicitZTOrZAP {
		if svc, ok := hzfabric.ParseLogicalService(host); ok && svc != "localhost" {
			return svc, true
		}
	}
	return "", false
}

type probeKey struct{}

// WithProbeDial keeps an explicit readiness dial within its request budget.
// net/http normally detaches the dial to let later requests reuse it.
func WithProbeDial(ctx context.Context) context.Context {
	return context.WithValue(ctx, probeKey{}, ctx)
}

// ZTDialer unconditionally routes *.zt / zt:// / zap*:// origin dials over
// hanzo.ai/fabric (with optional Pure-PQ mTLS 1.3 via zap-proto.io/go/transport).
// There is no raw-TCP/LAN fallback: non-ZT targets are always rejected fail-closed.
type ZTDialer struct {
	PQTLS   *tls.Config
	Timeout time.Duration
}

// DialContext dials a ZT service via hanzo.ai/fabric with zero DNS lookup.
// Any non-ZT target is unconditionally rejected with ErrNonZTOriginBlocked.
func (d *ZTDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if probe, ok := ctx.Value(probeKey{}).(context.Context); ok {
		dial, cancel := context.WithCancel(probe)
		defer cancel()
		defer context.AfterFunc(ctx, cancel)()
		ctx = dial
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	svc, ok := ResolveZTTarget(addr)
	if !ok {
		return nil, fmt.Errorf("%w: blocked %s dial to %q", ErrNonZTOriginBlocked, network, addr)
	}
	dialCtx := ctx
	var cancel context.CancelFunc
	if d != nil && d.Timeout > 0 {
		// WithTimeout preserves a tighter caller deadline. A long request
		// budget must never extend the configured connection budget.
		dialCtx, cancel = context.WithTimeout(ctx, d.Timeout)
		defer cancel()
	}
	conn, err := currentFabricDial()(dialCtx, svc)
	recordFabricDialOutcome(ctx, err)
	return conn, err
}

// DialPurePQContext dials over hanzo.ai/fabric and wraps the stream in
// unconditional Pure-PQ mTLS 1.3 (ML-KEM-1024 + FIPS 204 ML-DSA).
func (d *ZTDialer) DialPurePQContext(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host := addr
	if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		host = h
	}
	var baseTLS *tls.Config
	if d != nil {
		baseTLS = d.PQTLS
	}
	tlsCfg, err := BuildPurePQTLSConfig(baseTLS, host)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	tlsConn := tls.Client(rawConn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		_ = rawConn.Close()
		return nil, fmt.Errorf("dmz: pure-pq tls handshake to %s: %w", addr, err)
	}
	return tlsConn, nil
}

// BuildPurePQTLSConfig resolves Hanzo Pure-PQ mTLS 1.3 credentials via
// hanzo.ai/fabric and enforces ML-KEM-1024 + ML-DSA via zap-proto.io/go/transport.
func BuildPurePQTLSConfig(base *tls.Config, dialHost string) (*tls.Config, error) {
	cfg := &tls.Config{}
	if base != nil {
		cfg = base.Clone()
	}
	var assets *pqTLSCacheEntry
	if cfg.RootCAs == nil || len(cfg.Certificates) == 0 || (cfg.ServerName == "" && !cfg.InsecureSkipVerify) {
		var err error
		assets, err = cachedPurePQTLSAssets(time.Now())
		if err != nil {
			return nil, err
		}
	}
	if cfg.RootCAs == nil {
		cfg.RootCAs = assets.roots
	}
	if len(cfg.Certificates) == 0 && assets.hasCert {
		cfg.Certificates = []tls.Certificate{assets.cert}
	}
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if assets.files.ServerName != "" {
			cfg.ServerName = assets.files.ServerName
		} else {
			var clientCert tls.Certificate
			if len(cfg.Certificates) > 0 {
				clientCert = cfg.Certificates[0]
			}
			cfg.ServerName = hzfabric.MeshServerName(dialHost, clientCert)
		}
	}
	cfg.MinVersion = tls.VersionTLS13
	cfg.NextProtos = nil
	return zaptransport.PurePQTLSConfig(cfg), nil
}

// NormalizeZTOriginURL rewrites zt://, zt+http://, zt+https:// into an
// http/https URL whose host is "<service>.zt[:port]" for net/http.Transport.
func NormalizeZTOriginURL(u *url.URL) (*url.URL, error) {
	if u == nil {
		return nil, fmt.Errorf("dmz: nil origin URL")
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	svc, ok := ResolveZTTarget(u.String())
	if !ok {
		return nil, fmt.Errorf("%w: origin %q is not a valid ZT target", ErrNonZTOriginBlocked, u.String())
	}
	out := *u
	switch scheme {
	case "zt+https", "https", "wss":
		out.Scheme = "https"
	default:
		out.Scheme = "http"
	}
	host := svc + hzfabric.Suffix
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	}
	out.Host = host
	return &out, nil
}
