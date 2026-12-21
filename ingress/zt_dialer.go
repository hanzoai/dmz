// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	hzfabric "hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"
)

const (
	// ZTOnlyEnvVar enables fail-closed ZT-only origin dialing via environment.
	ZTOnlyEnvVar = "DMZ_ZT_ONLY"
	// TunnelZTOnlyEnvVar is the cloudflared-compatible alias for ZTOnlyEnvVar.
	TunnelZTOnlyEnvVar = "TUNNEL_ZT_ONLY"

	defaultZTDialTimeout = 15 * time.Second
)

// ErrZTOnlyBlocked is returned fail-closed when --zt-only mode rejects a non-ZT dial.
var ErrZTOnlyBlocked = errors.New("dmz: non-zt origin dial blocked by --zt-only fail-closed policy")

var (
	ztOnlyMode atomic.Bool
	ztDialMu   sync.RWMutex
	ztDialFunc = hzfabric.DialContext
)

// SetZTOnly sets the process-wide fail-closed ZT-only enforcement flag.
func SetZTOnly(enabled bool) { ztOnlyMode.Store(enabled) }

// IsZTOnly reports whether process-wide fail-closed ZT-only mode is enabled.
func IsZTOnly() bool { return ztOnlyMode.Load() }

// ZTOnlyFromEnv reports whether DMZ_ZT_ONLY or TUNNEL_ZT_ONLY requests lockdown.
func ZTOnlyFromEnv() bool {
	for _, key := range []string{ZTOnlyEnvVar, TunnelZTOnlyEnvVar} {
		v := strings.ToLower(strings.TrimSpace(os.Getenv(key)))
		if v == "1" || v == "true" || v == "yes" || v == "on" {
			return true
		}
	}
	return false
}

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
		"zap", "zap+pq", "zap+purepq",
		"zap+zt", "zap+pq+zt", "zap+purepq+zt":
		return true
	default:
		return false
	}
}

// IsZAPScheme reports whether scheme speaks Pure-PQ ZAP-HTTP origin framing.
func IsZAPScheme(scheme string) bool {
	switch strings.ToLower(strings.TrimSpace(scheme)) {
	case "zap", "zap+pq", "zap+purepq",
		"zap+zt", "zap+pq+zt", "zap+purepq+zt":
		return true
	default:
		return false
	}
}

// ResolveZTTarget extracts the canonical logical hanzozt service name from a
// URL, host:port, or hostname. It strictly rejects IPv4/IPv6 literals,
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

// ZTDialer routes *.zt / zt:// / zap:// origin dials over hanzo.ai/fabric
// (and optional Pure-PQ mTLS 1.3 via zap-proto.io/go/transport) while
// enforcing fail-closed ZT-only lockdown when ZTOnly or IsZTOnly() is true.
type ZTDialer struct {
	ZTOnly   bool
	Fallback func(ctx context.Context, network, addr string) (net.Conn, error)
	PQTLS    *tls.Config
	Timeout  time.Duration
}

func (d *ZTDialer) effectiveZTOnly() bool { return (d != nil && d.ZTOnly) || IsZTOnly() }

// DialContext dials a ZT service via hanzo.ai/fabric with zero DNS lookup.
// Non-ZT targets are hard-rejected with ErrZTOnlyBlocked in --zt-only mode.
func (d *ZTDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if svc, ok := ResolveZTTarget(addr); ok {
		dialCtx := ctx
		var cancel context.CancelFunc
		if d != nil && d.Timeout > 0 {
			if _, hasDeadline := ctx.Deadline(); !hasDeadline {
				dialCtx, cancel = context.WithTimeout(ctx, d.Timeout)
				defer cancel()
			}
		}
		return currentFabricDial()(dialCtx, svc)
	}
	if d.effectiveZTOnly() {
		return nil, fmt.Errorf("%w: blocked %s dial to %q", ErrZTOnlyBlocked, network, addr)
	}
	if d != nil && d.Fallback != nil {
		return d.Fallback(ctx, network, addr)
	}
	timeout := defaultZTDialTimeout
	if d != nil && d.Timeout > 0 {
		timeout = d.Timeout
	}
	return (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
}

// DialPurePQContext dials through DialContext (enforcing --zt-only first) and
// wraps the stream in unconditional Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA).
func (d *ZTDialer) DialPurePQContext(ctx context.Context, network, addr string) (net.Conn, error) {
	rawConn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	host := addr
	if h, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
		host = h
	}
	tlsCfg, err := BuildPurePQTLSConfig(d.PQTLS, host)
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
	if cfg.RootCAs == nil {
		roots, err := hzfabric.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("dmz: load dual-trust cert pool: %w", err)
		}
		cfg.RootCAs = roots
	}
	files, err := hzfabric.ResolvePQTLSFiles(hzfabric.PQTLSFiles{})
	if err != nil {
		return nil, err
	}
	if len(cfg.Certificates) == 0 && files.CertFile != "" && files.KeyFile != "" {
		cert, loadErr := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
		if loadErr != nil {
			return nil, fmt.Errorf("dmz: load pure-pq client keypair: %w", loadErr)
		}
		cfg.Certificates = []tls.Certificate{cert}
	}
	if cfg.ServerName == "" && !cfg.InsecureSkipVerify {
		if files.ServerName != "" {
			cfg.ServerName = files.ServerName
		} else {
			var clientCert tls.Certificate
			if len(cfg.Certificates) > 0 {
				clientCert = cfg.Certificates[0]
			}
			cfg.ServerName = hzfabric.MeshServerName(dialHost, clientCert)
		}
	}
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
		return nil, fmt.Errorf("%w: origin %q is not a valid ZT target", ErrZTOnlyBlocked, u.String())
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
