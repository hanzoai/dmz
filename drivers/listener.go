// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

// Listener is the single small transport interface for any public DMZ edge.
// Only genuinely distinct transports (TCP/TLS, ngrok, Tailscale, custom VPC
// listeners) implement Listener; all cloud presets compose directly on top.
type Listener interface {
	Listen(ctx context.Context) (net.Listener, error)
}

// ListenerFunc adapts a function to the Listener interface.
type ListenerFunc func(ctx context.Context) (net.Listener, error)

func (f ListenerFunc) Listen(ctx context.Context) (net.Listener, error) { return f(ctx) }

// TCPListener binds a standard TCP listener on addr.
func TCPListener(addr string) Listener {
	return ListenerFunc(func(ctx context.Context) (net.Listener, error) {
		return (&net.ListenConfig{}).Listen(ctx, "tcp", addr)
	})
}

// LoadTLS13 builds a strict TLS 1.3 server config when cert/key files are set.
func LoadTLS13(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" && keyFile == "" {
		return nil, nil
	}
	if certFile == "" || keyFile == "" {
		return nil, fmt.Errorf("dmz/tls: both tls-cert and tls-key are required")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("dmz/tls: load keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
	}, nil
}

// proxyV2Sig is the 12-byte HAProxy PROXY Protocol v2 binary signature.
var proxyV2Sig = [12]byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

const (
	proxyV2MaxHeaderLen = 4096
	proxyV2ReadTimeout  = 5 * time.Second
)

// WithProxyProtocolV2 wraps any net.Listener to decode HAProxy PROXY Protocol
// v2 headers (IPv4, IPv6, LOCAL) identically across AWS NLB, GCP LB, Azure
// Private Link, DigitalOcean LB, HAProxy, and any custom VPC LB. Header
// parsing happens lazily on first Read/RemoteAddr inside each connection's own
// goroutine so slow clients can never stall Accept().
func WithProxyProtocolV2(ln net.Listener) net.Listener {
	return &proxyProtoV2Listener{Listener: ln}
}

type proxyProtoV2Listener struct {
	net.Listener
}

func (l *proxyProtoV2Listener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &proxyProtoConn{
		Conn: conn,
		r:    bufio.NewReaderSize(conn, 4096),
	}, nil
}

type proxyProtoConn struct {
	net.Conn
	r          *bufio.Reader
	once       sync.Once
	remoteAddr net.Addr
	parseErr   error
}

func (c *proxyProtoConn) ensureParsed() error {
	c.once.Do(func() {
		c.remoteAddr, c.parseErr = parseProxyProtoV2Header(c.Conn, c.r)
	})
	return c.parseErr
}

func (c *proxyProtoConn) Read(p []byte) (int, error) {
	if err := c.ensureParsed(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

func (c *proxyProtoConn) RemoteAddr() net.Addr {
	_ = c.ensureParsed()
	if c.remoteAddr != nil {
		return c.remoteAddr
	}
	return c.Conn.RemoteAddr()
}

func wrapProxyProtoV2Conn(conn net.Conn) (net.Conn, error) {
	c := &proxyProtoConn{
		Conn: conn,
		r:    bufio.NewReaderSize(conn, 4096),
	}
	if err := c.ensureParsed(); err != nil {
		return nil, err
	}
	return c, nil
}

func parseProxyProtoV2Header(conn net.Conn, br *bufio.Reader) (net.Addr, error) {
	_ = conn.SetReadDeadline(time.Now().Add(proxyV2ReadTimeout))
	defer func() { _ = conn.SetReadDeadline(time.Time{}) }()

	sig, err := br.Peek(len(proxyV2Sig))
	if err != nil {
		if br.Buffered() > 0 {
			return conn.RemoteAddr(), nil
		}
		return nil, err
	}
	if !bytes.Equal(sig, proxyV2Sig[:]) {
		return conn.RemoteAddr(), nil
	}

	var hdr [16]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, fmt.Errorf("dmz/proxyv2: read header: %w", err)
	}
	verCmd := hdr[12]
	if verCmd>>4 != 0x2 {
		return nil, fmt.Errorf("dmz/proxyv2: unsupported version %#x", verCmd>>4)
	}
	cmd := verCmd & 0x0F
	famProto := hdr[13]
	addrLen := int(binary.BigEndian.Uint16(hdr[14:16]))
	if addrLen > proxyV2MaxHeaderLen {
		return nil, fmt.Errorf("dmz/proxyv2: header length %d exceeds cap", addrLen)
	}
	payload := make([]byte, addrLen)
	if addrLen > 0 {
		if _, err := io.ReadFull(br, payload); err != nil {
			return nil, fmt.Errorf("dmz/proxyv2: read payload: %w", err)
		}
	}

	switch cmd {
	case 0x0: // LOCAL
		return conn.RemoteAddr(), nil
	case 0x1: // PROXY
		switch famProto {
		case 0x11, 0x12: // AF_INET
			if len(payload) < 12 {
				return nil, fmt.Errorf("dmz/proxyv2: truncated ipv4 block (%d bytes)", len(payload))
			}
			ip := net.IP(append([]byte(nil), payload[0:4]...))
			port := int(binary.BigEndian.Uint16(payload[8:10]))
			return &net.TCPAddr{IP: ip, Port: port}, nil
		case 0x21, 0x22: // AF_INET6
			if len(payload) < 36 {
				return nil, fmt.Errorf("dmz/proxyv2: truncated ipv6 block (%d bytes)", len(payload))
			}
			ip := net.IP(append([]byte(nil), payload[0:16]...))
			port := int(binary.BigEndian.Uint16(payload[32:34]))
			return &net.TCPAddr{IP: ip, Port: port}, nil
		case 0x00:
			return conn.RemoteAddr(), nil
		default:
			return nil, fmt.Errorf("dmz/proxyv2: unsupported family/proto %#x", famProto)
		}
	default:
		return nil, fmt.Errorf("dmz/proxyv2: unsupported command %#x", cmd)
	}
}
