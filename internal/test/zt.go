// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package test

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	hzfabric "hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"
)

// PurePQTestPKI provides fresh ML-DSA-65 identities for an isolated test.
func PurePQTestPKI(t *testing.T, dnsNames ...string) (caPool *x509.CertPool, serverCert, clientCert tls.Certificate) {
	t.Helper()
	caKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "hanzo-dmz-test-pq-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	signLeaf := func(serial int64, cn string, names []string, eku x509.ExtKeyUsage) tls.Certificate {
		k, genErr := mldsa.GenerateKey(mldsa.MLDSA65())
		require.NoError(t, genErr)
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{eku},
			DNSNames:     names,
		}
		der, createErr := x509.CreateCertificate(rand.Reader, tmpl, caCert, k.Public(), caKey)
		require.NoError(t, createErr)
		leaf, parseErr := x509.ParseCertificate(der)
		require.NoError(t, parseErr)
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}
	}

	serverCert = signLeaf(2, hzfabric.MeshInternalSNI, append([]string{hzfabric.MeshInternalSNI}, dnsNames...), x509.ExtKeyUsageServerAuth)
	clientCert = signLeaf(3, hzfabric.MeshInternalSNI, []string{hzfabric.MeshInternalSNI}, x509.ExtKeyUsageClientAuth)
	return caPool, serverCert, clientCert
}

// ZTEndpoint is a single named test service. Its caller and server verify
// each other over ML-KEM-1024 TLS 1.3. Callers never supply a network target.
type ZTEndpoint struct {
	net.Listener
	service string
	client  *tls.Config
}

func NewZTEndpoint(t *testing.T, service string) *ZTEndpoint {
	t.Helper()
	roots, server, client := PurePQTestPKI(t, service+".zt")
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = raw.Close() })
	return &ZTEndpoint{
		Listener: tls.NewListener(raw, zaptransport.PurePQTLSConfig(&tls.Config{
			Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		})),
		service: service,
		client: zaptransport.PurePQTLSConfig(&tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{client}, ServerName: service + ".zt",
		}),
	}
}

func (e *ZTEndpoint) Dial(ctx context.Context, name string) (net.Conn, error) {
	if name != e.service {
		return nil, fmt.Errorf("unexpected test ZT service %q", name)
	}
	d := tls.Dialer{Config: e.client}
	return d.DialContext(ctx, "tcp", e.Addr().String())
}
