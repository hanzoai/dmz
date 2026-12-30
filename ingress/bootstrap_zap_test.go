// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/fullsailor/pkcs7"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	hzfabric "hanzo.ai/fabric"
	zaptransport "zap-proto.io/go/transport"

	dmztest "github.com/cloudflare/cloudflared/internal/test"
)

func genClassicalP256TestPKI(t *testing.T, dnsNames ...string) (caPool *x509.CertPool, serverCert tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "classical-p256-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	caPool = x509.NewCertPool()
	caPool.AddCert(caCert)

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	srvTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(11),
		Subject:      pkix.Name{CommonName: hzfabric.MeshInternalSNI},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     append([]string{hzfabric.MeshInternalSNI}, dnsNames...),
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, caCert, &srvKey.PublicKey, caKey)
	require.NoError(t, err)
	serverCert = tls.Certificate{Certificate: [][]byte{srvDER}, PrivateKey: srvKey}
	return caPool, serverCert
}

func TestPurePQZAPOriginEndToEnd_IAMAndZTBootstrap(t *testing.T) {
	caPool, serverCert, clientCert := dmztest.PurePQTestPKI(t, "cloud.zt", "iam.zt", "zt-api.zt")
	serverTLS := zaptransport.PurePQTLSConfig(&tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    caPool,
	})
	clientTLS := &tls.Config{
		RootCAs:      caPool,
		Certificates: []tls.Certificate{clientCert},
		ServerName:   hzfabric.MeshInternalSNI,
	}

	t.Run("mint_iam_token_over_zap_native_pq", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			iamTokenURL string
			iamURL      string
			wantAddr    string
		}{
			{
				name:     "IAM_URL cloud.zt:9653",
				iamURL:   "zap+native+pq://cloud.zt:9653",
				wantAddr: "cloud.zt:9653",
			},
			{
				name:        "IAM_TOKEN_URL iam.zt:9653",
				iamTokenURL: "zap+native+pq://iam.zt:9653/v1/iam/oauth/token",
				wantAddr:    "iam.zt:9653",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				tokenURL, err := ResolveIAMTokenURL(tc.iamTokenURL, tc.iamURL, "")
				require.NoError(t, err)

				var mu sync.Mutex
				var dialedAddr string
				var gotOpID string
				var gotBody string
				var gotCurve tls.CurveID
				var gotALPN string

				dialFn := func(_ context.Context, _, addr string) (net.Conn, error) {
					mu.Lock()
					dialedAddr = addr
					mu.Unlock()
					cPipe, sPipe := net.Pipe()
					go func() {
						defer func() { _ = sPipe.Close() }()
						tlsSrv := tls.Server(sPipe, serverTLS)
						if err := tlsSrv.Handshake(); err != nil {
							return
						}
						cs := tlsSrv.ConnectionState()
						br := bufio.NewReader(tlsSrv)
						reqFrame, err := ReadZAPFrame(br)
						if err != nil {
							return
						}
						opReq, err := DecodeNativeZAPOpRequest(reqFrame)
						if err != nil {
							return
						}
						mu.Lock()
						gotCurve = cs.CurveID
						gotALPN = cs.NegotiatedProtocol
						gotOpID = opReq.OpID
						gotBody = string(opReq.Payload)
						mu.Unlock()

						respFrame := EncodeNativeZAPOpResponse(NativeZAPOpResponse{
							Status: http.StatusOK,
							Headers: []NativeZAPHeaderPair{
								{Key: "Content-Type", Value: "application/json"},
							},
							Payload: []byte(`{"access_token":"pq-zap-iam-jwt","token_type":"Bearer","expires_in":3600}`),
						})
						_ = WriteZAPFrame(tlsSrv, respFrame)
					}()
					return cPipe, nil
				}

				src, err := NewIAMTokenSource("dmz-client", "dmz-secret", tokenURL, clientTLS, dialFn)
				require.NoError(t, err)

				tok, err := src.Token()
				require.NoError(t, err)
				assert.Equal(t, "pq-zap-iam-jwt", tok.AccessToken)

				mu.Lock()
				defer mu.Unlock()
				assert.Equal(t, tc.wantAddr, dialedAddr)
				assert.Equal(t, "POST /v1/iam/oauth/token", gotOpID)
				assert.Equal(t, tls.MLKEM1024, gotCurve)
				assert.Empty(t, gotALPN, "Pure Native Binary PQ ZAP must negotiate empty ALPN")

				form, parseErr := url.ParseQuery(gotBody)
				require.NoError(t, parseErr)
				assert.Equal(t, "client_credentials", form.Get("grant_type"))
				assert.Equal(t, "dmz-client", form.Get("client_id"))
				assert.Equal(t, "dmz-secret", form.Get("client_secret"))
				assert.Equal(t, "openid", form.Get("scope"))
			})
		}
	})

	t.Run("zt_controller_est_cacerts_over_zap_native_pq", func(t *testing.T) {
		sd, err := pkcs7.NewSignedData(nil)
		require.NoError(t, err)
		sd.AddCertificate(serverCert.Leaf)
		sd.Detach()
		p7DER, err := sd.Finish()
		require.NoError(t, err)
		estBody := base64.StdEncoding.EncodeToString(p7DER)

		var mu sync.Mutex
		var dialedAddr string
		var gotOpID string
		var gotCurve tls.CurveID

		dialFn := func(_ context.Context, _, addr string) (net.Conn, error) {
			mu.Lock()
			dialedAddr = addr
			mu.Unlock()
			cPipe, sPipe := net.Pipe()
			go func() {
				defer func() { _ = sPipe.Close() }()
				tlsSrv := tls.Server(sPipe, serverTLS)
				if err := tlsSrv.Handshake(); err != nil {
					return
				}
				cs := tlsSrv.ConnectionState()
				br := bufio.NewReader(tlsSrv)
				reqFrame, err := ReadZAPFrame(br)
				if err != nil {
					return
				}
				opReq, err := DecodeNativeZAPOpRequest(reqFrame)
				if err != nil {
					return
				}
				mu.Lock()
				gotCurve = cs.CurveID
				gotOpID = opReq.OpID
				mu.Unlock()

				respFrame := EncodeNativeZAPOpResponse(NativeZAPOpResponse{
					Status: http.StatusOK,
					Headers: []NativeZAPHeaderPair{
						{Key: "Content-Type", Value: "application/pkcs7-mime"},
					},
					Payload: []byte(estBody),
				})
				_ = WriteZAPFrame(tlsSrv, respFrame)
			}()
			return cPipe, nil
		}

		certs, err := FetchZTControllerCAs(context.Background(), "zap+native+pq://zt-api.zt:9653", clientTLS, dialFn)
		require.NoError(t, err)
		require.Len(t, certs, 1)
		assert.Equal(t, serverCert.Leaf.Subject.CommonName, certs[0].Subject.CommonName)

		mu.Lock()
		defer mu.Unlock()
		assert.Equal(t, "zt-api.zt:9653", dialedAddr)
		assert.Equal(t, "GET /.well-known/est/cacerts", gotOpID)
		assert.Equal(t, tls.MLKEM1024, gotCurve)
	})

	t.Run("reject_zap_http_fail_closed", func(t *testing.T) {
		_, err := ResolveIAMTokenURL("zap-http://iam.zt:9653/v1/iam/oauth/token", "", "")
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrLegacyZAPSchemeBlocked), "err=%v", err)

		_, err = ResolveIAMTokenURL("", "zap+http://cloud.zt:9653", "")
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrLegacyZAPSchemeBlocked), "err=%v", err)

		_, err = NewIAMTokenSource("id", "secret", "zap-http://iam.zt:9653/v1/iam/oauth/token", clientTLS, nil)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrLegacyZAPSchemeBlocked), "err=%v", err)

		_, err = FetchZTControllerCAs(context.Background(), "zap-http://zt-api.zt:9653", clientTLS, nil)
		require.Error(t, err)
		assert.True(t, errors.Is(err, ErrLegacyZAPSchemeBlocked), "err=%v", err)
	})

	t.Run("reject_classical_p256_fail_closed", func(t *testing.T) {
		p256Pool, p256SrvCert := genClassicalP256TestPKI(t, "iam.zt", "zt-api.zt")
		p256SrvTLS := &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.CurveP256},
			Certificates:     []tls.Certificate{p256SrvCert},
		}
		// Even if a caller trusts the P-256 CA, Pure-PQ ZAP MUST fail closed on P-256.
		p256ClientTLS := &tls.Config{
			RootCAs:      p256Pool,
			Certificates: []tls.Certificate{clientCert},
			ServerName:   hzfabric.MeshInternalSNI,
		}

		dialP256 := func(_ context.Context, _, _ string) (net.Conn, error) {
			cPipe, sPipe := net.Pipe()
			go func() {
				defer func() { _ = sPipe.Close() }()
				tlsSrv := tls.Server(sPipe, p256SrvTLS)
				_ = tlsSrv.Handshake()
			}()
			return cPipe, nil
		}

		src, err := NewIAMTokenSource("id", "secret", "zap+native+pq://iam.zt:9653/v1/iam/oauth/token", p256ClientTLS, dialP256)
		require.NoError(t, err)
		tok, err := src.Token()
		assert.Nil(t, tok)
		require.Error(t, err, "classical P-256 IAM server MUST be rejected fail-closed")

		certs, err := FetchZTControllerCAs(context.Background(), "zap+native+pq://zt-api.zt:9653", p256ClientTLS, dialP256)
		assert.Nil(t, certs)
		require.Error(t, err, "classical P-256 ZT controller MUST be rejected fail-closed")
		assert.False(t, strings.Contains(err.Error(), "unexpected EOF") && !strings.Contains(err.Error(), "handshake"), "unexpected error: %v", err)
	})
}
