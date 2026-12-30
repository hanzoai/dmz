// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/valyala/fasthttp"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	"hanzo.ai/fabric"
	"zap-proto.io/go/transport"
	zaphttp "zap-proto.io/http"
)

// Cloud's in-cluster IAM bootstrap is a control-plane operation. Before
// authentication there is no fabric session, so neither the public tunnel
// nor a .zt origin can be used. These constants are never supplied by a
// tunnel rule, incoming request, DNS alias, redirect, or proxy setting.
const (
	iamPeer       = "cloud.hanzo.svc.cluster.local:9653"
	iamPath       = "/v1/iam/oauth/token"
	iamEndpoint   = "zap+pq://" + iamPeer + iamPath
	iamALPN       = "zap-stream/1"
	iamHTTPMethod = 1 // Cloud sdk/plane zapStreamMethodHTTP
	iamMaxBody    = 128 << 10
	iamTimeout    = 3 * time.Second
)

// ConfigureIAMBootstrap installs the dedicated OAuth provider for an
// explicitly configured native endpoint. Leave existing HTTPS deployments on
// fabric's default provider. No change to origin authorization or routing.
func ConfigureIAMBootstrap() error {
	endpoint := strings.TrimSpace(os.Getenv("IAM_TOKEN_URL"))
	low := strings.ToLower(endpoint)
	if endpoint == "" || strings.HasPrefix(low, "https://") ||
		strings.HasPrefix(low, "zap+native://") ||
		strings.HasPrefix(low, "zap+native+pq://") ||
		strings.HasPrefix(low, "zap+native+pq+zt://") {
		return nil
	}
	provider, err := prepareIAMBootstrap(endpoint, os.Getenv("IAM_CLIENT_ID"), os.Getenv("IAM_CLIENT_SECRET"), dialIAM)
	if err != nil {
		return err
	}
	fabric.SetTokenSourceProvider(provider)
	return nil
}

func prepareIAMBootstrap(endpoint, id, secret string, dial iamDial) (func() oauth2.TokenSource, error) {
	if endpoint != iamEndpoint {
		return nil, errors.New("dmz: unsupported IAM bootstrap endpoint")
	}
	id, secret = strings.TrimSpace(id), strings.TrimSpace(secret)
	if id == "" || secret == "" {
		return nil, errors.New("dmz: missing IAM bootstrap identity")
	}
	cfg := clientcredentials.Config{
		ClientID: id, ClientSecret: secret, TokenURL: iamEndpoint,
		Scopes: []string{"openid"}, AuthStyle: oauth2.AuthStyleInParams,
	}
	client := &http.Client{
		Transport:     iamTransport{dial: dial},
		Timeout:       iamTimeout,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, client)
	source := iamTokenSource{cfg.TokenSource(ctx)}
	// The tunnel readiness check alone only confirms an edge connection.
	// Prove a cold OAuth grant before registration, then reuse its cached token.
	if _, err := source.Token(); err != nil {
		return nil, err
	}
	// Fabric requests a fresh source when an invalid session is discarded.
	// Reusing a revoked access token here could prevent all future dials.
	var used atomic.Bool
	return func() oauth2.TokenSource {
		if !used.Swap(true) {
			return source
		}
		return iamTokenSource{cfg.TokenSource(ctx)}
	}, nil
}

type iamTokenSource struct{ tokens oauth2.TokenSource }

func (s iamTokenSource) Token() (*oauth2.Token, error) {
	token, err := s.tokens.Token()
	if err != nil {
		// OAuth errors may include echoed credentials or the entire response.
		var failure iamFailure
		if errors.As(err, &failure) {
			return nil, failure
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, errors.New("dmz: IAM bootstrap timed out")
		}
		return nil, errors.New("dmz: IAM bootstrap token request failed")
	}
	return token, nil
}

// Only local diagnostic messages can be reported through an OAuth error.
type iamFailure string

func (e iamFailure) Error() string { return "dmz: IAM bootstrap " + string(e) }

type iamDial func(context.Context) (transport.Conn, error)

func dialIAM(ctx context.Context) (transport.Conn, error) {
	// Reload the projected mesh bundle at each token refresh. Trust only its
	// CA and pin the mesh SNI, even when system roots or HTTPS_PROXY are set.
	files, err := fabric.ResolvePQTLSFiles(fabric.PQTLSFiles{})
	if err != nil || files.CertFile == "" || files.KeyFile == "" || files.CAFile == "" ||
		(files.ServerName != "" && files.ServerName != fabric.MeshInternalSNI) {
		return nil, iamFailure("requires a complete mesh TLS configuration and the canonical SNI")
	}
	pair, err := tls.LoadX509KeyPair(files.CertFile, files.KeyFile)
	if err != nil {
		return nil, iamFailure("cannot load the mesh identity")
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(files.CAFile)
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		return nil, iamFailure("cannot load the mesh CA")
	}
	return transport.DialContextPurePQ(ctx, "tcp", iamPeer, &tls.Config{
		Certificates: []tls.Certificate{pair}, RootCAs: roots, ServerName: fabric.MeshInternalSNI, NextProtos: []string{iamALPN},
	})
}

type iamTransport struct{ dial iamDial }

// RoundTrip handles only the OAuth library's one client_credentials POST.
// A grant uses a single, short-lived authenticated stream and is never replayed.
func (tr iamTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		defer func() { _ = req.Body.Close() }()
	}
	if req.Method != http.MethodPost || req.URL == nil || req.URL.String() != iamEndpoint || req.Host != iamPeer ||
		req.Header.Get("Content-Type") != "application/x-www-form-urlencoded" || req.Body == nil {
		return nil, errors.New("dmz: unexpected IAM bootstrap request")
	}
	ctx, cancel := context.WithTimeout(req.Context(), iamTimeout)
	defer cancel()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	form, err := io.ReadAll(io.LimitReader(req.Body, iamMaxBody+1))
	if err != nil || len(form) == 0 || len(form) > iamMaxBody {
		return nil, errors.New("dmz: invalid IAM bootstrap form")
	}

	conn, err := tr.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	st := conn.TLS()
	if transport.VerifyPurePQTLSState(st) != nil || len(st.VerifiedChains) == 0 || len(st.LocalCertificate) == 0 ||
		st.ServerName != fabric.MeshInternalSNI || st.NegotiatedProtocol != iamALPN {
		return nil, iamFailure("requires an authenticated Pure-PQ Cloud stream")
	}
	var request fasthttp.Request
	request.Header.SetMethod(http.MethodPost)
	request.Header.SetHost("hanzo.ai") // Preserve the public IAM issuer and tenant.
	request.SetRequestURI(iamPath)
	request.Header.SetContentType("application/x-www-form-urlencoded")
	request.SetBodyRaw(form)
	frame, err := zaphttp.MarshalRequest(&request)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStream(iamHTTPMethod, frame)
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.CloseSend() }()
	return readIAMResponse(req, stream)
}

func readIAMResponse(req *http.Request, stream transport.Stream) (*http.Response, error) {
	var resp fasthttp.Response
	frame, err := stream.Recv()
	if err != nil {
		return nil, err
	}
	kind, err := zaphttp.FrameTypeOf(frame)
	if err != nil || len(frame) > iamMaxBody {
		return nil, errors.New("dmz: invalid IAM response frame")
	}
	switch kind {
	case zaphttp.FrameResponse:
		err = zaphttp.UnmarshalResponse(frame, &resp)
	case zaphttp.FrameResponseHead:
		err = zaphttp.UnmarshalResponseHead(frame, &resp)
	default:
		return nil, errors.New("dmz: unexpected IAM bootstrap response")
	}
	if err != nil {
		return nil, err
	}
	if resp.StatusCode() != http.StatusOK {
		return nil, iamFailure(fmt.Sprintf("rejected (status %d)", resp.StatusCode()))
	}
	if kind == zaphttp.FrameResponseHead {
		// The Cloud host may stream a plugin response. Require an explicit end
		// frame before accepting any OAuth body, including a complete-looking one.
		for {
			part, err := stream.Recv()
			if err != nil {
				return nil, err
			}
			typ, err := zaphttp.FrameTypeOf(part)
			if err != nil {
				return nil, err
			}
			if typ == zaphttp.FrameEnd {
				break
			}
			chunk, err := zaphttp.DataChunkOf(part)
			if err != nil || len(chunk) == 0 || len(resp.Body())+len(chunk) > iamMaxBody {
				return nil, errors.New("dmz: invalid IAM bootstrap response body")
			}
			resp.AppendBody(chunk)
		}
	}
	return &http.Response{
		StatusCode: resp.StatusCode(), Header: http.Header{"Content-Type": []string{string(resp.Header.ContentType())}},
		Body: io.NopCloser(bytes.NewReader(resp.Body())), Request: req,
	}, nil
}
