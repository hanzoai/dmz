// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package ingress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/fullsailor/pkcs7"
	"github.com/go-openapi/runtime"
	"github.com/go-openapi/strfmt"
	edgeApis "github.com/hanzozt/sdk-golang/edge-apis"
	sdkzt "github.com/hanzozt/sdk-golang/zt"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"
	hzfabric "hanzo.ai/fabric"
)

const iamTokenPath = "/v1/iam/oauth/token"

type errTokenSource struct {
	err error
}

func (e errTokenSource) Token() (*oauth2.Token, error) {
	return nil, e.err
}

// ResolveIAMTokenURL computes the IAM OAuth2 token endpoint from IAM_TOKEN_URL,
// IAM_URL, IAM_ISSUER, or hanzo.ai/fabric.DefaultIAMURL, rejecting legacy
// zap-http:// schemes fail-closed.
func ResolveIAMTokenURL(iamTokenURL, iamURL, iamIssuer string) (string, error) {
	tokenURL := strings.TrimSpace(iamTokenURL)
	if tokenURL == "" {
		base := strings.TrimRight(strings.TrimSpace(iamURL), "/")
		if base == "" {
			base = strings.TrimRight(strings.TrimSpace(iamIssuer), "/")
		}
		if base == "" {
			base = hzfabric.DefaultIAMURL
		}
		tokenURL = base + iamTokenPath
	}
	u, err := url.Parse(tokenURL)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return "", fmt.Errorf("dmz/iam: invalid IAM token URL %q", tokenURL)
	}
	if IsLegacyZAPScheme(u.Scheme) {
		return "", fmt.Errorf("%w: IAM token URL %q", ErrLegacyZAPSchemeBlocked, tokenURL)
	}
	return tokenURL, nil
}

func newPurePQBootstrapHTTPClient(
	rawURL string,
	pqTLS *tls.Config,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (*http.Client, *ZAPOriginRoundTripper, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, nil, fmt.Errorf("dmz/bootstrap: invalid URL %q", rawURL)
	}
	if IsLegacyZAPScheme(u.Scheme) {
		return nil, nil, fmt.Errorf("%w: %q", ErrLegacyZAPSchemeBlocked, rawURL)
	}
	if IsZAPScheme(u.Scheme) {
		zapRT, rtErr := NewDirectZAPRoundTripper(u, pqTLS, dialFn)
		if rtErr != nil {
			return nil, nil, rtErr
		}
		return &http.Client{
			Timeout:   hzfabric.DefaultTimeout,
			Transport: zapRT,
		}, zapRT, nil
	}

	var tlsCfg *tls.Config
	if pqTLS != nil {
		tlsCfg = hzfabric.EnforcePQTLS(pqTLS.Clone())
	} else {
		roots, rootErr := hzfabric.SystemCertPool()
		if rootErr != nil {
			return nil, nil, fmt.Errorf("dmz/bootstrap: load system cert pool: %w", rootErr)
		}
		tlsCfg = hzfabric.NewPQTLSConfig(roots)
	}
	if dialFn == nil {
		dialFn = (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext
	}
	tr := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		DialContext:         dialFn,
		TLSClientConfig:     tlsCfg,
		ForceAttemptHTTP2:   true,
		MaxIdleConns:        16,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Timeout:   hzfabric.DefaultTimeout,
		Transport: tr,
	}, nil, nil
}

// NewIAMHTTPClient returns an *http.Client for minting IAM tokens. When tokenURL
// uses a Pure Native Binary PQ ZAP scheme (e.g. zap+native+pq://cloud.zt:9653/v1/iam/oauth/token
// or zap+native+pq://iam.zt:9653/v1/iam/oauth/token), requests flow natively over
// private .zt DNS + Pure-PQ mTLS 1.3 (ML-KEM-1024 + ML-DSA-65, NextProtos nil)
// using 0x82/0x83/0x84 frames. Legacy zap-http:// is rejected fail-closed.
func NewIAMHTTPClient(
	tokenURL string,
	pqTLS *tls.Config,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (*http.Client, error) {
	client, _, err := newPurePQBootstrapHTTPClient(tokenURL, pqTLS, dialFn)
	return client, err
}

// NewIAMTokenSource constructs an OAuth2 client_credentials TokenSource backed
// by Pure Native Binary PQ ZAP (when tokenURL is zap+native+pq://...) or strict
// PQ TLS 1.3 HTTPS. Legacy zap-http:// is rejected fail-closed.
func NewIAMTokenSource(
	clientID, clientSecret, tokenURL string,
	pqTLS *tls.Config,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (oauth2.TokenSource, error) {
	if strings.TrimSpace(clientID) == "" || strings.TrimSpace(clientSecret) == "" {
		return nil, fmt.Errorf("dmz/iam: IAM_CLIENT_ID and IAM_CLIENT_SECRET are required")
	}
	httpClient, err := NewIAMHTTPClient(tokenURL, pqTLS, dialFn)
	if err != nil {
		return nil, err
	}
	cc := &clientcredentials.Config{
		ClientID:     strings.TrimSpace(clientID),
		ClientSecret: strings.TrimSpace(clientSecret),
		TokenURL:     strings.TrimSpace(tokenURL),
		Scopes:       []string{"openid"},
		AuthStyle:    oauth2.AuthStyleInParams,
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, httpClient)
	return cc.TokenSource(ctx), nil
}

// NewZTControllerHTTPClient returns an *http.Client for dialing ZT_CONTROLLER_URL
// (e.g. zap+native+pq://zt-api.zt:9653) over Pure Native Binary PQ ZAP (0x82/0x83/0x84)
// and private .zt DNS, rejecting legacy zap-http:// fail-closed.
func NewZTControllerHTTPClient(
	controllerURL string,
	pqTLS *tls.Config,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (*http.Client, error) {
	client, _, err := newPurePQBootstrapHTTPClient(controllerURL, pqTLS, dialFn)
	return client, err
}

// FetchZTControllerCAs fetches /.well-known/est/cacerts from controllerURL over
// Pure Native Binary PQ ZAP (0x82/0x83) when controllerURL uses zap+native+pq://,
// or strict PQ TLS 1.3 HTTPS otherwise.
func FetchZTControllerCAs(
	ctx context.Context,
	controllerURL string,
	pqTLS *tls.Config,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) ([]*x509.Certificate, error) {
	base := strings.TrimRight(strings.TrimSpace(controllerURL), "/")
	httpClient, err := NewZTControllerHTTPClient(base, pqTLS, dialFn)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/.well-known/est/cacerts", nil)
	if err != nil {
		return nil, fmt.Errorf("dmz/zt: build est/cacerts request: %w", err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("dmz/zt: fetch %s/.well-known/est/cacerts: %w", base, err)
	}
	defer func() { _ = resp.Body.Close() }()
	encoded, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("dmz/zt: read est/cacerts body: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("dmz/zt: est/cacerts returned HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(encoded)))
	}
	certData, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	if err != nil {
		return nil, fmt.Errorf("dmz/zt: decode est/cacerts base64: %w", err)
	}
	p7, err := pkcs7.Parse(certData)
	if err != nil {
		return nil, fmt.Errorf("dmz/zt: parse est/cacerts pkcs7: %w", err)
	}
	return p7.Certificates, nil
}

// zapTlsAwareTransport adapts ZAPOriginRoundTripper to edgeApis.TlsAwareTransport
// so sdk-golang's ZT controller client speaks Pure Native Binary PQ ZAP natively
// while refusing any classical TLS downgrade.
type zapTlsAwareTransport struct {
	rt      *ZAPOriginRoundTripper
	mu      sync.RWMutex
	tlsCfg  *tls.Config
	proxyFn func(*http.Request) (*url.URL, error)
}

var _ edgeApis.TlsAwareTransport = (*zapTlsAwareTransport)(nil)

func newZAPTlsAwareTransport(rt *ZAPOriginRoundTripper, tlsCfg *tls.Config) *zapTlsAwareTransport {
	var cloned *tls.Config
	if tlsCfg != nil {
		cloned = tlsCfg.Clone()
	} else {
		cloned = &tls.Config{MinVersion: tls.VersionTLS13}
	}
	return &zapTlsAwareTransport{
		rt:     rt,
		tlsCfg: cloned,
	}
}

func (z *zapTlsAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return z.rt.RoundTrip(req)
}

func (z *zapTlsAwareTransport) GetTlsClientConfig() *tls.Config {
	z.mu.RLock()
	cfg := z.tlsCfg
	z.mu.RUnlock()
	if cfg == nil {
		return &tls.Config{MinVersion: tls.VersionTLS13}
	}
	return cfg
}

func (z *zapTlsAwareTransport) SetTlsClientConfig(cfg *tls.Config) {
	z.mu.Lock()
	if cfg != nil {
		z.tlsCfg = cfg.Clone()
		z.rt.setPQTLS(cfg)
	}
	z.mu.Unlock()
}

func (z *zapTlsAwareTransport) SetProxy(proxyFunc func(*http.Request) (*url.URL, error)) {
	z.mu.Lock()
	z.proxyFn = proxyFunc
	z.mu.Unlock()
}

func (z *zapTlsAwareTransport) GetProxy() func(*http.Request) (*url.URL, error) {
	z.mu.RLock()
	fn := z.proxyFn
	z.mu.RUnlock()
	return fn
}

func (z *zapTlsAwareTransport) CloseIdleConnections() {
	z.rt.CloseIdleConnections()
}

type zapFabricBearer struct {
	edgeApis.JwtCredentials
	src oauth2.TokenSource
}

func (b *zapFabricBearer) AuthenticateRequest(r runtime.ClientRequest, reg strfmt.Registry) error {
	t, err := b.src.Token()
	if err != nil {
		return fmt.Errorf("mint the IAM token: %w", err)
	}
	if err := b.BaseCredentials.AuthenticateRequest(r, reg); err != nil {
		return err
	}
	return r.SetHeaderParam("Authorization", "Bearer "+t.AccessToken)
}

// OpenZAPFabricContext opens a Hanzo ZT fabric context against a zap+native+pq://
// ZT_CONTROLLER_URL (e.g. zap+native+pq://zt-api.zt:9653), fetching EST CAs and
// running all /edge/client/v1 controller RPCs over Pure Native Binary PQ ZAP
// (0x82/0x83/0x84, ML-KEM-1024 + ML-DSA-65, NextProtos nil).
func OpenZAPFabricContext(
	ctx context.Context,
	controllerURL string,
	src oauth2.TokenSource,
	pqTLS *tls.Config,
	dialFn func(ctx context.Context, network, addr string) (net.Conn, error),
) (sdkzt.Context, error) {
	base := strings.TrimRight(strings.TrimSpace(controllerURL), "/")
	u, err := url.Parse(base)
	if err != nil || u.Scheme == "" || u.Hostname() == "" {
		return nil, fmt.Errorf("dmz/zt: invalid ZT_CONTROLLER_URL %q", controllerURL)
	}
	if IsLegacyZAPScheme(u.Scheme) {
		return nil, fmt.Errorf("%w: ZT_CONTROLLER_URL %q", ErrLegacyZAPSchemeBlocked, controllerURL)
	}
	if !IsZAPScheme(u.Scheme) {
		return nil, fmt.Errorf("dmz/zt: expected zap+native+pq:// ZT_CONTROLLER_URL, got %q", controllerURL)
	}

	cas, err := FetchZTControllerCAs(ctx, base, pqTLS, dialFn)
	if err != nil {
		return nil, err
	}

	var roots *x509.CertPool
	if pqTLS != nil && pqTLS.RootCAs != nil {
		roots = pqTLS.RootCAs.Clone()
	} else {
		roots, err = hzfabric.SystemCertPool()
		if err != nil {
			return nil, fmt.Errorf("dmz/zt: load system cert pool: %w", err)
		}
	}
	for _, ca := range cas {
		roots.AddCert(ca)
	}

	mergedTLS := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}
	if pqTLS != nil {
		mergedTLS = pqTLS.Clone()
		mergedTLS.RootCAs = roots
	}

	zapRT, err := NewDirectZAPRoundTripper(u, mergedTLS, dialFn)
	if err != nil {
		return nil, err
	}
	zapTr := newZAPTlsAwareTransport(zapRT, mergedTLS)

	svc, ok := ResolveZTTarget(base)
	if !ok {
		return nil, fmt.Errorf("%w: ZT_CONTROLLER_URL %q rejected", ErrNonZTOriginBlocked, base)
	}
	host := svc + hzfabric.Suffix
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	} else {
		host = net.JoinHostPort(host, defaultDirectZAPPort)
	}
	apiURL := &url.URL{
		Scheme: "https",
		Host:   host,
		Path:   "/edge/client/v1",
	}

	cred := &zapFabricBearer{src: src}
	cred.CaPool = roots

	ztx, err := sdkzt.NewContext(&sdkzt.Config{
		ZtAPI:       apiURL.String(),
		Credentials: cred,
	})
	if err != nil {
		return nil, fmt.Errorf("dmz/zt: open fabric context: %w", err)
	}
	impl := ztx.(*sdkzt.ContextImpl)
	impl.CtrlClt.ClientApiClient = edgeApis.NewClientApiClientWithConfig(&edgeApis.ApiClientConfig{
		ApiUrls: []*url.URL{apiURL},
		CaPool:  roots,
		Components: &edgeApis.Components{
			HttpClient:        edgeApis.NewHttpClient(zapTr),
			TlsAwareTransport: zapTr,
			CaPool:            roots,
		},
	})
	impl.CtrlClt.SetUseOidc(impl.CtrlClt.API.ControllerSupportsOidc())
	return ztx, nil
}

// InstallFabricZAPBootstrap wires dmz's Pure Native Binary PQ ZAP RoundTripper
// into hanzo.ai/fabric's IAM token minter and ZT controller bootstrap path so
// IAM_URL=zap+native+pq://cloud.zt:9653, IAM_TOKEN_URL=zap+native+pq://iam.zt:9653/v1/iam/oauth/token,
// and ZT_CONTROLLER_URL=zap+native+pq://zt-api.zt:9653 operate natively over
// private .zt DNS with zero hostAliases self-hairpin.
func InstallFabricZAPBootstrap() {
	tokenProvider := func() oauth2.TokenSource {
		id := strings.TrimSpace(os.Getenv("IAM_CLIENT_ID"))
		secret := strings.TrimSpace(os.Getenv("IAM_CLIENT_SECRET"))
		if id == "" || secret == "" {
			return nil
		}
		tokenURL, err := ResolveIAMTokenURL(
			os.Getenv("IAM_TOKEN_URL"),
			os.Getenv("IAM_URL"),
			os.Getenv("IAM_ISSUER"),
		)
		if err != nil {
			return errTokenSource{err: err}
		}
		src, err := NewIAMTokenSource(id, secret, tokenURL, nil, nil)
		if err != nil {
			return errTokenSource{err: err}
		}
		return src
	}
	hzfabric.SetTokenSourceProvider(tokenProvider)

	ctrlBase := strings.TrimRight(strings.TrimSpace(os.Getenv("ZT_CONTROLLER_URL")), "/")
	if ctrlBase == "" {
		return
	}
	u, err := url.Parse(ctrlBase)
	if err != nil || (!IsZAPScheme(u.Scheme) && !IsLegacyZAPScheme(u.Scheme)) {
		return
	}
	hzfabric.SetOpenerForTest(func() (sdkzt.Context, error) {
		src := tokenProvider()
		if src == nil {
			return nil, fmt.Errorf("dialing a %s service requires IAM identity (IAM_CLIENT_ID, IAM_CLIENT_SECRET)", hzfabric.Suffix)
		}
		return OpenZAPFabricContext(context.Background(), ctrlBase, src, nil, nil)
	})
}
