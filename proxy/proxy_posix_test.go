//go:build !windows

package proxy

import (
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/config"
	"github.com/cloudflare/cloudflared/ingress"
)

func TestUnixSocketOrigin(t *testing.T) {
	file, err := os.CreateTemp("", "unix.sock")
	require.NoError(t, err)
	require.NoError(t, file.Close())
	require.NoError(t, os.Remove(file.Name()))

	l, err := net.Listen("unix", file.Name())
	require.NoError(t, err)
	defer func() { _ = l.Close() }()

	api := &httptest.Server{
		Listener: l,
		Config:   &http.Server{Handler: mockAPI{}},
	}
	api.Start()
	defer api.Close()

	unvalidatedIngress := []config.UnvalidatedIngressRule{
		{
			Hostname: "unix.example.com",
			Service:  "unix:" + file.Name(),
		},
		{
			Hostname: "*",
			Service:  "http_status:404",
		},
	}
	runIngressTestScenarios(t, unvalidatedIngress, []MultipleIngressTest{{url: "http://unix.example.com", expectedError: ingress.ErrNonZTOriginBlocked}})

	origin := serveZTHTTP(t, "api", mockAPI{})
	t.Cleanup(ingress.SetZTFabricDialerForTest(origin.Dial))
	unvalidatedIngress[0].Service = "zt://api"

	tests := []MultipleIngressTest{
		{
			url:            "http://unix.example.com",
			expectedStatus: http.StatusCreated,
			expectedBody:   []byte("Created"),
		},
	}

	runIngressTestScenarios(t, unvalidatedIngress, tests)
}
