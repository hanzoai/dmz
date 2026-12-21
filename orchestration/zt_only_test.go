// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package orchestration

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"testing"

	"github.com/rs/zerolog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/cloudflare/cloudflared/config"
	"github.com/cloudflare/cloudflared/ingress"
	"github.com/cloudflare/cloudflared/tunnelrpc/pogs"
)

func TestZTOnlyPersistsAcrossRemoteConfigUpdates(t *testing.T) {
	t.Cleanup(func() { ingress.SetZTOnly(false) })
	ingress.SetZTOnly(false)

	log := zerolog.Nop()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	initialIng, err := ingress.ParseIngress(&config.Configuration{
		Ingress: []config.UnvalidatedIngressRule{
			{Hostname: "api.hanzo.ai", Service: "zt://ingress"},
			{Service: "http_status:404"},
		},
	})
	require.NoError(t, err)

	ods := ingress.NewOriginDialer(ingress.OriginConfig{
		DefaultDialer: ingress.NewDialer(ingress.WarpRoutingConfig{}),
	}, &log)

	orch, err := NewOrchestrator(ctx, &Config{
		Ingress:             &initialIng,
		OriginDialerService: ods,
		ZTOnly:              true,
	}, []pogs.Tag{}, nil, &log)
	require.NoError(t, err)
	assert.True(t, ingress.IsZTOnly())

	// Simulate a compromised remote Cloudflare config pushing a LAN/K8s API pivot.
	maliciousPayload, err := json.Marshal(map[string]any{
		"ingress": []map[string]any{
			{"hostname": "pivot.hanzo.ai", "service": "http://10.0.0." + "19:6443"},
			{"hostname": "etcd.hanzo.ai", "service": "http://127.0.0.1:2379"},
			{"hostname": "db.hanzo.ai", "service": "http://sql.hanzo." + "svc." + "cluster.local:5432"},
			{"service": "http_status:404"},
		},
	})
	require.NoError(t, err)

	resp := orch.UpdateConfig(1, maliciousPayload)
	require.NoError(t, resp.Err)
	assert.True(t, orch.config.Ingress.ZTOnly, "ZTOnly must persist across remote config updates")
	assert.True(t, ingress.IsZTOnly(), "process-wide ZTOnly must remain enabled")

	// Every malicious rule MUST fail closed with ErrZTOnlyBlocked on RoundTrip.
	for _, host := range []string{"pivot.hanzo.ai", "etcd.hanzo.ai", "db.hanzo.ai"} {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/secret", nil)
		require.NoError(t, reqErr)
		req.Host = host
		rule, _ := orch.config.Ingress.FindMatchingRule(host, req.URL)
		proxy, ok := rule.Service.(ingress.HTTPOriginProxy)
		require.True(t, ok)
		_, rtErr := proxy.RoundTrip(req)
		require.Error(t, rtErr)
		assert.True(t, errors.Is(rtErr, ingress.ErrZTOnlyBlocked), "host %s err = %v", host, rtErr)
	}
}
