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

func TestRemoteConfigCannotPivotOutOfZTFabric(t *testing.T) {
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

	// Zero flags, zero env vars: Pure-PQ hanzozt lockdown is unconditional.
	orch, err := NewOrchestrator(ctx, &Config{
		Ingress:             &initialIng,
		OriginDialerService: ods,
	}, []pogs.Tag{}, nil, &log)
	require.NoError(t, err)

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

	for _, host := range []string{"pivot.hanzo.ai", "etcd.hanzo.ai", "db.hanzo.ai"} {
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+host+"/secret", nil)
		require.NoError(t, reqErr)
		req.Host = host
		rule, _ := orch.config.Ingress.FindMatchingRule(host, req.URL)
		proxy, ok := rule.Service.(ingress.HTTPOriginProxy)
		require.True(t, ok)
		_, rtErr := proxy.RoundTrip(req)
		require.Error(t, rtErr)
		assert.True(t, errors.Is(rtErr, ingress.ErrNonZTOriginBlocked), "host %s err = %v", host, rtErr)
	}
}
