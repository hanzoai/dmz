// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"sort"
	"strings"
)

// CloudPreset declaratively specifies a cloud/VPC load-balancer or CDN profile
// as pure data. Every preset composes directly onto the single generic Serve
// pipeline (TCPListener + optional WithProxyProtocolV2 + Compose(gates...)).
type CloudPreset struct {
	Name          string
	DefaultListen string
	HealthPath    string
	ProxyProtoV2  bool
	TraceHeader   string
	SecretHeader  string
	SecretCI      bool
	JWTHeader     string
}

// Presets is the declarative table of built-in cloud and VPC DMZ profiles.
// Adding a new cloud or VPC requires only a 6-line data entry — zero code duplication.
var Presets = map[string]CloudPreset{
	"aws": {
		Name:          "aws",
		DefaultListen: ":8080",
		HealthPath:    "/healthz",
		ProxyProtoV2:  true,
		TraceHeader:   "X-Amzn-Trace-Id",
		SecretHeader:  "X-CloudFront-Secret",
	},
	"gcp": {
		Name:          "gcp",
		DefaultListen: ":8080",
		HealthPath:    "/healthz",
		ProxyProtoV2:  true,
		TraceHeader:   "X-Cloud-Trace-Context",
		JWTHeader:     "X-Goog-IAP-JWT-Assertion",
	},
	"azure": {
		Name:          "azure",
		DefaultListen: ":8080",
		HealthPath:    "/healthz",
		ProxyProtoV2:  true,
		TraceHeader:   "X-Azure-Ref",
		SecretHeader:  "X-Azure-FDID",
		SecretCI:      true,
	},
	"digitalocean": {
		Name:          "digitalocean",
		DefaultListen: ":8080",
		HealthPath:    "/healthz",
		ProxyProtoV2:  true,
		TraceHeader:   "X-Request-Id",
		SecretHeader:  "X-DO-Origin-Secret",
	},
	"vpc": {
		Name:          "vpc",
		DefaultListen: ":8080",
		HealthPath:    "/healthz",
		ProxyProtoV2:  false,
		TraceHeader:   "X-Request-Id",
		SecretHeader:  "X-DMZ-Secret",
	},
}

// GetPreset looks up a declarative cloud/VPC preset by name.
func GetPreset(name string) (CloudPreset, bool) {
	p, ok := Presets[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

// PresetNames returns all built-in cloud/VPC preset names in sorted order.
func PresetNames() []string {
	out := make([]string, 0, len(Presets))
	for name := range Presets {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// Gate composes the fail-closed request Gate for this preset from pure data.
func (p CloudPreset) Gate(secret, secretHeaderOverride string, requireJWT bool, extra ...Gate) Gate {
	var gates []Gate
	hdr := strings.TrimSpace(secretHeaderOverride)
	if hdr == "" {
		hdr = p.SecretHeader
	}
	if strings.TrimSpace(secret) != "" && hdr != "" {
		if p.SecretCI {
			gates = append(gates, RequireHeaderCI(hdr, secret))
		} else {
			gates = append(gates, RequireHeader(hdr, secret))
		}
	}
	if requireJWT && p.JWTHeader != "" {
		gates = append(gates, RequireCompactJWT(p.JWTHeader))
	}
	gates = append(gates, extra...)
	return AllowHealth(p.HealthPath, Compose(gates...))
}
