// Copyright 2026 Hanzo AI Inc. All Rights Reserved.
// Licensed under the Apache License, Version 2.0.

package drivers

import (
	"crypto/subtle"
	"fmt"
	"net/http"
	"strings"
)

// Gate is a pure composable request predicate evaluated before forwarding into
// the Pure-PQ hanzozt origin plane. Returning a non-nil error rejects the
// request fail-closed with 403 Forbidden.
type Gate func(*http.Request) error

// AllowAll is the identity Gate (permits every request).
var AllowAll Gate = func(*http.Request) error { return nil }

// Compose returns a Gate that evaluates all non-nil gates in order,
// short-circuiting on the first rejection.
func Compose(gates ...Gate) Gate {
	active := make([]Gate, 0, len(gates))
	for _, g := range gates {
		if g != nil {
			active = append(active, g)
		}
	}
	if len(active) == 0 {
		return AllowAll
	}
	return func(r *http.Request) error {
		for _, g := range active {
			if err := g(r); err != nil {
				return err
			}
		}
		return nil
	}
}

// RequireHeader enforces an exact constant-time header match (e.g.
// X-CloudFront-Secret, X-DO-Origin-Secret, custom VPC shared secret).
func RequireHeader(name, expected string) Gate {
	exp := []byte(strings.TrimSpace(expected))
	if len(exp) == 0 || strings.TrimSpace(name) == "" {
		return AllowAll
	}
	return func(r *http.Request) error {
		got := []byte(r.Header.Get(name))
		if subtle.ConstantTimeCompare(got, exp) != 1 {
			return fmt.Errorf("dmz: missing or invalid %s", name)
		}
		return nil
	}
}

// RequireHeaderCI enforces a constant-time case-insensitive header match
// (e.g. UUID headers like X-Azure-FDID or identities like Tailscale-User-Login).
func RequireHeaderCI(name, expected string) Gate {
	exp := []byte(strings.ToLower(strings.TrimSpace(expected)))
	if len(exp) == 0 || strings.TrimSpace(name) == "" {
		return AllowAll
	}
	return func(r *http.Request) error {
		got := []byte(strings.ToLower(strings.TrimSpace(r.Header.Get(name))))
		if subtle.ConstantTimeCompare(got, exp) != 1 {
			return fmt.Errorf("dmz: missing or invalid %s", name)
		}
		return nil
	}
}

// RequireHeaderPresent requires a non-empty value for header name.
func RequireHeaderPresent(name string) Gate {
	if strings.TrimSpace(name) == "" {
		return AllowAll
	}
	return func(r *http.Request) error {
		if strings.TrimSpace(r.Header.Get(name)) == "" {
			return fmt.Errorf("dmz: missing required header %s", name)
		}
		return nil
	}
}

// RequireCompactJWT requires a structurally valid 3-segment compact JWT in
// header name (e.g. X-Goog-IAP-JWT-Assertion).
func RequireCompactJWT(name string) Gate {
	if strings.TrimSpace(name) == "" {
		return AllowAll
	}
	return func(r *http.Request) error {
		tok := strings.TrimSpace(r.Header.Get(name))
		parts := strings.Split(tok, ".")
		if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
			return fmt.Errorf("dmz: missing or malformed JWT in %s", name)
		}
		return nil
	}
}

// AllowHealth permits GET/HEAD probes on path while applying inner to all
// other requests.
func AllowHealth(path string, inner Gate) Gate {
	p := strings.TrimSpace(path)
	if p == "" {
		p = "/healthz"
	}
	if inner == nil {
		return AllowAll
	}
	return func(r *http.Request) error {
		if r.URL.Path == p && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			return nil
		}
		return inner(r)
	}
}

// ApplyGate wraps next with fail-closed 403 Forbidden enforcement of gate.
func ApplyGate(gate Gate, next http.Handler) http.Handler {
	if gate == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := gate(r); err != nil {
			http.Error(w, err.Error(), http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
