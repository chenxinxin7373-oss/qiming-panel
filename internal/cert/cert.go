// Package cert is the ACME certificate orchestration surface.
// v0.2 only — this file intentionally contains interfaces and TODOs,
// no implementation (ADR-001). v0.1 must not import an ACME client.
package cert

import (
	"context"
	"time"
)

// Manager arranges ACME issuance / renewal and distribution to Agents.
// It never implements ACME itself: use an ACME client library (e.g. lego)
// behind this interface in v0.2.
type Manager interface {
	// Issue requests a certificate for domain via DNS-01 (provider pluggable).
	Issue(ctx context.Context, domain string) error
	// Renew renews certificates expiring within the given window.
	Renew(ctx context.Context, within time.Duration) error
	// List returns known certificates and their expiry.
	List(ctx context.Context) ([]Certificate, error)
}

type Certificate struct {
	Domain   string
	Issuer   string
	NotAfter time.Time
}

// TODO(v0.2): implement Manager with lego + DNS-01 providers, distribute
// the issued cert to Agents, and alert on expiry.
