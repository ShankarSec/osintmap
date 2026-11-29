// Package auth performs independent, offline-testable SPF and DMARC
// evaluation of one message and emits every finding through the shared
// internal/scoring framework (RiskFactor + Evidence + Confidence + Severity +
// explanation). It deliberately reuses the existing DKIM verifier instead of
// reimplementing it.
//
// All DNS access goes through the Resolver interface so the evaluators are
// deterministic and never require network access in tests.
package auth

import (
	"context"
	"net"
	"strings"
	"time"
)

// Resolver is the minimal DNS surface used by SPF and DMARC. A nil resolver
// is never used: callers that want independent evaluation inject one.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupIP(ctx context.Context, network, name string) ([]net.IP, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// DNSResolver is the production Resolver backed by net.Resolver.
type DNSResolver struct {
	R *net.Resolver
}

func (d DNSResolver) resolver() *net.Resolver {
	if d.R != nil {
		return d.R
	}
	return net.DefaultResolver
}

func (d DNSResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	return d.resolver().LookupTXT(ctx, name)
}

func (d DNSResolver) LookupIP(ctx context.Context, network, name string) ([]net.IP, error) {
	return d.resolver().LookupIP(ctx, network, name)
}

func (d DNSResolver) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	return d.resolver().LookupMX(ctx, name)
}

func (d DNSResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return d.resolver().LookupAddr(ctx, addr)
}

// Bounds from RFC 7208 §4.6.4 and §4.6.5. They are deliberately small so a
// hostile record cannot turn one message into an unbounded lookup chain.
const (
	MaxDNSQueries  = 10
	MaxVoidLookups = 2
	MaxIncludes    = 10
	DefaultTimeout = 5 * time.Second
)

// normalizeDomain is the single place where DNS names are canonicalised for
// SPF/DMARC. It never emits a value used for display (evidence is defanged
// separately).
func normalizeDomain(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".")
	return s
}

// budget enforces the RFC 7208 lookup limits across a single evaluation,
// including nested include/redirect chains.
type budget struct {
	queries int
	voids   int
	depth   int
}

func (b *budget) spend() bool {
	if b.queries >= MaxDNSQueries || b.depth >= MaxIncludes {
		return false
	}
	b.queries++
	return true
}

func (b *budget) void() bool {
	b.voids++
	return b.voids > MaxVoidLookups
}

// withTimeout bounds every DNS operation. A caller-supplied shorter deadline
// always wins.
func withTimeout(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, DefaultTimeout)
}
