package auth

import (
	"strings"

	"osintmap/internal/domain"
)

// Aligned reports whether an authenticated domain is aligned with the From
// domain. Strict alignment requires an exact match; relaxed alignment compares
// the registrable domain (RFC 7489 §3.1.2).
func Aligned(from, other string, strict bool) bool {
	a, b := normalizeDomain(from), normalizeDomain(other)
	if a == "" || b == "" {
		return false
	}
	if strict {
		return a == b
	}
	ra, rb := registrable(a), registrable(b)
	return ra != "" && ra == rb
}

func registrable(d string) string {
	_, sld, tld := domain.SplitSLD(normalizeDomain(strings.TrimSuffix(d, ".")))
	if sld == "" || tld == "" {
		return normalizeDomain(d)
	}
	return sld + "." + tld
}
