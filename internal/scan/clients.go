package scan

import (
	"path/filepath"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/config"
	"osintmap/internal/evidence"
)

// NewClients builds the HTTP and DNS clients (plus their shared evidence log)
// from the configuration. res may be nil to use the configured resolver.
func NewClients(cfg config.Config, res collect.Resolver, noCache, keepRaw bool) (*collect.HTTP, *collect.DNS, *evidence.Log) {
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	ev := evidence.NewLog()
	ev.KeepRaw = keepRaw
	var cache *collect.Cache
	if !noCache && cfg.CacheTTLMin > 0 {
		cache = collect.NewCache(filepath.Join(cfg.DataDir, "cache"), time.Duration(cfg.CacheTTLMin)*time.Minute)
	}
	h := collect.NewHTTP(timeout, cfg.UserAgent, time.Duration(cfg.RateLimitMs)*time.Millisecond, cache, ev)
	// Production scans must never follow a hostname that resolves to loopback,
	// private, link-local, CGNAT or IPv6-ULA space (DNS rebinding / SSRF).
	h.RestrictPrivate = true
	var tcp collect.Resolver
	if res == nil {
		res = collect.NewResolver(cfg.DNSServer, timeout)
		tcp = collect.NewTCPResolver(cfg.DNSServer, timeout) // only for the real resolver, never for injected fakes
	}
	return h, &collect.DNS{R: res, TCP: tcp, Timeout: timeout, Log: ev}, ev
}
