package scan

import (
	"context"
	"time"

	"osintmap/internal/collect"
	"osintmap/internal/config"
	"osintmap/internal/logger"
	"osintmap/internal/model"
)

const fallbackResolverAddr = "1.1.1.1"

// newFallback builds the public fallback resolver (replaceable in tests).
var newFallback = func(timeout time.Duration) (collect.Resolver, collect.Resolver) {
	return collect.NewResolver(fallbackResolverAddr, timeout), collect.NewTCPResolver(fallbackResolverAddr, 2*timeout)
}

// checkResolver verifies, before any lookup, that the resolver can return a
// large TXT answer (otherwise SPF records are mis-read as missing/truncated).
//
// On failure it warns and, ONLY when the user did not choose a resolver
// themselves (dns_server empty) and the public fallback passes the same
// check, switches to the fallback. The switch sends all lookups to a public
// resolver, so it is logged and recorded in the snapshot options; a failed
// fallback keeps the original resolver (switching to something equally
// broken would change nothing but where queries go).
func checkResolver(ctx context.Context, cfg config.Config, dns *collect.DNS, snap *model.Snapshot, log *logger.Logger) {
	err := dns.HealthCheck(ctx)
	if err == nil {
		snap.Options["dns_health"] = "ok"
		return
	}
	snap.Options["dns_health"] = "failed"
	log.Warnf("%v", err)
	if cfg.DNSServer != "" {
		log.Warnf("dns_server is set to %q, so it is not replaced; SPF/TXT results may be incomplete", cfg.DNSServer)
		return
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	r, tcp := newFallback(timeout)
	fb := &collect.DNS{R: r, TCP: tcp, Timeout: timeout, Log: dns.Log}
	if err2 := fb.HealthCheck(ctx); err2 != nil {
		log.Warnf("fallback resolver %s also failed: %v; keeping the system resolver", fallbackResolverAddr, err2)
		return
	}
	dns.R, dns.TCP = r, tcp
	snap.Options["dns_health"] = "fallback"
	snap.Options["dns_fallback"] = fallbackResolverAddr
	log.Warnf("switched to public resolver %s for this scan (set dns_server in the config to choose your own)", fallbackResolverAddr)
}
