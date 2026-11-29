# Hardening Report — v2

## Changes made in Sprints 7–21

1. **Versioned read-only API** — all v2 endpoints are GET-only, reducing the mutation surface. The global guard's `mutatingPath` was deliberately not widened.
2. **Defang at every output** — MITRE mappings, report sections, v2 records and dashboard views pass through `internal/defang` or `textContent`; tests assert no live URL/domain leaks.
3. **Bounded computation** — scale benchmarks informed explicit caps (5000 IOCs, 5000 correlation records, 3000 campaign records, cluster group 100).
4. **Workflow custody** — case state changes append hash-chained events in a sidecar; illegal transitions are rejected before persistence.
5. **Executable audit** — `internal/securityaudit` turns security claims into runnable checks.
6. **Supply chain** — workflows add govulncheck, staticcheck, dependency review, SBOM generation and fuzz smoke.

## Controls verified as unchanged

Legacy RBAC, audit write-error propagation, rate limiting, scan locking, error envelope, private file modes, attachment safety and defanging remain intact and covered by their existing tests.

## Not hardened here (explicit)

- Browser-side CSP behaviour was not exercised in a real browser.
- Windows ACL semantics were not exercised on Windows.
- No independent penetration test was performed.
