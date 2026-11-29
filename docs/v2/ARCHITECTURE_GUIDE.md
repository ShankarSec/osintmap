# OSINTMAP 2.0 Architecture Guide

OSINTMAP remains an offline-first, dependency-free Go 1.22 application. The v2 program is additive: it introduces new packages and a versioned read-only API without changing legacy routes, case schemas or report writers.

## Layers

1. **Collection & analysis** — `internal/collect`, `internal/scan`, `internal/email`, `internal/analyze`.
2. **Shared scoring** — `internal/scoring` is authoritative. Every new detection emits `RiskFactor`, `Evidence`, `Confidence`, `Severity` and an explanation via `scoring.Engine` / `RiskAssessment`. New engines: auth, IOC quality, correlation, campaign, MITRE.
3. **Intelligence** — `internal/auth`, `internal/iocs`, `internal/correlation`, `internal/campaign`, `internal/mitre`, `internal/story`.
4. **Preservation** — `internal/evidence` (provenance, custody chain, artifact registry, integrity verifier).
5. **Presentation** — legacy `internal/report` plus new `internal/reporting`, embedded dashboard `internal/web/static`.
6. **Access** — CLI `cmd/osintmap` and HTTP `internal/web` (`/api/*` legacy, `/api/v2/*` read-only).

## Package boundaries

New handler packages never import `internal/web` (would create a cycle); `web` imports them and applies the existing global guard (host allow-list, CSRF, rate limits, RBAC). v2 rejects mutating methods itself, so `mutatingPath` was intentionally left unchanged.

## Bounded work

DNS: 10 query / 2 void / 10 include limits, 5s timeout. IOC input 8 MiB / 5000 indicators. Correlation 5000 records, campaign 3000 records and 100-member weak clusters. Case bundles use 0600 files / 0700 directories.

See `DIAGRAMS.md` for architecture, module, data-flow, ER and sequence diagrams.
