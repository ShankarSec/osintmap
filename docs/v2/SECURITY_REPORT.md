# Security Report — v2 (2026-11-26)

## Executed evidence

| Control | Evidence |
|---|---|
| RBAC | Server-side role from config context; client headers ignored (`securityaudit.RBAC-01`); role matrix fail-closed |
| Audit trails | Append-only audit writer with hash chain; audit errors abort mutations (Sprint 0 tests); workflow custody chain verified (`CASE-01`) |
| Evidence integrity | Tampered artifact and broken chain detected by `VerifyCase` (`EVID-01`); path traversal in custody manifest rejected |
| API security | v2 rejects POST/PUT/DELETE (`API-01`), sends version header (`API-02`), uses shared error envelope; loopback host allow-list and CSRF guard inherited |
| Rate limiting | Global/user/mutation buckets with `Retry-After`; existing Sprint 0 tests pass |
| Input validation | Bounded IOC input (8 MiB / 5000), SPF DNS limits, case ID regex, evidence ref validation (`CASE-02`) |
| File uploads | No upload endpoint exists; case import validates bundle entries and permissions |
| Path traversal | CLI verify manifest rejects unsafe relative paths; email run paths validated; evidence refs reject `/` and `..` |
| Injection | Reports HTML-escape all text (`INJ-01`); no SQL/database; no `innerHTML` in static assets |
| DoS resistance | Bounded correlation/campaign datasets and cluster groups; fuzz smoke passed 3s (387 execs, no crash) |
| Dependency/tooling | `govulncheck ./internal/... ./cmd/...` — **No vulnerabilities found**; `go vet` clean; `gofmt -l` clean |

## Executable audit

`internal/securityaudit.Run()` performs nine runtime control checks; `go test ./internal/securityaudit/...` passes all of them. This is a self-check, not an independent certification.

## Residual risks

- No real browser security testing of the dashboard.
- No Windows/macOS runtime permission testing.
- Not a multi-user authenticated system: local single-user role model only.
- staticcheck and SBOM generation are CI-only here (tools unavailable locally).
