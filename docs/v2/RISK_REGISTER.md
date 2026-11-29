# Risk Register — v2

| ID | Risk | Likelihood | Impact | Mitigation / status |
|---|---|---|---|---|
| R-01 | Claiming final production release without G8 evidence | high if ignored | critical | RC1 only; final production label withheld until the environmental gates are closed |
| R-02 | Browser UI regressions unnoticed | medium | medium | static SPA contract tests; real browser test NOT performed |
| R-03 | Windows/macOS runtime differences | medium | medium | six cross-compiles pass; runtime execution NOT performed |
| R-04 | ATT&CK mapping misread as attribution | medium | medium | "indicative" caveat in guide, code and reports |
| R-05 | Campaign over-clustering | medium | medium | strong/weak key rules, caps, stability tests |
| R-06 | Local custody hash perceived as non-repudiation | medium | high | explicit limitation in evidence guide and reports |
| R-07 | Archived snapshot dirs break root `go test ./...` | resolved | low | **RESOLVED 2026-11-26:** archived dirs absent; `go test ./...` passes for all 54 packages |
| R-08 | CI-only tools (staticcheck, SBOM, Actions) unavailable locally | certain | low | govulncheck executed locally; others recorded as unverified |
| R-09 | Large-scale workload beyond profiled bounds | medium | medium | benchmarks at requested scale points; sharding guidance in perf docs |
| R-10 | v2 API query filters misinterpret untrusted values | low | low | bounded parsing, string comparison only, no SQL |
