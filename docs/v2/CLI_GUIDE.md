# OSINTMAP CLI Guide (v2 additions)

The v2 program adds no new top-level CLI command. Existing commands keep their names and output contracts.

## Relevant commands

```
osintmap verify <folder>          # SHA-256 + custody chain + artifact registry check
osintmap case ...                 # case create/show/report/export/import/verify/close/archive (live package: `internal/cases`; `internal/caseflow` is library-only)
osintmap email <dir> ...          # email analysis batch (opt-in independent auth via Go API)
osintmap version                  # prints the single build-time release version
```

## Go API entry points

Only `email.Options{AuthResolver: auth.DNSResolver{}}` is wired into the shipped binary (the CLI enables it by default). The packages `iocs`, `correlation`, `campaign`, `mitre`, `story`, `reporting` and `cases` (caseflow) are **library-only**: their code and tests are retained but they are not reachable from `./cmd/osintmap`. Do not present them as shipped integrator APIs. Their detailed status is kept in the separate audit archive, not in this installation package.

`product.Version` is a build-time-stamped `var`; `osintmap version`, the dashboard and all artefacts read the same value. Keep the RC1 label until the blocker-class gates in `KNOWN_ISSUES.md` are closed.
