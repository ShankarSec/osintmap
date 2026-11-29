# OSINTMAP 2.0 Migration Guide

## Upgrading from the Sprint 0–6 workspace

No data migration is required. All v2 state is additive:

- `auth_independent` is an `omitempty` field in email results, present only when `Options.AuthResolver` is set.
- `workflow.json` is a new per-case sidecar; legacy `case.json`/`manifest.json` are untouched.
- `/api/v2/*` is a new read-only route group; `/api/*` responses are byte-identical.
- Dashboard v2 views are new static assets and nav entries. Four legacy nav entries (Command Center, Report Library, Constellation, Evidence) now delegate to v2 renderers; the legacy loaders remain defined but are not reachable (`app.js:121-124`). See `DASHBOARD_GUIDE.md`.
- CI/CD files and Makefile targets are new; build scripts are unchanged.

## Downgrade / rollback

Remove the new packages (`auth`, `iocs`, `correlation`, `campaign`, `story`, `evidence` extensions, `mitre`, `apiv2`, `reporting`, `cases`, `securityaudit`) and the additive web wiring. No stored data is rewritten, so rollback is filesystem-only.

## Known blockers to a "final release" label

1. Browser UI validation not performed.
2. Windows/macOS runtime execution not performed (cross-compilation did pass).
3. GitHub Actions workflows not executed remotely.
4. staticcheck and SBOM generation unavailable locally.
5. ~~`go test ./...` at root fails because of archived snapshot directories.~~ **RESOLVED 2026-11-26:** the archived directories are absent and `go test ./...` passes for all 54 packages.

See `KNOWN_ISSUES.md` for the full register.
