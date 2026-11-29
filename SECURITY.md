# Security policy

## Reporting
Report vulnerabilities privately to the maintainer (use the repository's private security advisory feature, or contact the maintainer directly). Do not open public issues for exploitable bugs. Include version (`osintmap version`), steps to reproduce and impact.

## Scope and design
- Passive by default. Network contact with the target only happens with `--probe`, which refuses non-public destinations and follows no redirects.
- The dashboard binds to 127.0.0.1, validates the Host header and sends restrictive security headers. It has read-only GET/HEAD views plus explicit state-changing endpoints for scans, notes, finding-status overrides, report archiving and exports. Mutating endpoints are restricted to an allow-list and require the `X-OSINTMAP-CSRF: 1` header; the dashboard has no user authentication, so access is limited to the local machine and current OS account.
- Leak-provider lookups are opt-in and send the domain/addresses to third parties (see README); passwords are never stored.
- Data (snapshots, reports, caches) is written readable only by the current user (0600/0700). On Windows this relies on directory ACLs.
- API keys live in the config file (created 0600). Do not commit it.

## Known limitations
See `docs/v2/SECURITY_REPORT.md`, `docs/v2/HARDENING_REPORT.md` and
`docs/v2/KNOWN_ISSUES.md`.
`govulncheck` was run and reported no vulnerabilities; `staticcheck` v0.8.2 was
run with no findings. CI workflows were not executed on GitHub, and
Windows/macOS were not exercised.

Phase 5–11 add local, offline case workspaces with private 0700/0600 modes,
manifest verification, archive path validation (no arbitrary extraction),
secret-redacted reproducibility manifests, and secret scanning of generated
reports. No software is free of bugs; this policy makes no guarantee of completeness.


## Windows File Permissions

On Windows, `os.Chmod` is advisory (no NTFS ACLs set). Reports may be readable by other local users. Restrict manually:

    icacls "C:\osintmap\reports" /inheritance:r /grant:r "%USERNAME%:(OI)(CI)F"

## Final redesign security notes

- The redesigned HTML report remains fully offline: only inline style/script and
  `data:` images are permitted by its CSP; there are no external `src`/`href`
  assets, fonts, analytics or tracking.
- The dashboard keeps loopback-only binding, Host-header allow-listing,
  GET/HEAD read views and explicit allow-listed mutation endpoints guarded by
  the `X-OSINTMAP-CSRF: 1` header. It is not read-only: it can start scans,
  create notes, update finding status, archive reports and create exports.
  Security headers are set before early rejection responses.
- Read endpoints reuse existing snapshot data; scan and mutation endpoints
  are separately gated and are not described as read-only.
- Charts and SVG are generated from numeric data with escaped labels; the UI
  uses only `textContent`/`createTextNode` for untrusted values.
- CSV sanitisation is export-only; original evidence bytes are unchanged.
- Theme selection is stored in `localStorage` only and never affects evidence.
