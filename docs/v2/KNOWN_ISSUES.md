# Known Issues — Release Candidate 1

Updated 2026-11-29 by the independent A-to-Z fix pass. Each item is marked with
the evidence that supports it. Items marked **RESOLVED** were true in an
earlier snapshot but are no longer reproducible.

## Resolved in the 2026-11-29 fix pass

- **RESOLVED:** compact DMARC records (`v=DMARC1;p=reject`) were parsed as invalid. `internal/auth/dmarc.go` now splits on `;`; regression cases added.
- **RESOLVED:** expired TLS certificates were reported as "under 14 days / 0 days left" with medium severity (`internal/analyze/analyze.go`).
- **RESOLVED:** release stamping could not change the user-facing version (`product.Version` is now a build-time-stamped `var` used by the CLI, dashboard, snapshots and user agent).
- **RESOLVED:** two release workflows both created the same GitHub release on a tag push; they are merged into one workflow with SBOM and hashes.
- **RESOLVED:** staticcheck pin could not compile on Go 1.26; pinned to v0.8.2 and all findings fixed.
- **RESOLVED:** web-triggered scans reload config from the CWD; the resolved config is now stored on the web server.
- **RESOLVED:** active HTTPS probe accepted unverified content; content is now fetched over verified TLS and unverified chain details are isolated.
- **RESOLVED:** invalid `--format` exited 0; banner polluted `--format json`; `help <command>` was ignored; destructive commands and `make clean` now require explicit confirmation / avoid data loss.
- **RESOLVED:** CSP blocked `/api/v2/docs`; CSS/JS are now same-origin external assets.
- **RESOLVED:** dashboard totals were computed from a silent 500-scan cap (`internal/web/platform_data.go`).
- **RESOLVED:** library `panic` in `ipstore.mustJSON`, discarded reproducibility verification in `final-report`, swallowed v2 JSON decode errors, divergent CSV sanitiser, unlogged request denials, byte-based UTF-8 truncation, silent 300-URL cap, inverted `case`/`cases` package names, and untested `registry`/`brand` packages.
- **STILL OPEN:** the five blocker-class environmental gates below, detection-recall validation, and the non-blocking limitations that require UI or API-surface changes (items 14–18).

## Blocker-class (prevents calling this a final production release)

1. **Browser UI validation not performed.** Static asset contract tests pass; no real browser was driven. *UNVERIFIED — no browser available in the audit environment.*
2. **Windows and macOS runtime not exercised.** Cross-compilation passed historically; permission/ACL behaviour remains unverified. *UNVERIFIED.*
3. **GitHub Actions not executed.** Workflow files exist but no remote run occurred. *UNVERIFIED.*
4. **staticcheck and SBOM generation not executed locally.** Tools were unavailable offline; CI workflows are provided. *UNVERIFIED.* (`govulncheck` **was** executed locally on 2026-11-26 → "No vulnerabilities found".)
5. **User acceptance testing not performed.** No real analyst workflow validation. *UNVERIFIED.*

## Previously reported, now RESOLVED (evidence-backed)

- ~~"`go test ./...` at repository root fails on archived directories."~~ **RESOLVED:** the archived `osintmap-sprint0/**` and `osintmap-sprint1/**` trees are absent; `go test ./...` passes for all 54 packages (2026-11-26).
- ~~"Full `go test -race ./...` across all legacy packages was not completed."~~ **RESOLVED:** `go test -race ./internal/... ./cmd/... -count=1` passed (2026-11-26).
- ~~"Browser UI validation not performed" for static contracts only.~~ Partially resolved: static asset/CSP/navigation tests pass; real-browser execution remains item 1 above.

## Verified limitations (not defects that contradict a documented contract)

1. **DKIM is opt-in.** Without `Options.DKIMLookup`, no cryptographic verification occurs and messages with a `DKIM-Signature` receive the generic "no authentication results or DKIM signature present" +5 factor (`internal/email/analyze.go:285-287`). The CLI enables a DNS lookup by default; library callers must opt in.
2. **Category caps erase within-category breadth.** Multiple high-severity findings on one asset can be clamped to the same category cap (`internal/score/score.go:43`, `internal/scoring/engine.go:145-155`). The masking is recorded via `CAP` factors and `CapsApplied`.
3. **Rounding of decayed factors.** Displayed `+N` reason points can sum to a value one point away from the category total (round-of-sums vs sum-of-rounds).
4. **Domain-level confidence is not aggregated.** `DomainAssess` emits confidence `unknown`/0 because all domain factors carry unknown confidence and `MergeConfidence` excludes them.
5. **E-mail verdict and severity use different thresholds.** Scores 25–29 are `Clean` verdict but `medium` shared severity; 59 is `Suspicious` but `high`. The verdict is authoritative for e-mail consumers.
6. **E-mail finding severity comes from a rule catalogue, not from the points that drive the score.** A 4-point `unusual-port` finding can be labelled `high`.
7. **Three score→label systems coexist** (domain 75/50/25/1; e-mail verdict 60/30; look-alike 70/45). Consumers must read the field for their domain.
8. **Look-alike signals are weighted differently** by `internal/score` (max 25 into a capped category) and `internal/lookalike` (up to 80 → "high").
9. **Independent auth assessment is informational.** `AuthIndependent` factors (including 20-point tamper detections) are attached to results but do not change the legacy 0–100 score or verdict (`internal/email/auth_v2_test.go:64-65` pins this).
10. **Detection recall is limited.** 7/11 labelled synthetic phish reach Suspicious+ and only 3/11 reach High-Risk Phishing; four named false negatives (QR-only, Google open redirect, `*.pages.dev`, WordPress login) are now asserted as an explicit known-miss contract. No production-sized labelled corpus exists.
11. **Sample regeneration is not byte-reproducible.** Wall-clock timestamps, ephemeral `httptest` ports and randomized DNS labels make `make sample` produce different bytes; the committed `SHA256SUMS.txt` proves only the frozen bytes.
12. **PDF text encoding is WinAnsi.** Characters outside Latin-1 are replaced with `?` in PDF output, including internationalized domain labels. TXT/HTML/JSON preserve them.
13. **`Doc.Bytes()` mutates page buffers** by drawing footers on each call; calling it twice on the same document yields different bytes. Current renderers call it once.
14. **v2 tables truncate at 500 rows with no pagination UI.** The API supports pagination; the v2 JavaScript module does not expose it.
15. **v2 `case_id` is collection-dependent** (scan ID for cases/mitre, domain for evidence/correlation/story, run name for e-mail collections), so counts across screens can disagree.
16. **Report archive action is server-side only.** `DELETE /api/report` exists but no UI control is wired despite `UI_PERM.archive` being declared.
17. **Rate-limit documentation corrected.** All mutations currently share the 5/minute bucket; the documented 20/minute general bucket and per-target scan bucket are not implemented (`docs/platform/03_REST_API.md` updated 2026-11-26).
18. **MITRE Center subtitle is misleading.** `v2.js:187` says "ATT&CK heatmap" while the view renders a technique count and table only; `DASHBOARD_GUIDE.md` states there is no heatmap. The library `internal/mitre` does produce a `Heatmap` field, but the UI does not render it. The subtitle was not changed because UI changes are frozen.

## Non-blocking historical notes

- `internal/scan.Version` (0.16.0) and `internal/product.Version` (1.0.0) remain distinct version sources: domain snapshots say `osintmap 0.16.0`, IP snapshots say `OSINTMAP 1.0.0`. Both claim to be canonical; treat the discrepancy as known until a single release stamp is applied.
- `BenchmarkIndicators100000` processes ~100,000 indicators in ~6 s / ~35 MiB; production callers should shard.
- `examples/sample-report/` is a preserved historical example from `osintmap 0.5.0`; `examples/README.md` now states explicitly that it does not contain `report.pdf` or a risk-score section.
