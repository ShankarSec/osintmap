# Architecture

```
            cli  ──────────────────────────────────────────────┐
             │ flags, config, logger                            │
             ▼                                                  ▼
          scan.Run  ──► collect (sources, dns, rdap, probe) ──► model.Snapshot
             │              │ every request                     │
             │              ▼                                    ├──► analyze.Findings
             │          evidence.Log (ID, source, time, SHA-256) │
             │                                                   ├──► lookalike.Run (optional)
             ▼                                                   ▼
        store.SaveScan ──► diff.Scan(prev, cur) ──► report.Write ─► TXT / HTML / CSV / JSON / graph
                                                         │
                                                         └──► evidence.WriteSums  (SHA256SUMS.txt)
```

* **model** holds the shared types; JSON field names are the on-disk format
  (`Snapshot.Version` is reserved for migrations).
* **collect** talks to the outside world only through `HTTP` (rate limit, retry,
  cache, evidence) and `DNS` (Resolver interface), so tests swap in fakes.
* **scan.Run** never aborts because one source failed; failures are stored in
  `Snapshot.Sources` and shown in reports.
* **analyze** is pure (snapshot in, findings out). Finding *titles* are stable
  across days (numbers live in the detail text) so `diff` does not report
  the same issue as new every day.
* **diff** compares by asset name and `Finding.Key()`.
* **report** renders from one `Data` struct; TXT, HTML and CSV share the same
  prepared rows (`view.go`). HTML is escaped by `html/template`; CSV cells that
  start with `= + - @` are neutralised.
* **leaks** (`Provider` interface + `Runner`): rate limit, sanitised on-disk cache, graceful
  fallback; each match becomes a `leak-match` evidence record and a `leaks` finding.
* **score**: pure function `Compute(snapshot) -> RiskReport` (category caps, decay, log penalty).
* **email**: `AnalyzeFile` -> `parsed` (raw, package-private) -> defanged `Result`; `AnalyzeAll`
  (worker pool) -> `Cluster` (deterministic union-find) -> `WriteBundle`.
* **pdf**: tiny deterministic PDF 1.4 writer; used by `report.RenderPDF` and the e-mail summary.
* **web**: `go:embed` UI + JSON API on 127.0.0.1 (read-only views plus CSRF-gated mutations); `SelectTop` caps the graph.
* **correlate**: pure functions over a snapshot; cross-module narratives and the indicative ATT&CK/NIST/OWASP mapping.
* **fsutil**: central file modes (dirs 0700, files 0600).
* **store/migrate.go**: `schema_version.json` + in-place, backed-up upgrade of old scans.
* **defang**: the single place that turns untrusted indicators into safe text.

```
email file ─► parse (net/mail, multipart) ─► attachments streamed to SHA-256 (cap) ─┐
                 │ headers ─► Authentication-Results + DKIM verify (DNS TXT only)    ├─► Result (defanged)
                 └ bodies ─► URL/anchor extraction ─► detect (spoof, links, files) ──┘      │
                                                                  Cluster ◄─ indicator hashes
```


## Final presentation architecture

```
investigation engine (unchanged)
        │
        ▼
report.Data / stored snapshot ──► presentation.Build ──► Summary (view model)
                                          │
             ┌────────────────────────────┼───────────────────────────┐
             ▼                            ▼                           ▼
       report.RenderTXT            report.RenderHTML           report.RenderPDF
       (textsafe + ASCII bars)     (html/template + SVG)       (internal/pdf primitives)
             │
             ▼
       additive JSON artefacts + SHA256SUMS.txt

web.Server ──► /api/overview|evidence|sources|timeline|coverage
           ──► /theme.css (presentation tokens) ──► static app.js/charts.js/constellation.js/v2.js
```

`presentation` depends only on existing analysis packages and `model`;
`presentation` itself imports neither `report` nor `web`, so there are no cycles
(`cli` and `email` do import `report`). All presentation
metrics are aggregations of existing data, never new investigation logic.
