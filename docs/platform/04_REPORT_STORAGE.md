# OSINTMAP — Report Storage & Management

> **Document status:** Normative design specification
> **Related:** [00 — Overview](00_PLATFORM_OVERVIEW.md), [01 — Database Schema](01_DATABASE_SCHEMA.md), [07 — Export Engine](07_EXPORT_ENGINE.md)

---

## 1. Purpose

This document standardizes how OSINTMAP stores, registers, and manages report data on disk. It guarantees that every artifact produced by a scan is discoverable, attributable, integrity-checked, and retained in one predictable location. The on-disk layout mirrors the `reports/` tree that ships with the tool.

### 1.1 Governing rules

1. **All reports stay inside OSINTMAP.** Every artifact is written beneath the installation's `reports/` (or `data/snapshots/`) tree. No output is scattered to temp directories, home folders, or ad-hoc paths.
2. **No scattered outputs.** A single report writes to exactly one target-scoped directory; the manifest is the authoritative index of what was written.
3. **Every scan auto-registers.** A successful scan appends a `history` record and a report record in the same operation that writes the snapshot — registration is never a manual afterthought.
4. **Append-only snapshots.** Snapshot files are immutable once written; changes are new snapshots, forming history.
5. **Integrity by hash.** Snapshots, manifests, and reports carry SHA-256 fingerprints; evidence carries its own hash (see [01 — Database Schema](01_DATABASE_SCHEMA.md)).

---

## 2. Directory Layout

```
osintmap/
├── data/
│   ├── snapshots/
│   │   └── <domain>/
│   │       ├── scan_20261116T131535Z.json       # append-only snapshot
│   │       └── scan_20261118T173800Z.json
│   └── cache/                                    # source response cache (TTL)
├── reports/
│   ├── domains/
│   │   └── <domain>/
│   │       └── <run>/
│   │           ├── report.json
│   │           └── report.html
│   ├── emails/
│   │   └── <run>/                                # e.g. 2026-11-16_0818
│   │       ├── report.json
│   │       └── evidence/
│   ├── attack-surface/
│   │   └── <domain>/
│   │       └── <run>/
│   │           ├── report.json
│   │           ├── manifest.json
│   │           └── constellation.json
│   ├── exports/
│   │   └── <report-id>/
│   │       ├── <export-id>.pdf
│   │       ├── <export-id>.csv
│   │       └── export-manifest.json
│   ├── evidence/
│   │   └── <sha256-prefix>/<evidence-id>.bin     # raw evidence payloads
│   ├── screenshots/
│   │   └── <domain>/<run>/<asset>.png             # when capture is enabled
│   ├── historical/
│   │   └── <domain>/<version>/                    # point-in-time report copies
│   ├── archived/
│   │   └── <report-id>/                            # closed/archived reports
│   └── report-index.json                          # global manifest / registry
├── database/                                      # reserved relational store
├── plugins/                                       # drop-in plugins (future)
├── assets/                                        # static non-code assets
└── config/                                        # local configuration files
```

### 2.1 Directory responsibilities

| Path | Responsibility |
|---|---|
| `data/snapshots/<domain>/` | Canonical append-only JSON snapshots — the source of truth |
| `reports/domains/` | Per-domain narrative reports |
| `reports/emails/` | Email-domain reports, one run directory per execution |
| `reports/attack-surface/` | Full attack-surface reports (17 sections) and Constellation data |
| `reports/exports/` | All generated export artifacts, grouped by source report |
| `reports/evidence/` | Raw evidence payloads, addressed by SHA-256 prefix |
| `reports/screenshots/` | Captured screenshots (optional/opt-in) |
| `reports/historical/` | Immutable point-in-time copies used by `diff`/`history` |
| `reports/archived/` | Archived/soft-deleted reports moved here on `DELETE /api/report` |
| `report-index.json` | Global registry of all registered reports and their fingerprints |
| `database/` | Reserved for the forward relational store (see [01 — Database Schema](01_DATABASE_SCHEMA.md)) |
| `plugins/` | Plugin folders with `plugin.json` manifests (see [05 — Plugin System](05_PLUGIN_SYSTEM.md)) |
| `assets/` | Static non-code assets (logos, icons, templates) |
| `config/` | Local configuration; `osintmap.example.json` documents the schema |

---

## 3. Report Metadata Schema

Every registered report record carries the following metadata (mirrors `reports` table in [01 — Database Schema](01_DATABASE_SCHEMA.md)):

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | UUID (string) | yes | Unique report identifier |
| `fingerprint` | SHA-256 (hex string) | yes | Hash of canonical report content; dedup + integrity key |
| `timestamp` | RFC 3339 UTC | yes | Report generation time |
| `report_type` | enum | yes | `attack-surface`, `domain`, `email`, `export` |
| `target` | string | yes | Apex domain (stored; defanged on display) |
| `risk_score` | number | no | Overall risk (0–100) |
| `confidence` | enum | no | `low`, `medium`, `high` |
| `manifest_path` | string | no | Relative path to the report manifest JSON |
| `status` | enum | yes | `active`, `archived`, `deleted` |

### 3.1 Example report record

```json
{
  "id": "r-9f2c1a7e-3b44-4c9a-9f21-7d0e2a1b6c33",
  "fingerprint": "3a7f8e9d0c1b2a3948576f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a",
  "timestamp": "2026-11-18T17:38:00Z",
  "report_type": "attack-surface",
  "target": "example.com",
  "risk_score": 61.5,
  "confidence": "high",
  "manifest_path": "reports/attack-surface/example.com/2026-11-18_1738/manifest.json",
  "status": "active",
  "sections": [
    "hero", "executive_summary", "kpis", "topology", "constellation",
    "exposure_paths", "risk_distribution", "security_controls",
    "provider_intelligence", "third_party_footprint", "findings",
    "asset_inventory", "historical_changes", "timeline",
    "evidence_explorer", "analyst_notes", "executive_conclusion"
  ],
  "brand": "OSINTMAP • Created by Shankar M"
}
```

### 3.2 Example `report-index.json` (global manifest)

```json
{
  "schema_version": 1,
  "generated_at": "2026-11-18T18:00:00Z",
  "product": "OSINTMAP 1.0.0",
  "reports": [
    {
      "id": "r-9f2c1a7e-3b44-4c9a-9f21-7d0e2a1b6c33",
      "fingerprint": "3a7f8e9d0c1b2a3948576f5e4d3c2b1a09f8e7d6c5b4a39281706f5e4d3c2b1a",
      "report_type": "attack-surface",
      "target": "example.com",
      "timestamp": "2026-11-18T17:38:00Z",
      "risk_score": 61.5,
      "confidence": "high",
      "status": "active",
      "path": "reports/attack-surface/example.com/2026-11-18_1738/report.json",
      "artifacts": [
        { "path": "report.html", "sha256": "ad31…", "kind": "html" },
        { "path": "constellation.json", "sha256": "77bc…", "kind": "data" }
      ]
    },
    {
      "id": "r-aa10…",
      "fingerprint": "9c1d…",
      "report_type": "attack-surface",
      "target": "example.com",
      "timestamp": "2026-11-16T13:16:08Z",
      "risk_score": 58.0,
      "confidence": "medium",
      "status": "archived",
      "path": "reports/archived/r-aa10/report.json",
      "artifacts": []
    }
  ]
}
```

### 3.3 Example per-report `manifest.json`

```json
{
  "schema_version": 1,
  "report_id": "r-9f2c1a7e-3b44-4c9a-9f21-7d0e2a1b6c33",
  "target": "example.com",
  "run": "2026-11-18_1738",
  "created_at": "2026-11-18T17:38:00Z",
  "snapshot": {
    "path": "data/snapshots/example.com/scan_20261118T173800Z.json",
    "sha256": "d41d8cd98f00b204e9800998ecf8427e…"
  },
  "files": [
    { "path": "report.json", "sha256": "3a7f…", "bytes": 184233 },
    { "path": "report.html", "sha256": "ad31…", "bytes": 94210 },
    { "path": "constellation.json", "sha256": "77bc…", "bytes": 22810 }
  ],
  "evidence_refs": ["E0001", "E0006", "E0011"],
  "export_refs": []
}
```

---

## 4. Report Lifecycle

Lifecycle stages map directly to the `history.action` values (`scan`, `register`, `artifact`, `manifest`, `archive`) described in [01 — Database Schema](01_DATABASE_SCHEMA.md).

```mermaid
flowchart LR
    A["1. SCAN<br/>collect → analyze → score"] --> B["2. REGISTER<br/>history + report record<br/>(auto on success)"]
    B --> C["3. WRITE ARTIFACTS<br/>report.json / html /<br/>constellation.json / evidence"]
    C --> D["4. MANIFEST<br/>manifest.json +<br/>report-index.json"]
    D --> E["5. ARCHIVE<br/>move superseded reports<br/>to historical/ or archived/"]
```

### 4.1 Stage details

1. **Scan.** Collectors query configured sources; analyzers build assets/findings; scorer computes risk. A snapshot is written to `data/snapshots/<domain>/scan_<UTC>.json` with version, tool version, options, sources, apex data, assets, findings, evidence, and risk.
2. **Register in history.** Atomically with snapshot write, a `history` entry and a `reports` row are created. The fingerprint (SHA-256 of canonical snapshot content) provides idempotency: replaying the same scan does not duplicate the report.
3. **Write artifacts.** Report sections are rendered to the target-scoped directory under `reports/attack-surface/` (or `reports/domains/`, `reports/emails/`). Constellation graph data and evidence payloads are written to their dedicated folders. Failure to write any artifact fails the stage and is recorded as an error — no partial registration is considered complete.
4. **Manifest.** A `manifest.json` records the snapshot reference and SHA-256 hashes of every file; the global `report-index.json` is updated with the new record. The manifest is the completeness check for a report directory.
5. **Archive.** When a report is superseded or explicitly archived (`DELETE /api/report`), it is moved to `reports/historical/` (point-in-time copy) or `reports/archived/` (closed report), and its status is updated to `archived`/`deleted`. Snapshots are never removed.

### 4.2 Idempotency & replay

- Report identity is keyed by `fingerprint`. Re-running a scan whose canonical content is identical updates the `last_seen` metadata but does not create a duplicate report row.
- The relational store is rebuildable by replaying snapshots in timestamp order; replay recomputes `history`, `report_versions`, and `statistics` (see [01 — Database Schema](01_DATABASE_SCHEMA.md) §7).

---

## 5. Path & Safety Rules

- **Path discipline:** all report paths are relative to the OSINTMAP root. Constructed paths are validated to remain within the allowed subtree (no `..` traversal, no absolute paths from user input).
- **Run naming:** run directories use `YYYY-MM-DD_HHMM` with an optional numeric suffix (e.g., `2026-11-16_0818-2`), matching the existing convention.
- **Defanging at rest vs display:** raw hostile indicators are stored faithfully in snapshots/evidence; human-facing files (HTML, manifests consumed by UI) display defanged values.
- **Branding:** the only approved brand strings are used in report footers (`OSINTMAP • Created by Shankar M`) and export footers (`Generated by OSINTMAP • Created by Shankar M`); the creator name is not scattered through report bodies. See [00 — Overview](00_PLATFORM_OVERVIEW.md) §9.
- **Permissions:** report directories are written by the OSINTMAP process only; no symlinks are followed when writing or hashing files.

---

## 6. Retention

| Data class | Default retention | Notes |
|---|---|---|
| Snapshots | Indefinite (append-only) | Historical value; never auto-deleted |
| Reports (active) | Indefinite | Superseded copies moved to `historical/` |
| Reports (archived) | Configurable | Soft-deleted on archive; recoverable |
| Exports | Until operator removes them | Registry in `exports` table; hashed |
| Evidence payloads | Follows evidence row lifecycle | Never delete while a finding references it |
| Cache | TTL-configurable (default 360 min) | Source response cache only |
