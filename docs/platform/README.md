# OSINTMAP Platform Documentation

> **Attack Surface Intelligence Platform**
> This directory is the single source of truth for OSINTMAP's platform design.

---

## Orientation

OSINTMAP is a self-contained, offline-capable Attack Surface Intelligence Platform that turns passive, publicly observable data into an evidence-backed view of external exposure. This document set specifies the platform as it is engineered — the local-first Go service, the pure HTML/CSS/JS frontend, the append-only JSON snapshot store that is authoritative today, and the relational/RBAC/plugin/enterprise layers that are the documented forward migration target. Every capability that is not yet shipped is explicitly labeled **future**. Read [00 — Platform Overview](00_PLATFORM_OVERVIEW.md) first for the vision, capability map, architecture, directory layout, and security model, then follow the index below for the normative detail behind each subsystem.

---

## Document Index

| # | Document | What it defines |
|---|---|---|
| 00 | [Platform Overview](00_PLATFORM_OVERVIEW.md) | Vision, current/future capability map, design principles, architecture diagram, technology constraints, directory layout, security model, branding reference |
| 01 | [Database Schema](01_DATABASE_SCHEMA.md) | Complete logical schema for all 28 tables plus RBAC join tables, ER diagram, cardinality, performance/retention, SQLite DDL, snapshot→relational migration mapping |
| 02 | [RBAC](02_RBAC.md) | Roles (Administrator/Analyst/Viewer/Auditor), `resource:action` permission matrix, scope/inheritance rules, default-deny, local single-user mapping, session/CSRF model, failure codes |
| 03 | [REST API](03_REST_API.md) | Full endpoint reference for every `/api/*` path and `/theme.css`, conventions, pagination/filtering/sorting, error envelope, rate limits, 17 report sections, Constellation schema |
| 04 | [Report Storage](04_REPORT_STORAGE.md) | `reports/` + `data/` + `database/` + `plugins/` + `assets/` + `config/` tree, report metadata, lifecycle (scan → register → artifacts → manifest → archive), example manifests |
| 05 | [Plugin System](05_PLUGIN_SYSTEM.md) | *(Future)* `plugin.json` manifest, discover/validate/register/execute/report lifecycle, capability types, sandboxing, versioning, dependencies/permissions, `plugin_registry` linkage |
| 06 | [Constellation](06_CONSTELLATION.md) | Signature visual: visual grammar, risk/orbit rings, interactions, accessibility/reduced-motion, performance budgets, component architecture, what makes it unique |
| 07 | [Export Engine](07_EXPORT_ENGINE.md) | HTML/PDF/CSV/JSON/Markdown formats, shared branding footer rules, defanging + formula-injection safety, manifest/integrity, `POST /api/export` contract |
| 08 | [Audit Logging](08_AUDIT_LOGGING.md) | Tracked events, schema, categories, append-only JSONL + hash chain, retention, privacy/redaction, `audit_logs` table relationship |

---

## Reading Paths

- **Engineers implementing the API:** start at [03 — REST API](03_REST_API.md), then [02 — RBAC](02_RBAC.md) and [04 — Report Storage](04_REPORT_STORAGE.md).
- **Data/storage work:** [01 — Database Schema](01_DATABASE_SCHEMA.md) and [04 — Report Storage](04_REPORT_STORAGE.md).
- **Frontend / visualization:** [06 — Constellation](06_CONSTELLATION.md) and [03 — REST API](03_REST_API.md) (`/api/constellation`, `/theme.css`).
- **Security review:** [00 — Overview](00_PLATFORM_OVERVIEW.md) §7, [02 — RBAC](02_RBAC.md), [08 — Audit Logging](08_AUDIT_LOGGING.md), [07 — Export Engine](07_EXPORT_ENGINE.md) §3.
- **Extensibility planning:** [05 — Plugin System](05_PLUGIN_SYSTEM.md) and [01 — Database Schema](01_DATABASE_SCHEMA.md) (`plugin_registry`).

---

## Conventions Used Across This Set

- **Base URL:** `http://127.0.0.1:8787`; loopback only, no external runtime dependencies.
- **Error envelope:** flat `{"success":false,"error_code":"...","message":"..."}` (see `03_REST_API.md`).
- **CSRF:** `X-OSINTMAP-CSRF: 1` on all mutating methods.
- **Permissions:** `resource:action`, default-deny.
- **Timestamps:** RFC 3339 UTC.
- **Defanging:** hostile indicators rendered defanged by default everywhere.
- **Branding:** minimal and centralized in the `product` package; approved strings only at login, About, report footer, and export footer. The creator name is not scattered through dashboards.
- **Terminology:** "current" = shipped/present in the 1.x build; "future" = designed but not shipped; "forward migration target" = the relational/enterprise design that the append-only JSON store migrates toward.
