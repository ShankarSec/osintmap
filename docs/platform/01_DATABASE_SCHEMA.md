# OSINTMAP — Database Schema

> **Document status:** Normative design specification (forward migration target)
> **Scope:** Complete logical schema for the relational store

---

## 1. Purpose & Status

The current OSINTMAP build persists data as **append-only JSON snapshots** under `data/snapshots/<domain>/` plus the `reports/` artifact tree. That format is the authoritative runtime store today: it is portable, human-inspectable, and perfectly auditable for a single-operator tool.

This document defines the **complete logical relational schema** that the platform migrates to as it gains enterprise features (multi-user access, concurrent scans, query-heavy analytics, RBAC, and audit retention). It is the **forward migration target**, not a description of the running system. Every table below has a 1:1 conceptual correspondence to structures already present in JSON snapshots (`assets`, `findings`, `evidence`, apex DNS/mail data, lookalikes, leaks, risk reports) or to platform services described elsewhere in this document set.

> **JSON-vs-relational note:** The JSON snapshot remains the canonical interchange and archival format. The relational store is a *materialized, queryable projection* of snapshots. Snapshots are the source of truth; the database is rebuildable by replaying them. Migrations must never require destructive transformation of historical snapshots.

### 1.1 Conventions

- **Types** use logical names with SQLite-compatible spellings in parentheses: `UUID` (`TEXT`), `TEXT`, `INTEGER`, `REAL`, `BLOB`, `TIMESTAMP` (`TEXT`, RFC 3339 UTC), `JSON` (`TEXT` holding JSON), `BOOLEAN` (`INTEGER` 0/1).
- **Nullability:** `NULL` or `NOT NULL`. Primary keys are implicitly `NOT NULL`.
- **Defaults** are shown as SQL literals where relevant.
- **IDs:** primary keys are UUID `TEXT` unless noted; human-facing short IDs (e.g., `F001`, `E0001`) are retained as display columns.
- **Soft deletion:** where retention matters, `deleted_at` is used instead of physical deletes (notably `reports`, `notes`).
- **Timestamps:** `created_at`, `updated_at` on mutable entities; UTC.

---

## 2. Core Entity Tables

### 2.1 `users`

Purpose: local/enterprise operator accounts. In single-user mode a implicit built-in Administrator row exists.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Unique user identifier |
| `username` | TEXT | NOT NULL | — | UQ | Login name |
| `email` | TEXT | NULL | — | | Contact address (defang on display) |
| `display_name` | TEXT | NULL | — | | Human name |
| `password_hash` | TEXT | NULL | — | | Argon2id hash (NULL in external-SSO mode) |
| `status` | TEXT | NOT NULL | `'active'` | | `active`, `suspended`, `disabled` |
| `mfa_enabled` | BOOLEAN | NOT NULL | `0` | | Whether MFA is enrolled (future) |
| `last_login_at` | TIMESTAMP | NULL | — | | Last successful authentication |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |
| `updated_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Last modification |

**Indexes:** `UNIQUE(username)`, `INDEX(status)`, `INDEX(email)`.
**Relationships:** many-to-many with `roles` via `user_roles`; one-to-many with `audit_logs`, `notes`, `scan_jobs`, `exports`, `notifications`.

---

### 2.2 `roles`

Purpose: named permission bundles.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Role identifier |
| `name` | TEXT | NOT NULL | — | UQ | `Administrator`, `Analyst`, `Viewer`, `Auditor` (or custom) |
| `description` | TEXT | NULL | — | | Human description |
| `is_system` | BOOLEAN | NOT NULL | `0` | | Built-in roles cannot be deleted |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |

**Indexes:** `UNIQUE(name)`.
**Relationships:** many-to-many with `users` (`user_roles`) and `permissions` (`role_permissions`).

---

### 2.3 `permissions`

Purpose: atomic grants in `resource:action` form (see [02 — RBAC](02_RBAC.md)).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Permission identifier |
| `code` | TEXT | NOT NULL | — | UQ | e.g. `reports:read`, `findings:write` |
| `resource` | TEXT | NOT NULL | — | | Resource namespace (`reports`, `assets`, …) |
| `action` | TEXT | NOT NULL | — | | Action (`read`, `write`, `delete`, `export`, `approve`) |
| `description` | TEXT | NULL | — | | Human description |

**Indexes:** `UNIQUE(code)`, `INDEX(resource, action)`.
**Relationships:** many-to-many with `roles` via `role_permissions`.

---

### 2.4 `user_roles` (RBAC join table)

Purpose: assigns roles to users, optionally scoped to a target.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `user_id` | UUID | NOT NULL | — | PK, FK→users | User |
| `role_id` | UUID | NOT NULL | — | PK, FK→roles | Role |
| `scope_target_id` | UUID | NULL | — | FK→targets, IDX | Optional target scope (NULL = global) |
| `granted_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Assignment time |
| `granted_by` | UUID | NULL | — | FK→users | Granting administrator |

**Indexes:** `PK(user_id, role_id, COALESCE(scope_target_id,''))` (see note), `INDEX(role_id)`, `INDEX(scope_target_id)`.
**Note:** SQLite cannot index `COALESCE` in a PK directly; use a surrogate `id` plus a partial unique index in the physical DDL. Logical uniqueness is `(user_id, role_id, scope_target_id)`.

---

### 2.5 `role_permissions` (RBAC join table)

Purpose: attaches permissions to roles.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `role_id` | UUID | NOT NULL | — | PK, FK→roles | Role |
| `permission_id` | UUID | NOT NULL | — | PK, FK→permissions | Permission |
| `scope` | TEXT | NOT NULL | `'global'` | | `global` or scoped dimension |

**Indexes:** `PK(role_id, permission_id)`, `INDEX(permission_id)`.

---

### 2.6 `targets`

Purpose: monitored domains/organizations — the root entity for a monitoring scope.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Target identifier |
| `domain` | TEXT | NOT NULL | — | UQ | Apex domain (defang on display) |
| `display_name` | TEXT | NULL | — | | Friendly label |
| `enabled` | BOOLEAN | NOT NULL | `1` | | Whether scheduled collection runs |
| `tags` | JSON | NOT NULL | `'[]'` | | Free-form labels |
| `config` | JSON | NOT NULL | `'{}'` | | Per-target collection settings |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |
| `updated_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Last modification |

**Indexes:** `UNIQUE(domain)`, `INDEX(enabled)`.
**Relationships:** one-to-many with `reports`, `assets`, `subdomains`, `scan_jobs`, `third_parties`, `attack_paths`, `timelines`, `history`, `notes`.

---

### 2.7 `reports`

Purpose: a registered report run for a target — the logical container for a scan's outputs.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Report identifier |
| `fingerprint` | TEXT | NOT NULL | — | IDX, UQ | SHA-256 of canonical report content |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `report_type` | TEXT | NOT NULL | `'attack-surface'` | | `attack-surface`, `email`, `domain`, `export` |
| `timestamp` | TIMESTAMP | NOT NULL | — | IDX | Report generation time |
| `risk_score` | REAL | NULL | — | | Overall score (0–100) |
| `confidence` | TEXT | NULL | — | | `low`, `medium`, `high` |
| `manifest_path` | TEXT | NULL | — | | Relative path to report manifest JSON |
| `status` | TEXT | NOT NULL | `'active'` | | `active`, `archived`, `deleted` |
| `created_by` | UUID | NULL | — | FK→users | Creator |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |
| `deleted_at` | TIMESTAMP | NULL | — | | Soft-delete marker |

**Indexes:** `UNIQUE(fingerprint)`, `INDEX(target_id, timestamp DESC)`, `INDEX(status)`, `INDEX(report_type)`.
**Relationships:** one-to-many with `report_versions`, `assets`, `findings`, `evidence`, `timelines`, `notes`, `exports`; many-to-one with `targets`.

---

### 2.8 `report_versions`

Purpose: immutable version history of a report's content (supports `history` and `diff`).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Version identifier |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `version` | INTEGER | NOT NULL | — | | Monotonic version number |
| `snapshot_ref` | TEXT | NOT NULL | — | | Path to source snapshot JSON |
| `content_hash` | TEXT | NOT NULL | — | | SHA-256 of this version's content |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Version creation |

**Indexes:** `UNIQUE(report_id, version)`, `INDEX(content_hash)`.
**Relationships:** many-to-one with `reports`.

---

### 2.9 `assets`

Purpose: discovered hosts/hostnames — the central unit of the attack surface.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Asset identifier |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `name` | TEXT | NOT NULL | — | IDX | Hostname/IP (defang on display) |
| `type` | TEXT | NOT NULL | `'hostname'` | IDX | `apex`, `hostname`, `ip`, `wildcard`, `service` |
| `alive` | BOOLEAN | NULL | — | | Liveness observation |
| `sources` | JSON | NOT NULL | `'[]'` | | Source names that found it |
| `risk_score` | REAL | NULL | — | IDX | Per-asset risk (0–100) |
| `attributes` | JSON | NOT NULL | `'{}'` | | DNS/Web/CT data (A, AAAA, status, server, title, tech, missing_headers…) |
| `first_seen` | TIMESTAMP | NULL | — | | First observation |
| `last_seen` | TIMESTAMP | NULL | — | | Most recent observation |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |

**Indexes:** `INDEX(report_id, type)`, `INDEX(target_id, name)`, `INDEX(risk_score DESC)`, `INDEX(name)`.
**Relationships:** many-to-one with `reports`/`targets`; one-to-many with `subdomains`, `findings`, `dns_records`, `certificates`, `third_parties`, `attack_paths`.

---

### 2.10 `subdomains`

Purpose: hierarchical relationship between a parent domain and discovered subdomains; also stores wildcard observations.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Row identifier |
| `asset_id` | UUID | NOT NULL | — | FK→assets | Child asset |
| `parent_asset_id` | UUID | NULL | — | FK→assets | Parent asset (NULL for apex) |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `label` | TEXT | NOT NULL | — | | Leftmost label |
| `wildcard` | BOOLEAN | NOT NULL | `0` | | Whether derived from wildcard DNS |
| `depth` | INTEGER | NOT NULL | `1` | | Label depth from apex |
| `discovered_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Discovery time |

**Indexes:** `UNIQUE(asset_id, parent_asset_id)`, `INDEX(target_id)`, `INDEX(parent_asset_id)`.
**Relationships:** self-referencing via `parent_asset_id`; many-to-one with `assets`, `targets`.

---

### 2.11 `providers`

Purpose: normalized catalog of hosting/CDN/ASN providers attributed to assets.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Provider identifier |
| `name` | TEXT | NOT NULL | — | UQ | Provider name (e.g. `Cloudflare`) |
| `category` | TEXT | NULL | — | | `cdn`, `hosting`, `cloud`, `email`, `unknown` |
| `asn` | TEXT | NULL | — | IDX | Autonomous system number |
| `website` | TEXT | NULL | — | | Provider site (defang) |
| `metadata` | JSON | NOT NULL | `'{}'` | | Extra attribution data |

**Indexes:** `UNIQUE(name)`, `INDEX(asn)`, `INDEX(category)`.
**Relationships:** many-to-many with `assets` and `third_parties` (resolved via attributes/attribution tables; a dedicated `asset_providers` join is recommended in physical DDL).

---

### 2.12 `findings`

Purpose: analytical conclusions derived from assets and evidence, with severity and confidence.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Finding identifier |
| `display_id` | TEXT | NOT NULL | — | IDX | Short ID (`F001`) |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `asset_id` | UUID | NULL | — | FK→assets | Related asset |
| `severity` | TEXT | NOT NULL | `'info'` | IDX | `critical`, `high`, `medium`, `low`, `info` |
| `category` | TEXT | NOT NULL | — | IDX | `headers`, `dns`, `certificate`, `leak`, `lookalike`, … |
| `title` | TEXT | NOT NULL | — | | Short title |
| `detail` | TEXT | NULL | — | | Explanation |
| `recommendation` | TEXT | NULL | — | | Remediation guidance |
| `confidence` | TEXT | NOT NULL | `'medium'` | | `low`, `medium`, `high` |
| `status` | TEXT | NOT NULL | `'open'` | IDX | `open`, `accepted`, `remediated`, `false_positive` |
| `evidence_refs` | JSON | NOT NULL | `'[]'` | | Evidence IDs supporting the finding |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |
| `updated_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Last modification |

**Indexes:** `INDEX(report_id, severity)`, `INDEX(asset_id)`, `INDEX(status)`, `INDEX(category)`.
**Relationships:** many-to-one with `reports`/`assets`; conceptually many-to-many with `evidence`.

---

### 2.13 `evidence`

Purpose: immutable observations that ground every finding and score.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Evidence identifier |
| `display_id` | TEXT | NOT NULL | — | UQ | Short ID (`E0001`) |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `kind` | TEXT | NOT NULL | — | IDX | `http`, `dns`, `ct`, `rdap`, `leak`, `lookalike`, `source` |
| `source` | TEXT | NULL | — | IDX | Source plugin/module name |
| `target` | TEXT | NULL | — | | URL/query that was observed (defang) |
| `payload_ref` | TEXT | NULL | — | | Path to raw payload artifact |
| `fetched_at` | TIMESTAMP | NOT NULL | — | IDX | Observation time |
| `status` | TEXT | NULL | — | | HTTP/status code or result status |
| `bytes` | INTEGER | NULL | — | | Payload size |
| `defanged` | TEXT | NULL | — | | Defanged display form of target |

**Indexes:** `UNIQUE(display_id)`, `INDEX(report_id, kind)`, `INDEX(source)`, `INDEX(fetched_at)`.
**Relationships:** many-to-one with `reports`; one-to-one with `evidence_hashes`.

---

### 2.14 `evidence_hashes`

Purpose: integrity metadata for evidence payloads; enables dedup and tamper detection.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Hash record identifier |
| `evidence_id` | UUID | NOT NULL | — | FK→evidence, UQ | Evidence row |
| `algorithm` | TEXT | NOT NULL | `'sha256'` | | Hash algorithm |
| `value` | TEXT | NOT NULL | — | IDX | Hex digest |
| `computed_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Computation time |

**Indexes:** `UNIQUE(evidence_id)`, `INDEX(value)`.
**Relationships:** one-to-one with `evidence`.

---

### 2.15 `certificates`

Purpose: TLS certificate observations used for discovery and risk (expiry, issuer, first/last seen).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Certificate record identifier |
| `asset_id` | UUID | NOT NULL | — | FK→assets | Associated asset |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `issuer` | TEXT | NULL | — | | Issuer string |
| `subject` | TEXT | NULL | — | | Subject CN |
| `serial_number` | TEXT | NULL | — | | Serial |
| `sha256_fingerprint` | TEXT | NULL | — | IDX | Certificate fingerprint |
| `not_before` | TIMESTAMP | NULL | — | | Validity start |
| `not_after` | TIMESTAMP | NULL | — | IDX | Validity end |
| `first_seen` | TIMESTAMP | NULL | — | | First observed in CT |
| `cert_count` | INTEGER | NULL | `0` | | Number of CT certificates for asset |
| `san` | JSON | NOT NULL | `'[]'` | | Subject alternative names |
| `evidence_refs` | JSON | NOT NULL | `'[]'` | | Supporting evidence IDs |

**Indexes:** `INDEX(asset_id)`, `INDEX(not_after)`, `INDEX(sha256_fingerprint)`.
**Relationships:** many-to-one with `assets`/`reports`.

---

### 2.16 `dns_records`

Purpose: normalized DNS records for assets (A, AAAA, CNAME, NS, TXT, SPF, CAA, etc.).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Record identifier |
| `asset_id` | UUID | NULL | — | FK→assets | Asset (NULL for apex-level) |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `record_type` | TEXT | NOT NULL | — | IDX | `A`, `AAAA`, `CNAME`, `NS`, `TXT`, `SPF`, `DMARC`, `CAA`, `PTR` |
| `name` | TEXT | NOT NULL | — | | Owner name |
| `value` | TEXT | NOT NULL | — | | RDATA (defang TXT if hostile) |
| `ttl` | INTEGER | NULL | — | | Time to live |
| `status` | TEXT | NULL | — | | Resolution status |
| `evidence_refs` | JSON | NOT NULL | `'[]'` | | Supporting evidence IDs |
| `observed_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Observation time |

**Indexes:** `INDEX(asset_id, record_type)`, `INDEX(target_id, record_type)`, `INDEX(name)`.
**Relationships:** many-to-one with `assets`/`targets`/`reports`.

---

### 2.17 `mx_records`

Purpose: mail-exchange and email-authentication data for apex domains (DNS Intelligence / Email Security Intelligence).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Row identifier |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `priority` | INTEGER | NULL | — | | MX preference |
| `exchange` | TEXT | NULL | — | | Mail host (defang) |
| `spf` | TEXT | NULL | — | | SPF record string |
| `dmarc` | TEXT | NULL | — | | DMARC record string |
| `dkim_selectors` | JSON | NOT NULL | `'[]'` | | Known DKIM selectors (future) |
| `dmarc_record_count` | INTEGER | NULL | `0` | | Number of DMARC records found |
| `wildcard` | BOOLEAN | NOT NULL | `0` | | Wildcard DNS observed |
| `evidence_refs` | JSON | NOT NULL | `'[]'` | | Supporting evidence IDs |
| `observed_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Observation time |

**Indexes:** `INDEX(target_id, report_id)`, `INDEX(exchange)`.
**Relationships:** many-to-one with `targets`/`reports`.

---

### 2.18 `third_parties`

Purpose: external entities (providers, partners, SaaS, lookalikes/leaks sources) associated with a target's footprint.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Third-party identifier |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `provider_id` | UUID | NULL | — | FK→providers | Known provider, if resolved |
| `name` | TEXT | NOT NULL | — | IDX | Entity name |
| `relationship` | TEXT | NOT NULL | `'provider'` | | `provider`, `cdn`, `saas`, `partner`, `lookalike`, `leak` |
| `asset_count` | INTEGER | NOT NULL | `0` | | Assets attributed to this party |
| `risk_score` | REAL | NULL | — | | Aggregate risk contribution |
| `metadata` | JSON | NOT NULL | `'{}'` | | Extra attributes / defanged indicators |
| `first_seen` | TIMESTAMP | NULL | — | | First observation |
| `last_seen` | TIMESTAMP | NULL | — | | Last observation |

**Indexes:** `INDEX(target_id, relationship)`, `INDEX(name)`, `INDEX(provider_id)`.
**Relationships:** many-to-one with `targets`/`reports`/`providers`; feeds `attack_paths`.

---

### 2.19 `attack_paths`

Purpose: directed graphs of exposure — chains from an entry asset through relationships to a sensitive target.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Path identifier |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `name` | TEXT | NULL | — | | Path label |
| `nodes` | JSON | NOT NULL | `'[]'` | | Ordered node IDs (assets/third parties) |
| `edges` | JSON | NOT NULL | `'[]'` | | Edge descriptors (relationship type) |
| `severity` | TEXT | NULL | — | | Path severity |
| `score` | REAL | NULL | — | | Path risk score |
| `evidence_refs` | JSON | NOT NULL | `'[]'` | | Supporting evidence IDs |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |

**Indexes:** `INDEX(report_id, severity)`, `INDEX(target_id)`.
**Relationships:** many-to-one with `reports`/`targets`; conceptually many-to-many with `assets`.

---

### 2.20 `timelines`

Purpose: time-ordered events for report visualization (discoveries, changes, findings, scans).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Event identifier |
| `report_id` | UUID | NOT NULL | — | FK→reports | Owning report |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `event_time` | TIMESTAMP | NOT NULL | — | IDX | Event timestamp |
| `event_type` | TEXT | NOT NULL | — | IDX | `asset_added`, `asset_removed`, `finding_opened`, `scan_completed`, … |
| `title` | TEXT | NOT NULL | — | | Event title |
| `detail` | TEXT | NULL | — | | Event description |
| `severity` | TEXT | NULL | — | | Optional severity |
| `evidence_refs` | JSON | NOT NULL | `'[]'` | | Supporting evidence IDs |

**Indexes:** `INDEX(target_id, event_time DESC)`, `INDEX(report_id, event_type)`.
**Relationships:** many-to-one with `reports`/`targets`.

---

### 2.21 `history`

Purpose: append-only record of every scan/report registration and artifact write; powers asset history and audits.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | History entry identifier |
| `target_id` | UUID | NULL | — | FK→targets | Target (NULL for global events) |
| `report_id` | UUID | NULL | — | FK→reports | Related report |
| `action` | TEXT | NOT NULL | — | IDX | `scan`, `register`, `artifact`, `manifest`, `archive`, `diff` |
| `snapshot_ref` | TEXT | NULL | — | | Snapshot file path |
| `fingerprint` | TEXT | NULL | — | | SHA-256 fingerprint |
| `summary` | JSON | NOT NULL | `'{}'` | | Structured summary of changes |
| `actor` | TEXT | NULL | — | | Actor (user/system) |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | IDX | Entry time |

**Indexes:** `INDEX(target_id, created_at)`, `INDEX(action)`, `INDEX(fingerprint)`.
**Relationships:** many-to-one with `targets`/`reports`.

---

### 2.22 `notes`

Purpose: analyst annotations on reports, assets, or findings (supports `analyst_notes` section).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Note identifier |
| `author_id` | UUID | NOT NULL | — | FK→users | Author |
| `report_id` | UUID | NULL | — | FK→reports | Related report |
| `asset_id` | UUID | NULL | — | FK→assets | Related asset |
| `finding_id` | UUID | NULL | — | FK→findings | Related finding |
| `body` | TEXT | NOT NULL | — | | Note text (textsafe/defang on display) |
| `pinned` | BOOLEAN | NOT NULL | `0` | | Pin to top |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |
| `updated_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Last modification |
| `deleted_at` | TIMESTAMP | NULL | — | | Soft-delete marker |

**Indexes:** `INDEX(report_id)`, `INDEX(asset_id)`, `INDEX(finding_id)`, `INDEX(author_id)`.
**Relationships:** many-to-one with `users`/`reports`/`assets`/`findings`.

---

### 2.23 `statistics`

Purpose: pre-aggregated metrics for fast dashboard/chart responses.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Row identifier |
| `scope` | TEXT | NOT NULL | — | | `global`, `target:<id>`, `report:<id>` |
| `metric` | TEXT | NOT NULL | — | | Metric name (`asset_count`, `risk_avg`, …) |
| `value` | JSON | NOT NULL | — | | Metric value (number or object) |
| `computed_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Computation time |

**Indexes:** `UNIQUE(scope, metric)`, `INDEX(computed_at)`.
**Relationships:** standalone; derived from reports/assets/findings.

---

### 2.24 `notifications`

Purpose: in-app notifications for scan completion, risk changes, and future monitoring alerts.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Notification identifier |
| `user_id` | UUID | NULL | — | FK→users | Recipient (NULL = broadcast) |
| `target_id` | UUID | NULL | — | FK→targets | Related target |
| `kind` | TEXT | NOT NULL | — | IDX | `scan_complete`, `risk_change`, `alert`, `system` |
| `title` | TEXT | NOT NULL | — | | Title |
| `body` | TEXT | NULL | — | | Body (defang) |
| `read` | BOOLEAN | NOT NULL | `0` | IDX | Read flag |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | IDX | Creation time |

**Indexes:** `INDEX(user_id, read)`, `INDEX(kind)`, `INDEX(created_at DESC)`.
**Relationships:** many-to-one with `users`/`targets`.

---

### 2.25 `exports`

Purpose: registry of generated export artifacts with integrity metadata.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Export identifier |
| `report_id` | UUID | NOT NULL | — | FK→reports | Source report |
| `user_id` | UUID | NULL | — | FK→users | Requesting user |
| `format` | TEXT | NOT NULL | — | IDX | `html`, `pdf`, `csv`, `json`, `markdown` |
| `file_path` | TEXT | NOT NULL | — | | Path under `reports/exports/` |
| `sha256` | TEXT | NOT NULL | — | | Integrity hash |
| `size_bytes` | INTEGER | NULL | — | | File size |
| `status` | TEXT | NOT NULL | `'ready'` | | `pending`, `ready`, `failed` |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | IDX | Creation time |

**Indexes:** `INDEX(report_id, format)`, `INDEX(status)`, `INDEX(created_at DESC)`.
**Relationships:** many-to-one with `reports`/`users`.

---

### 2.26 `plugin_registry`

Purpose: inventory of discovered plugins and their granted capabilities (see [05 — Plugin System](05_PLUGIN_SYSTEM.md)).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Registry entry identifier |
| `plugin_id` | TEXT | NOT NULL | — | UQ | Manifest `id` |
| `name` | TEXT | NOT NULL | — | | Display name |
| `version` | TEXT | NOT NULL | — | | Semantic version |
| `api_version` | TEXT | NOT NULL | — | | Core API compatibility version |
| `capabilities` | JSON | NOT NULL | `'[]'` | | Declared capability types |
| `permissions` | JSON | NOT NULL | `'[]'` | | Declared permissions |
| `entrypoint` | TEXT | NOT NULL | — | | Relative path to entrypoint |
| `status` | TEXT | NOT NULL | `'discovered'` | | `discovered`, `validated`, `enabled`, `disabled`, `rejected` |
| `integrity_hash` | TEXT | NULL | — | | SHA-256 of plugin bundle |
| `last_loaded_at` | TIMESTAMP | NULL | — | | Last successful load |
| `error` | TEXT | NULL | — | | Last validation/load error |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Row creation |
| `updated_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Last modification |

**Indexes:** `UNIQUE(plugin_id)`, `INDEX(status)`, `INDEX(api_version)`.
**Relationships:** standalone; linked to audit events and capabilities.

---

### 2.27 `audit_logs`

Purpose: tamper-evident record of security-relevant actions (see [08 — Audit Logging](08_AUDIT_LOGGING.md)).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Event identifier |
| `seq` | INTEGER | NOT NULL | — | UQ, IDX | Monotonic sequence number |
| `user_id` | UUID | NULL | — | FK→users | Actor (NULL = system) |
| `actor` | TEXT | NOT NULL | — | | Actor label |
| `action` | TEXT | NOT NULL | — | IDX | e.g. `finding.update`, `export.create` |
| `category` | TEXT | NOT NULL | — | IDX | `auth`, `data`, `export`, `plugin`, `admin`, `scan` |
| `target` | TEXT | NULL | — | | Target object reference |
| `result` | TEXT | NOT NULL | `'success'` | IDX | `success`, `denied`, `error` |
| `context` | JSON | NOT NULL | `'{}'` | | Structured, redacted context |
| `ip` | TEXT | NULL | — | | Source (loopback in local mode) |
| `hash` | TEXT | NOT NULL | — | | Chain hash for this event |
| `prev_hash` | TEXT | NULL | — | | Previous event hash |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | IDX | Event time |

**Indexes:** `UNIQUE(seq)`, `INDEX(created_at)`, `INDEX(category)`, `INDEX(user_id)`, `INDEX(result)`.
**Relationships:** many-to-one with `users`.

---

### 2.28 `scan_jobs`

Purpose: a scan execution instance with lifecycle state and options.

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Job identifier |
| `target_id` | UUID | NOT NULL | — | FK→targets | Target |
| `report_id` | UUID | NULL | — | FK→reports | Resulting report |
| `requested_by` | UUID | NULL | — | FK→users | Requester |
| `status` | TEXT | NOT NULL | `'queued'` | IDX | `queued`, `running`, `completed`, `failed`, `cancelled` |
| `options` | JSON | NOT NULL | `'{}'` | | Scan options (sources, probe, leaks…) |
| `progress` | INTEGER | NOT NULL | `0` | | Percent complete |
| `error` | TEXT | NULL | — | | Failure detail |
| `started_at` | TIMESTAMP | NULL | — | | Start time |
| `finished_at` | TIMESTAMP | NULL | — | | End time |
| `created_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | IDX | Creation time |

**Indexes:** `INDEX(target_id, created_at DESC)`, `INDEX(status)`.
**Relationships:** many-to-one with `targets`/`reports`/`users`; one-to-one with queue entry via `job_id`.

---

### 2.29 `scan_queue`

Purpose: durable work queue ordering scan jobs for execution (future concurrency).

| Column | Type | Null | Default | Key | Description |
|---|---|---|---|---|---|
| `id` | UUID | NOT NULL | — | PK | Queue entry identifier |
| `job_id` | UUID | NOT NULL | — | FK→scan_jobs, UQ | Job |
| `priority` | INTEGER | NOT NULL | `0` | IDX | Higher runs first |
| `state` | TEXT | NOT NULL | `'pending'` | IDX | `pending`, `claimed`, `done`, `dead` |
| `claimed_by` | TEXT | NULL | — | | Worker identifier |
| `attempts` | INTEGER | NOT NULL | `0` | | Retry count |
| `run_after` | TIMESTAMP | NULL | — | IDX | Earliest run time |
| `enqueued_at` | TIMESTAMP | NOT NULL | `CURRENT_TIMESTAMP` | | Enqueue time |

**Indexes:** `UNIQUE(job_id)`, `INDEX(state, priority DESC, run_after)`.
**Relationships:** one-to-one with `scan_jobs`.

---

## 3. Entity-Relationship Diagram (core relationships)

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : assigns
    ROLES ||--o{ USER_ROLES : assigned_to
    ROLES ||--o{ ROLE_PERMISSIONS : grants
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : included_in
    USERS ||--o{ AUDIT_LOGS : acts
    USERS ||--o{ NOTES : authors
    USERS ||--o{ EXPORTS : requests

    TARGETS ||--o{ REPORTS : has
    TARGETS ||--o{ ASSETS : contains
    TARGETS ||--o{ SCAN_JOBS : scanned_by
    TARGETS ||--o{ THIRD_PARTIES : associated_with
    TARGETS ||--o{ ATTACK_PATHS : exposed_via
    TARGETS ||--o{ TIMELINES : records

    REPORTS ||--o{ REPORT_VERSIONS : versions
    REPORTS ||--o{ ASSETS : contains
    REPORTS ||--o{ FINDINGS : contains
    REPORTS ||--o{ EVIDENCE : contains
    REPORTS ||--o{ TIMELINES : records
    REPORTS ||--o{ HISTORY : logged_in
    REPORTS ||--o{ NOTES : annotated_by
    REPORTS ||--o{ EXPORTS : exported_as
    REPORTS ||--o| SCAN_JOBS : produced_by

    ASSETS ||--o{ SUBDOMAINS : parent_of
    ASSETS ||--o{ FINDINGS : raises
    ASSETS ||--o{ DNS_RECORDS : has
    ASSETS ||--o{ CERTIFICATES : has
    ASSETS ||--o{ THIRD_PARTIES : attributed_to

    EVIDENCE ||--|| EVIDENCE_HASHES : integrity
    FINDINGS }o--o{ EVIDENCE : supported_by

    PROVIDERS ||--o{ THIRD_PARTIES : resolved_as

    SCAN_JOBS ||--o| SCAN_QUEUE : queued_as
```

---

## 4. Relationship Cardinality Notes

- **users ↔ roles ↔ permissions:** many-to-many in both directions through `user_roles` and `role_permissions`. A role assignment may be globally scoped (`scope_target_id IS NULL`) or limited to one `targets` row.
- **targets → reports → assets/findings/evidence:** one-to-many down the chain. A target accumulates many reports over time; each report is a self-contained run.
- **assets ↔ subdomains:** self-referencing hierarchy; an apex asset has many child subdomains, each child has at most one parent. Wildcard discoveries set `wildcard = 1`.
- **findings ↔ evidence:** logically many-to-many. The physical model stores `findings.evidence_refs` as JSON for parity with snapshots; a `finding_evidence` join table may be introduced for referential enforcement in the relational build.
- **evidence ↔ evidence_hashes:** strictly one-to-one (one canonical SHA-256 per evidence row).
- **reports → report_versions:** one-to-many, immutable versions; supports `diff` and `history`.
- **providers → third_parties / assets:** many-to-one attribution; an asset may map to several providers (e.g., CDN + origin host), so a `asset_providers` join is recommended physically.
- **scan_jobs → scan_queue:** one-to-one; every queued job has exactly one queue entry, and only one active queue entry per job.
- **audit_logs:** standalone append-only chain; the FK to `users` is soft (NULL for system events).

---

## 5. Performance Considerations

### 5.1 Index strategy

- **Foreign keys are indexed** on the child side (`target_id`, `report_id`, `asset_id`) to make joins and cascading reads fast.
- **High-cardinality filters** (`risk_score`, `severity`, `status`, `event_time`, `created_at`) get dedicated indexes because dashboard and chart queries filter/sort on them.
- **Composite indexes** follow the common query shape `(scope_id, sort_column DESC)` — e.g., `INDEX(target_id, event_time DESC)`, `INDEX(report_id, severity)`.
- **Unique indexes** enforce invariants at the storage layer: `fingerprint`, `display_id` (evidence), `plugin_id`, `(scope, metric)`, and `seq` (audit chain).
- Avoid over-indexing JSON columns; when a JSON attribute becomes a hot filter, promote it to a typed column via migration.

### 5.2 Partitioning

- `audit_logs`, `history`, `timelines`, and `scan_jobs` grow monotonically. For large deployments, **range-partition by time** (monthly) on the timestamp column.
- `evidence` and `report_versions` can be partitioned by `report_id` hash if a single target produces very large reports.
- SQLite physical deployments should use `ATTACH`ed per-period databases or table-per-period rather than native partitioning; the logical schema is unchanged.

### 5.3 Retention

- **Snapshots and reports** are retained indefinitely by default (the tool's value is historical). Operators may configure retention per target; archived items move under `reports/archived/` and are soft-deleted (`deleted_at`).
- **Audit logs** are append-only; retention windows, if any, are an enterprise policy decision and must preserve the hash chain (archive rather than truncate mid-chain).
- **Notifications** and transient `scan_queue` entries may be pruned after a configurable period (e.g., 90 days) since they carry no evidentiary value.
- **Evidence payload artifacts** follow their evidence row's lifecycle; never delete a payload while a finding references it.

### 5.4 JSON-vs-relational guidance

- Keep `attributes`, `config`, `tags`, `nodes`/`edges`, and `context` as JSON where the shape is variable and mirrors snapshot structure.
- Promote to typed columns when a field is (a) frequently filtered/sorted, (b) referenced by a foreign key, or (c) needed for uniqueness.
- Because snapshots remain the source of truth, the relational store must tolerate being **fully rebuilt** by replaying snapshots. No migration may introduce data that cannot be regenerated from snapshot + manifest inputs.

---

## 6. Example DDL (SQLite-compatible, core tables)

```sql
PRAGMA foreign_keys = ON;

CREATE TABLE users (
  id            TEXT PRIMARY KEY,
  username      TEXT NOT NULL UNIQUE,
  email         TEXT,
  display_name  TEXT,
  password_hash TEXT,
  status        TEXT NOT NULL DEFAULT 'active',
  mfa_enabled   INTEGER NOT NULL DEFAULT 0,
  last_login_at TEXT,
  created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX idx_users_status ON users(status);

CREATE TABLE roles (
  id          TEXT PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  description TEXT,
  is_system   INTEGER NOT NULL DEFAULT 0,
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE permissions (
  id          TEXT PRIMARY KEY,
  code        TEXT NOT NULL UNIQUE,
  resource    TEXT NOT NULL,
  action      TEXT NOT NULL,
  description TEXT
);
CREATE INDEX idx_perm_resource_action ON permissions(resource, action);

CREATE TABLE user_roles (
  id              TEXT PRIMARY KEY,
  user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role_id         TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  scope_target_id TEXT,
  granted_at      TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  granted_by      TEXT REFERENCES users(id)
);
CREATE UNIQUE INDEX uq_user_role_scope
  ON user_roles(user_id, role_id, COALESCE(scope_target_id, ''));
CREATE INDEX idx_user_roles_role ON user_roles(role_id);

CREATE TABLE role_permissions (
  role_id       TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
  permission_id TEXT NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
  scope         TEXT NOT NULL DEFAULT 'global',
  PRIMARY KEY (role_id, permission_id)
);

CREATE TABLE targets (
  id          TEXT PRIMARY KEY,
  domain      TEXT NOT NULL UNIQUE,
  display_name TEXT,
  enabled     INTEGER NOT NULL DEFAULT 1,
  tags        TEXT NOT NULL DEFAULT '[]',
  config      TEXT NOT NULL DEFAULT '{}',
  created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE reports (
  id            TEXT PRIMARY KEY,
  fingerprint   TEXT NOT NULL UNIQUE,
  target_id     TEXT NOT NULL REFERENCES targets(id),
  report_type   TEXT NOT NULL DEFAULT 'attack-surface',
  timestamp     TEXT NOT NULL,
  risk_score    REAL,
  confidence    TEXT,
  manifest_path TEXT,
  status        TEXT NOT NULL DEFAULT 'active',
  created_by    TEXT REFERENCES users(id),
  created_at    TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  deleted_at    TEXT
);
CREATE INDEX idx_reports_target_time ON reports(target_id, timestamp DESC);
CREATE INDEX idx_reports_status ON reports(status);

CREATE TABLE report_versions (
  id           TEXT PRIMARY KEY,
  report_id    TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  version      INTEGER NOT NULL,
  snapshot_ref TEXT NOT NULL,
  content_hash TEXT NOT NULL,
  created_at   TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  UNIQUE(report_id, version)
);

CREATE TABLE assets (
  id         TEXT PRIMARY KEY,
  report_id  TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  target_id  TEXT NOT NULL REFERENCES targets(id),
  name       TEXT NOT NULL,
  type       TEXT NOT NULL DEFAULT 'hostname',
  alive      INTEGER,
  sources    TEXT NOT NULL DEFAULT '[]',
  risk_score REAL,
  attributes TEXT NOT NULL DEFAULT '{}',
  first_seen TEXT,
  last_seen  TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX idx_assets_report_type ON assets(report_id, type);
CREATE INDEX idx_assets_target_name ON assets(target_id, name);
CREATE INDEX idx_assets_risk ON assets(risk_score DESC);

CREATE TABLE evidence (
  id          TEXT PRIMARY KEY,
  display_id  TEXT NOT NULL UNIQUE,
  report_id   TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  kind        TEXT NOT NULL,
  source      TEXT,
  target      TEXT,
  payload_ref TEXT,
  fetched_at  TEXT NOT NULL,
  status      TEXT,
  bytes       INTEGER,
  defanged    TEXT
);
CREATE INDEX idx_evidence_report_kind ON evidence(report_id, kind);

CREATE TABLE evidence_hashes (
  id          TEXT PRIMARY KEY,
  evidence_id TEXT NOT NULL UNIQUE REFERENCES evidence(id) ON DELETE CASCADE,
  algorithm   TEXT NOT NULL DEFAULT 'sha256',
  value       TEXT NOT NULL,
  computed_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX idx_evidence_hash_value ON evidence_hashes(value);

CREATE TABLE findings (
  id             TEXT PRIMARY KEY,
  display_id     TEXT NOT NULL,
  report_id      TEXT NOT NULL REFERENCES reports(id) ON DELETE CASCADE,
  asset_id       TEXT REFERENCES assets(id),
  severity       TEXT NOT NULL DEFAULT 'info',
  category       TEXT NOT NULL,
  title          TEXT NOT NULL,
  detail         TEXT,
  recommendation TEXT,
  confidence     TEXT NOT NULL DEFAULT 'medium',
  status         TEXT NOT NULL DEFAULT 'open',
  evidence_refs  TEXT NOT NULL DEFAULT '[]',
  created_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at     TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX idx_findings_report_severity ON findings(report_id, severity);
CREATE INDEX idx_findings_status ON findings(status);

CREATE TABLE audit_logs (
  id         TEXT PRIMARY KEY,
  seq        INTEGER NOT NULL UNIQUE,
  user_id    TEXT REFERENCES users(id),
  actor      TEXT NOT NULL,
  action     TEXT NOT NULL,
  category   TEXT NOT NULL,
  target     TEXT,
  result     TEXT NOT NULL DEFAULT 'success',
  context    TEXT NOT NULL DEFAULT '{}',
  ip         TEXT,
  hash       TEXT NOT NULL,
  prev_hash  TEXT,
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);
CREATE INDEX idx_audit_created ON audit_logs(created_at);
CREATE INDEX idx_audit_category ON audit_logs(category);
```

> The remaining tables (`subdomains`, `providers`, `certificates`, `dns_records`, `mx_records`, `third_parties`, `attack_paths`, `timelines`, `history`, `notes`, `statistics`, `notifications`, `exports`, `plugin_registry`, `scan_jobs`, `scan_queue`) follow the same pattern; their full column definitions are in §2.

---

## 7. Migration Mapping (snapshot → relational)

| Snapshot key / artifact | Target table(s) |
|---|---|
| `sources[...]` | `evidence` (kind `source`), `statistics` |
| `apex` (ns/mx/txt/spf/rdap/...) | `dns_records`, `mx_records` |
| `assets[...]` | `assets`, `subdomains`, `dns_records`, `certificates`, provider attributions |
| `findings[...]` | `findings`, `finding_evidence` / `evidence_refs` |
| `evidence[...]` | `evidence`, `evidence_hashes` |
| `risk[...]` | `statistics`, `reports.risk_score`, `reports.confidence` |
| lookalikes / leaks (future) | `third_parties`, `findings`, `attack_paths` |
| scan invocation metadata | `scan_jobs`, `scan_queue`, `history` |

Each replay creates or updates a `report_versions` row, recomputes `statistics`, and appends to `history`. Replaying is idempotent by `fingerprint`.
