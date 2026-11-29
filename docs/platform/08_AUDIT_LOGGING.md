# OSINTMAP — Audit Logging

> **Document status:** Design specification (forward capability; append-only JSONL foundation aligns with current evidence/history model)
> **Related:** [01 — Database Schema](01_DATABASE_SCHEMA.md) (`audit_logs`), [02 — RBAC](02_RBAC.md), [03 — REST API](03_REST_API.md), [05 — Plugin System](05_PLUGIN_SYSTEM.md), [07 — Export Engine](07_EXPORT_ENGINE.md)

---

## 1. Purpose

Audit logging provides a tamper-evident record of security-relevant actions: who did what, when, to what target, and with what result. It supports oversight (the `Auditor` role), incident investigation, and compliance. Audit records are append-only and cryptographically chained so that modification or deletion of an event is detectable.

---

## 2. What Is Tracked

Every audit event captures:

| Attribute | Description |
|---|---|
| **user / actor** | Authenticated user ID plus human label; `system` for automated actions; `local-operator` in single-user mode |
| **action** | Dotted action name, e.g. `finding.update`, `scan.start`, `auth.login`, `plugin.enable` |
| **timestamp** | RFC 3339 UTC, monotonically increasing with sequence |
| **target** | Object reference (report ID, finding ID, plugin ID, domain) |
| **result** | `success`, `denied`, or `error` |
| **context** | Structured, redacted details (before/after values, parameters) |
| **integrity** | `seq`, `hash`, `prev_hash` forming a hash chain |

### 2.1 Event categories

| Category | Example actions |
|---|---|
| `auth` | `auth.login`, `auth.logout`, `auth.mfa_failure`, `auth.token_revoked` |
| `data` | `finding.update`, `note.create`, `report.delete`, `asset.write` |
| `scan` | `scan.start`, `scan.complete`, `scan.cancel`, `scan.failed` |
| `export` | `export.create`, `export.download` |
| `plugin` | `plugin.discover`, `plugin.validate`, `plugin.enable`, `plugin.integrity_failure` |
| `admin` | `user.manage`, `role.manage`, `settings.update`, `permission.grant` |

Authorization denials (RBAC failures) are logged with `result = "denied"` and the relevant `action`/permission in context; see [02 — RBAC](02_RBAC.md) §8.

---

## 3. Event Schema

```json
{
  "id": "al-1202",
  "seq": 1202,
  "user_id": "u-analyst-1",
  "actor": "analyst-1",
  "action": "finding.update",
  "category": "data",
  "target": "F003",
  "result": "success",
  "context": {
    "report_id": "r-9f2c",
    "changes": { "status": { "from": "open", "to": "accepted" } }
  },
  "ip": "127.0.0.1",
  "hash": "4f8a…c02d",
  "prev_hash": "b19e…77af",
  "created_at": "2026-11-18T17:47:22Z"
}
```

Field definitions mirror the `audit_logs` table in [01 — Database Schema](01_DATABASE_SCHEMA.md) §2.27. The `context` object is always redacted before storage (§6).

---

## 4. Integrity: Append-Only JSONL + Hash Chain

### 4.1 Storage

- The durable, human-inspectable form is an **append-only JSONL file** (one JSON event per line) under the OSINTMAP data area (e.g., `data/audit/audit-YYYY-MM.jsonl`). Events are only ever appended; never edited or removed in place.
- The same events are projected into the `audit_logs` table for querying via `GET /api/audit`.
- The JSONL file is the tamper-evident log of record; the table is a queryable index.

### 4.2 Hash chain

Each event carries a chain hash computed over its canonical fields plus the previous event's hash:

```
hash_n = SHA256( canonical_json({
  seq, actor, action, category, target, result, context, created_at
}) || prev_hash )
```

- `prev_hash` is the `hash` of event `n-1`; the first event uses a fixed genesis value.
- `seq` is a monotonic integer stored uniquely (`audit_logs.seq UNIQUE`).
- Verification walks the chain from genesis, recomputing each hash. A mismatch, missing `seq`, or broken link indicates tampering and raises an integrity alert (audit event category `admin`, action `audit.integrity_failure`).

### 4.3 Verification

- On startup and on demand, the core verifies the chain across all JSONL segments.
- Verification is O(n) in event count and uses canonical JSON (stable key order) so it is reproducible.
- Archival of old segments preserves the chain: the last hash of a closed segment becomes the genesis reference of the next segment.

---

## 5. Retention

| Aspect | Policy |
|---|---|
| Default retention | Indefinite (append-only); audits are the point |
| Segments | Monthly JSONL files (`audit-YYYY-MM.jsonl`) |
| Archival | Closed segments moved to a protected archive, chain preserved across segments |
| Deletion | Not supported while the platform is in use; any organization policy that requires pruning must archive to cold storage rather than truncate mid-chain |
| Relational projection | `audit_logs` may be partitioned by time (see [01 — Database Schema](01_DATABASE_SCHEMA.md) §5.2) without affecting the JSONL chain |

---

## 6. Privacy & Redaction

Audit logs must not become a secondary store of sensitive indicators or credentials. Before storage, `context` is sanitized:

- **Secrets / tokens / API keys:** never recorded; values replaced with `[redacted]`.
- **Hostile indicators (URLs, domains, IPs, emails):** defanged (e.g., `evil[.]example`).
- **Free text (note bodies, analyst comments):** truncated and defanged via `textsafe`; full content remains in the source record, not the audit log.
- **PII:** minimized; user identity is represented by ID and username only.
- **Payloads:** raw evidence is never copied into audit context; only IDs and hashes.

Redaction is centralized in one function applied to every event at write time; renderers cannot un-redact an event.

---

## 7. Relationship to the `audit_logs` Table

| JSONL event field | `audit_logs` column |
|---|---|
| `id` | `id` |
| `seq` | `seq` (unique) |
| `user_id` | `user_id` (FK → users, nullable) |
| `actor` | `actor` |
| `action` | `action` |
| `category` | `category` |
| `target` | `target` |
| `result` | `result` |
| `context` | `context` (JSON, redacted) |
| `ip` | `ip` |
| `hash` | `hash` |
| `prev_hash` | `prev_hash` |
| `created_at` | `created_at` |

The table is the queryable projection exposed by `GET /api/audit` (requires `audit_logs:read`, held by Administrator and Auditor). Writes always go to the JSONL first; a failed table projection is retried but never causes loss of the append-only event. Auditors can read but never modify audit records — there is no API or permission for mutating `audit_logs` (audit_logs:manage is Administrator-only and limited to integrity/retention operations, never event editing).

---

## 8. Event Emission Points

Events are emitted by these platform services:

| Service | Category | Trigger |
|---|---|---|
| Auth/session | `auth` | login, logout, MFA, token revocation |
| RBAC layer | `auth`/`admin` | authorization denials, permission changes |
| Scan pipeline | `scan` | start, complete, cancel, failure |
| Data services | `data` | finding updates, note CRUD, report delete |
| Export engine | `export` | export created/downloaded |
| Plugin runtime | `plugin` | discover/validate/enable/integrity failure |
| Settings/admin | `admin` | user/role/setting changes |
| Integrity monitor | `admin` | audit chain verification failure |

---

## 9. Local Single-User Mode

In the shipped local build, there is no login, but security-relevant actions (scan start, export, report delete) still emit audit events with `actor = "local-operator"` and `ip = "127.0.0.1"`. This means an audit trail exists even before enterprise multi-user mode is enabled, and the same schema/chain applies unchanged when authentication is introduced.
