# OSINTMAP — REST API Reference

> **Document status:** Normative design specification
> **Base URL:** `http://127.0.0.1:8787`
> **Related:** [02 — RBAC](02_RBAC.md), [06 — Constellation](06_CONSTELLATION.md), [07 — Export Engine](07_EXPORT_ENGINE.md), [08 — Audit Logging](08_AUDIT_LOGGING.md)

---

## 1. Common Conventions

### 1.1 Transport & format

- All `/api/*` responses are JSON with `Content-Type: application/json; charset=utf-8`.
- All request bodies are JSON (`Content-Type: application/json`).
- Timestamps are RFC 3339 in UTC (e.g., `2026-11-16T13:15:35Z`).
- The service binds to loopback only. Non-loopback hosts are rejected (`403 HOST_REJECTED`).
- The frontend is embedded and same-origin; no CORS is required or granted to other origins.

### 1.2 Authentication

- Local single-user mode: implicit `Administrator` (see [02 — RBAC](02_RBAC.md)); no token required for reads.
- Enterprise mode: bearer/cookie session required on every endpoint; `Authorization: Bearer <token>` or session cookie. Endpoints below list their required permission; "auth" in the Auth column means an authenticated session is required in enterprise mode.

### 1.3 CSRF

Every mutating method (`POST`, `PUT`, `PATCH`, `DELETE`) **must** include:

```
X-OSINTMAP-CSRF: 1
```

Missing/invalid header → `403 CSRF_FAILED`. The shipped local build **does** expose the mutating endpoints listed in this document (scan, notes, finding status, report archive, exports); they are guarded by RBAC, the CSRF header and rate limits.

### 1.4 Pagination

List endpoints accept `page` and `per_page` and return a pagination envelope:

| Param | Type | Default | Description |
|---|---|---|---|
| `page` | integer | `1` | 1-based page number |
| `per_page` | integer | `25` | Items per page (max `200`) |

Paginated handlers emit a flat metadata object built by `pageMeta`
(`internal/web/platform_data.go:124`); note that a few list endpoints (for
example `/api/domains`) return a bare array instead.

```json
{
  "page": 1, "per_page": 25, "total": 137, "pages": 6,
  "items": [ /* items */ ]
}

Some handlers add further top-level keys (for example `types`, `target`,
`scan_id`). A few list endpoints (for example `/api/domains`) return a bare
array with no metadata. **All JSON examples in sections 2–4 are illustrative
and some use historical `{"data":[...]}` / `{"pagination":{...}}` wrappers;
the canonical shipped shapes are the flat metadata + `items` object defined
above and the bare arrays used by `/api/domains` and `/api/timeline`.**
```

### 1.5 Filtering & sorting

| Param | Type | Description |
|---|---|---|
| `target` | string | Filter by target domain |
| `report` | string | Filter by report ID/fingerprint |
| `q` | string | Free-text search where supported |
| `severity` | string | `critical\|high\|medium\|low\|info` |
| `status` | string | Resource-specific status |
| `from`, `to` | timestamp | Inclusive time window |
| `sort` | string | Sort field (endpoint-specific allowlist) |
| `order` | string | `asc` or `desc` (default: endpoint-specific) |

Unknown/unsupported `sort` fields are ignored or rejected with `400 INVALID_SORT` (endpoint-specific; default: ignored).

### 1.6 Error envelope

All errors use:

```json
{
  "success": false,
  "error_code": "NOT_FOUND",
  "message": "Report not found"
}

The envelope is flat (`internal/api/error.go`); there is no nested `error`
object and no `details` field. Provider error strings are never echoed.
```

| HTTP | Code | Meaning |
|---|---|---|
| 400 | `BAD_REQUEST` | Malformed request / missing required parameter |
| 401 | `UNAUTHENTICATED` | No valid session |
| 403 | `FORBIDDEN` | Insufficient permission (also `CSRF_FAILED`, `HOST_REJECTED`) |
| 404 | `NOT_FOUND` | Resource does not exist |
| 409 | `CONFLICT` | State conflict (duplicate, already running) |
| 422 | `VALIDATION_FAILED` | Semantic/business validation error |
| 429 | `RATE_LIMITED` | Too many requests |
| 500 | `INTERNAL_ERROR` | Unexpected server error |

> RBAC-specific failure codes (`SESSION_EXPIRED`, `MFA_REQUIRED`, `SCOPE_VIOLATION`, etc.) are listed in [02 — RBAC](02_RBAC.md) and use the same envelope.

### 1.7 Rate limiting

- Shipped behaviour: 120 requests/minute per session for reads; **all** mutating endpoints share the 5/minute bucket (`AllowScan("mutations")` in `server.go:227-232`). The 20/minute general-mutation bucket and a separate per-target scan bucket are not implemented.
- Exceeded limits → `429 RATE_LIMITED` with `Retry-After` header.
- Scan/email runs are additionally guarded by a "one active run per target" lock → `409 CONFLICT`.

### 1.8 Defanging

Any hostile indicator returned by an endpoint (`target`, URLs, IPs, domains in entries) is returned **defanged** by default and includes a defang marker where applicable. Clients may request re-fanged values only via an explicit UI action; the API does not auto-refang.

### 1.9 Endpoint / permission summary

| Method | Path | Required permission (enterprise) | Status in shipped build |
|---|---|---|---|
Permission strings below are the canonical ones from `internal/rbac/permissions.go`.
"present" means a registered handler with tests; the status column is evidence-based.

| Method | Path | Required permission | Status |
|---|---|---|---|
| GET | `/api/dashboard` | `dashboard:read` | present |
| GET | `/api/reports` | `report:read` | present |
| GET | `/api/report` | `report:read` | present |
| GET | `/api/assets` | `asset:read` | present |
| GET | `/api/findings` | `finding:read` | present |
| GET | `/api/evidence` | `evidence:read` | present |
| GET | `/api/timeline` | `timeline:read` | present |
| GET | `/api/history` | `report:read` | present |
| GET | `/api/statistics` | `report:read` | present |
| GET | `/api/providers` | `asset:read` | present |
| GET | `/api/search` | `search:read` | present |
| GET | `/api/constellation` | `report:read` | present |
| GET | `/api/posture` | `report:read` | present |
| GET | `/api/charts` | `report:read` | present |
| GET | `/api/audit` | `audit:read` | present |
| GET | `/api/plugins` | `report:read` | present |
| GET | `/api/me` | none (public identity) | present |
| GET | `/api/product` | none (public identity) | present |
| GET | `/api/domains` | `report:read` | present |
| GET | `/api/scan` | `scan:read` | present |
| GET | `/api/graph` | `report:read` | present |
| GET | `/api/diff` | `report:read` | present |
| GET | `/api/overview` | `report:read` | present |
| GET | `/api/sources` | `report:read` | present |
| GET | `/api/coverage` | `report:read` | present |
| GET | `/api/emails` | `report:read` | present |
| GET | `/api/emails/run` | `report:read` | present |
| GET | `/theme.css` | none | present |
| POST | `/api/scan` | `scan:create` | present |
| POST | `/api/export` | `export:create` | present |
| POST | `/api/notes` | `note:create` | present |
| PUT | `/api/finding` | `finding:update` | present |
| DELETE | `/api/report` | `report:delete` | present |

Note: `/api/findings` is registered with both `finding:read` and `finding:update`,
but it is not in the `mutatingPath` allow-list, so the write branch is
unreachable. The functional mutation endpoint is the singular `/api/finding`.

---

## 2. Dashboard & Reporting Endpoints

### GET `/api/dashboard`

Aggregated landing view for the current (or selected) target.

- **Auth:** `report:read`
- **Query:** `target` (optional; defaults to most recent active target).
- **Request body:** none.

```json
// GET /api/dashboard?target=example.com
{
  "target": "example.com",
  "generated_at": "2026-11-18T17:38:00Z",
  "kpis": {
    "assets": 42,
    "findings": 7,
    "high_risk_assets": 3,
    "risk_score": 61.5,
    "providers": 5
  },
  "recent_reports": [
    { "id": "r-9f2c", "timestamp": "2026-11-18T17:38:00Z", "risk_score": 61.5 }
  ],
  "recent_events": [
    { "event_time": "2026-11-18T17:38:00Z", "event_type": "scan_completed", "title": "Scan complete" }
  ]
}
```

**Errors:** `401`, `403`, `404` (target not found), `500`.

---

### GET `/api/reports`

List registered reports (paginated).

- **Auth:** `report:read`
- **Query:** `target`, `report_type`, `status`, `from`, `to`, `sort=timestamp`, `order=desc`, plus pagination.

```json
// GET /api/reports?target=example.com&page=1&per_page=20
{
  "data": [
    {
      "id": "r-9f2c",
      "fingerprint": "3a7f…c21b",
      "target": "example.com",
      "report_type": "attack-surface",
      "timestamp": "2026-11-18T17:38:00Z",
      "risk_score": 61.5,
      "confidence": "high",
      "status": "active"
    }
  ],
  "pagination": { "page": 1, "per_page": 20, "total": 14, "pages": 1 }
}
```

**Errors:** `400` (invalid pagination), `401`, `403`, `500`.

---

### GET `/api/report`

Return the **full report payload** for a target. This is the canonical source for the executive dashboard and contains **17 sections**.

- **Auth:** `report:read`
- **Query:** `target` (required, or `id`/`fingerprint`), `version` (optional; defaults latest).
- **Request body:** none.

```json
// GET /api/report?target=example.com
{
  "id": "r-9f2c",
  "target": "example.com",
  "timestamp": "2026-11-18T17:38:00Z",
  "brand": "OSINTMAP • Created by Shankar M",
  "sections": {
    "hero": { },
    "executive_summary": { },
    "kpis": { },
    "topology": { },
    "constellation": { },
    "exposure_paths": { },
    "risk_distribution": { },
    "security_controls": { },
    "provider_intelligence": { },
    "third_party_footprint": { },
    "findings": { },
    "asset_inventory": { },
    "historical_changes": { },
    "timeline": { },
    "evidence_explorer": { },
    "analyst_notes": { },
    "executive_conclusion": { }
  }
}
```

#### 2.1 The 17 report sections

| # | Section | Purpose | Shape (abridged) |
|---|---|---|---|
| 1 | `hero` | Headline posture band and one-line summary | `{ "title", "subtitle", "band": "elevated" }` |
| 2 | `executive_summary` | Narrative overview for leadership | `{ "summary", "highlights": [] }` |
| 3 | `kpis` | Headline numbers | `{ "assets", "findings", "risk_score", "providers", "high_risk" }` |
| 4 | `topology` | Network/DNS topology view data | `{ "nodes": [], "links": [], "apex": {} }` |
| 5 | `constellation` | Signature visual payload (see §2.2 and [06 — Constellation](06_CONSTELLATION.md)) | `{ "nodes": [], "edges": [], "links": [], "theme": "auto" }` |
| 6 | `exposure_paths` | Ranked attack/exposure paths | `{ "paths": [ { "nodes": [], "score" } ] }` |
| 7 | `risk_distribution` | Risk bucket counts | `{ "buckets": [ { "label", "count" } ] }` |
| 8 | `security_controls` | Control posture (headers, DNS auth, etc.) | `{ "controls": [ { "name", "status", "evidence": [] } ] }` |
| 9 | `provider_intelligence` | Provider/CDN attribution summary | `{ "providers": [ { "name", "category", "assets" } ] }` |
| 10 | `third_party_footprint` | Third parties and their asset counts | `{ "parties": [ { "name", "relationship", "asset_count" } ] }` |
| 11 | `findings` | Full finding list | `{ "items": [ { "id", "severity", "title" } ] }` |
| 12 | `asset_inventory` | Complete asset table | `{ "items": [ { "name", "type", "risk_score" } ] }` |
| 13 | `historical_changes` | Diff summary vs previous report | `{ "added": [], "removed": [], "changed": [] }` |
| 14 | `timeline` | Chronological events | `{ "events": [ { "event_time", "title" } ] }` |
| 15 | `evidence_explorer` | Evidence records with hashes | `{ "items": [ { "id", "kind", "sha256" } ] }` |
| 16 | `analyst_notes` | Pinned + recent notes | `{ "items": [ { "id", "body", "pinned" } ] }` |
| 17 | `executive_conclusion` | Closing assessment and priorities | `{ "conclusion", "priorities": [] }` |

> Sections 1–17 are always present. Empty sections return an empty collection (not `null`) so clients can render deterministically. Every section that asserts a fact references evidence IDs.

**Errors:** `400` (no target/id), `401`, `403`, `404`, `500`.

---

### GET `/api/assets`

List assets (paginated).

- **Auth:** `asset:read`
- **Query:** `target`, `report`, `type`, `alive`, `min_risk`, `sort=risk_score`, `order=desc`, pagination.

```json
// GET /api/assets?target=example.com&type=hostname
{
  "data": [
    {
      "name": "www[.]example[.]com",
      "type": "hostname",
      "alive": true,
      "risk_score": 72.0,
      "sources": ["crtsh", "certspotter"],
      "first_seen": "2026-11-16T13:15:35Z"
    }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 42, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/findings`

List findings (paginated).

- **Auth:** `finding:read`
- **Query:** `target`, `report`, `severity`, `status`, `category`, `sort=severity`, `order=desc`, pagination.

```json
// GET /api/findings?target=example.com&severity=high
{
  "data": [
    {
      "id": "F003",
      "severity": "high",
      "category": "certificate",
      "title": "Certificate expiring soon",
      "asset": "api[.]example[.]com",
      "confidence": "high",
      "status": "open",
      "evidence": ["E0011", "E0014"]
    }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 7, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/evidence`

List evidence records (paginated).

- **Auth:** `evidence:read`
- **Query:** `report`, `kind`, `source`, `from`, `to`, pagination.

```json
// GET /api/evidence?report=r-9f2c&kind=ct
{
  "data": [
    {
      "id": "E0006",
      "kind": "ct",
      "source": "crtsh",
      "target": "https://crt[.]sh/?q=example[.]com",
      "fetched_at": "2026-11-16T13:15:51Z",
      "status": "200",
      "bytes": 10482,
      "sha256": "54e9ab00…e31aaa0"
    }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 19, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/timeline`

Time-ordered events for a target/report.

- **Auth:** `report:read`
- **Query:** `target`, `report`, `event_type`, `from`, `to`, `sort=event_time`, `order=desc`, pagination.

```json
// GET /api/timeline?target=example.com
{
  "data": [
    { "event_time": "2026-11-18T17:38:00Z", "event_type": "scan_completed", "title": "Scan complete", "severity": "info" },
    { "event_time": "2026-11-16T13:15:35Z", "event_type": "asset_added", "title": "Asset discovered: api.example.com" }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 28, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/history`

Scan/report history (append-only entries).

- **Auth:** `report:read`
- **Query:** `target`, `action`, `from`, `to`, pagination.

```json
// GET /api/history?target=example.com&action=scan
{
  "data": [
    { "id": "h-77", "action": "scan", "snapshot_ref": "data/snapshots/example.com/scan_20261116T131535Z.json", "fingerprint": "9c1d…", "created_at": "2026-11-16T13:16:08Z" }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 12, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/statistics`

Pre-aggregated metrics.

- **Auth:** `report:read`
- **Query:** `scope` (`global` | `target:<id>` | `report:<id>`), `metric` (optional).

```json
// GET /api/statistics?scope=target:example.com
{
  "scope": "target:example.com",
  "computed_at": "2026-11-18T17:38:00Z",
  "metrics": {
    "asset_count": 42,
    "finding_count": 7,
    "risk_avg": 58.3,
    "severity_breakdown": { "high": 2, "medium": 3, "low": 2 },
    "provider_count": 5
  }
}
```

**Errors:** `401`, `403`, `404` (unknown scope), `500`.

---

### GET `/api/providers`

Provider intelligence summary.

- **Auth:** `asset:read`
- **Query:** `target`, `category`, `sort=asset_count`, `order=desc`, pagination.

```json
// GET /api/providers?target=example.com
{
  "data": [
    { "name": "Cloudflare", "category": "cdn", "asn": "AS13335", "asset_count": 18, "risk_score": 34.0 }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 5, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/search`

Cross-resource free-text search.

- **Auth:** `report:read`
- **Query:** `q` (required), `target`, `types=assets,findings,evidence` (csv), pagination.

```json
// GET /api/search?q=cloudflare&types=assets,findings
{
  "query": "cloudflare",
  "data": [
    { "type": "asset", "id": "a-12", "label": "cdn[.]example[.]com", "score": 0.91 },
    { "type": "finding", "id": "F002", "label": "Provider: Cloudflare", "score": 0.76 }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 2, "pages": 1 }
}
```

**Errors:** `400` (missing `q`), `401`, `403`, `500`.

---

### GET `/api/constellation`

Return the graph payload for the **Attack Surface Constellation** visualization. Theme-aware: the `theme` field signals palette selection. Full design in [06 — Constellation](06_CONSTELLATION.md).

- **Auth:** `report:read`
- **Query:** `target` (required), `report`, `limit` (default `200`, max `1500` — see graph caps), `theme=light|dark|auto` (default `auto`).

```json
// GET /api/constellation?target=example.com&theme=auto
{
  "target": "example.com",
  "theme": "auto",
  "generated_at": "2026-11-18T17:38:00Z",
  "nodes": [
    {
      "id": "a-apex",
      "label": "example.com",
      "display": "example[.]com",
      "type": "apex",
      "risk": 40,
      "risk_band": "medium",
      "attributes": { "alive": true, "sources": ["crtsh"] },
      "evidence": ["E0001"]
    },
    {
      "id": "a-www",
      "label": "www.example.com",
      "display": "www[.]example[.]com",
      "type": "hostname",
      "risk": 72,
      "risk_band": "high",
      "attributes": { "provider": "Cloudflare" },
      "evidence": ["E0006"]
    },
    {
      "id": "p-cloudflare",
      "label": "Cloudflare",
      "type": "provider",
      "category": "cdn",
      "risk": 20,
      "risk_band": "low",
      "attributes": {}
    }
  ],
  "edges": [
    { "id": "e1", "source": "a-apex", "target": "a-www", "kind": "subdomain", "weight": 1.0 }
  ],
  "links": [
    { "id": "l1", "node": "a-www", "provider": "p-cloudflare", "kind": "hosted_by", "evidence": ["E0006"] }
  ],
  "meta": { "truncated": false, "total_nodes": 42, "returned": 3 }
}
```

#### Schema

| Object | Field | Type | Meaning |
|---|---|---|---|
| **node** | `id`, `label` | string | Stable identifier and canonical label |
| | `display` | string | Defanged display label |
| | `type` | enum | `apex`, `hostname`, `ip`, `wildcard`, `service`, `provider`, `third_party`, `lookalike` |
| | `risk`, `risk_band` | number, enum | Risk score (0–100) and band (`low`/`medium`/`high`/`critical`) |
| | `attributes` | object | Type-specific metadata (provider, alive, sources…) |
| | `evidence` | string[] | Supporting evidence IDs |
| **edge** | `id`, `source`, `target` | string | Directed relationship between nodes |
| | `kind` | enum | `subdomain`, `resolves_to`, `related_to`, `exposure_path` |
| | `weight` | number | Layout/render weight |
| **link** | `id`, `node`, `provider` | string | Asset-to-provider attribution |
| | `kind` | enum | `hosted_by`, `cdn`, `email`, `registrar` |
| | `evidence` | string[] | Supporting evidence IDs |

**Theme awareness:** the response includes `theme: "auto" | "light" | "dark"`. The client resolves `auto` from the OS/browser preference (or the `theme.css` contract) and maps risk bands to theme-correct colors; the server never hard-codes a single palette. Graph size is capped (`limit`, `meta.truncated`) to keep rendering responsive.

**Errors:** `400` (missing target / invalid limit), `401`, `403`, `404`, `500`.

---

### GET `/api/posture`

Executive security-posture assessment.

- **Auth:** `report:read`
- **Query:** `target` (required).

```json
// GET /api/posture?target=example.com
{
  "target": "example.com",
  "posture": "elevated",
  "score": 61.5,
  "drivers": [
    { "factor": "exposed_admin_host", "impact": 18, "evidence": ["E0006"] },
    { "factor": "missing_security_headers", "impact": 9, "evidence": ["E0011"] }
  ],
  "controls": { "spf": "pass", "dmarc": "pass", "https": "pass", "csp": "fail" },
  "generated_at": "2026-11-18T17:38:00Z"
}
```

**Errors:** `400`, `401`, `403`, `404`, `500`.

---

### GET `/api/charts`

Chart-ready aggregated series.

- **Auth:** `report:read`
- **Query:** `target`, `chart=risk_trend|severity_breakdown|asset_growth|provider_mix` (required), `from`, `to`.

```json
// GET /api/charts?target=example.com&chart=risk_trend
{
  "chart": "risk_trend",
  "labels": ["2026-11-10", "2026-11-14", "2026-11-18"],
  "series": [ { "name": "risk_score", "values": [54.0, 58.5, 61.5] } ]
}
```

**Errors:** `400` (invalid/missing `chart`), `401`, `403`, `500`.

---

### GET `/api/audit`

Query audit events (Auditor/Administrator only).

- **Auth:** `audit:read`
- **Query:** `category`, `action`, `actor`, `result`, `from`, `to`, `q`, pagination.

```json
// GET /api/audit?category=data&result=success&page=1
{
  "data": [
    {
      "id": "al-1201",
      "seq": 1201,
      "actor": "analyst-1",
      "action": "finding.update",
      "category": "data",
      "target": "F003",
      "result": "success",
      "created_at": "2026-11-18T17:41:02Z"
    }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 1201, "pages": 25 }
}
```

**Errors:** `400`, `401`, `403` (requires `audit:read`), `500`.

---

### GET `/api/plugins`

List plugins from the registry (see [05 — Plugin System](05_PLUGIN_SYSTEM.md)).

- **Auth:** `report:read`
- **Query:** `status`, `capability`, pagination.

```json
// GET /api/plugins?status=enabled
{
  "data": [
    {
      "plugin_id": "github-collector",
      "name": "GitHub Collector",
      "version": "0.3.1",
      "api_version": "1",
      "capabilities": ["collector"],
      "status": "enabled",
      "integrity_hash": "b12e…"
    }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 3, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/me`

Current authenticated identity and effective permissions.

- **Auth:** authenticated session.
- **Query:** none.

```json
// GET /api/me
{
  "id": "u-1",
  "username": "analyst-1",
  "display_name": "Jamie Analyst",
  "roles": [
    { "name": "Analyst", "scope": "target:example.com" }
  ],
  "permissions": ["report:read", "asset:read", "finding:update", "note:create", "scan:create"],
  "local_mode": false
}
```

**Errors:** `401`, `500`.

---

### GET `/api/product`

Public product identity (no auth). Reads from the `product` package — the single source of truth for branding.

- **Auth:** none.
- **Query:** none.

```json
// GET /api/product
{
  "name": "OSINTMAP",
  "tagline": "Attack Surface Intelligence Platform",
  "version": "1.0.0",
  "branding": {
    "login": "Created by Shankar M",
    "about": "Created and Maintained by Shankar M",
    "report": "OSINTMAP • Created by Shankar M",
    "export": "Generated by OSINTMAP • Created by Shankar M"
  }
}
```

**Errors:** `500` (unlikely).

---

### GET `/api/domains`

List monitored domains with scan counts and latest snapshot (dashboard table).

- **Auth:** `report:read`
- **Query:** `sort=domain|scans|latest`, `order=asc|desc`, pagination.

```json
// GET /api/domains
{
  "data": [
    { "domain": "example[.]com", "scans": 4, "latest": "data/snapshots/example.com/scan_20261118T173800Z.json", "risk_score": 61.5 }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 6, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/scan`

List scan jobs/jobs status (read side of scanning).

- **Auth:** `scan:read`
- **Query:** `target`, `status`, `sort=created_at`, `order=desc`, pagination.

```json
// GET /api/scan?target=example.com
{
  "data": [
    {
      "id": "job-42",
      "target": "example.com",
      "status": "completed",
      "progress": 100,
      "started_at": "2026-11-18T17:37:10Z",
      "finished_at": "2026-11-18T17:38:00Z",
      "report_id": "r-9f2c"
    }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 9, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/graph`

Raw graph/relationship data (backing the Constellation and topology views).

- **Auth:** `report:read`
- **Query:** `target`, `limit` (default `200`, hard cap `1500`), `kind` (edge kind filter).

```json
// GET /api/graph?target=example.com&limit=200
{
  "nodes": [
    { "id": "a-1", "label": "example.com", "type": "apex", "risk": 40 }
  ],
  "edges": [
    { "source": "a-1", "target": "a-2", "kind": "subdomain" }
  ],
  "meta": { "returned": 200, "truncated": false, "hard_cap": 1500 }
}
```

**Errors:** `400` (invalid limit), `401`, `403`, `500`.

> Size caps mirror the shipped implementation: initial render limited to `DefaultGraphLimit = 200`, expanded hard ceiling `MaxGraphNodes = 1500`, preventing browser freezes on large domains.

---

### GET `/api/diff`

Diff two snapshots/reports to produce historical changes.

- **Auth:** `report:read`
- **Query:** `target`, `from` (report id/version), `to` (report id/version; default latest).

```json
// GET /api/diff?target=example.com&from=r-aa&to=r-9f2c
{
  "from": "r-aa",
  "to": "r-9f2c",
  "added": [ { "type": "asset", "name": "api.example.com" } ],
  "removed": [ { "type": "asset", "name": "old.example.com" } ],
  "changed": [
    { "type": "asset", "name": "www.example.com", "field": "risk_score", "old": 55, "new": 72 }
  ],
  "summary": { "added": 1, "removed": 1, "changed": 1 }
}
```

**Errors:** `400` (missing refs), `401`, `403`, `404`, `422` (same refs), `500`.

---

### GET `/api/overview`

High-level overview across all monitored domains.

- **Auth:** `report:read`
- **Query:** none (or `from`, `to`).

```json
// GET /api/overview
{
  "domains": 6,
  "assets_total": 214,
  "open_findings": 31,
  "average_risk": 57.2,
  "domains_data": [
    { "domain": "example.com", "scan_count": 4, "risk_score": 61.5 }
  ]
}
```

**Errors:** `401`, `403`, `500`.

---

### GET `/api/sources`

List configured data sources and their last-run statistics.

- **Auth:** `report:read`
- **Query:** `report` (optional).

```json
// GET /api/sources?report=r-9f2c
{
  "sources": [
    { "name": "crtsh", "count": 7, "duration_ms": 8232, "error": null, "evidence": ["E0006"] },
    { "name": "otx", "count": 0, "duration_ms": 16312, "error": "HTTP 429 (rate limited)", "evidence": ["E0007"] }
  ]
}
```

**Errors:** `401`, `403`, `500`.

---

### GET `/api/coverage`

Coverage metrics (which analyzers/sources contributed).

- **Auth:** `report:read`
- **Query:** `target`, `report`.

```json
// GET /api/coverage?target=example.com
{
  "target": "example.com",
  "coverage": {
    "sources_used": 3,
    "sources_total": 6,
    "dns": "complete",
    "certificates": "complete",
    "web_probe": "partial",
    "leaks": "not_run"
  },
  "gaps": ["leaks", "lookalikes"]
}
```

**Errors:** `401`, `403`, `500`.

---

### GET `/api/emails`

List email-domain reports (from the `reports/emails/` tree).

- **Auth:** `report:read`
- **Query:** `domain`, pagination.

```json
// GET /api/emails
{
  "data": [
    { "domain": "example.com", "run": "2026-11-16_0818", "summary": { "spf": "pass", "dmarc": "pass" } }
  ],
  "pagination": { "page": 1, "per_page": 50, "total": 8, "pages": 1 }
}
```

**Errors:** `400`, `401`, `403`, `500`.

---

### GET `/api/emails/run`

Status/results of an email-domain run.

- **Auth:** `report:read`
- **Query:** `name` (run directory name, required; `internal/web/server.go:603-633` reads `?name=`).

```json
// GET /api/emails/run?name=2026-11-16_0818
{
  "emails": [ { "id": "abc", "subject": "...", "score": 80, "verdict": "High-Risk Phishing" } ],
  "campaigns": [ { "id": "CMP-1", "size": 12 } ]
}
```

**Errors:** `400`, `401`, `403`, `404`, `500`.

---

### GET `/theme.css`

Dynamic theme stylesheet. Not under `/api/*`; returns CSS, not JSON. Resolves `auto` light/dark preference for the Constellation and UI.

- **Auth:** none.
- **Query:** `theme=light|dark|auto` (default `auto`).

```css
/* GET /theme.css?theme=auto */
:root {
  --osintmap-bg: #0b1020;
  --osintmap-fg: #e6edf7;
  --osintmap-risk-low: #2e7d32;
  --osintmap-risk-medium: #f9a825;
  --osintmap-risk-high: #c62828;
  --osintmap-risk-critical: #6a1b9a;
}
```

**Errors:** `500` (unlikely). Content-Type: `text/css`.

---

## 3. Mutating Endpoints

> All require `X-OSINTMAP-CSRF: 1` and the listed permission. All emit an audit event (see [08 — Audit Logging](08_AUDIT_LOGGING.md)).

### POST `/api/scan`

Start a passive scan for a target.

- **Auth:** `scan:create`
- **Headers:** `X-OSINTMAP-CSRF: 1`, `Content-Type: application/json`

**Request:**

```json
{
  "target": "example.com",
  "sources": ["crtsh", "certspotter", "otx"],
  "probe": false,
  "leaks": false,
  "lookalikes": false,
  "dns_fallback": "1.1.1.1"
}
```

**Response `202 Accepted`:**

```json
{
  "job_id": "job-42",
  "target": "example.com",
  "status": "queued",
  "queue_position": 1,
  "status_url": "/api/scan?target=example.com"
}
```

**Errors:** `400` (bad body), `401`, `403`, `409` (active job for target), `422` (invalid target/sources), `429`, `500`.
**Audit:** category `scan`, action `scan.start`.

---

### POST `/api/export`

Generate an export artifact. Full contract in [07 — Export Engine](07_EXPORT_ENGINE.md).

- **Auth:** `export:create`
- **Headers:** `X-OSINTMAP-CSRF: 1`, `Content-Type: application/json`

**Request:**

```json
{
  "report_id": "r-9f2c",
  "format": "pdf",
  "sections": ["executive_summary", "findings", "asset_inventory"],
  "defang": true,
  "watermark": true
}
```

**Response `202 Accepted`:**

```json
{
  "export_id": "x-77",
  "format": "pdf",
  "status": "pending",
  "file_path": "reports/exports/r-9f2c/x-77.pdf",
  "poll_url": "/api/export/x-77"
}
```

**Errors:** `400`, `401`, `403`, `404` (report), `409`, `422` (unsupported format), `429`, `500`.
**Audit:** category `export`, action `export.create`.

---

### POST `/api/notes`

Create an analyst note.

- **Auth:** `note:create`
- **Headers:** `X-OSINTMAP-CSRF: 1`, `Content-Type: application/json`

**Request:**

```json
{
  "report_id": "r-9f2c",
  "asset_id": "a-12",
  "finding_id": null,
  "body": "Confirm with asset owner before remediation.",
  "pinned": false
}
```

**Response `201 Created`:**

```json
{
  "id": "n-31",
  "author": "analyst-1",
  "report_id": "r-9f2c",
  "body": "Confirm with asset owner before remediation.",
  "created_at": "2026-11-18T17:45:00Z"
}
```

**Errors:** `400`, `401`, `403`, `404` (linked resource), `422` (empty body), `429`, `500`.
**Audit:** category `data`, action `note.create`.

---

### PUT `/api/finding`

Update a finding (status/severity/analyst fields).

- **Auth:** `finding:update`
- **Headers:** `X-OSINTMAP-CSRF: 1`, `Content-Type: application/json`

**Request:**

```json
{
  "id": "F003",
  "status": "accepted",
  "severity": "medium",
  "analyst_comment": "Risk accepted by owner; reviewed 2026-11-18."
}
```

**Response `200 OK`:**

```json
{
  "id": "F003",
  "status": "accepted",
  "severity": "medium",
  "updated_at": "2026-11-18T17:47:22Z",
  "audit_id": "al-1202"
}
```

**Errors:** `400`, `401`, `403`, `404`, `422` (invalid status/severity), `429`, `500`.
**Audit:** category `data`, action `finding.update` (before/after values recorded).

---

### DELETE `/api/report`

Archive/soft-delete a report. Requires Administrator.

- **Auth:** `report:delete`
- **Headers:** `X-OSINTMAP-CSRF: 1`
- **Body:** JSON object with `uuid`, `scan_id` or `target`. Query parameters `id`/`fingerprint` are not read.

```json
// DELETE /api/report with {"uuid":"r-9f2c"}
{
  "id": "r-9f2c",
  "status": "archived",
  "deleted_at": "2026-11-18T18:00:00Z",
  "archived_path": "reports/archived/r-9f2c"
}
```

**Errors:** `400` (no id), `401`, `403`, `404`, `409` (already archived), `429`, `500`.
**Audit:** category `data`, action `report.delete`. Physical artifacts move under `reports/archived/`; snapshots remain untouched (append-only history preserved).

---

## 4. Implementation Notes

- The shipped Go handler set is the full route table in `internal/web/server.go:112-152` (34 routes, including read views and CSRF-gated mutations). Every endpoint in this reference is implemented in the local build; the "enterprise" distinction applies only to identity/session sourcing and the future relational store.
- The shipped `fail()` helper already emits the flat structured envelope documented in §1.6 (`internal/api/error.go:32-54`, `internal/web/server.go:256-261`). No envelope migration is pending.
- Response shapes described here are illustrative contracts; field names are normative, example values are not.
