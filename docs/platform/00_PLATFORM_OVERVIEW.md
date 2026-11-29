# OSINTMAP — Platform Overview

> **Document status:** Normative design specification
> **Applies to:** OSINTMAP 1.x (Attack Surface Intelligence Platform)
> **Audience:** Engineers, architects, security reviewers, product stakeholders

---

## 1. Vision

OSINTMAP is an **Attack Surface Intelligence Platform**: a self-contained system that turns passive, publicly observable data about an organization's domains into an actionable, evidence-backed picture of external exposure. It began as a passive OSINT collection tool and is being evolved into an enterprise-grade Attack Surface Management (ASM) platform without losing its defining property: **it operates entirely offline, on the operator's own machine, over loopback only, with no external runtime dependencies.**

The platform's job is not merely to enumerate assets. It is to:

1. **Discover** the externally visible attack surface from passive sources (certificate transparency, passive DNS, RDAP, and source plugins).
2. **Enrich** each asset with DNS, certificate, provider, and history context.
3. **Correlate** those facts into findings, relationships, and exposure paths.
4. **Score** risk transparently, with every conclusion traceable to evidence.
5. **Present** the result through an interactive "Attack Surface Constellation" and executive-grade reports.
6. **Retain** everything locally in a structured, auditable, exportable form.

The guiding sentence for all design decisions: *every assertion in the product must be traceable to a stored piece of evidence, and the operator must remain in full control of the data.*

### 1.1 What "passive" means here

"Passive" is the default and preferred collection posture: OSINTMAP consumes data that third parties have already published. It does not scan, probe, or send traffic to target infrastructure unless an operator explicitly enables an active option (for example HTTP banner retrieval / `probe`), and even then the action is bounded, logged, and attributed to evidence. Active behavior is always opt-in, never the default.

---

## 2. Capability Map

Capabilities are split into **current** (shipped or implemented in the 1.x codebase) and **future** (planned, designed-but-not-implemented, or plugin-enabled). Future capabilities are explicitly labeled so engineers and readers never mistake a specification for a shipped feature.

### 2.1 Current capabilities

| Capability | Description | Primary packages |
|---|---|---|
| **Attack Surface Discovery** | Enumeration of hostnames and assets from certificate transparency, passive DNS, and configured sources; deduplication and classification. | `collect`, `sources`, `domain`, `scan` |
| **Asset Intelligence** | Per-asset DNS records, liveness, web fingerprints, technology tags, and missing-header observations, with evidence references. | `analyze`, `model`, `ipintel` |
| **DNS Intelligence** | Apex NS/MX/TXT/SPF/DMARC collection, RDAP data, wildcard detection, and per-asset DNS status. | `domain`, `analyze` |
| **Certificate Intelligence** | Certificate counts, first-seen dates, expiry windows, issuers, and certificate-driven discovery. | `collect`, `sources`, `analyze` |
| **Provider Intelligence** | Attribution of assets to hosting/CDN providers and third parties, with footprint aggregation. | `analyze`, `correlate` |
| **Asset History** | Append-only snapshots per domain and time-based diffing of asset sets and attributes. | `store`, `diff`, `timeline` |
| **Risk Analytics** | Transparent scoring of assets and overall posture, risk distribution, penalties, and human-readable explanations. | `score`, `analyze` |
| **Evidence Management** | Immutable evidence records with IDs, kind, source, target, timestamps, byte counts, and SHA-256 hashes. | `evidence`, `defang`, `textsafe` |
| **Executive Reporting** | Multi-section reports (hero, KPIs, topology, findings, evidence, conclusion) rendered as HTML with branding. | `report`, `presentation`, `pdf` |

### 2.2 Future capabilities (not shipped; plugin-enabled or planned)

| Capability | Status | Intended approach |
|---|---|---|
| **Threat Intelligence** | Planned | Correlate assets with indicator feeds; enrich findings with confidence and context. |
| **Cloud Discovery** | Planned | Attribute assets to cloud regions/accounts; map storage and compute exposure. |
| **Credential Monitoring** | Planned | Integrate leak providers already modeled in config; surface credential exposure as findings. |
| **Brand Monitoring** | Planned | Expand `brand`/`lookalike` packages into typosquat and impersonation detection at scale. |
| **Certificate Monitoring** | Planned | Continuous watch of CT logs with change alerts on newly issued certificates. |
| **GitHub Intelligence** | Planned (collector plugin) | Discover leaked secrets and repositories referencing the target via a source plugin. |
| **Breach Monitoring** | Planned | Ingest breach corpora; deduplicate and attribute to monitored domains. |
| **Email Security Intelligence** | Planned | Extend `email` package into SPF/DKIM/DMARC posture tracking and sender-identity analysis. |

> **Note:** Several data paths for future capabilities already exist in the codebase (for example `leaks`, `lookalike`, `email`, `brand`). Their presence denotes *foundation*, not a finished feature. This document set treats them as future unless the corresponding report section or endpoint is explicitly marked current.

---

## 3. Design Principles

1. **Evidence-first.** No finding, score, or conclusion exists without one or more evidence IDs. The evidence store is the ground truth; derived views are rebuildable.
2. **Local by default.** All state lives under the OSINTMAP installation directory. No telemetry, no cloud sync, no CDN, no external fonts or scripts.
3. **Passive by default.** Collection consumes published data. Active checks require explicit opt-in and are recorded.
4. **Deterministic and reproducible.** Same inputs plus same configuration produce the same artifacts, modulo timestamps. Snapshots carry version, tool version, options, and source metadata.
5. **Append-only history.** Snapshots are immutable once written; history is derived from the sequence of snapshots, not overwritten state.
6. **Least privilege.** RBAC is default-deny; every request is authorized against an explicit permission. Local single-user mode maps to a full Administrator but keeps the model intact for enterprise.
7. **Defang on display.** Hostile indicators (URLs, IPs, domains, emails) are rendered defanged by default and re-fanged only on explicit operator action.
8. **Safety by construction.** CSP, host-header validation, same-origin CSRF checks on mutations, formula-injection resistance in exports, and hash chains on audit logs.
9. **Separation of concerns.** Collection, analysis, scoring, storage, presentation, and export are distinct packages with narrow interfaces. Plugins extend capabilities without touching core.
10. **Brand restraint.** Branding is minimal and placed only at approved surfaces (login, About, report footer, export footer); it is centralized in the `product` package so presentation surfaces cannot drift.

---

## 4. High-Level Architecture

```mermaid
flowchart TB
    subgraph Operator["Operator / Browser"]
        UI["Pure HTML/CSS/JS UI<br/>(go:embed, offline)"]
    end

    subgraph Local["OSINTMAP local service — 127.0.0.1:8787"]
        HTTP["HTTP layer<br/>Host guard · CSP · CSRF · RBAC"]
        API["REST API layer<br/>/api/* + /theme.css"]
        APP["Application services"]
        COLLECT["collect / sources<br/>passive collectors"]
        ANALYZE["analyze / correlate / score<br/>domain / lookalike / leaks"]
        STORE["store / fsutil<br/>JSON snapshot + report storage"]
        REPORT["report / presentation / pdf<br/>Constellation renderer"]
        AUDIT["audit_logs<br/>append-only JSONL + hash chain"]
        PLUGINS["plugin runtime<br/>plugins/ (future)"]

        HTTP --> API --> APP
        APP --> COLLECT
        APP --> ANALYZE
        APP --> STORE
        APP --> REPORT
        APP --> AUDIT
        APP --> PLUGINS
    end

    subgraph Data["Local data (on disk)"]
        SNAP["data/snapshots/&lt;domain&gt;/*.json"]
        REPORTS["reports/ tree<br/>domains · emails · attack-surface<br/>exports · evidence · screenshots<br/>historical · archived"]
        DB["database/ (future relational)"]
        CFG["config/ + osintmap.example.json"]
    end

    subgraph External["Public data sources (read-only)"]
        CT["Certificate Transparency"]
        PDNS["Passive DNS"]
        RDAP["RDAP / WHOIS"]
    end

    UI <-->|"loopback only, same-origin"| HTTP
    COLLECT <-->|"HTTPS read-only"| External
    STORE --> SNAP
    STORE --> REPORTS
    STORE -.->|"forward migration target"| DB
    APP --> CFG
```

**Request flow (typical read):** Browser → HTTP guard (Host allowlist, method check, security headers) → API router → application service → store/report reader → JSON response → UI render.

**Collection flow (typical scan):** Operator triggers scan → scan job enqueued → collectors query public sources → raw responses hashed into evidence → analyzer builds assets/findings → scorer computes risk → snapshot written to `data/snapshots/` → report registered in history and artifacts written under `reports/`.

---

## 5. Technology Constraints

These are hard constraints of the platform. Proposals that violate them require an explicit architecture decision record.

| Constraint | Requirement | Rationale |
|---|---|---|
| **Runtime** | Go backend; pure HTML/CSS/JS frontend | Single binary, no JS build toolchain, easy offline distribution |
| **Frontend delivery** | Embedded via `go:embed`; no bundler, no framework, no CDN | Zero external runtime dependencies |
| **Network binding** | Loopback only (`127.0.0.1`), default port `8787` | Prevents remote exposure; Host-header guard stops DNS rebinding |
| **Dependencies** | No external runtime services (no DB server, no message broker, no cache daemon) | Offline-capable, deterministic, operator-controlled |
| **Storage** | Append-only JSON files under the install directory; relational schema is a forward migration target | Auditable, portable, human-inspectable |
| **Data sources** | Read-only HTTPS to public sources; active checks opt-in | Passive-by-default posture |
| **Rendering** | Client-side Canvas/SVG for the Constellation; no WebGL-only dependency | Broad compatibility, reduced-motion support |
| **Crypto** | Standard library cryptography (SHA-256, HMAC) | No external crypto dependencies |
| **Time** | RFC 3339 / UTC timestamps | Consistent, sortable, reproducible |

---

## 6. Directory Layout

```
osintmap/
├── cmd/                         # Entry points / CLI wiring
├── internal/                    # Application packages (see below)
│   ├── cli/ config/ logger/     # Infrastructure
│   ├── domain/ collect/ scan/ sources/
│   ├── analyze/ correlate/ score/ lookalike/ leaks/ email/
│   ├── ipintel/ brand/ coverage/
│   ├── store/ diff/ graph/ relation/ timeline/ evidence/
│   ├── case/ priority/ repro/ defang/ textsafe/ fsutil/
│   ├── report/ presentation/ pdf/ product/ web/
│   └── ...                      # (full package inventory in §6.1)
├── data/
│   ├── snapshots/<domain>/      # Append-only JSON snapshots (core data)
│   └── cache/                   # Source response cache (TTL-configurable)
├── reports/
│   ├── domains/                 # Per-domain report artifacts
│   ├── emails/                  # Email-domain reports (run-per-directory)
│   ├── attack-surface/          # Attack-surface reports
│   ├── exports/                 # All generated exports (HTML/PDF/CSV/JSON/MD)
│   ├── evidence/                # Referenced evidence artifacts
│   ├── screenshots/             # Captured screenshots (when enabled)
│   ├── historical/              # Point-in-time report copies
│   └── archived/                # Archived / closed reports
├── database/                    # Reserved for future relational store (SQLite)
├── plugins/                     # Drop-in plugin folders (future)
├── assets/                      # Static non-code assets (logos, icons, templates)
├── config/                      # Local configuration files
├── osintmap.example.json        # Documented example configuration
├── Makefile
└── docs/
    └── platform/                # This document set (single source of truth)
```

### 6.1 Internal package inventory

Selected packages (full inventory via `go list ./internal/...`): `cli`, `config`, `logger`, `domain`, `collect`, `analyze`, `lookalike`, `scan`, `store`, `diff`, `graph`, `evidence`, `relation`, `timeline`, `sources`, `case`, `priority`, `repro`, `coverage`, `report`, `model`, `defang`, `leaks`, `score`, `email`, `ipintel`, `pdf`, `web`, `correlate`, `brand`, `fsutil`, `textsafe`, `presentation`, `product`. Additional shipped packages include `apiv2`, `audit`, `auth`, `campaign`, `cases`, `correlation`, `iocs`, `ipstore`, `middleware`, `mitre`, `perf`, `ratelimit`, `rbac`, `registry`, `reporting`, `scoring`, `securityaudit` and `story`.

Each package owns one concern:

- **Infrastructure:** `cli`, `config`, `logger`, `fsutil`, `product`.
- **Collection:** `collect`, `sources`, `domain`, `scan`, `ipintel`.
- **Analysis & intelligence:** `analyze`, `correlate`, `score`, `lookalike`, `leaks`, `email`, `brand`, `coverage`.
- **Storage & history:** `store`, `diff`, `timeline`, `evidence`, `graph`, `relation`.
- **Presentation & output:** `report`, `presentation`, `pdf`, `web`, `defang`, `textsafe`.
- **Workflow:** `case`, `priority`, `repro`.

---

## 7. Security Model

### 7.1 Passive by default

Collection is read-only against public sources. Active probing (HTTP requests to discovered assets) is a configuration option (`probe`) that is off by default in the recommended posture, bounded, and recorded as evidence with source and timestamp.

### 7.2 Loopback-only service

The HTTP server binds strictly to `127.0.0.1` on port `8787` (configurable). It never binds to `0.0.0.0`. A **Host-header guard** rejects any request whose host is not `127.0.0.1`, `localhost`, `[::1]`, or `::1`, defeating DNS-rebinding attempts. Non-GET/HEAD methods to read-only endpoints are rejected in the current build.

### 7.3 Defanging

Indicators of compromise and hostile strings (URLs, IPs, domains, email addresses) are stored faithfully but **rendered defanged** by default in UI, reports, and exports. Examples: `hxxps://evil[.]example` and `admin[@]example[.]com`. The `defang` and `textsafe` packages centralize this; a user action may re-fang a value for copying. This prevents accidental navigation, execution, or linkification.

### 7.4 Content Security Policy

Every response carries a restrictive CSP and companion headers:

```
Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self';
  connect-src 'self'; img-src 'self' data:; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'
X-Content-Type-Options: nosniff
X-Frame-Options: DENY
Referrer-Policy: no-referrer
Cache-Control: no-store
```

This blocks inline scripts, external loads, framing, and referrer leakage — appropriate for a tool that routinely handles hostile indicators.

### 7.5 Integrity hashes

- **Evidence:** each evidence record carries a SHA-256 hash of its raw payload, enabling tamper detection and dedup.
- **Snapshots / reports:** manifest entries record SHA-256 fingerprints (see [04 — Report Storage](04_REPORT_STORAGE.md)).
- **Audit logs:** append-only JSONL protected by a hash chain (see [08 — Audit Logging](08_AUDIT_LOGGING.md)).
- **Exports:** generated files are accompanied by integrity metadata in the export manifest.

### 7.6 Authentication & authorization model

The current local build is effectively single-user and read-only. The forward enterprise model introduces RBAC (see [02 — RBAC](02_RBAC.md)) with default-deny, four roles, and a same-origin CSRF header (`X-OSINTMAP-CSRF: 1`) on all mutating methods. Local single-user mode maps the operator to `Administrator` while preserving the full model for enterprise deployments.

---

## 8. Relationship to This Document Set

| Document | Purpose |
|---|---|
| [01 — Database Schema](01_DATABASE_SCHEMA.md) | Complete logical schema and forward migration target |
| [02 — RBAC](02_RBAC.md) | Roles, permissions, scopes, session model |
| [03 — REST API](03_REST_API.md) | Full endpoint reference |
| [04 — Report Storage](04_REPORT_STORAGE.md) | On-disk report layout, metadata, lifecycle |
| [05 — Plugin System](05_PLUGIN_SYSTEM.md) | Drop-in extension architecture (future) |
| [06 — Constellation](06_CONSTELLATION.md) | Signature visualization specification |
| [07 — Export Engine](07_EXPORT_ENGINE.md) | Formats, safety, and export contract |
| [08 — Audit Logging](08_AUDIT_LOGGING.md) | Event schema, integrity, retention |

---

## 9. Branding Reference

Branding is centralized in the `product` package and must not be duplicated in presentation code. Approved placements:

| Surface | Approved string |
|---|---|
| Login | `Created by Shankar M` |
| About | `Created and Maintained by Shankar M` |
| Report footer | `OSINTMAP • Created by Shankar M` |
| Export footer | `Generated by OSINTMAP • Created by Shankar M` |

The creator name must **not** be scattered across dashboards or other surfaces.
