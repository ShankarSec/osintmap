# OSINTMAP — Plugin System

> **Document status:** Design specification — **future capability**
> **Related:** [00 — Overview](00_PLATFORM_OVERVIEW.md), [01 — Database Schema](01_DATABASE_SCHEMA.md) (`plugin_registry`), [02 — RBAC](02_RBAC.md), [04 — Report Storage](04_REPORT_STORAGE.md), [08 — Audit Logging](08_AUDIT_LOGGING.md)

---

## 1. Status & Intent

> **Future capability.** The plugin system is a designed-but-not-yet-shipped extension mechanism. Today, capabilities are compiled into Go packages under `internal/` and the `plugins/` directory exists but is empty (`.gitkeep`). This document specifies how drop-in modules will extend OSINTMAP **without modifying core code**.

### 1.1 Goals

1. **Extensibility without core changes.** New collectors, analyzers, exporters, detectors, and UI widgets arrive as self-contained folders under `plugins/`.
2. **Explicit capability contract.** A plugin declares what it does; the core validates and gates it.
3. **Offline & sandbox-safe.** Plugins cannot introduce network dependencies at runtime beyond the platform's controlled egress, cannot read arbitrary host files, and cannot weaken the security posture.
4. **Versioned & compatible.** A plugin declares the core API version it targets; incompatible plugins are rejected, never silently loaded.
5. **Auditable.** Discovery, validation, registration, execution, and reporting are all logged.

### 1.2 Non-goals

- Arbitrary native code execution with host privileges.
- Plugins that phone home, auto-update, or fetch remote code.
- Plugins that bypass RBAC, the evidence model, defanging, or the report-storage rules.

---

## 2. Plugin Manifest (`plugin.json`)

Each plugin folder contains a `plugin.json` manifest at its root. The manifest is the single source of truth for identity, capabilities, permissions, and compatibility.

### 2.1 Schema

| Field | Type | Required | Description |
|---|---|---|---|
| `id` | string | yes | Globally unique, lowercase-hyphenated identifier |
| `name` | string | yes | Human-readable display name |
| `version` | string (SemVer) | yes | Plugin semantic version, e.g. `0.3.1` |
| `api_version` | string | yes | Core plugin API version targeted (e.g. `"1"`) |
| `description` | string | no | Short description |
| `author` | string | no | Author name (not automatically branded into UI) |
| `entrypoint` | string | yes | Relative path to the plugin's executable/script within the folder |
| `capabilities` | array of objects | yes | Declared capabilities (see §4) |
| `permissions` | array of strings | yes | Required platform permissions (least privilege) |
| `dependencies` | array of objects | no | Other plugins/versions required |
| `offline` | boolean | yes | Must be `true`; declares no external runtime dependencies |
| `network` | object | no | Declared outbound access (host allowlist, read-only) |
| `min_core_version` | string | no | Minimum OSINTMAP version |
| `integrity` | object | no | SHA-256 of packaged files (see §6) |

### 2.2 Example manifest

```json
{
  "id": "github-collector",
  "name": "GitHub Collector",
  "version": "0.3.1",
  "api_version": "1",
  "description": "Discovers public repositories and leaked secrets referencing a target domain.",
  "author": "Example Contributor",
  "entrypoint": "bin/collector",
  "capabilities": [
    { "type": "collector", "sources": ["github_code", "github_repos"], "output": "assets,evidence" },
    { "type": "detector", "detects": ["exposed_secret"], "output": "findings" }
  ],
  "permissions": [
    "evidence:write",
    "findings:write",
    "network:read:api.github.com"
  ],
  "dependencies": [],
  "offline": true,
  "network": {
    "egress": ["api.github.com"],
    "mode": "read-only",
    "tls": "required"
  },
  "min_core_version": "1.0.0",
  "integrity": {
    "algorithm": "sha256",
    "value": "b12e9f…"
  }
}
```

> Note: `network.egress` declares *which public host* a collector may read. "Offline" here means the plugin bundles everything it needs and does not fetch code or dependencies at runtime; declared read-only egress to a public source is consistent with OSINTMAP's passive collection model (see [00 — Overview](00_PLATFORM_OVERVIEW.md) §7.1).

---

## 3. Discovery & Loading Lifecycle

```mermaid
flowchart TD
    A["DISCOVER<br/>scan plugins/ for plugin.json"] --> B["VALIDATE<br/>schema, SemVer, api_version,<br/>integrity, permissions"]
    B -->|invalid| X["REJECTED<br/>status=rejected, audit error"]
    B -->|valid| C["REGISTER<br/>capabilities + permissions<br/>plugin_registry, status=validated"]
    C --> D["ENABLE<br/>operator/admin grants permissions<br/>status=enabled"]
    D --> E["EXECUTE<br/>sandboxed, budgeted, evidence-bound"]
    E --> F["REPORT<br/>artifacts + findings + audit event"]
    F --> G["RELOAD / DISABLE<br/>version or config change"]
```

### 3.1 Stages

1. **Discover.** At startup (and on explicit reload), the core enumerates `plugins/*/plugin.json`. Files are parsed in a sandbox; malformed manifests are skipped with an error recorded.
2. **Validate.** Check required fields, semantic versions, `api_version` compatibility, `offline = true`, and integrity hash. Verify declared permissions are within the set the platform can grant.
3. **Register capabilities.** On success, upsert a `plugin_registry` row (status `validated`). Capabilities become available to the core but are not yet invoked.
4. **Execute.** The operator or a scan pipeline invokes a capability. Execution is sandboxed (§5), time-limited, output-validated, and all emitted data must reference evidence.
5. **Report.** Outputs are written through core services only: evidence via `evidence:write`, findings via `findings:write`, artifacts under the report's directory (see [04 — Report Storage](04_REPORT_STORAGE.md)). An audit event is emitted (category `plugin`).
6. **Reload / Disable.** Changing a manifest or bundle requires re-validation; disabling sets status `disabled`. A rejected plugin is never executed.

### 3.2 States

| Status | Meaning |
|---|---|
| `discovered` | Manifest found, not yet validated |
| `validated` | Passed validation, capabilities registered, not enabled |
| `enabled` | Approved and callable |
| `disabled` | Temporarily off (operator choice) |
| `rejected` | Failed validation/integrity; never executed |

---

## 4. Capability Types

A plugin declares one or more capabilities. Each has a `type` and type-specific fields.

| Type | Purpose | Output contract |
|---|---|---|
| **collector** | Gather new source data about a target (e.g., GitHub, cloud metadata) | Assets and evidence records with source attribution |
| **analyzer** | Transform collected data into derived facts | Attributes, relationships, statistics |
| **exporter** | Render a report into an additional format or destination | Export artifact under `reports/exports/` + registry entry |
| **ui-widget** | Contribute a view/card to the dashboard or report | Declarative widget descriptor (no inline scripts) |
| **detector** | Identify a specific risk condition | Findings with severity, confidence, and evidence refs |

### 4.1 Capability execution rules

- **Collectors and detectors** must emit evidence; a capability that produces findings without evidence is rejected at output-validation time.
- **Analyzers** are pure transformations: they may read collected data but must not perform their own unattributed collection.
- **Exporters** must honor defanging, the shared branding footer, and formula-injection safety (see [07 — Export Engine](07_EXPORT_ENGINE.md)).
- **UI widgets** are declarative (JSON describing layout and data bindings). The core renders them; plugins do not inject scripts or styles. This preserves the CSP (`script-src 'self'`) and the pure HTML/CSS/JS frontend constraint.

---

## 5. Sandboxing & Offline Constraints

| Constraint | Enforcement |
|---|---|
| **No arbitrary code with host privileges** | Plugin entrypoints run as child processes with a restricted environment, minimum file-system view (their folder + declared report scratch area), and no OSINTMAP credentials |
| **Egress allowlist** | Network access only to declared hosts, read-only, TLS required; enforced by the core, not trusted to the plugin |
| **No code fetch / auto-update** | Plugins bundle all code; runtime downloads of code or dependencies are blocked |
| **Output validation** | All outputs pass through core validators: evidence hashes computed by core, findings require evidence refs, paths constrained to report tree |
| **Resource budgets** | Time limit, memory ceiling, and max output size per execution; exceeding them terminates the plugin and records an error |
| **No direct DB/API writes** | Plugins communicate through the core service API; they never write tables or files directly |
| **Defanging & textsafe** | All human-facing strings emitted by plugins pass through `defang`/`textsafe` |
| **CSP-safe UI** | Widgets are declarative; no inline scripts, no external assets |

> In local single-user mode, the single operator effectively has Administrator rights, but plugin permissions still apply: enabling a plugin is an explicit, audited action. The model is preserved for enterprise, where only `plugins:manage` holders may enable plugins.

---

## 6. Versioning & Compatibility

- **Semantic versioning** (`MAJOR.MINOR.PATCH`) for plugin versions.
- **`api_version`** is the contract with the core. The core supports a documented set of API versions; a plugin declaring an unsupported version is `rejected` with `error` recorded in `plugin_registry`.
- **`min_core_version`** provides a lower bound on OSINTMAP versions.
- **Compatibility check** occurs at validation time, before registration. A plugin built for API v2 will not load into a v1 core.
- **Upgrades** are new bundles with a new version; the registry keeps the latest validated entry per `plugin_id` and records prior versions in audit history.
- **Integrity:** the `integrity.value` SHA-256 is computed over the bundle at validation; a mismatch sets status `rejected` and emits an audit event (category `plugin`, action `plugin.integrity_failure`).

---

## 7. Dependency & Permission Declarations

### 7.1 Dependencies

```json
"dependencies": [
  { "plugin_id": "base-parsers", "version": ">=1.2.0,<2.0.0", "required": true }
]
```

- Dependencies are resolved after all manifests are discovered. Missing or incompatible required dependencies prevent the plugin from leaving `validated`.
- Cycles are detected and rejected at validation time.

### 7.2 Permissions

Permissions use the same `resource:action` convention as [02 — RBAC](02_RBAC.md), plus narrow network grants:

| Declaration | Meaning |
|---|---|
| `evidence:write` | May emit evidence through the core |
| `findings:write` | May emit findings through the core |
| `assets:read` / `reports:read` | May read collected data for analysis |
| `exports:export` | May produce export artifacts |
| `network:read:<host>` | May read only the declared host, read-only, TLS |
| `plugin:capability:<type>` | May register the declared capability type |

- The core grants the **intersection** of declared permissions and what the enabling administrator is allowed to grant. A plugin cannot exceed its operator's authority.
- Least privilege: a collector that only needs to read source data and write evidence should not request `findings:write`.

---

## 8. Example Plugin Folder

```
plugins/
└── github-collector/
    ├── plugin.json                 # manifest (§2.2)
    ├── bin/
    │   └── collector               # entrypoint (bundled, no runtime fetch)
    ├── lib/                        # bundled dependencies (offline)
    ├── README.md
    └── LICENSE
```

---

## 9. `plugin_registry` Schema Linkage

Validated plugins are persisted in the `plugin_registry` table defined in [01 — Database Schema](01_DATABASE_SCHEMA.md) §2.26. Mapping from manifest to table columns:

| Manifest field | `plugin_registry` column |
|---|---|
| `id` | `plugin_id` (unique) |
| `name` | `name` |
| `version` | `version` |
| `api_version` | `api_version` |
| `capabilities[].type` | `capabilities` (JSON array) |
| `permissions` | `permissions` (JSON array) |
| `entrypoint` | `entrypoint` |
| `integrity.value` | `integrity_hash` |
| lifecycle stage | `status` |
| last successful load | `last_loaded_at` |
| validation/integrity error | `error` |

`GET /api/plugins` exposes the registry (read requires `plugins:read`; enabling/disabling is a separate future admin action). Every state transition emits an audit event; see [08 — Audit Logging](08_AUDIT_LOGGING.md).

---

## 10. Security Summary

The plugin system is deliberately conservative: declarative UI, sandboxed execution, declared-and-enforced egress, hashed bundles, capability/permission gating, output validation, and full auditing. It extends OSINTMAP's capabilities without extending its trust boundary — a plugin is treated as untrusted code that earns narrowly scoped rights only after validation and explicit enablement.
