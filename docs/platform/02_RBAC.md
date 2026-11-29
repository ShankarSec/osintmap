# OSINTMAP — Role-Based Access Control (RBAC)

> **Document status:** Normative design specification
> **Applies to:** Enterprise deployments (future); local single-user mode is a defined special case
> **Related:** [01 — Database Schema](01_DATABASE_SCHEMA.md) (`users`, `roles`, `permissions`, `user_roles`, `role_permissions`), [03 — REST API](03_REST_API.md)

---

## 1. Overview

OSINTMAP uses **default-deny, permission-based authorization**. Every request is authorized against an explicit `resource:action` permission; if no matching grant exists, access is refused. Roles are named bundles of permissions, and users acquire roles globally or scoped to a single monitoring target.

The model is designed so that the current **local single-user build** (which has no login) is a faithful degenerate case: the operator is treated as a single `Administrator` whose grants are global. Introducing enterprise authentication does not require reworking authorization logic — only the identity/session source changes.

### 1.1 Design principles

1. **Default deny.** Absence of a grant = denial. There are no implicit "everyone can read" rules.
2. **Least privilege by role.** Roles encode job functions; permissions are additive and fine-grained.
3. **Separation of duties.** In the shipped local build the roles are `Admin`, `Analyst`, `Investigator` and `Viewer`; `Auditor` is accepted only as a legacy alias for `Investigator`, which **can** create scans, notes, findings and exports. Enterprise-style read-only auditors are a future design, not shipped behaviour.
4. **Scoped grants.** A role may be assigned for all targets or a single target, enabling per-domain team boundaries.
5. **Auditable authorization.** Every authorization decision (especially denials) is recorded (see [08 — Audit Logging](08_AUDIT_LOGGING.md)).
6. **No creation-time privilege escalation.** Only `Administrator` can change roles, permissions, users, or settings.

---

## 2. Roles

| Role | Intent | Typical holder |
|---|---|---|
| **Administrator** | Full control over all resources, users, roles, settings, and plugins. | Platform owner / SRE |
| **Analyst** | Day-to-day investigation: view and edit analysis data, run scans, create exports and notes. Cannot manage users, settings, or audit logs. | Security analyst |
| **Viewer** | Read-only access to dashboards, reports, and analysis data. No mutations, no exports that create artifacts, no audit access. | Stakeholder / observer |
| **Auditor** | Read-only across data **plus** audit-log access. Cannot modify any data or configuration. | Compliance / oversight |

> Built-in roles have `is_system = 1` and cannot be deleted. Custom roles may be created by `Administrator` by selecting from the atomic permission set.

### 2.1 Role inheritance and scope rules

- Roles are **flat**, not hierarchical in the dependency sense: a user's effective permissions are the **union** of grants from all assigned roles. There is no "inherits from Analyst" relationship between built-ins; each role declares its own permission set. (This avoids accidental privilege creep.)
- **Global scope:** `user_roles.scope_target_id IS NULL` → grants apply to every target and to global resources (settings, users, audit logs, plugins).
- **Target scope:** `user_roles.scope_target_id = <target>` → grants apply only to that target's reports, assets, findings, evidence, scans, and notes. Global resources are **never** granted through a scoped assignment.
- **Union across scopes:** if a user has an Analyst role scoped to target A and a Viewer role scoped to target B, they can perform Analyst actions on A and Viewer actions on B, and nothing globally unless a global role is also assigned.
- **Deny overrides scope?** No. With default-deny, there is no explicit deny; lack of a matching grant in the applicable scope is a denial. A broader scope does not grant less; it grants more where a matching permission exists.
- **Settings, users, audit logs, plugins** are global-only resources; they require a global-scope assignment.

---

## 3. Permission Naming Convention

Permissions use the form:

```
<resource>:<action>
```

- `resource` is one of: `reports`, `assets`, `findings`, `evidence`, `scans`, `exports`, `notes`, `plugins`, `users`, `audit_logs`, `settings`.
- `action` is one of: `read`, `write`, `delete`, `export`, `run`, `manage`.
  - `read` — view the resource.
  - `write` — create or modify the resource.
  - `delete` — remove/archive the resource.
  - `export` — generate an export artifact from the resource.
  - `run` — execute an action (scan, plugin, export job).
  - `manage` — full administrative control including permission/role changes.

Examples in this **future enterprise design vocabulary**: `reports:read`, `findings:write`, `scans:run`, `exports:export`, `users:manage`, `audit_logs:read`, `settings:manage`. These are **not** the permission codes of the shipped local build, which uses singular codes from `internal/rbac/permissions.go` (`report:read`, `finding:read`/`finding:update`, `scan:read`/`scan:create`, `export:create`, `note:create`, `audit:read`, `report:delete`, …). The shipped codes are listed in [03 — REST API](03_REST_API.md) §1.9.

Permission codes are stored in `permissions.code` and attached to roles via `role_permissions`.

---

## 4. Permission Matrix

Legend: **✓** granted · **—** not granted · **S** granted only when the role is scope-appropriate (target-scoped data resources).

### 4.1 Data resources

| Permission | Administrator | Analyst | Viewer | Auditor | Scope |
|---|---|---|---|---|---|
| `reports:read` | ✓ | ✓ | ✓ | ✓ | target/global |
| `reports:write` | ✓ | ✓ | — | — | target |
| `reports:delete` | ✓ | — | — | — | target |
| `reports:export` | ✓ | ✓ | — | — | target |
| `assets:read` | ✓ | ✓ | ✓ | ✓ | target/global |
| `assets:write` | ✓ | ✓ | — | — | target |
| `assets:delete` | ✓ | — | — | — | target |
| `findings:read` | ✓ | ✓ | ✓ | ✓ | target/global |
| `findings:write` | ✓ | ✓ | — | — | target |
| `findings:delete` | ✓ | — | — | — | target |
| `evidence:read` | ✓ | ✓ | ✓ | ✓ | target/global |
| `evidence:write` | ✓ | ✓ | — | — | target |
| `evidence:delete` | ✓ | — | — | — | target |
| `notes:read` | ✓ | ✓ | ✓ | ✓ | target/global |
| `notes:write` | ✓ | ✓ | — | — | target |
| `notes:delete` | ✓ | ✓ (own only) | — | — | target |

### 4.2 Operational resources

| Permission | Administrator | Analyst | Viewer | Auditor | Scope |
|---|---|---|---|---|---|
| `scans:read` | ✓ | ✓ | ✓ | ✓ | target/global |
| `scans:run` | ✓ | ✓ | — | — | target |
| `scans:manage` | ✓ | — | — | — | global |
| `exports:export` | ✓ | ✓ | — | — | target |
| `exports:read` | ✓ | ✓ | ✓ | ✓ | target/global |
| `exports:delete` | ✓ | — | — | — | target |

### 4.3 Administrative & oversight resources

| Permission | Administrator | Analyst | Viewer | Auditor | Scope |
|---|---|---|---|---|---|
| `plugins:read` | ✓ | ✓ | ✓ | ✓ | global |
| `plugins:run` | ✓ | ✓ | — | — | global |
| `plugins:manage` | ✓ | — | — | — | global |
| `users:read` | ✓ | — | — | ✓ (identity only) | global |
| `users:manage` | ✓ | — | — | — | global |
| `audit_logs:read` | ✓ | — | — | ✓ | global |
| `audit_logs:manage` | ✓ | — | — | — | global |
| `settings:read` | ✓ | ✓ | ✓ | ✓ | global |
| `settings:manage` | ✓ | — | — | — | global |

### 4.4 Notable constraints

- **Auditor** is read-only everywhere; it uniquely holds `audit_logs:read`. It cannot read full `users` records (only identity labels needed to interpret audit events) and cannot manage anything.
- **Viewer** has no `audit_logs:read` and no `exports:export` (exporting creates an artifact and is treated as a write-like action).
- **Analyst** can `notes:delete` only for notes they authored; deleting others' notes requires `Administrator`. This is enforced in the application layer in addition to the permission check.
- **`scans:manage`** (cancel/delete others' jobs, configure scheduling) is Administrator-only; **`scans:run`** is the common "start a scan" right.

---

## 5. Authorization Decision Flow

```
Request
  │
  ├─ Authenticated? ───────────── no ──► 401 UNAUTHENTICATED
  │
  ├─ Mutating method with valid CSRF header? ─ no ─► 403 CSRF_FAILED
  │
  ├─ Resolve required permission: resource:action
  │
  ├─ Collect grants from user's roles
  │     ├─ global roles          → apply to all resources
  │     └─ target-scoped roles   → apply only if resource belongs to that target
  │
  ├─ Matching grant in effective scope? ── no ──► 403 FORBIDDEN (audit: denied)
  │
  └─ Authorized ──► handler (audit: success for sensitive actions)
```

Authorization is evaluated after authentication and CSRF checks but before any data access. Denials are logged with `result = "denied"`.

---

## 6. Local Single-User Mode

The shipped local build has no authentication UI. It is modeled as follows:

| Enterprise concept | Local-mode mapping |
|---|---|
| `users` | One implicit built-in user, e.g. `local-operator` |
| `roles` | The `Administrator` role, global scope |
| Authentication | Implicit: the operator at the loopback console is trusted |
| Session/token | Not issued; CSRF still required for mutating API methods once those exist |
| Authorization | All permissions granted via the single global Administrator role |
| Audit actor | `actor = "local-operator"`; `user_id` may be NULL |

**Why preserve the model?** Because the authorization checks, permission codes, and audit events are already expressed in enterprise terms. When enterprise auth is enabled, the identity source changes but the permission checks do not. This avoids a risky "rewrite authorization for enterprise" phase.

> The current HTTP layer is read-only for GET endpoints; the mutating endpoints in [03 — REST API](03_REST_API.md) are part of the forward platform. Local mode is expected to expose them only with the same-origin CSRF header and explicit operator intent.

---

## 7. Session & Token Model (enterprise)

### 7.1 Authentication flow

1. Operator submits credentials to the login endpoint (future).
2. Server verifies `password_hash` (Argon2id) and optional MFA.
3. On success, server issues a **session** identified by an opaque random token.
4. Token is delivered in an `HttpOnly`, `Secure` (in enterprise/TLS mode), `SameSite=Strict` cookie. In pure local mode over plain HTTP, `Secure` is omitted but `SameSite=Strict` and loopback binding remain.
5. Session metadata is stored server-side (user ID, issuance, expiry, last activity); the cookie carries no authorization data.

### 7.2 Token properties

| Property | Value |
|---|---|
| Token type | Opaque, high-entropy random (≥ 256 bits) |
| Storage | Server-side session table or signed store; cookie holds token only |
| Idle timeout | 30 minutes (configurable) |
| Absolute lifetime | 12 hours (configurable) |
| Rotation | Rotated on privilege change and on re-authentication |
| Revocation | Server-side invalidation; effective on next request |
| CSRF binding | Mutating requests require the `X-OSINTMAP-CSRF: 1` header (same-origin). No cookies or sessions are used in the shipped local build. |

### 7.3 CSRF

All mutating methods (`POST`, `PUT`, `PATCH`, `DELETE`) require the same-origin header:

```
X-OSINTMAP-CSRF: 1
```

Combined with the absence of cookies and CORS preflight, the restrictive CSP (`form-action 'none'`, `connect-src 'self'`), and Host-header validation, this prevents cross-site and rebinding-based mutations. A missing or incorrect header yields `403 CSRF_FAILED`.

### 7.4 Logout

Logout invalidates the server-side session and clears the cookie. Audit event category `auth`, action `auth.logout`.

---

## 8. Failure Codes

Authorization/authentication failures use the common error envelope from [03 — REST API](03_REST_API.md):

```json
{
  "error": {
    "code": "FORBIDDEN",
    "message": "Permission reports:write is required on target example.com",
    "details": { "permission": "reports:write", "scope": "target:example.com" }
  }
}
```

| Code | HTTP | Meaning |
|---|---|---|
| `UNAUTHENTICATED` | 401 | No valid session/token presented |
| `SESSION_EXPIRED` | 401 | Session idle/absolute timeout reached |
| `TOKEN_INVALID` | 401 | Malformed or revoked token |
| `MFA_REQUIRED` | 401 | MFA challenge required (enterprise) |
| `MFA_INVALID` | 401 | MFA challenge failed |
| `FORBIDDEN` | 403 | Authenticated but lacking required permission in scope |
| `CSRF_FAILED` | 403 | Missing/invalid same-origin CSRF header on mutating method |
| `HOST_REJECTED` | 403 | Host header not on the loopback allowlist |
| `SCOPE_VIOLATION` | 403 | Resource is outside any granted target scope |
| `PRIVILEGE_CHANGE_DENIED` | 403 | Attempt to modify roles/permissions/settings without `*:manage` |

> Denials are recorded in `audit_logs` with `result = "denied"` and redacted context; see [08 — Audit Logging](08_AUDIT_LOGGING.md).
