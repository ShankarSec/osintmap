# OSINTMAP API v2 Guide

Base URL: `http://127.0.0.1:8787/api/v2` (loopback only).

## Endpoints

`cases`, `ips`, `emails`, `authentication`, `iocs`, `correlation`, `campaigns`, `evidence`, `story`, `reports`, `mitre`, `health`.
Also `/api/v2/openapi.json` (OpenAPI 3.0 document) and `/api/v2/docs` (Swagger page). The docs page loads same-origin `/api/v2/docs.css` and `/api/v2/docs.js` so the dashboard's strict CSP does not block it; no CDN is used.

## Contract

Every response carries `X-OSINTMAP-API-Version: 2.0.0`. Success envelope:

```json
{"success":true,"data":[...],"meta":{"version":"2.0.0","page":1,"per_page":25,"total":12,"pages":1}}
```

Errors use the shared envelope `{"success":false,"error_code":"...","message":"..."}`.

## Common query parameters

| Parameter | Meaning |
|---|---|
| `page`, `per_page` | Pagination (1-based; `per_page` 1–200, default 25) |
| `sort`, `order` | Sort field and `asc`/`desc` |
| `q` | Case-insensitive free-text search across row fields |
| `from`, `to` | Time range (RFC 3339 prefix compare) |
| `min_risk`, `max_risk` | Inclusive numeric risk bounds |
| `case_id`, `campaign_id` | Scope to a case or campaign |
| `filter.<field>` | Exact case-insensitive field filter (declared in the OpenAPI components) |

v2 is read-only: POST/PUT/DELETE return 405. Legacy `/api/*` routes are unchanged and keep their response shapes.
