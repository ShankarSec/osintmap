# OSINTMAP Dashboard Guide (v2 workspace)

The dashboard is a single-page application served from embedded static assets; it requires no CDN and no network access.

## Legacy views

Command Center, Report Library, Constellation and Evidence now delegate to the v2 renderers (`app.js:121-124`); the legacy loaders remain defined but are not reachable from the current navigation. Consequently the v2 Report Library has no filter/pager, Constellation has no signature/topology view, and Evidence has no lineage panel. Asset Inventory, Findings, Providers, Timeline, Global Search, Exports, Audit Trail, Plugins, Settings and Investigation retain their legacy loaders.

## v2 workspace views

| View | Data source | Capability |
|---|---|---|
| Dashboard v2 | health, cases, campaigns | Summary cards, case table |
| IP Analysis | ips | Persisted IP investigations; filter and client-side JSON export of the filtered rows |
| Investigations | correlation | Cross-case findings |
| Cases | cases | Filterable workflow states |
| Email Analysis | emails | Verdicts and scores |
| Authentication | authentication | SPF/DKIM/DMARC results |
| IOC Explorer | iocs | Defanged indicators and hashes |
| Campaign Center | campaigns | Cluster sizes and risk |
| Correlation Graph | correlation | SVG entity graph: zoom, filter, expand/collapse, node-limit control, relationship details. There is no timeline synchronisation control. |
| MITRE Center | mitre | Technique count and technique table. There is no ATT&CK heatmap. |
| Evidence Vault | evidence | Evidence table and provenance notes. Verification is a CLI action (`osintmap verify`); there are no in-page integrity actions or custody-chain viewer. |
| Reports v2 | reports | Report registry |

Every view defangs indicator text before display. The graph view builds SVG nodes with `createElementNS`; it does not fetch external scripts. A real-browser functional test is **not performed** here — see `KNOWN_ISSUES.md`.
