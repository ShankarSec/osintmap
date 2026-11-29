# OSINTMAP Evidence Guide

## Concepts

- **ArtifactRecord** — path, SHA-256, size, owner, case ID and kind. Raw bytes are never stored in the registry.
- **CustodyEvent** — timestamp, user, action, artifact ID/hash, case, reason, operation and a chained `ChainHash`. The chain is append-only.
- **IntegrityReport** — file hash result, chain result, missing/modified/extra/corrupted lists, health and a 0–100 trust score.

## Case folder layout

`email.eml`, `headers.txt`, `attachments/index.json`, `evidence.json`, `analysis.json`, `iocs.json`, `relationships.json`, `campaign.json`, `story.json`, `report.html`, `report.pdf`, `custody.json`, `artifacts.json`, `verification.json`, `SHA256SUMS.txt`.

## Commands

```
osintmap verify <case-folder>
```

The command checks SHA256SUMS first, then custody links, artifact hashes and expected case files. Legacy report folders without a custody chain remain verifiable; the chain is reported as "not applicable".

## Limits

A locally generated custody hash proves integrity relative to hashed bytes. It is **not** a trusted timestamp, signature or proof of non-repudiation. An attacker with write access to the folder can rewrite both content and manifest; preserve cases on write-once or access-controlled storage for evidentiary use.
