# OSINTMAP MITRE ATT&CK Guide

**Shipped behaviour:** the binary maps finding categories to a small framework reference table in `internal/correlate/frameworks.go` (ATT&CK, NIST CSF and OWASP refs). The v2 `mitre` collection exposes those references as a count and table. It does **not** render an ATT&CK heatmap; the larger catalogue in `internal/mitre` is library-only and is not reachable from the shipped binary.

## Reference mapping

Framework references are keyed by finding category and appear in reports and the v2 API as `MITRE-<ID>` style references with a rationale. Mapping is heuristic and follows CISA guidance: it indicates a possible technique, never a confirmed adversary behaviour.

## Caveats

The mapping is indicative navigation, not adversary attribution, not a detection claim, and not a compliance attestation. A technique appears because a locally observed finding resembles it; confidence reflects the source finding's confidence.
