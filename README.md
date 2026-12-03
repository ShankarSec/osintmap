<div align="center">

# OSINTMap

**Evidence-Backed Attack Surface Intelligence & Change Tracking Platform**

*Created and developed by **Shankar M***

[![Release](https://img.shields.io/badge/Release-1.0.0--RC1-blue.svg?style=flat-square)](https://github.com/ShankarSec/osintmap)
[![Go Version](https://img.shields.io/badge/Go-1.24%2B-00ADD8.svg?style=flat-square&logo=go&logoColor=white)](https://go.dev/)
[![Architecture](https://img.shields.io/badge/Build-Zero--CGO%20Stdlib-success.svg?style=flat-square)](#requirements)
[![Security Posture](https://img.shields.io/badge/Mode-Passive%20by%20Default-critical.svg?style=flat-square)](#security--collection-boundaries)

**Explainable findings • Traceable evidence • Cryptographic integrity • Local-first workspace**

[Quick Start](#-quick-start) •
[Capabilities](#-core-capabilities) •
[Architecture](#-system-architecture) •
[CLI Reference](#-cli-command-reference) •
[Local Dashboard](#-local-dashboard) •
[Security Boundaries](#-security--collection-boundaries)

</div>

---

## Overview

**OSINTMap** is a Go-based attack surface intelligence platform built for passive discovery, evidence-backed investigation, longitudinal change tracking, and structured reporting. Combining a high-speed command-line interface with a loopback-bound local web workspace, it enables security analysts to map an organisation's external footprint, correlate phishing and exposure signals, and audit changes across time.

> **Core Engineering Principle:** Every finding must be explainable, traceable to verifiable evidence, and presented alongside explicit collection limitations.

> **Release Status (`v1.0.0-RC1`):** Source release. Prebuilt binaries are not bundled in this repository; compile locally from source and run `osintmap version` to inspect the exact build version and commit hash.

---

## Table of Contents

- [Core Capabilities](#-core-capabilities)
- [Security & Collection Boundaries](#-security--collection-boundaries)
- [System Architecture](#-system-architecture)
- [Requirements](#-requirements)
- [Quick Start](#-quick-start)
- [CLI Command Reference](#-cli-command-reference)
- [Reports & Evidence Assurance](#-reports--evidence-assurance)
- [Configuration](#-configuration)
- [Local Dashboard](#-local-dashboard)
- [Development & Testing](#-development--testing)
- [Known Limitations](#-known-limitations)
- [Responsible Use](#-responsible-use)
- [Documentation](#-documentation)

---

## Core Capabilities

| Domain | Key Features & Intelligence Workflows |
| :--- | :--- |
| **Attack-Surface Discovery** | • Aggregates host and certificate observations from **crt.sh**, **Cert Spotter**, and **AlienVault OTX**.<br>• Enriches assets with **DNS**, **RDAP**, mail-authentication (SPF/DKIM/DMARC), and hosting-provider metadata.<br>• Supports optional IP classification, ASN enrichment, and remediation-backed exposure detection. |
| **Investigation & Change Intelligence** | • Persists point-in-time scan snapshots to track added, removed, or modified hosts, DNS records, and certificates.<br>• Generates look-alike domain candidates using typo, homoglyph, and permutation techniques.<br>• Maps evidence-aware relationships, bounded investigation paths, timelines, source reliability scores, and coverage blind spots.<br>• Supports local investigation cases, analyst notes, prioritisation, replay manifests, and cross-scan comparisons. |
| **Exposure & Phishing Analysis** | • Integrates optional third-party leak providers and offline breach-list matching.<br>• Inspects `.eml` messages for sender identity, authentication headers, embedded links, attachments, and campaign links.<br>• Performs DKIM signature verification and explainable risk scoring while streaming attachments safely without disk extraction or execution. |
| **Reporting & Integration** | • Exports multi-format bundles (**TXT**, **HTML**, **PDF**, **CSV**, **JSON**, and **Graphviz DOT**).<br>• Attaches structured evidence records (source, timestamp, status, SHA-256) and report-folder integrity manifests.<br>• Serves a local web workspace backed by a read-only REST API. |

---

## Security & Collection Boundaries

OSINTMap operates strictly via **passive collection by default**—it does not perform port scanning or brute-force enumeration. Active or third-party-disclosing actions require explicit opt-in flags:

| Flag / Mechanism | Operational Behaviour & Scope |
| :--- | :--- |
| `--probe` *(Opt-in)* | Sends limited HTTP(S) requests to discovered public hosts. **Not a crawler or port scanner.** Use strictly on authorised assets. |
| `--leaks` / `leaks` *(Opt-in)* | Transmits the queried domain to configured external leak providers. |
| DNS Resolution | Sends DNS queries to your configured system resolver or a custom `--dns-server`. |

### Defensive Design Controls
- **Loopback Isolation:** The local web dashboard binds exclusively to `127.0.0.1`.
- **Web Hardening:** Enforces Host header validation, CSRF protection, role-based access control (`ui_role`), rate limiting, and a strict Content Security Policy (CSP).
- **Indicator Defanging:** Untrusted URLs, IPs, and domains are automatically defanged in human-readable reports and UI views.
- **Safe Attachment Handling:** E-mail attachments are streamed in memory for hashing and are never extracted to disk or executed.
- **Restrictive File Permissions:** Local data stores and report directories are written with restrictive OS-level permissions where supported.

> **Integrity Notice:** `SHA256SUMS.txt` manifests detect tampering relative to the recorded hashes, but cannot prevent modification if an adversary compromises both the report files and the manifest itself. Store a detached copy of the manifest in a trusted location when independent tamper-evidence is required.

---

## System Architecture

```mermaid
flowchart TB
    CLI["CLI Entrypoint<br/>cmd/osintmap"]
    UI["Local Dashboard<br/>internal/web"]

    subgraph Collection["1. Passive & Opt-In Collection"]
        PUB["Public Intelligence Sources"]
        DNS["DNS & RDAP"]
        LOOK["Look-Alike Analysis"]
        LEAK["Optional Leak Providers"]
    end

    subgraph Analysis["2. Local Analysis Engine"]
        FIND["Findings & Enrichment"]
        MAIL["Mail Auth & Phishing Analysis"]
        RISK["Explainable Risk Scoring"]
    end

    subgraph Evidence["3. Storage & Cryptographic Assurance"]
        STORE["Snapshot Store"]
        EVID["Evidence Records & SHA-256"]
        VERIFY["Verify, Replay & Compare"]
    end

    subgraph Output["4. Reporting & Workspace Outputs"]
        REPORT["TXT, HTML, PDF, CSV, JSON, DOT"]
        API["Read-Only REST API"]
        WORKSPACE["Local Investigation Workspace"]
    end

    CLI --> PUB & DNS & LOOK & LEAK
    PUB & DNS --> FIND
    LOOK --> FIND
    LEAK --> RISK
    FIND --> MAIL & RISK & EVID
    MAIL --> RISK & EVID
    RISK --> STORE & EVID
    STORE --> EVID & REPORT & API
    EVID --> VERIFY & REPORT
    UI --> API
    API --> WORKSPACE
    REPORT --> API
```

For a complete component breakdown, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/platform/README.md`](docs/platform/README.md).

---

## Requirements

- **Go:** `1.24` or later *(macOS binaries compiled with older Go toolchains are rejected by modern macOS releases)*
- **Operating System:** Linux, macOS, or Windows
- **Network:** Outbound internet access for public-source queries and DNS resolution
- **Optional:** [`govulncheck`](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) for dependency vulnerability auditing

> Built purely on the **Go standard library** with **zero CGO dependencies** for clean, portable compilation.

---

## Quick Start

### 1. Clone & Build

```bash
git clone https://github.com/ShankarSec/osintmap.git
cd osintmap

# Linux / macOS
go build -o osintmap ./cmd/osintmap

# Windows (PowerShell)
go build -o osintmap.exe ./cmd/osintmap
```

To build cross-platform release artifacts:

```bash
sh scripts/build.sh
```

### 2. Run Your First Scan

```bash
# Standard passive scan
./osintmap scan example.com

# Full scan with look-alike domain generation and all report formats
./osintmap scan example.com --lookalikes --report all
```

*(On Windows, substitute `.\osintmap.exe` for `./osintmap`.)*

### 3. Launch the Local Dashboard

```bash
./osintmap ui
```

Navigate to **`http://127.0.0.1:8787/`** in your browser. Reports are saved by default under `~/reports/` (printed in the CLI summary after each run).

---

## CLI Command Reference

### Discovery & Enrichment
| Command | Purpose |
| :--- | :--- |
| `scan <domain>` | Run passive attack-surface discovery, analysis, and report generation. |
| `lookalike <domain>` | Generate and evaluate typo, homoglyph, and look-alike domain candidates. |
| `leaks <domain>` | Enrich the latest stored scan using configured leak providers or local lists. |
| `ipintel <ip>` | Classify an IP address and query reverse-DNS, RDAP, and ASN metadata. |
| `email <file\|folder>` | Analyse one or more `.eml` messages for authentication, links, and phishing signals. |

### Investigation, Tracking & Assurance
| Command | Purpose |
| :--- | :--- |
| `diff <domain>` | Compare stored snapshots and highlight added, removed, or changed assets. |
| `history <domain>` | List historical scans stored for a target domain. |
| `trend <domain>` | Analyse risk score, host count, and finding trends across scans. |
| `investigate <domain>` | Explore evidence-backed asset relationships from stored scan data. |
| `investigate paths <domain>` | Rank bounded investigation paths across correlated evidence. |
| `timeline <domain>` | View chronological observations and investigation events. |
| `evidence <domain>` | Inspect, export, verify, and audit evidence lineage and quality. |
| `sources <operation> <domain>` | Inspect source reliability metrics, conflicts, and collection status. |
| `coverage <domain>` | Review collection coverage, blind spots, and operational metrics. |
| `prioritize <domain>` | Review explainable risk priorities and passive remediation steps. |
| `case <operation>` | Create and manage local investigation workspaces and analyst notes. |
| `compare <domain>` | Compare two stored investigations side-by-side. |
| `replay <domain>` | Generate or validate a scan reproducibility manifest. |

### Reporting, Integrity & Utilities
| Command | Purpose |
| :--- | :--- |
| `report <domain>` | Re-render report outputs from an existing stored scan. |
| `final-report <domain>` | Compile stored investigation phases into a consolidated final report. |
| `verify <folder>` | Verify all files in a report directory against `SHA256SUMS.txt`. |
| `ui` | Start the loopback-only (`127.0.0.1`) local web dashboard. |
| `init` | Generate a default JSON configuration file. |
| `version` / `help` | Display build version metadata or command-specific usage flags. |

> **Global Flags:** `--quiet`, `--verbose`, `--config <path>`, `--out <dir>`, `--dns-server <addr>`, `--workers <n>`

---

## Reports & Evidence Assurance

Each domain scan writes a timestamped output bundle under `reports/<domain>/<date_time>/`:

```text
reports/
└── example.com/
    └── 2026-12-03_19-00-00/
        ├── report.txt        # Structured, defanged plain-text summary
        ├── report.html       # Self-contained interactive HTML report
        ├── report.pdf        # Formatted PDF report for stakeholder sharing
        ├── assets.csv        # Spreadsheet export (with CSV formula-injection protection)
        ├── findings.csv      # Findings export (with CSV formula-injection protection)
        ├── graph.json        # Machine-readable entity relationship graph
        ├── graph.dot         # Graphviz DOT file for visual rendering
        ├── evidence.json     # Cryptographically hashed evidence lineage records
        ├── snapshot.json     # Point-in-time state snapshot for diffing/replay
        ├── diff.json         # Delta comparison against previous scan
        └── SHA256SUMS.txt    # Cryptographic integrity manifest
```

Verify report integrity at any time:

```bash
./osintmap verify "reports/example.com/<date_time>"
```

> **Safety Warning:** Human-readable formats (`TXT`, `HTML`, `PDF`) defang indicators. Machine-readable files (`JSON`, `CSV`, `DOT`) preserve raw indicators for downstream tooling—treat them as active observables and do not open unknown URLs directly in a browser.

---

## Configuration

Generate a baseline configuration file:

```bash
./osintmap init
```

OSINTMap loads JSON configuration from the current working directory first, falling back to the per-user configuration directory. Unknown keys are strictly rejected at startup.

| Key | Description |
| :--- | :--- |
| `data_dir` | Directory path for persisted scan snapshots and evidence stores. |
| `reports_dir` | Output directory for generated report bundles (default: `~/reports/`). |
| `sources` | List of enabled passive intelligence sources. |
| `workers` | Maximum concurrent worker goroutines. |
| `rate_limit_ms` | Minimum delay (in milliseconds) between requests to the same host. |
| `cache_ttl_minutes` | Local response cache TTL (`0` disables caching). |
| `dns_server` | Custom DNS resolver IP/port override. |
| `api_keys` | API credentials map for authenticated intelligence providers. |
| `leak_providers` | Enabled providers for opt-in leak enrichment. |
| `leaks_file` | Path to a local breach list for offline matching. |
| `max_attachment_mb` | Maximum e-mail attachment size processed during `.eml` analysis. |
| `protected_domains` | Target domains monitored during look-alike detection. |
| `protected_brands` | Brand keywords monitored during impersonation analysis. |
| `ui_port` | Local web dashboard port (default: `8787`). |
| `ui_role` | Role-based access profile enforced by the local dashboard. |

Refer to [`osintmap.example.json`](osintmap.example.json) for a full template. Never commit live API keys, private breach datasets, or internal target lists to version control.

---

## Local Dashboard

Start the web interface:

```bash
./osintmap ui
```

The dashboard operates offline against stored OSINTMap snapshots and provides dedicated views for:
- **Command Centre** & **Global Search**
- **Asset Inventory**, **Findings**, & **Evidence Lineage**
- **Historical Timeline**, **Report Library**, **Exports**, & **Settings**

> **Deployment Warning:** The local dashboard is engineered strictly for single-user loopback access (`127.0.0.1`). Do not expose it to untrusted networks or bypass its built-in access controls.

---

## Development & Testing

### Quality & Test Suite

```bash
# Check formatting and static vet rules
gofmt -l .
go vet ./...

# Run unit tests and race detector
go test ./... -count=1
go test -race ./... -count=1

# Optional vulnerability check
govulncheck ./...
```

### Generate Sample Bundle

```bash
make sample
```

*(Note: `make sample` overwrites the fictional sample report bundle and its SHA-256 manifest in `examples/`.)*

### Repository Layout

```text
cmd/osintmap/       # CLI application entrypoint
internal/           # Core packages and colocated *_test.go suites
docs/               # Architecture, platform design, and known-issues documentation
examples/           # Fictional sample datasets and reference reports
testdata/           # Automated test fixtures
scripts/            # Build and release helper scripts
```

---

## Known Limitations

OSINTMap explicitly surfaces collection errors and coverage gaps rather than treating missing data as proof of safety. Key limitations in `v1.0.0-RC1` include:

- **Upstream Provider Variability:** Public intelligence sources may experience latency, rate limits, downtime, or unannounced schema changes.
- **Mock-Validated Leak Formats:** Live response schemas for certain leak providers have been validated against mock fixtures rather than every live upstream service.
- **Heuristic Look-Alike Attribution:** Shared IP addresses, hosting providers, or name servers between look-alike domains suggest correlation, not definitive common ownership.
- **Partial Public Suffix Coverage:** The built-in multi-part TLD list is not a full replacement for the complete Public Suffix List (PSL).
- **E-Mail Header & ASN Constraints:** E-mail campaign clustering falls back to sending IP when no offline ASN database is configured, and `Received` headers can be spoofed. Some legacy charsets and Unicode confusables are not yet covered.
- **PDF Writer Constraints:** The zero-dependency PDF generator supports a limited set of fonts and character encodings.
- **Platform Validation Scope:** Runtime execution on Windows/macOS, GitHub Actions CI workflows, and `staticcheck` linting were not verified in the documented release environment.

Review [`docs/v2/KNOWN_ISSUES.md`](docs/v2/KNOWN_ISSUES.md) in full before operational deployment.

---

## Responsible Use

OSINTMap is built exclusively for authorised security assessments, defensive monitoring, and legitimate research. Users are solely responsible for adhering to applicable laws, provider Terms of Service, and organisational governance:

- Only scan or investigate domains and infrastructure you own or have explicit written authorisation to assess.
- Obtain explicit permission before enabling active `--probe` HTTP(S) checks.
- Remember that `--leaks` queries transmit target domain names to external third-party services.
- Safeguard generated reports and `evidence.json` files, as they contain sensitive reconnaissance data.
- Treat heuristic risk scores, correlations, and look-alike candidates as investigative leads—never as standalone proof of compromise or malicious intent.

---

## Documentation

| Document | Description |
| :--- | :--- |
| [`installguide.md`](installguide.md) | Step-by-step installation and compilation instructions |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | System architecture and internal data flow |
| [`docs/platform/README.md`](docs/platform/README.md) | Platform design specifications and references |
| [`docs/v2/KNOWN_ISSUES.md`](docs/v2/KNOWN_ISSUES.md) | Detailed known issues and operational caveats |
| [`osintmap.example.json`](osintmap.example.json) | Complete annotated configuration template |

---

<div align="center">

**OSINTMap** • Created and developed by **Shankar M**  
[github.com/ShankarSec/osintmap](https://github.com/ShankarSec/osintmap)

</div>
