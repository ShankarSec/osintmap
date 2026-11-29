# OSINTMap

**Attack Surface Intelligence Platform**  
Created and developed by **Shankar M**

OSINTMap is a Go-based platform for passive attack-surface discovery, evidence-backed investigation, change tracking, and reporting. It combines a command-line interface with a local web workspace, helping security analysts understand an organisation's externally visible assets and investigate changes over time.

**Core principle:** findings should be explainable, traceable to evidence, and presented with clear limitations.

> **Release status:** OSINTMap 1.0.0 — RC1 source release. Build the executable locally; this repository does not include prebuilt binaries. Run `osintmap version` to see the exact build version and commit.

---

## Contents

- [Capabilities](#capabilities)
- [Security and collection boundaries](#security-and-collection-boundaries)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Build and quick start](#build-and-quick-start)
- [CLI commands](#cli-commands)
- [Reports and evidence](#reports-and-evidence)
- [Configuration](#configuration)
- [Local dashboard](#local-dashboard)
- [Development and testing](#development-and-testing)
- [Known limitations](#known-limitations)
- [Responsible use](#responsible-use)
- [Documentation](#documentation)

## Capabilities

### Attack-surface discovery
- Collects host and certificate observations from public sources such as crt.sh, Cert Spotter, and AlienVault OTX.
- Enriches discovered assets with DNS, RDAP, mail-authentication, and hosting-provider information.
- Supports optional IP and ASN enrichment.
- Identifies potential exposure and configuration issues, with evidence references and remediation guidance.

### Investigation and change intelligence
- Stores scan snapshots and compares observations across scans.
- Tracks new, removed, and changed hosts, DNS records, certificates, and findings.
- Generates look-alike domain candidates using typo, homoglyph, and related techniques.
- Provides evidence-aware relationships, investigation paths, timelines, source reliability information, and coverage summaries.
- Supports local investigation cases, analyst notes, prioritisation, replay, and comparison workflows.

### Exposure and phishing analysis
- Optional leak-provider enrichment, including configurable providers and local breach-list matching.
- `.eml` analysis for sender identity, authentication results, links, attachments, and campaign relationships.
- DKIM signature verification and explainable risk scoring.
- Attachment content is streamed for hashing; attachments are not executed.

### Reporting and integration
- TXT, HTML, PDF, CSV, JSON, and graph-oriented outputs, depending on the command and options used.
- Evidence records with source, timestamp, status, and SHA-256 metadata.
- Report-folder integrity manifests and verification.
- Local dashboard and read-only REST API endpoints.

## Security and collection boundaries

OSINTMap is designed for **passive collection by default**. It does not perform port scanning or brute-force discovery.

Some options are not passive and must be enabled deliberately:

- `--probe` makes limited HTTP(S) requests to discovered public hosts. It is not a crawler or port scanner. Use it only for systems you own or are authorised to assess.
- `--leaks` and the `leaks` command send the queried domain to the configured third-party providers. These lookups are opt-in.
- DNS queries are sent to the configured system resolver or the resolver specified in configuration.

Other security-oriented design properties documented by the project include:

- The local web interface binds to `127.0.0.1`.
- Host validation, CSRF checks, role-based access controls, rate limits, and a strict Content Security Policy protect the web interface.
- Untrusted indicators are defanged in human-readable reports and the UI.
- E-mail attachments are not executed or extracted to disk by the analyzer.
- Local data and report files are created with restrictive permissions where supported by the operating system.
- Evidence and report manifests support integrity checking.

**Important:** SHA-256 manifests can detect changes relative to the manifest. They do not protect against an attacker who can modify both the report files and the manifest. Store a trusted copy of the manifest separately when independent integrity assurance is required.

## Architecture

```mermaid
flowchart TB
    CLI["CLI<br/>cmd/osintmap"]
    UI["Local dashboard<br/>internal/web"]

    subgraph Collection["Collection"]
        PUB["Public intelligence sources"]
        DNS["DNS and RDAP"]
        LOOK["Look-alike analysis"]
        LEAK["Optional leak providers"]
    end

    subgraph Analysis["Local analysis"]
        FIND["Findings and enrichment"]
        MAIL["Mail authentication and phishing analysis"]
        RISK["Explainable risk scoring"]
    end

    subgraph Evidence["Storage and assurance"]
        STORE["Snapshot store"]
        EVID["Evidence records and SHA-256"]
        VERIFY["Verify, replay and compare"]
    end

    subgraph Output["Outputs"]
        REPORT["TXT, HTML, PDF, CSV and JSON"]
        API["REST API"]
        WORKSPACE["Local investigation workspace"]
    end

    CLI --> PUB
    CLI --> DNS
    CLI --> LOOK
    CLI --> LEAK
    PUB --> FIND
    DNS --> FIND
    LOOK --> FIND
    LEAK --> RISK
    FIND --> MAIL
    FIND --> RISK
    MAIL --> RISK
    RISK --> STORE
    FIND --> EVID
    MAIL --> EVID
    RISK --> EVID
    STORE --> EVID
    EVID --> VERIFY
    STORE --> REPORT
    EVID --> REPORT
    UI --> API
    API --> STORE
    API --> WORKSPACE
    REPORT --> API
```

The CLI and local dashboard are the main entry points. Collection results are analysed locally, stored as snapshots, and associated with evidence records. Reports and dashboard views use the stored investigation data.

For the detailed component inventory and design, see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/platform/README.md`](docs/platform/README.md).

## Requirements

- Go 1.24 or later (macOS binaries built with older Go versions are rejected by current macOS)
- Linux, macOS, or Windows
- Network access for public-source collection and DNS lookups
- Optional: `govulncheck` for Go vulnerability checks

The project is implemented using the Go standard library and is designed to build without CGO.

## Build and quick start

Clone the repository and build the executable:

```bash
git clone https://github.com/ShankarSec/osintmap.git
cd osintmap

go build -o osintmap ./cmd/osintmap
```

On Windows:

```powershell
go build -o osintmap.exe ./cmd/osintmap
```

Alternatively, build the cross-platform release outputs using the project script:

```bash
sh scripts/build.sh
```

Run an initial scan:

```bash
./osintmap scan example.com
```

Generate additional report formats and run optional look-alike analysis:

```bash
./osintmap scan example.com --lookalikes --report all
```

Open the local dashboard:

```bash
./osintmap ui
```

Then open `http://127.0.0.1:8787/` in your browser.

On Windows, use `.\osintmap.exe` in place of `./osintmap`.

Reports are written beneath the configured reports directory. By default, this is `~/reports/`. The CLI prints the resolved output path after a run.

## CLI commands

| Command | Description |
|---|---|
| `scan <domain>` | Run passive discovery, analysis, and report generation. |
| `lookalike <domain>` | Generate and assess look-alike domain candidates. |
| `diff <domain>` | Compare stored scans and show changes. |
| `report <domain>` | Re-render reports from a stored scan. |
| `leaks <domain>` | Enrich the latest stored scan using configured leak providers. |
| `email <file\|folder>` | Analyse one or more `.eml` files. |
| `ui` | Start the loopback-only local dashboard. |
| `history <domain>` | List stored scans. |
| `ipintel <ip>` | Classify an IP and retrieve available reverse-DNS, RDAP, and ASN information. |
| `investigate <domain>` | Explore evidence-backed relationships from stored scan data. |
| `investigate paths <domain>` | Rank bounded investigation paths. |
| `timeline <domain>` | Show historical observations and investigation events. |
| `evidence <domain>` | Show, export, verify, and inspect evidence lineage or quality. |
| `sources <operation> <domain>` | Inspect source reliability, conflicts, or status. |
| `case <operation>` | Create and manage local investigation workspaces. |
| `prioritize <domain>` | Review explainable priorities and passive recommendations. |
| `replay <domain>` | Create or verify a reproducibility manifest. |
| `compare <domain>` | Compare two stored investigations. |
| `coverage <domain>` | Review collection coverage, blind spots, and metrics. |
| `final-report <domain>` | Compose stored investigation phases into a consolidated report. |
| `verify <folder>` | Verify a report folder against its SHA-256 manifest. |
| `trend <domain>` | Review risk, host, and finding trends across stored scans. |
| `init` | Write a default configuration file. |
| `version`, `help` | Display version information or command help. |

For command-specific flags and examples, use:

```bash
./osintmap help
./osintmap scan --help
```

Common flags include `--quiet`, `--verbose`, `--config`, `--out`, `--dns-server`, and `--workers`.

## Reports and evidence

A typical domain scan creates a timestamped report directory:

```text
reports/
└── example.com/
    └── <date_time>/
        ├── report.txt
        ├── report.html
        ├── report.pdf
        ├── assets.csv
        ├── findings.csv
        ├── graph.json
        ├── graph.dot
        ├── evidence.json
        ├── snapshot.json
        ├── diff.json
        └── SHA256SUMS.txt
```

The exact files depend on the command and options used. For example, look-alike reports, raw collection data, and e-mail analysis bundles are produced only when the relevant features are requested.

Verify a report folder with:

```bash
./osintmap verify "reports/example.com/<date_time>"
```

The report formats are intended for different workflows:

- **TXT:** structured, readable investigation output.
- **HTML:** self-contained report with navigation and visual summaries.
- **PDF:** formatted report suitable for sharing.
- **CSV:** spreadsheet-friendly exports with formula-injection protection.
- **JSON:** machine-readable investigation and evidence data.
- **DOT:** graph data that can be rendered with Graphviz.

Human-readable output defangs URLs, domains, and other indicators. Machine-readable files may retain raw indicators for downstream tooling. Treat those files as potentially clickable or active data; do not open unknown indicators in a browser.

## Configuration

Create a default configuration file:

```bash
./osintmap init
```

OSINTMap uses JSON configuration. The application checks the current directory and then the per-user configuration location. Unknown configuration keys are rejected.

Common settings include:

| Setting | Purpose |
|---|---|
| `data_dir` | Location for stored scan data. |
| `reports_dir` | Location for generated reports. |
| `sources` | Passive collection sources used by scans. |
| `workers` | Number of concurrent workers. |
| `rate_limit_ms` | Minimum delay between requests to the same host. |
| `cache_ttl_minutes` | Cache lifetime; `0` disables caching. |
| `dns_server` | Optional DNS resolver address. |
| `api_keys` | Credentials for providers that require an API key. |
| `leak_providers` | Providers enabled for optional leak enrichment. |
| `leaks_file` | Local breach-list input for offline matching. |
| `max_attachment_mb` | Attachment size limit for e-mail analysis. |
| `protected_domains` | Domains to protect during look-alike analysis. |
| `protected_brands` | Brand names to protect during impersonation analysis. |
| `ui_port` | Local dashboard port; default `8787`. |
| `ui_role` | Access profile used by the local dashboard. |

See [`osintmap.example.json`](osintmap.example.json) for the complete example configuration. Do not commit real API keys, private breach lists, or organisation-specific configuration.

## Local dashboard

Start the dashboard with:

```bash
./osintmap ui
```

The dashboard is served locally and uses data already stored by OSINTMap. It includes investigation views such as the command centre, report library, asset inventory, findings, evidence, timeline, global search, exports, and settings.

The dashboard is not intended to be exposed directly to the public internet. Keep it bound to loopback and do not bypass its access controls.

## Development and testing

Format, vet, and test the project:

```bash
gofmt -l .
go vet ./...
go test ./... -count=1
go test -race ./... -count=1
```

Optional vulnerability check:

```bash
govulncheck ./...
```

Generate the fictional sample report bundle:

```bash
make sample
```

`make sample` overwrites the sample report output and its manifest. Do not run it over preserved release examples unless that replacement is intentional.

The main source layout is:

```text
cmd/osintmap/       Application entry point
internal/           Packages with colocated *_test.go files
docs/               Architecture, platform and implementation documentation
examples/           Fictional sample data and reports
testdata/           Test fixtures
scripts/            Build and project scripts
```

## Known limitations

OSINTMap reports collection failures and incomplete results rather than treating them as proof that an issue is absent. Results depend on public-source availability, DNS behaviour, provider limits, and the quality of the collected data.

Important limitations documented for this release include:

- Public providers can be slow, rate-limited, unavailable, or change their response formats.
- Live response formats for some leak providers have been tested against mocks rather than independently validated against every live service.
- Look-alike ownership assessments are heuristic; shared hosting, IP addresses, or name servers do not prove common ownership.
- The built-in multi-part TLD list is not a complete Public Suffix List.
- E-mail clustering uses the sending IP rather than ASN enrichment when no offline ASN database is available. Received headers can be forged.
- Some e-mail character sets and Unicode confusables are not fully covered.
- The dependency-free PDF writer has limited font and character-set support.
- Windows and macOS runtime testing, and GitHub Actions execution, were not confirmed in the validation record described by the project documentation.
- `staticcheck` was unavailable in the documented build environment and is not claimed as executed.

See [`docs/v2/KNOWN_ISSUES.md`](docs/v2/KNOWN_ISSUES.md) for the current detailed list. Review that document before relying on the tool in an operational environment.

## Responsible use

Use OSINTMap only for legitimate security research and assessments. You are responsible for ensuring that your collection activities comply with applicable laws, provider terms, and organisational policies.

- Assess only domains and systems you own or are authorised to assess.
- Obtain explicit permission before using the optional `--probe` functionality.
- Understand that optional leak-provider lookups disclose the queried domain to third parties.
- Protect generated reports and machine-readable evidence; they may contain sensitive organisational information.
- Do not interpret heuristic scores, correlations, or look-alike matches as proof of compromise or malicious activity.

## Documentation

- [`installguide.md`](installguide.md) — step-by-step install and build guide.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — technical architecture.
- [`docs/platform/README.md`](docs/platform/README.md) — platform design and references.
- [`docs/v2/KNOWN_ISSUES.md`](docs/v2/KNOWN_ISSUES.md) — known limitations.
- [`osintmap.example.json`](osintmap.example.json) — example configuration.

---

**OSINTMap**  
Created and developed by **Shankar M**  
GitHub: [ShankarSec/osintmap](https://github.com/ShankarSec/osintmap)
