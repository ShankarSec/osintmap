# OSINTMAP 2.0 Diagrams

> Arrows below denote **conceptual data flow**, not Go import edges. Several
> named engines are library-only and are not imported by the v2 API package.

## Architecture

```mermaid
flowchart TB
  CLI[cmd/osintmap] --> WEB[internal/web]
  WEB --> API1[/api/* legacy/]
  WEB --> API2[/api/v2 read-only/]
  API2 --> SCAN[store snapshots]
  API2 --> EMAIL[email runs]
  API2 --> REG[report registry]
  SCAN --> SCORE[internal/scoring]
  EMAIL --> AUTH[internal/auth]
  EMAIL --> IOC[internal/iocs]
  AUTH --> SCORE
  IOC --> SCORE
  IOC --> CORR[internal/correlation]
  CORR --> CAMP[internal/campaign]
  CORR --> SCORE
  CAMP --> SCORE
  SCORE --> STORY[internal/story]
  CAMP --> SCORE
  STORY --> REPORT[internal/reporting]
  CASE[internal/cases workflow] --> EVID[internal/evidence]
  EVID --> VERIFY[osintmap verify]
```

## Module diagram (v2)

```mermaid
flowchart LR
  subgraph Analysis
    AUTH
    IOC
    CORR
    CAMP
    MITRE
    STORY
  end
  subgraph Platform
    APIV2[apiv2]
    REPORTING[reporting]
    CASEFLOW[cases]
  end
  subgraph Preservation
    EVIDENCE[evidence]
  end
  WEBPROJ[internal/web/apiv2.go projection] --> APIV2
  WEBPROJ --> AUTH
  WEBPROJ --> IOC
  WEBPROJ --> CORR
  WEBPROJ --> CAMP
  WEBPROJ --> MITRE
  REPORTING --> STORY
  CASEFLOW --> EVIDENCE
```

## Data flow

```mermaid
sequenceDiagram
  participant U as Analyst / CLI
  participant W as internal/web
  participant V as apiv2
  participant S as store / email runs
  participant E as evidence
  U->>W: GET /api/v2/cases?page=1
  W->>V: route + RBAC + rate limit
  V->>S: provider collection
  S-->>V: records
  V-->>U: {success,data,meta}
  U->>E: osintmap verify <case>
  E->>E: SHA256SUMS + custody + artifacts
  E-->>U: IntegrityReport{health,trust_score}
```

## ER diagram (workflow sidecar)

```mermaid
erDiagram
  CASE ||--o| WORKFLOW : has
  WORKFLOW ||--o{ CUSTODY_EVENT : records
  CASE ||--o{ EVIDENCE_REF : references
  WORKFLOW {
    string case_id PK
    string state
    json assignment
  }
  CUSTODY_EVENT {
    int seq PK
    timestamp timestamp
    string user
    string action
    string artifact_hash
    string chain_hash
  }
```

## Sequence: case workflow transition

```mermaid
sequenceDiagram
  participant A as Analyst
  participant M as caseflow.Manager
  participant CS as cases.Store
  participant CH as evidence.CustodyChain
  A->>M: Transition(id, investigating, user, reason)
  M->>CS: Open(id)
  M->>M: Can(current,target)?
  M->>CS: Update(case with new status)
  M->>CH: Append(event with case hash)
  M->>M: write workflow.json
  M-->>A: nil / error
```
