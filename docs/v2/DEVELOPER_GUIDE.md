# OSINTMAP 2.0 Developer Guide

## Build & test

```
make build      # go build -o osintmap ./cmd/osintmap
make test       # go test ./internal/... ./cmd/... -count=1
make vet        # go vet ./internal/... ./cmd/...
make cover
make bench      # bounded benchmark smoke
make fuzz       # 10s fuzz smoke
make govulncheck
make sbom       # requires syft
```

Both `go test ./...` and `go test ./internal/... ./cmd/...` are supported: the archived snapshot directories were removed and `go test ./...` passes for all 54 packages (verified 2026-11-26; see `KNOWN_ISSUES.md`).

## Adding a detection

1. Add or extend a package under `internal/`.
2. Build factors with `scoring.RiskFactor{Code, Category, Points, Severity, Confidence, Explanation, Evidence}`.
3. Add them to a `scoring.Engine` and return `RiskAssessment`. Do not create a second scoring vocabulary.
4. Defang every human-readable indicator with `internal/defang` before it enters a factor, finding, timeline or narrative.
5. Ship unit, integration, race and benchmark tests.

## Adding an API v2 endpoint

Add the name to `apiv2.Endpoints`, supply provider data in `internal/web/apiv2.go`, and the OpenAPI document and Swagger page regenerate automatically from the catalogue. v2 endpoints are read-only by contract.

## Adding a dashboard view

Add a loader to `internal/web/static/v2.js`, register it in `app.js` `VIEW_NAMES`/`loaders`, and add a `data-view` button in `index.html`. Use `createElement`/`createElementNS` and `textContent` only; no `innerHTML`, no external assets.
