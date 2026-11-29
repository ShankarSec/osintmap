# Contributing

osintmap is a **passive** OSINT tool. Contributions must keep it that way: no port scanning, crawling, brute force or exploitation. Network probing stays opt-in.

## Rules
- Go 1.22 language level, standard library only. A new dependency needs a written justification (maintenance, vulnerabilities, licence, transitive deps).
- A failed source is never "no results": report it as failed or partial.
- Untrusted indicators (domains, titles, URLs) must pass through `defang` / `textsafe` before any output.
- Files are written with `fsutil.FileMode` / `fsutil.DirMode`.
- Every bug fix needs a regression test that records the affected phase/package and a reproduction description.
- Tests must not use live services; use `httptest` servers and fake resolvers.
- Do not change snapshot / evidence / config formats without a migration and tests (`internal/store/migrate.go`).

## Checks before a pull request
```
gofmt -l .            # must print nothing
go vet ./...
go test ./... -count=1
go test -race -cover ./internal/... ./cmd/...
govulncheck ./...     # if installed; record honestly if unavailable
```
Update the docs that your change touches.
