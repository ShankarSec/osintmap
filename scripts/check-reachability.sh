#!/usr/bin/env sh
# Lists internal packages that are compiled by `go test ./...` but are NOT
# reachable from the shipped binary. These are library-only modules; their
# tests must not be presented as evidence of shipped behaviour.
set -eu
cd "$(dirname "$0")/.."
all=$(mktemp)
shipped=$(mktemp)
trap 'rm -f "$all" "$shipped"' EXIT
go list ./internal/... | sed 's#^osintmap/internal/##' | sort > "$all"
go list -deps ./cmd/osintmap | grep '^osintmap/internal/' | sed 's#^osintmap/internal/##' | sort > "$shipped"
comm -23 "$all" "$shipped"
