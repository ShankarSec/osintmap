.PHONY: build test vet dist clean sample cover fmt lint fuzz bench govulncheck sbom verify

build:
	go build -o osintmap ./cmd/osintmap

test:
	go test ./internal/... ./cmd/... -count=1

cover:
	go test -cover ./internal/... ./cmd/...

vet:
	go vet ./internal/... ./cmd/...

fmt:
	gofmt -w internal cmd

lint:
	go run honnef.co/go/tools/cmd/staticcheck@v0.8.2 ./internal/... ./cmd/...

govulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./internal/... ./cmd/...

fuzz:
	go test -run '^$$' -fuzz=FuzzAnalyzeBytes -fuzztime=10s ./internal/email

bench:
	go test -run '^$$' -bench . -benchtime=1x ./internal/perf ./internal/auth ./internal/iocs ./internal/campaign ./internal/evidence

sbom:
	go run github.com/anchore/syft/cmd/syft@v1.9.0 . -o spdx-json=osintmap-sbom.spdx.json

verify:
	go test ./internal/... ./cmd/... -count=1 && go vet ./internal/... ./cmd/...

reachability:
	sh scripts/check-reachability.sh

dist:
	sh scripts/build.sh

sample:
	OSINTMAP_SAMPLE_DIR=examples/sample-report go test ./internal/scan -run TestGenerateSample

clean:
	rm -rf dist osintmap osintmap-sbom.spdx.json
	@echo "Persistent data is NOT removed: it lives under the configured data_dir/reports_dir (by default ~/data and ~/reports)."
