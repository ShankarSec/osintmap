#!/usr/bin/env sh
# Cross-compiles osintmap for Windows, Linux and macOS into ./dist
# Needs only Go 1.22+. Run from the project root:  sh scripts/build.sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p dist
build() {
  os=$1; arch=$2; out=$3
  echo "building $out"
  GOOS=$os GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X osintmap/internal/product.Version=${VERSION:-dev} -X osintmap/internal/scan.Commit=${COMMIT:-$(git rev-parse --short HEAD 2>/dev/null || echo unknown)}" -o "dist/$out" ./cmd/osintmap
}
build windows amd64 osintmap-windows-amd64.exe
build windows arm64 osintmap-windows-arm64.exe
build linux   amd64 osintmap-linux-amd64
build linux   arm64 osintmap-linux-arm64
build darwin  amd64 osintmap-macos-amd64
build darwin  arm64 osintmap-macos-arm64
(cd dist && sha256sum osintmap-* > SHA256SUMS.txt)
echo "done: see ./dist"
