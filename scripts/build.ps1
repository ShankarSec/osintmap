# Builds osintmap.exe (and a Linux binary) on Windows.
# Needs Go 1.22+. Run from the project root:  powershell -ExecutionPolicy Bypass -File scripts\build.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
New-Item -ItemType Directory -Force dist | Out-Null
$env:CGO_ENABLED = "0"
$Version = if ($env:VERSION) { $env:VERSION } else { "dev" }
$LD = "-s -w -X osintmap/internal/product.Version=$Version"

$env:GOOS = "windows"; $env:GOARCH = "amd64"
go build -trimpath -ldflags $LD -o dist\osintmap-windows-amd64.exe .\cmd\osintmap
Write-Host "built dist\osintmap-windows-amd64.exe"

$env:GOOS = "linux"; $env:GOARCH = "amd64"
go build -trimpath -ldflags $LD -o dist\osintmap-linux-amd64 .\cmd\osintmap
Write-Host "built dist\osintmap-linux-amd64"

Remove-Item Env:GOOS; Remove-Item Env:GOARCH; Remove-Item Env:CGO_ENABLED
