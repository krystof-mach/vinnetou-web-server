$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $here

& "$here\vinnetou.exe" check -c "$here\vinnetou.toml"
Write-Host "Starting Vinnetou:" -ForegroundColor Cyan
Write-Host "  HTTP:          http://localhost:8080"
Write-Host "  HTTPS:         https://localhost:8443"
Write-Host "  Control Plane: http://127.0.0.1:9090"
& "$here\vinnetou.exe" start -c "$here\vinnetou.toml"
