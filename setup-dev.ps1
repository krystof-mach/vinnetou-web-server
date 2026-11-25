# Vinnetou Development Environment Bootstrap Script (Windows PowerShell)
$ErrorActionPreference = "Stop"

Write-Host "=== Vinnetou Windows Dev Environment Setup ===" -ForegroundColor Cyan

function Add-ToUserPath {
    param([string]$Dir)
    $current = [Environment]::GetEnvironmentVariable("Path", "User")
    if ($current -notlike "*$Dir*") {
        [Environment]::SetEnvironmentVariable("Path", "$Dir;$current", "User")
    }
    if ($env:PATH -notlike "*$Dir*") {
        $env:PATH = "$Dir;$env:PATH"
    }
}

$cargoBin = Join-Path $env:USERPROFILE ".cargo\bin"

if (-not (Get-Command rustup -ErrorAction SilentlyContinue)) {
    $hasCl = Get-Command cl -ErrorAction SilentlyContinue
    $hasGcc = Get-Command gcc -ErrorAction SilentlyContinue
    $hostTriple = if ($hasCl) { "x86_64-pc-windows-msvc" } else { "x86_64-pc-windows-gnu" }

    Write-Host "Installing rustup with default host $hostTriple..." -ForegroundColor Yellow
    $installer = Join-Path $env:TEMP "rustup-init.exe"
    curl.exe -sSfL "https://win.rustup.rs/x86_64" -o $installer
    & $installer -y --default-host $hostTriple --default-toolchain "stable-$hostTriple" --profile minimal
    Add-ToUserPath $cargoBin
} else {
    Add-ToUserPath $cargoBin
}

$selfContained = Join-Path $env:USERPROFILE ".rustup\toolchains\stable-x86_64-pc-windows-gnu\lib\rustlib\x86_64-pc-windows-gnu\bin\self-contained"
if (Test-Path $selfContained) {
    Add-ToUserPath $selfContained
}

Write-Host "Adding Rust cross-compilation & WebAssembly targets..." -ForegroundColor Yellow
rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl

if (Get-Command winget -ErrorAction SilentlyContinue) {
    Write-Host "Checking optional tools (cmake, git)..." -ForegroundColor Yellow
    if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
        Write-Host "Tip: Install CMake if building native C plugins: winget install Kitware.CMake" -ForegroundColor DarkGray
    }
}

Write-Host "=== Verification ===" -ForegroundColor Green
rustc --version
cargo --version
rustup target list --installed
Write-Host "Vinnetou setup complete! Run 'cargo check --workspace' to verify." -ForegroundColor Green
