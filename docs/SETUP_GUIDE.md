# Vinnetou Development Environment Setup Guide

Vinnetou is designed in **100% pure Rust** for its core, TLS (`rustls` + `rustls-rustcrypto`), Wasm sandbox (`wasmi`), compression (`brotli`, `flate2`/`miniz_oxide`, pure-Rust Zstd), and HTTP/HTTPS engine so it builds reliably across Linux, Windows, and macOS without brittle C/C++ build dependencies.

---

## Automated Setup Scripts

- **Linux / macOS:**
  ```bash
  chmod +x setup-dev.sh
  ./setup-dev.sh
  ```
- **Windows (PowerShell):**
  ```powershell
  Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
  .\setup-dev.ps1
  ```

---

## Manual Setup & Official Download Links

### 1. Linux (Ubuntu / Debian)
Official Rustup Installer: https://rustup.rs/
```bash
sudo apt-get update && sudo apt-get install -y \
  build-essential pkg-config cmake curl git libssl-dev musl-tools wrk nghttp2-client

curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl
cargo install cargo-deb cargo-dist
```

### 2. Linux (Fedora / RHEL & Arch Linux)
- **Fedora / RHEL:**
  ```bash
  sudo dnf groupinstall -y "Development Tools"
  sudo dnf install -y cmake pkgconf-pkg-config curl git openssl-devel musl-gcc wrk nghttp2
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "$HOME/.cargo/env"
  rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl
  ```
- **Arch Linux:**
  ```bash
  sudo pacman -Syu --noconfirm base-devel cmake pkgconf curl git openssl musl wrk nghttp2
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  source "$HOME/.cargo/env"
  rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl
  ```

### 3. Windows
- **Official Rust Installer (64-bit):** https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe
- **Option A — Self-Contained GNU Toolchain (No Visual Studio Required):**
  ```powershell
  curl.exe -sSfL https://win.rustup.rs/x86_64 -o "$env:TEMP\rustup-init.exe"
  & "$env:TEMP\rustup-init.exe" -y --default-host x86_64-pc-windows-gnu --default-toolchain stable-x86_64-pc-windows-gnu
  $env:PATH = "$env:USERPROFILE\.cargo\bin;$env:PATH"
  rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl
  ```
- **Option B — MSVC Toolchain (Visual Studio Build Tools + Winget / Scoop):**
  - Microsoft C++ Build Tools: https://visualstudio.microsoft.com/visual-cpp-build-tools/
  ```powershell
  winget install Microsoft.VisualStudio.2022.BuildTools
  winget install Rustlang.Rustup Kitware.CMake
  # Or via Scoop:
  # scoop install rustup cmake llvm
  rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl
  ```

### 4. macOS (Homebrew)
- **Homebrew:** https://brew.sh/
- **Rustup:** https://rustup.rs/
```bash
brew install cmake pkg-config wrk nghttp2
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source "$HOME/.cargo/env"
rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl
```

---

## Verification
```bash
rustc --version
cargo --version
cargo check --workspace
cargo test --workspace
```
