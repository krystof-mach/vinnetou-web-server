#!/usr/bin/env bash
set -euo pipefail

# Vinnetou Development Environment Bootstrap Script (Linux / macOS)
echo "=== Vinnetou Dev Environment Setup ==="

OS_TYPE="$(uname -s)"
ARCH_TYPE="$(uname -m)"
echo "Detected OS: $OS_TYPE ($ARCH_TYPE)"

install_packages_linux() {
  if command -v apt-get >/dev/null 2>&1; then
    echo "Installing dependencies via apt-get (Ubuntu/Debian)..."
    sudo apt-get update
    sudo apt-get install -y \
      build-essential pkg-config cmake curl git \
      libssl-dev musl-tools wrk nghttp2-client
  elif command -v dnf >/dev/null 2>&1; then
    echo "Installing dependencies via dnf (Fedora/RHEL)..."
    sudo dnf groupinstall -y "Development Tools"
    sudo dnf install -y \
      cmake pkgconf-pkg-config curl git openssl-devel \
      musl-gcc wrk nghttp2
  elif command -v pacman >/dev/null 2>&1; then
    echo "Installing dependencies via pacman (Arch Linux)..."
    sudo pacman -Syu --noconfirm \
      base-devel cmake pkgconf curl git openssl musl wrk nghttp2
  else
    echo "Unsupported Linux package manager. Please install: gcc/clang, cmake, pkg-config, curl, git, musl-tools, wrk, nghttp2."
  fi
}

install_packages_macos() {
  if ! command -v brew >/dev/null 2>&1; then
    echo "Homebrew not found. Installing Homebrew..."
    /bin/bash -c "$(curl -fsSL https://raw.githubusercontent.com/Homebrew/install/HEAD/install.sh)"
  fi
  echo "Installing dependencies via Homebrew (macOS)..."
  brew install cmake pkg-config wrk nghttp2
}

case "$OS_TYPE" in
  Linux)
    install_packages_linux
    ;;
  Darwin)
    install_packages_macos
    ;;
  *)
    echo "Please use setup-dev.ps1 on Windows."
    exit 1
    ;;
esac

if ! command -v rustup >/dev/null 2>&1; then
  echo "Installing rustup..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
  export PATH="$HOME/.cargo/bin:$PATH"
fi

echo "Updating Rust and adding compilation targets..."
rustup update stable
rustup target add wasm32-unknown-unknown wasm32-wasip1 x86_64-unknown-linux-musl || true

echo "Installing optional cargo packaging tools (cargo-deb, cargo-dist)..."
cargo install cargo-deb --locked || echo "Warning: cargo-deb installation skipped or failed"
cargo install cargo-dist --locked || echo "Warning: cargo-dist installation skipped or failed"

echo "=== Verification ==="
rustc --version
cargo --version
rustup target list --installed
echo "Vinnetou development environment setup complete!"
