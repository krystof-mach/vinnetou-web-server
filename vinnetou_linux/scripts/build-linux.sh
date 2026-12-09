#!/usr/bin/env bash
set -euo pipefail

# Builds optimized Linux x86_64 binaries (glibc+mimalloc and static musl+mimalloc) into vinnetou_linux/dist/
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
REPO_ROOT="$(cd "${LINUX_DIR}/.." && pwd)"
DIST_DIR="${LINUX_DIR}/dist"

mkdir -p "${DIST_DIR}"
cd "${REPO_ROOT}"

TARGET_BASE="${CARGO_TARGET_DIR:-target}"
export RUSTFLAGS="${RUSTFLAGS:--C target-cpu=x86-64-v2}"

echo "==> Building x86_64-unknown-linux-gnu (mimalloc + uring)..."
cargo build --release -p vinnetou-linux --target x86_64-unknown-linux-gnu
cp -f "${TARGET_BASE}/x86_64-unknown-linux-gnu/release/vinnetou-linux" "${DIST_DIR}/vinnetou-linux-x86_64-gnu"

if command -v musl-gcc >/dev/null 2>&1; then
  echo "==> Building x86_64-unknown-linux-musl (mimalloc + uring)..."
  CC_x86_64_unknown_linux_musl=musl-gcc \
    cargo build --release -p vinnetou-linux --target x86_64-unknown-linux-musl
  cp -f "${TARGET_BASE}/x86_64-unknown-linux-musl/release/vinnetou-linux" "${DIST_DIR}/vinnetou-linux-x86_64-musl"
else
  echo "Skipping musl build (musl-gcc not found)."
fi

ls -lh "${DIST_DIR}"
