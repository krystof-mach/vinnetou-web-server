#!/usr/bin/env bash
set -euo pipefail

# Builds a Debian/Ubuntu .deb package from a compiled Vinnetou binary.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LINUX_DIR="$(cd "${SCRIPT_DIR}/../.." && pwd)"
VERSION="${1:-1.1.0}"
ARCH="${2:-amd64}"
if [[ -n "${3:-}" ]]; then
  BIN_PATH="$3"
elif [[ -f "${LINUX_DIR}/dist/vinnetou-linux-x86_64-musl" ]]; then
  BIN_PATH="${LINUX_DIR}/dist/vinnetou-linux-x86_64-musl"
elif [[ -f "${LINUX_DIR}/dist/vinnetou-linux-x86_64-gnu" ]]; then
  BIN_PATH="${LINUX_DIR}/dist/vinnetou-linux-x86_64-gnu"
else
  BIN_PATH="${LINUX_DIR}/dist/vinnetou-linux-x86_64"
fi
OUT_DIR="${LINUX_DIR}/dist"

if [[ ! -f "${BIN_PATH}" ]]; then
  echo "Error: Binary not found at '${BIN_PATH}'." >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT

PKG_DIR="${WORK}/vinnetou-linux_${VERSION}_${ARCH}"
mkdir -p "${PKG_DIR}/DEBIAN" \
  "${PKG_DIR}/usr/bin" \
  "${PKG_DIR}/etc/vinnetou/conf.d" \
  "${PKG_DIR}/etc/vinnetou/sites-enabled" \
  "${PKG_DIR}/etc/logrotate.d" \
  "${PKG_DIR}/lib/systemd/system" \
  "${PKG_DIR}/usr/lib/tmpfiles.d" \
  "${PKG_DIR}/var/lib/vinnetou" \
  "${PKG_DIR}/var/log/vinnetou" \
  "${PKG_DIR}/srv/www/vinnetou"

install -m 0755 "${BIN_PATH}" "${PKG_DIR}/usr/bin/vinnetou"
ln -sf vinnetou "${PKG_DIR}/usr/bin/vinnetou-linux"
install -m 0644 "${LINUX_DIR}/etc/vinnetou.toml" "${PKG_DIR}/etc/vinnetou/vinnetou.toml"
install -m 0644 "${LINUX_DIR}/etc/conf.d/00-high-perf-benchmark.toml.example" \
  "${PKG_DIR}/etc/vinnetou/conf.d/00-high-perf-benchmark.toml.example"
install -m 0644 "${LINUX_DIR}/etc/logrotate.d/vinnetou" "${PKG_DIR}/etc/logrotate.d/vinnetou"
install -m 0644 "${LINUX_DIR}/systemd/vinnetou.service" "${PKG_DIR}/lib/systemd/system/vinnetou.service"
install -m 0644 "${LINUX_DIR}/packaging/arch/vinnetou.tmpfiles" "${PKG_DIR}/usr/lib/tmpfiles.d/vinnetou.conf"

cat > "${PKG_DIR}/DEBIAN/control" <<EOF
Package: vinnetou-linux
Version: ${VERSION}
Section: httpd
Priority: optional
Architecture: ${ARCH}
Maintainer: Kryštof Mach <krystofmach60@gmail.com>
Description: High-performance Linux Web Server in Rust
 Pure-Rust HTTP/1.1, HTTP/2, TLS 1.3/1.2, ACME, WAF, Rate-Limiting,
 SO_REUSEPORT per-core workers, io_uring fast path, and mimalloc allocator.
EOF

cat > "${PKG_DIR}/DEBIAN/conffiles" <<'EOF'
/etc/vinnetou/vinnetou.toml
/etc/logrotate.d/vinnetou
EOF

cat > "${PKG_DIR}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
mkdir -p /etc/vinnetou/conf.d /etc/vinnetou/sites-enabled /var/lib/vinnetou /var/log/vinnetou /run/vinnetou /srv/www/vinnetou
if [ ! -f /srv/www/vinnetou/index.html ]; then
    cat > /srv/www/vinnetou/index.html <<'HTML'
<!doctype html>
<html><head><meta charset="utf-8"><title>Vinnetou Web Server</title></head><body><h1>Vinnetou Web Server on Linux</h1><p>Status: Online</p></body></html>
HTML
    chmod 0644 /srv/www/vinnetou/index.html
fi
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload || true
fi
echo "Enable and start Vinnetou with: sudo systemctl enable --now vinnetou.service"
EOF
chmod 0755 "${PKG_DIR}/DEBIAN/postinst"

mkdir -p "${OUT_DIR}"
dpkg-deb --build --root-owner-group "${PKG_DIR}" "${OUT_DIR}/vinnetou-linux_${VERSION}_${ARCH}.deb"
echo "Created ${OUT_DIR}/vinnetou-linux_${VERSION}_${ARCH}.deb"
