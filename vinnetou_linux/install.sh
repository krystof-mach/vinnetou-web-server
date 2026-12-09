#!/usr/bin/env bash
set -euo pipefail

# Unified installer for Vinnetou Web Server V1.1.0 (General Linux / outside package managers)
# Usage:
#   sudo ./install.sh [-y|--yes] [--no-enable] [--force] [/path/to/vinnetou-linux-x86_64]

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
AUTO_YES=0
NO_ENABLE=0
FORCE=0
BIN_SRC=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -y|--yes)
      AUTO_YES=1
      shift
      ;;
    --no-enable)
      NO_ENABLE=1
      shift
      ;;
    --force)
      FORCE=1
      shift
      ;;
    -h|--help)
      cat <<'HELP'
Vinnetou Web Server V1.1.0 Installer (General Linux)

Usage:
  sudo ./install.sh [OPTIONS] [BINARY_PATH]

Options:
  -y, --yes       Automatically enable and start vinnetou.service
  --no-enable     Install files without running systemctl enable --now
  --force         Overwrite existing /etc/vinnetou/vinnetou.toml and index.html
  -h, --help      Show this help message
HELP
      exit 0
      ;;
    *)
      if [[ -z "${BIN_SRC}" ]]; then
        BIN_SRC="$1"
        shift
      else
        echo "Error: Unexpected argument '$1'." >&2
        exit 1
      fi
      ;;
  esac
done

if [[ -z "${BIN_SRC}" ]]; then
  for candidate in \
    "${SCRIPT_DIR}/vinnetou-linux-x86_64" \
    "${SCRIPT_DIR}/vinnetou" \
    "${SCRIPT_DIR}/vinnetou-linux" \
    "${SCRIPT_DIR}/vinnetou-linux-x86_64-musl" \
    "${SCRIPT_DIR}/vinnetou-linux-x86_64-gnu" \
    "${SCRIPT_DIR}/dist/vinnetou-linux-x86_64-musl" \
    "${SCRIPT_DIR}/dist/vinnetou-linux-x86_64-gnu" \
    "${SCRIPT_DIR}/vinnetou_linux/dist/vinnetou-linux-x86_64-musl" \
    "${SCRIPT_DIR}/../dist/vinnetou-linux-x86_64-musl" \
    "${SCRIPT_DIR}/../dist/vinnetou-linux-x86_64-gnu"
  do
    if [[ -f "${candidate}" ]]; then
      BIN_SRC="${candidate}"
      break
    fi
  done
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Error: install.sh must be run as root (example: sudo ./install.sh)" >&2
  exit 1
fi

if [[ -z "${BIN_SRC}" || ! -f "${BIN_SRC}" ]]; then
  echo "Error: Vinnetou Linux binary not found alongside install.sh." >&2
  echo "Download vinnetou-linux-x86_64 into the same directory or pass its path:" >&2
  echo "  sudo ./install.sh /path/to/vinnetou-linux-x86_64" >&2
  exit 1
fi

BIN_TARGET="/usr/local/bin/vinnetou"
TMP_BIN="/usr/local/bin/.vinnetou.tmp.$$"

# 1. Atomically install binary into PATH (/usr/local/bin/vinnetou)
install -d -m 0755 /usr/local/bin
install -m 0755 "${BIN_SRC}" "${TMP_BIN}"
mv -f "${TMP_BIN}" "${BIN_TARGET}"
echo "Installed binary : ${BIN_TARGET} ($(${BIN_TARGET} --version))"

# 2. Initialize FHS layout and /etc/vinnetou/vinnetou.toml (preserves existing config unless --force)
INIT_ARGS=(-c /etc/vinnetou/vinnetou.toml)
if [[ "${FORCE}" -eq 1 ]]; then
  INIT_ARGS+=(--force)
fi
"${BIN_TARGET}" init "${INIT_ARGS[@]}"

# 3. Install systemd unit, tmpfiles.d rule, and logrotate config
install -d -m 0755 /etc/systemd/system /etc/tmpfiles.d /etc/logrotate.d

cat > /etc/systemd/system/vinnetou.service <<'EOF'
[Unit]
Description=Vinnetou Web Server (High-Performance Rust Runtime)
Documentation=https://github.com/krystof-mach/vinnetou-web-server
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
RuntimeDirectory=vinnetou
RuntimeDirectoryMode=0755
LimitNOFILE=524288
ExecStart=/usr/local/bin/vinnetou run -c /etc/vinnetou/vinnetou.toml
ExecReload=/usr/local/bin/vinnetou reload -c /etc/vinnetou/vinnetou.toml
Restart=on-failure
RestartSec=2s
TimeoutStartSec=30s
TimeoutStopSec=35s
KillMode=mixed
KillSignal=SIGTERM

[Install]
WantedBy=multi-user.target
EOF
chmod 0644 /etc/systemd/system/vinnetou.service

cat > /etc/tmpfiles.d/vinnetou.conf <<'EOF'
d /run/vinnetou 0755 root root -
EOF
chmod 0644 /etc/tmpfiles.d/vinnetou.conf

cat > /etc/logrotate.d/vinnetou <<'EOF'
/var/log/vinnetou/*.log {
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    create 0640 root root
    sharedscripts
    postrotate
        if [ -r /run/vinnetou/vinnetou.pid ]; then
            kill -USR1 "$(cat /run/vinnetou/vinnetou.pid)" 2>/dev/null || true
        elif [ -x /usr/local/bin/vinnetou ]; then
            /usr/local/bin/vinnetou reopen-logs >/dev/null 2>&1 || true
        fi
    endscript
}
EOF
chmod 0644 /etc/logrotate.d/vinnetou

# Validate final configuration
"${BIN_TARGET}" check -c /etc/vinnetou/vinnetou.toml

# 4. Reload systemd and offer/perform enable --now
if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
  systemctl daemon-reload
  if [[ "${NO_ENABLE}" -eq 0 ]]; then
    ENABLE_NOW=0
    if [[ "${AUTO_YES}" -eq 1 ]]; then
      ENABLE_NOW=1
    elif [[ -t 0 ]]; then
      read -r -p "Enable and start vinnetou.service now? [Y/n]: " REPLY
      case "${REPLY}" in
        ""|y|Y|yes|YES)
          ENABLE_NOW=1
          ;;
      esac
    fi
    if [[ "${ENABLE_NOW}" -eq 1 ]]; then
      systemctl enable --now vinnetou.service
    else
      echo "To enable and start Vinnetou now:"
      echo "  sudo systemctl enable --now vinnetou.service"
    fi
  fi
else
  echo "systemd is not running as PID 1 in this environment."
  echo "On a booted systemd system, enable and start Vinnetou with:"
  echo "  sudo systemctl enable --now vinnetou.service"
fi

# 5. Summary overview
cat <<'SUMMARY'

Vinnetou Web Server installation complete:
  Binary        : /usr/local/bin/vinnetou
  Server root   : /etc/vinnetou
  Main config   : /etc/vinnetou/vinnetou.toml
  Drop-in dirs  : /etc/vinnetou/conf.d/*.toml, /etc/vinnetou/sites-enabled/*.toml
  Document root : /srv/www/vinnetou
  Logs          : /var/log/vinnetou/{access.log,error.log}
  Runtime dir   : /run/vinnetou (managed via RuntimeDirectory=vinnetou & tmpfiles.d)
  Systemd unit  : /etc/systemd/system/vinnetou.service

Service commands:
  sudo systemctl enable --now vinnetou.service
  sudo systemctl status vinnetou.service
  sudo systemctl reload vinnetou.service
  sudo systemctl stop vinnetou.service
  vinnetou check -c /etc/vinnetou/vinnetou.toml
SUMMARY
