#!/bin/sh
set -eu

# Unified POSIX installer for Vinnetou Web Server V1.1.0 (General Linux / outside package managers)
# Supports:
#   sudo sh install.sh [-y|--yes] [--no-enable] [--force] [--url URL] [/path/to/vinnetou-linux-x86_64]
#   curl -fsSL <url>/install.sh | sudo sh -s -- -y

SCRIPT_DIR=""
if [ -n "${0:-}" ] && [ -f "$0" ]; then
  SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" 2>/dev/null && pwd || true)"
fi

AUTO_YES=0
NO_ENABLE=0
FORCE=0
BIN_SRC=""
DOWNLOAD_URL="${VINNETOU_DOWNLOAD_URL:-https://github.com/krystof-mach/vinnetou-web-server/releases/latest/download/vinnetou-linux-x86_64}"
TMP_DL=""
TMP_BIN=""

cleanup() {
  if [ -n "${TMP_DL}" ] && [ -e "${TMP_DL}" ]; then
    rm -f -- "${TMP_DL}"
  fi
  if [ -n "${TMP_BIN}" ] && [ -e "${TMP_BIN}" ]; then
    rm -f -- "${TMP_BIN}"
  fi
}
trap cleanup EXIT INT TERM

usage() {
  cat <<'HELP'
Vinnetou Web Server V1.1.0 Installer (General Linux)

Usage:
  sudo sh install.sh [OPTIONS] [BINARY_PATH]
  sudo ./install.sh [OPTIONS] [BINARY_PATH]

Options:
  -y, --yes         Automatically enable and start vinnetou.service
  --no-enable       Install files without running systemctl enable --now
  --force           Overwrite existing /etc/vinnetou/vinnetou.toml and index.html
  --bin PATH        Explicit path to vinnetou-linux binary
  --url URL         Download URL fallback when no local binary is present
  -h, --help        Show this help message
HELP
}

while [ $# -gt 0 ]; do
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
    --bin)
      if [ $# -lt 2 ]; then
        echo "Error: --bin requires a path argument." >&2
        exit 1
      fi
      BIN_SRC="$2"
      shift 2
      ;;
    --url)
      if [ $# -lt 2 ]; then
        echo "Error: --url requires a URL argument." >&2
        exit 1
      fi
      DOWNLOAD_URL="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    --)
      shift
      break
      ;;
    -*)
      echo "Error: Unknown option '$1'." >&2
      usage >&2
      exit 1
      ;;
    *)
      if [ -z "${BIN_SRC}" ]; then
        BIN_SRC="$1"
        shift
      else
        echo "Error: Unexpected argument '$1'." >&2
        exit 1
      fi
      ;;
  esac
done

while [ $# -gt 0 ]; do
  if [ -z "${BIN_SRC}" ]; then
    BIN_SRC="$1"
    shift
  else
    echo "Error: Unexpected argument '$1'." >&2
    exit 1
  fi
done

OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
if [ "${OS_NAME}" != "Linux" ]; then
  echo "Error: install.sh is for Linux systems (detected: ${OS_NAME})." >&2
  exit 1
fi

ARCH_NAME="$(uname -m 2>/dev/null || echo unknown)"
case "${ARCH_NAME}" in
  x86_64|amd64)
    ;;
  *)
    echo "Error: Prebuilt Vinnetou Linux binaries target x86_64/amd64 (detected: ${ARCH_NAME})." >&2
    exit 1
    ;;
esac

if [ "$(id -u)" -ne 0 ]; then
  echo "Error: install.sh must be run as root (example: sudo sh install.sh)" >&2
  exit 1
fi

is_elf_binary() {
  file_path="$1"
  [ -f "${file_path}" ] && [ -s "${file_path}" ] || return 1
  if command -v od >/dev/null 2>&1; then
    magic="$(od -An -tx1 -N4 "${file_path}" 2>/dev/null | tr -d ' \t\r\n')"
    [ "${magic}" = "7f454c46" ]
    return $?
  fi
  if command -v head >/dev/null 2>&1 && command -v tr >/dev/null 2>&1; then
    return 0
  fi
  return 0
}

install_dir() {
  mode="$1"
  dir_path="$2"
  if command -v install >/dev/null 2>&1; then
    install -d -m "${mode}" "${dir_path}"
  else
    mkdir -p "${dir_path}"
    chmod "${mode}" "${dir_path}"
  fi
}

install_file() {
  mode="$1"
  src="$2"
  dst="$3"
  if command -v install >/dev/null 2>&1; then
    install -m "${mode}" "${src}" "${dst}"
  else
    cp "${src}" "${dst}"
    chmod "${mode}" "${dst}"
  fi
}

check_candidate() {
  cand="$1"
  if [ -n "${cand}" ] && [ -f "${cand}" ]; then
    if is_elf_binary "${cand}"; then
      BIN_SRC="${cand}"
      return 0
    fi
  fi
  return 1
}

if [ -n "${BIN_SRC}" ]; then
  if [ ! -f "${BIN_SRC}" ]; then
    echo "Error: Specified binary not found: ${BIN_SRC}" >&2
    exit 1
  fi
  if ! is_elf_binary "${BIN_SRC}"; then
    echo "Error: Specified file is not a valid Linux ELF binary: ${BIN_SRC}" >&2
    exit 1
  fi
fi

if [ -z "${BIN_SRC}" ]; then
  PWD_DIR="$(pwd)"
  for name in \
    "vinnetou-linux-x86_64" \
    "vinnetou-linux-x86_64-musl" \
    "vinnetou-linux-x86_64-gnu" \
    "vinnetou-linux" \
    "vinnetou"
  do
    check_candidate "${PWD_DIR}/${name}" && break || true
  done

  if [ -z "${BIN_SRC}" ]; then
    for rel in \
      "Vinnetou export/vinnetou-linux-x86_64" \
      "Vinnetou export/vinnetou-linux-x86_64-gnu" \
      "dist/vinnetou-linux-x86_64" \
      "dist/vinnetou-linux-x86_64-musl" \
      "dist/vinnetou-linux-x86_64-gnu" \
      "vinnetou_linux/dist/vinnetou-linux-x86_64-musl" \
      "vinnetou_linux/dist/vinnetou-linux-x86_64-gnu" \
      "target/x86_64-unknown-linux-musl/release/vinnetou-linux" \
      "target/release/vinnetou-linux"
    do
      check_candidate "${PWD_DIR}/${rel}" && break || true
    done
  fi
fi

if [ -z "${BIN_SRC}" ] && [ -n "${SCRIPT_DIR}" ]; then
  for rel in \
    "vinnetou-linux-x86_64" \
    "vinnetou-linux-x86_64-musl" \
    "vinnetou-linux-x86_64-gnu" \
    "vinnetou-linux" \
    "vinnetou" \
    "Vinnetou export/vinnetou-linux-x86_64" \
    "dist/vinnetou-linux-x86_64-musl" \
    "dist/vinnetou-linux-x86_64-gnu" \
    "vinnetou_linux/dist/vinnetou-linux-x86_64-musl" \
    "vinnetou_linux/dist/vinnetou-linux-x86_64-gnu" \
    "../dist/vinnetou-linux-x86_64-musl" \
    "../dist/vinnetou-linux-x86_64-gnu" \
    "../Vinnetou export/vinnetou-linux-x86_64"
  do
    check_candidate "${SCRIPT_DIR}/${rel}" && break || true
  done
fi

if [ -z "${BIN_SRC}" ]; then
  for dl_home in "${HOME:-}" "$(getent passwd "${SUDO_USER:-}" 2>/dev/null | cut -d: -f6 || true)" "/home/${SUDO_USER:-}"; do
    [ -n "${dl_home}" ] || continue
    [ -d "${dl_home}/Downloads" ] || continue
    for name in "vinnetou-linux-x86_64" "vinnetou-linux-x86_64-musl" "vinnetou-linux-x86_64-gnu"; do
      check_candidate "${dl_home}/Downloads/${name}" && break || true
    done
    [ -n "${BIN_SRC}" ] && break || true
  done
fi

if [ -z "${BIN_SRC}" ]; then
  echo "Local vinnetou-linux binary not found; attempting download from:"
  echo "  ${DOWNLOAD_URL}"
  TMP_DL="/tmp/.vinnetou-dl.$$"
  DL_OK=0
  if command -v curl >/dev/null 2>&1; then
    if curl -fsSL --retry 2 --connect-timeout 15 -o "${TMP_DL}" "${DOWNLOAD_URL}"; then
      DL_OK=1
    fi
  elif command -v wget >/dev/null 2>&1; then
    if wget -qO "${TMP_DL}" "${DOWNLOAD_URL}"; then
      DL_OK=1
    fi
  fi

  if [ "${DL_OK}" -eq 1 ] && is_elf_binary "${TMP_DL}"; then
    BIN_SRC="${TMP_DL}"
  else
    echo "Error: Could not find a local Vinnetou Linux ELF binary or download one automatically." >&2
    echo "Searched: current directory, script directory (${SCRIPT_DIR:-piped}), and ~/Downloads." >&2
    echo "Provide the binary path or override the download URL:" >&2
    echo "  sudo sh install.sh /path/to/vinnetou-linux-x86_64" >&2
    echo "  sudo sh install.sh --url https://your-host/downloads/vinnetou-linux-x86_64" >&2
    exit 1
  fi
fi

BIN_TARGET="/usr/local/bin/vinnetou"
TMP_BIN="/usr/local/bin/.vinnetou.tmp.$$"

# 1. Atomically verify and install binary into PATH (/usr/local/bin/vinnetou)
install_dir 0755 /usr/local/bin
install_file 0755 "${BIN_SRC}" "${TMP_BIN}"

if ! BIN_VER="$("${TMP_BIN}" --version 2>&1)"; then
  echo "Error: Installed binary failed self-check ('${TMP_BIN} --version')." >&2
  echo "Output: ${BIN_VER}" >&2
  echo "Hint: If using glibc (-gnu) on an older distro or musl container, use vinnetou-linux-x86_64 (static musl)." >&2
  exit 1
fi

mv -f "${TMP_BIN}" "${BIN_TARGET}"
TMP_BIN=""
echo "Installed binary : ${BIN_TARGET} (${BIN_VER})"

# 2. Initialize FHS layout and /etc/vinnetou/vinnetou.toml (preserves existing config unless --force)
if [ "${FORCE}" -eq 1 ]; then
  "${BIN_TARGET}" init -c /etc/vinnetou/vinnetou.toml --force
else
  "${BIN_TARGET}" init -c /etc/vinnetou/vinnetou.toml
fi

# 3. Install systemd unit, tmpfiles.d rule, and logrotate config
install_dir 0755 /etc/systemd/system
install_dir 0755 /etc/tmpfiles.d
install_dir 0755 /etc/logrotate.d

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

if command -v systemd-tmpfiles >/dev/null 2>&1; then
  systemd-tmpfiles --create /etc/tmpfiles.d/vinnetou.conf 2>/dev/null || true
fi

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
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload
  if [ "${NO_ENABLE}" -eq 0 ]; then
    ENABLE_NOW=0
    if [ "${AUTO_YES}" -eq 1 ]; then
      ENABLE_NOW=1
    elif [ -t 0 ]; then
      printf "Enable and start vinnetou.service now? [Y/n]: "
      read -r REPLY || REPLY=""
      case "${REPLY}" in
        ""|y|Y|yes|YES)
          ENABLE_NOW=1
          ;;
      esac
    elif [ -r /dev/tty ]; then
      printf "Enable and start vinnetou.service now? [Y/n]: " > /dev/tty
      read -r REPLY < /dev/tty || REPLY=""
      case "${REPLY}" in
        ""|y|Y|yes|YES)
          ENABLE_NOW=1
          ;;
      esac
    fi
    if [ "${ENABLE_NOW}" -eq 1 ]; then
      if systemctl enable --now vinnetou.service; then
        echo "Service vinnetou.service is enabled and running."
      else
        echo "Warning: vinnetou.service failed to start (port 80 may already be in use)." >&2
        systemctl status vinnetou.service --no-pager -l 2>&1 || true
        if command -v journalctl >/dev/null 2>&1; then
          journalctl -u vinnetou.service -n 20 --no-pager 2>&1 || true
        fi
        echo "Check port 80 with 'ss -tlnp | grep :80' or edit /etc/vinnetou/vinnetou.toml." >&2
        exit 1
      fi
    else
      echo "To enable and start Vinnetou now:"
      echo "  sudo systemctl enable --now vinnetou.service"
    fi
  fi
else
  echo "systemd is not running as PID 1 in this environment."
  echo "On a booted systemd system, enable and start Vinnetou with:"
  echo "  sudo systemctl enable --now vinnetou.service"
  echo "Or start manually in this container/shell:"
  echo "  vinnetou run -c /etc/vinnetou/vinnetou.toml"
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
  Control Plane : http://127.0.0.1:9090 (or Unix socket /run/vinnetou/admin.sock)

Service commands:
  sudo systemctl enable --now vinnetou.service
  sudo systemctl status vinnetou.service
  sudo systemctl reload vinnetou.service
  sudo systemctl stop vinnetou.service
  vinnetou check -c /etc/vinnetou/vinnetou.toml
  sudo vinnetou uninstall

Tip: If switching between /usr/bin/vinnetou and /usr/local/bin/vinnetou, run 'hash -r' in open shells.
SUMMARY
