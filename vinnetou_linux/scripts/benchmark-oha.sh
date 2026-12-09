#!/usr/bin/env bash
set -euo pipefail

# Standardized Linux benchmark harness comparing Vinnetou Linux variants and Nginx using `oha`.
# Usage: bash vinnetou_linux/scripts/benchmark-oha.sh <vinnetou-bin> [port]

BIN="${1:?Usage: benchmark-oha.sh <vinnetou-linux-binary> [port]}"
PORT="${2:-18080}"
WORK="$(mktemp -d)"

cleanup() {
  if [[ -n "${PID:-}" ]]; then
    kill "${PID}" 2>/dev/null || true
    wait "${PID}" 2>/dev/null || true
  fi
  rm -rf "${WORK}"
}
trap cleanup EXIT

mkdir -p "${WORK}/www"
cat > "${WORK}/www/index.html" <<'HTML'
<!doctype html><html><body><h1>Vinnetou Benchmark</h1></body></html>
HTML

cat > "${WORK}/vinnetou.toml" <<EOF
[server]
listen = "127.0.0.1:${PORT}"
workers = 0
io_engine = "auto"

[tls]
mode = "off"

[admin_ui]
enabled = false

[observability.access_log]
enabled = false

[[vhosts]]
id = "default"
domains = ["*"]
root_dir = "${WORK}/www"
EOF

"${BIN}" run --no-pid-file -c "${WORK}/vinnetou.toml" >/dev/null 2>&1 &
PID=$!

for _ in $(seq 1 100); do
  if curl -fsS "http://127.0.0.1:${PORT}/" >/dev/null 2>&1; then
    break
  fi
  sleep 0.05
done

echo "Idle VmRSS:"
grep -E 'VmRSS|VmHWM' "/proc/${PID}/status" || true

echo "==> oha c=100 z=10s"
oha --no-tui -c 100 -z 10s "http://127.0.0.1:${PORT}/"

echo "==> oha c=1000 z=10s"
oha --no-tui -c 1000 -z 10s "http://127.0.0.1:${PORT}/"

echo "Post-load VmRSS / VmHWM:"
grep -E 'VmRSS|VmHWM' "/proc/${PID}/status" || true
