#!/usr/bin/env bash
set -euo pipefail

echo "=== Vinnetou vs Apache2 (event MPM) Benchmark ==="

APACHE_URL="${APACHE_URL:-http://127.0.0.1:18080/}"
VINNETOU_URL="${VINNETOU_URL:-http://127.0.0.1:18081/}"
VINNETOU_H2_URL="${VINNETOU_H2_URL:-https://127.0.0.1:18443/}"

if command -v wrk >/dev/null 2>&1; then
  echo "--- HTTP/1.1 Keep-Alive (wrk -t4 -c256 -d15s) ---"
  echo "[Apache2 event MPM]"
  wrk -t4 -c256 -d15s --latency "$APACHE_URL"
  echo ""
  echo "[Vinnetou]"
  wrk -t4 -c256 -d15s --latency "$VINNETOU_URL"
else
  echo "wrk not found; install wrk to run HTTP/1.1 comparison."
fi

if command -v h2load >/dev/null 2>&1; then
  echo "--- HTTP/2 Multiplexing (h2load -n100000 -c100 -m32) ---"
  h2load -n100000 -c100 -m32 "$VINNETOU_H2_URL"
else
  echo "h2load not found; install nghttp2-client to run HTTP/2 comparison."
fi
