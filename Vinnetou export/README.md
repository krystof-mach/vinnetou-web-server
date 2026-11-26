# Vinnetou Export — Ready-to-Deploy Windows, Linux & macOS Distribution

This folder contains the self-contained, release-optimized binaries for **Windows** (`vinnetou.exe`), **Linux x86_64** (`vinnetou-linux-x86_64`, statically linked via musl), **macOS Apple Silicon** (`vinnetou-macos-arm64`), and **macOS Intel** (`vinnetou-macos-x86_64`), complete with the embedded Control Plane Web GUI, default configuration, JSON Schema, starter `.vpkg` plugin, and Windows installation scripts.

## Contents
- `vinnetou.exe` — Standalone Windows x86_64 single binary (supports direct double-click launch with zero arguments).
- `vinnetou-linux-x86_64` — Standalone statically-linked Linux x86_64 ELF64 binary (zero shared library dependencies; works on Ubuntu, Debian, Alpine, Fedora, Arch).
- `vinnetou-macos-arm64` — Standalone macOS Apple Silicon (M1–M4) `arm64` Mach-O binary (ad-hoc signed, self-contained against `/usr/lib/libSystem.B.dylib`).
- `vinnetou-macos-x86_64` — Standalone macOS Intel `x86_64` Mach-O binary (self-contained against `/usr/lib/libSystem.B.dylib`).
- `vinnetou.toml` — Default declarative server configuration.
- `vinnetou.schema.json` — JSON Schema generated from `vinnetou-config`.
- `public/index.html` — Default static web root page.
- `plugins/hello-lua.vpkg` — Sample packaged Lua plugin ready for installation.
- `install.ps1` — Windows installer (copies binaries, updates `PATH`, validates config, optionally trusts local CA and registers startup task).
- `start-server.bat` / `start-server.ps1` — Portable Windows background daemon launchers.
- `stop-server.bat` — Gracefully stops the running background daemon (`vinnetou stop`).

## Quick Portable Run (Windows — Double-Click or CLI)
Double-click **`vinnetou.exe`** directly (or `start-server.bat`) — even if placed alone in an empty directory, it automatically generates `vinnetou.toml` and `public/index.html` on first run and **detaches as a background daemon** (`vinnetou.pid`, logging to `vinnetou.log`). Closing the terminal window will **not** stop the server:
- Web Server (HTTP): `http://localhost:8080`
- Web Server (HTTPS): `https://localhost:8443`
- Local Control Plane GUI: `http://127.0.0.1:9090`

To stop the background server, click **Shutdown** in the Control Plane GUI (`http://127.0.0.1:9090`), double-click `stop-server.bat`, or run `vinnetou.exe stop`. To stay attached to the terminal in foreground mode, run `vinnetou.exe run` or `vinnetou.exe start --foreground`.

## Quick Portable Run (Linux x86_64)
Copy `vinnetou-linux-x86_64` (and optionally `vinnetou.toml` and `public/`) to any Linux server:
```bash
chmod +x vinnetou-linux-x86_64
./vinnetou-linux-x86_64           # starts detached background daemon
./vinnetou-linux-x86_64 stop      # stops background daemon
./vinnetou-linux-x86_64 run       # foreground mode (Docker / systemd)
```
(Running `./vinnetou-linux-x86_64` without arguments detaches immediately like `nginx` / `caddy start`, or use `./vinnetou-linux-x86_64 start --foreground -c vinnetou.toml` to keep it in the foreground.)

## Quick Portable Run (macOS — Apple Silicon & Intel)
Copy `vinnetou-macos-arm64` (M1–M4 Macs) or `vinnetou-macos-x86_64` (Intel Macs) (and optionally `vinnetou.toml` and `public/`) to your Mac:
```bash
chmod +x vinnetou-macos-arm64
# Optional: clear browser/AirDrop quarantine flag if macOS Gatekeeper warns on downloaded binaries
xattr -d com.apple.quarantine vinnetou-macos-arm64 2>/dev/null || true

./vinnetou-macos-arm64            # starts detached background daemon (or use ./vinnetou-macos-x86_64 on Intel)
./vinnetou-macos-arm64 stop       # stops background daemon
./vinnetou-macos-arm64 run        # foreground mode (keep attached to terminal)
```

## Install System / User-Wide on Windows
```powershell
# Current-user install (no administrator prompt required)
powershell -ExecutionPolicy Bypass -File .\install.ps1 -TrustLocalCA

# Optional: register automatic startup at logon
powershell -ExecutionPolicy Bypass -File .\install.ps1 -TrustLocalCA -RegisterStartupTask

# Uninstall
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Uninstall
```

## Common CLI Commands
```powershell
vinnetou.exe check -c vinnetou.toml
vinnetou.exe schema --out vinnetou.schema.json
vinnetou.exe trust -c vinnetou.toml
vinnetou.exe start -c vinnetou.toml
vinnetou.exe stop -c vinnetou.toml
vinnetou.exe start --foreground -c vinnetou.toml
vinnetou.exe run -c vinnetou.toml
vinnetou.exe reload -c vinnetou.toml
vinnetou.exe bench -c vinnetou.toml --requests 5000 --concurrency 32
vinnetou.exe plugin install plugins\hello-lua.vpkg -c vinnetou.toml
vinnetou.exe migrate-apache C:\path\to\httpd.conf --out vinnetou.toml
```

## Key Configuration Highlights
- **In-Memory Static RAM Cache & Edge Micro-Cache (`[cache]`)**: Caches hot static assets (`max_file_bytes = 524288`, lazy `.br`/`.zst`/`.gz` encodings, `stat_ttl_ms = 500`) in zero-copy `Bytes` with automatic `Cache-Control` / `immutable` support (`static_max_age_secs`, `immutable_assets`), plus short-TTL `cache_ttl_secs` Edge Micro-Caching (`X-Cache-Status: HIT|MISS|BYPASS`) on dynamic proxy/FastCGI routes.
- **Upstream HTTP/1.1 Keep-Alive Connection Pooling**: Reuses persistent backend TCP sockets (`keepalive_connections = 32` per upstream pool) with transparent stale-socket reconnect instead of opening a fresh TCP handshake per request.
- **Professional Hosting Built-Ins**: SPA/front-controller `try_files` (`["$uri", "$uri/", "/index.html"]` or `=404`), CIDR-verified `server.trusted_proxies` + `real_ip_header`, declarative per-vhost/route `[vhosts.cors]` preflight & headers, zero-downtime `[vhosts.maintenance]` (`503` + `Retry-After` + `allow_ips`), and automatic `X-Request-ID` request correlation.
- **Per-VHost Ports & Hot-Reload**: Add `ports = [8081]` and/or `https_ports = [8444]` to any `[[vhosts]]` block for port-isolated virtual hosting. Multiple vhosts can share a port by `domains` (SNI/Host), and `vinnetou reload` adds/removes port listeners with zero downtime.
- **Slowloris Protection (`[security.slowloris_protection]`)**: Enforces `header_read_timeout_secs` and `min_throughput_bps` across HTTP/1.1, TLS, and body streams, returning `408 Request Timeout` and closing stalled connections immediately (supports per-vhost overrides under `[vhosts.security.slowloris_protection]`).
- **PHP-FPM / FastCGI (`*.php`)**: Route extension globs such as `path = "*.php"` to a `type = "fast_cgi"` handler backed by a `protocol = "fast_cgi"` upstream pool (active healthchecks verify TCP reachability without sending HTTP `/healthz` probes).
