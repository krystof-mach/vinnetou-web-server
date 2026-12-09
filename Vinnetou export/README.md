# Vinnetou Export (V1.1.0) — Ready-to-Deploy Windows, Linux & macOS Distribution

This folder contains the self-contained, release-optimized **V1.1.0** binaries and Linux packages for **Windows** (`vinnetou.exe`), **Linux x86_64** (`vinnetou-linux-x86_64` static musl + `install.sh` + `vinnetou-1.1.0-1-x86_64.pkg.tar.zst` Arch package), **macOS Apple Silicon** (`vinnetou-macos-arm64`), and **macOS Intel** (`vinnetou-macos-x86_64`).

## Contents
- `vinnetou.exe` — Standalone Windows x86_64 single binary (v1.1.0).
- `vinnetou-1.1.0-1-x86_64.pkg.tar.zst` — Official Arch Linux package (`/usr/bin/vinnetou`, `vinnetou.service`, `tmpfiles.d`, `/etc/vinnetou/vinnetou.toml`).
- `vinnetou-linux-x86_64` — Standalone statically-linked Linux x86_64 ELF64 binary (v1.1.0, zero shared library dependencies).
- `install.sh` — Strict POSIX `/bin/sh` General Linux installer (works with `sudo sh install.sh`, `sudo ./install.sh`, or `curl | sudo sh`; auto-detects or downloads binary via `--url`, installs `/usr/local/bin/vinnetou`, FHS layout, `vinnetou.service`, `tmpfiles.d`, `logrotate`, Control Plane on `127.0.0.1:9090` + `/run/vinnetou/admin.sock`).
- `vinnetou-macos-arm64` — Standalone macOS Apple Silicon (M1–M4) `arm64` Mach-O binary (ad-hoc signed, self-contained against `/usr/lib/libSystem.B.dylib`).
- `vinnetou-macos-x86_64` — Standalone macOS Intel `x86_64` Mach-O binary (self-contained against `/usr/lib/libSystem.B.dylib`).
- `vinnetou.toml` — Default declarative server configuration.
- `vinnetou.schema.json` — JSON Schema generated from `vinnetou-config`.
- `public/index.html` — Default static web root page.
- `plugins/hello-lua.vpkg` — Sample packaged Lua plugin ready for installation.
- `plugins/php-runtime.vpkg` — Official PHP Runtime & Security Helper plugin (`wp-config.php`/`xmlrpc.php`/`.php.bak` guard + runtime header; complements built-in Pure-Rust Embedded PHP engine).
- `install.ps1` — Windows installer (copies binaries, updates `PATH`, validates config, optionally trusts local CA and registers startup task).
- `start-server.bat` / `start-server.ps1` — Portable Windows background daemon launchers.
- `stop-server.bat` — Gracefully stops the running background daemon (`vinnetou stop`).

## Quick Portable Run (Windows — Double-Click or CLI)
Double-click **`vinnetou.exe`** directly (or `start-server.bat`) — even if placed alone in an empty directory, it automatically generates `vinnetou.toml` and `public/index.html` on first run and **detaches as a background daemon** (`vinnetou.pid`, logging to `vinnetou.log`). Closing the terminal window will **not** stop the server:
- Web Server (HTTP): `http://localhost:8080`
- Web Server (HTTPS): `https://localhost:8443`
- Local Control Plane GUI: `http://127.0.0.1:9090`

To stop the background server, click **Shutdown** in the Control Plane GUI (`http://127.0.0.1:9090`), double-click `stop-server.bat`, or run `vinnetou.exe stop`. To stay attached to the terminal in foreground mode, run `vinnetou.exe run` or `vinnetou.exe start --foreground`.

## Quick Install & Run (Linux x86_64 — V1.1.0)

### Arch Linux (`pacman`)
```bash
sudo pacman -U vinnetou-1.1.0-1-x86_64.pkg.tar.zst
sudo systemctl enable --now vinnetou.service
```

### General Linux (`install.sh`, `vinnetou install`, `uninstall`, or user-local run)
```bash
sudo sh install.sh
# or with explicit binary/URL: sudo sh install.sh /path/to/vinnetou-linux-x86_64
# or directly from the binary:
sudo ./vinnetou-linux-x86_64 install
# or complete Linux removal (Dashboard Server & Runtime -> Danger Zone, or CLI):
sudo vinnetou uninstall
# or initialize & run without root on port 8080 (~/.config/vinnetou & ~/.local/share/vinnetou/www):
./vinnetou-linux-x86_64 init --user
./vinnetou-linux-x86_64 run -c ~/.config/vinnetou/vinnetou.toml
```
*(System defaults use Server Root `/etc/vinnetou` and Document Root `/srv/www/vinnetou`, PHP scripts run out-of-the-box via the built-in Pure-Rust PHP engine, and external `.vpkg` modules can optionally lock uninstall behind a password via the `OnUninstall` hook stage.)*

### Portable / Container Run (no system install)
```bash
chmod +x vinnetou-linux-x86_64
./vinnetou-linux-x86_64 run -c vinnetou.toml      # foreground (Docker / systemd)
./vinnetou-linux-x86_64 start -d -c vinnetou.toml # background daemon (--engine auto|tokio|io-uring)
./vinnetou-linux-x86_64 stop -c vinnetou.toml     # stop background daemon
```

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
- **PHP Out-of-the-Box (`[vhosts.php]`) & FastCGI (`*.php`)**: Set `[vhosts.php] enabled = true` for automatic `php-fpm` / managed `php-cgi` / `php` CLI execution (`index.php` + `.php` files), or configure explicit `type = "fast_cgi"` routes. Requests to `.php`/`.phtml` files on vhosts without PHP enabled are safely blocked with `403 Forbidden`.
- **Compression, Metrics Isolation, HTTP/3 & Security Headers**: Pure-Rust Brotli / RFC 8878 Zstd / Gzip compression for both static assets and dynamic responses (`Accept-Encoding` `q=` weight negotiation), `/metrics` isolated to the Admin Control Plane listener by default (`observability.prometheus.listen = "admin"`), `Alt-Svc: h3` advertisement on TLS ports, `server.bind_unused_global_ports` control, and optional `Content-Security-Policy` / `Permissions-Policy`.
