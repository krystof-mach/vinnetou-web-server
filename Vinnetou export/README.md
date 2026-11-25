# Vinnetou Export — Ready-to-Deploy Windows & Linux Distribution

This folder contains the self-contained, release-optimized binaries for both **Windows** (`vinnetou.exe`) and **Linux x86_64** (`vinnetou-linux-x86_64`, statically linked via musl), complete with the embedded Control Plane Web GUI, default configuration, JSON Schema, starter `.vpkg` plugin, and Windows installation scripts.

## Contents
- `vinnetou.exe` — Standalone Windows x86_64 single binary (supports direct double-click launch with zero arguments).
- `vinnetou-linux-x86_64` — Standalone statically-linked Linux x86_64 ELF64 binary (zero shared library dependencies; works on Ubuntu, Debian, Alpine, Fedora, Arch).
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
