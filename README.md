# Vinnetou Web Server — V1.1.0

Memory-safe, ultra-high-performance Rust web server, reverse proxy, WAF shield, ACME/Local TLS engine, Built-in Pure-Rust PHP engine, and embedded Control Plane GUI.

## Linux Paths & First-Run (V1.1.0)
- **Server Root**: `/etc/vinnetou` (`vinnetou.toml`, `conf.d/*.toml`, `sites-enabled/*.toml`)
- **Document Root**: `/srv/www/vinnetou` (created automatically with starter `index.html`; empty `vinnetou.toml` is automatically populated with standard FHS defaults — never `./public`)
- **Out-of-the-Box PHP**: Built-in Pure-Rust Embedded PHP 8.3-compatible engine (`embedded_php`) executes `.php` scripts immediately with zero external PHP dependencies (plus host `php-fpm` / `php-cgi` auto-detection and `plugins/php-runtime.vpkg`).

### 1. Arch Linux (`pacman` package)
```bash
sudo pacman -U vinnetou-1.1.0-1-x86_64.pkg.tar.zst
sudo systemctl enable --now vinnetou.service
```

### 2. General Linux (`install.sh` or portable binary first run)
`install.sh` is strict POSIX `sh` and works via `sh`, `bash`, `./`, or `curl ... | sudo sh` (searching locally for `vinnetou-linux-x86_64` or falling back to `--url` download):
```bash
# Option A: Full system install into /usr/local/bin/vinnetou + systemd + /etc/vinnetou + /srv/www/vinnetou
sudo sh install.sh
# (or pass explicit binary path / URL: sudo sh install.sh /path/to/vinnetou-linux-x86_64)
# (or directly from the binary: sudo ./vinnetou-linux-x86_64 install)

# Option B: Direct first-run (root auto-initializes /etc/vinnetou & /srv/www/vinnetou on first start)
sudo ./vinnetou-linux-x86_64 init && sudo ./vinnetou-linux-x86_64 run

# Option C: Unprivileged user-local run without root (port 8080, ~/.config/vinnetou & ~/.local/share/vinnetou/www)
./vinnetou-linux-x86_64 init --user
./vinnetou-linux-x86_64 run -c ~/.config/vinnetou/vinnetou.toml
```

### Complete Linux Uninstall & Module Lock Hook (`OnUninstall`)
- **Web Dashboard** (`http://127.0.0.1:9090` -> **Server & Runtime -> Danger Zone** / `POST /api/v1/uninstall`) or CLI (`sudo vinnetou uninstall`): removes `vinnetou.service`, `pacman`/`dpkg` packages, Local CA entries, binaries, `/etc/vinnetou`, `/srv/www/vinnetou`, `/var/lib/vinnetou`, `/var/log/vinnetou`, `/run/vinnetou`, `tmpfiles.d`, `logrotate`, and `~/.config/vinnetou` / `~/.local/share/vinnetou`.
- **Zero-bloat module seam**: Any external `.vpkg` subscribing to `HookStage::OnUninstall` (`on_uninstall`) is queried via `/api/v1/uninstall/status` and enforced via header `x-vinnetou-uninstall-password` / `--password` before uninstall runs.

## Windows & macOS
See [Vinnetou export/README.md](file:///C:/Users/kryst/OneDrive/Dokumenty/programov%C3%A1n%C3%AD/vinnetou/Vinnetou%20export/README.md) for `vinnetou.exe` (`install.ps1` / portable double-click daemon), `plugins/php-runtime.vpkg`, and macOS (`vinnetou-macos-arm64`, `vinnetou-macos-x86_64`).

## Full Linux Documentation
See [vinnetou_linux/README.md](file:///C:/Users/kryst/OneDrive/Dokumenty/programov%C3%A1n%C3%AD/vinnetou/vinnetou_linux/README.md) for architecture details, `SO_REUSEPORT`, `io_uring`, FHS paths, signals (`SIGHUP`/`SIGUSR1`), `PKGBUILD`, `.deb` packaging, and benchmarks.
