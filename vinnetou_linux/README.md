# Vinnetou Web Server — Linux Native Runtime (`vinnetou` v1.1.0)

Dedikovaná linuxová edice **Vinnetou Web Serveru (V1.1.0)** navržená pro produkční nasazení s plnou podporou standardní hierarchie FHS, `systemd` (`Type=notify`, `RuntimeDirectory=vinnetou`), `tmpfiles.d`, nulovými zápisy do pracovního adresáře (CWD), vysokou propustností a minimální tail latencí.

---

## 1. Instalace na Linuxu (V1.1.0 — 2 přímé cesty)

### Cesta A: Arch Linux (`PKGBUILD` + `.pkg.tar.zst`)
```bash
sudo pacman -U vinnetou-1.1.0-1-x86_64.pkg.tar.zst
sudo systemctl enable --now vinnetou.service
```
Balíček instaluje binárku `/usr/bin/vinnetou`, systemd unitu `/usr/lib/systemd/system/vinnetou.service`, pravidlo `/usr/lib/tmpfiles.d/vinnetou.conf` (`d /run/vinnetou 0755 root root -`), zálohovanou konfiguraci `/etc/vinnetou/vinnetou.toml`, Server Root `/etc/vinnetou/{conf.d,sites-enabled}` a Document Root `/srv/www/vinnetou`.

Sestavení balíčku přímo ze zdrojových kódů:
```bash
cd vinnetou_linux/packaging/arch
makepkg -si
sudo systemctl enable --now vinnetou.service
```

### Cesta B: Obecný Linux (`install.sh` / první spuštění binárky)
Skript `install.sh` je čistý POSIX `/bin/sh` (funguje pod `sh`, `bash`, `./` i jako pipe `curl ... | sudo sh`) a pokud není lokální binárka vedle něj či v `~/Downloads`, umí ji stáhnout přes `--url`:
```bash
sudo sh install.sh
# Volitelně s přímou cestou či URL:
# sudo sh install.sh /cesta/k/vinnetou-linux-x86_64
# sudo sh install.sh --url https://vas-server/downloads/vinnetou-linux-x86_64
```
Alternativní cesty prvního spuštění přímo z binárky:
```bash
# Systémová instalace (/usr/local/bin/vinnetou + /etc/vinnetou + /srv/www/vinnetou + systemd):
sudo ./vinnetou-linux-x86_64 install

# Nebo přímá inicializace a spuštění bez systemd:
sudo ./vinnetou-linux-x86_64 init && sudo ./vinnetou-linux-x86_64 run

# Nebo neprivilegovaný běh bez roota (port 8080, ~/.config/vinnetou + ~/.local/share/vinnetou/www):
./vinnetou-linux-x86_64 init --user
./vinnetou-linux-x86_64 run -c ~/.config/vinnetou/vinnetou.toml
```
Při prvním spuštění pod `root` se chybějící či prázdný `/etc/vinnetou/vinnetou.toml` automaticky doplní výchozí FHS šablonou s `root_dir = "/srv/www/vinnetou"` (nikdy `./public`). Pro PHP skripty funguje ihned vestavěný Pure-Rust engine (`embedded_php`) i bez doinstalování systémového PHP (případně lze přidat `php-runtime.vpkg` nebo systémový `php-fpm`).

### Debian / Ubuntu (`.deb`)
```bash
bash vinnetou_linux/packaging/deb/build-deb.sh 1.1.0 amd64
sudo apt install ./vinnetou_linux/dist/vinnetou-linux_1.1.0_amd64.deb
sudo systemctl enable --now vinnetou.service
```

---

## 2. Architektura a linuxové optimalizace

- **Global Allocator (`mimalloc` / `jemalloc`)**: Výchozí sestavení (`default = ["mimalloc-alloc", "uring"]`) aktivuje `#[global_allocator] mimalloc::MiMalloc` pro výrazně rychlejší alokace pod souběhem než systémový `musl` či `glibc` alokátor. Alternativně lze přepnout na `tikv-jemallocator` (`--no-default-features --features jemalloc-alloc`).
- **Per-core `SO_REUSEPORT` + `LocalSet` (`io_engine = "auto"` / `"tokio"`)**:
  - Každé logické jádro dostává vlastní vlákno přivázané pomocí `sched_setaffinity`, vlastní jednovláknový runtime (`Builder::new_current_thread()` + `LocalSet`) a vlastní `SO_REUSEPORT` TCP listener (`backlog = 16384`, `TCP_NODELAY`), takže jádra nevyužívají sdílený accept mutex.
  - Empirické měření pod nárazovou zátěží `oha -c 1000` prokázalo vyšší stabilitu a propustnost (`267k–269k req/s`, `p99 = 8,7–8,8 ms`) oproti jednoduché `io_uring` accept smyčce, a proto `io_engine = "auto"` volí tento režim jako výchozí.
- **Experimentální / explicitní `io_uring` engine (`io_engine = "io_uring"` / `--engine io-uring`)**:
  - Nativní kernel `io_uring` SQE/CQE smyčka (`opcode::Accept`, `opcode::Recv`, `opcode::Writev`) se zero-copy `iovec` zápisy pro statický fast-path a bezproblémovým přepnutím fallback požadavků (TLS, reverse proxy, POST s tělem, WAF blokace) do `LocalSet` Tokio vlákna.
  - Bezpečnost: `vinnetou_linux` používá `#![deny(unsafe_code)]`; `#[allow(unsafe_code)]` s explicitními `// SAFETY:` komentáři je izolováno výhradně v [uring_engine.rs](file:///C:/Users/kryst/OneDrive/Dokumenty/programov%C3%A1n%C3%AD/vinnetou/vinnetou_linux/src/uring_engine.rs). Všech 10 ostatních workspace cratů zachovává `#![forbid(unsafe_code)]`.
- **Optimalizace hot path napříč jádrem (`crates/*`)**:
  - **Statické soubory a L1 cache**: Thread-local L1 cache na každém workeru (pro assety `<= 64 KiB`, 0 zámků a 0 diskových syscallů) + lock-free `[OnceLock<CachedEncodingVariant>; 4]` (včetně negativního cachování `Incompressible`/`TooSmall`), bezalokační `EncodingList` vyjednávání `Accept-Encoding`.
  - **Bezpečnostní pipeline**: `AhoCorasickKind::DFA` WAF s rychlým přeskočením benigních HTTP hlaviček a kořene `/`; 64-shard read-first `GcraRateLimiter` (`DashMap`) s výchozím `exempt_cidrs = ["127.0.0.0/8", "::1/128"]` vyhodnocovaným před časovými dotazy.
  - **Telemetrie & TLS**: 64 cache-line zarovnaných (`64 B`) pruhů `MetricsStripe` eliminujících false sharing; lazy inicializace `LocalCaManager` pouze při aktivním `local` TLS (čistý HTTP start nevytváří `.vinnetou-data/`).
  - **LTO profil**: `[profile.release]` s `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`, doplněno o `-C target-cpu=x86-64-v2`.

---

## 3. Standardní FHS cesty a konfigurace

| Účel | Cesta na Linuxu |
| :--- | :--- |
| Hlavní konfigurace (Server Root) | `/etc/vinnetou/vinnetou.toml` |
| Drop-in úpravy parametrů | `/etc/vinnetou/conf.d/*.toml` |
| Virtuální hosty (weby) | `/etc/vinnetou/sites-enabled/*.toml` |
| Výchozí Document Root | `/srv/www/vinnetou` |
| Stavová data (ACME, Local CA, pluginy) | `/var/lib/vinnetou/{acme,local-ca}` |
| Logy (`SIGUSR1` rotace) | `/var/log/vinnetou/{access.log,error.log}` |
| Runtime PID & Admin Unix socket | `/run/vinnetou/{vinnetou.pid,admin.sock}` |

Priorita hledání konfigurace při startu `vinnetou-linux`:
1. Explicitní `-c <cesta>` / `--config <cesta>`
2. Proměnná prostředí `VINNETOU_CONFIG`
3. `/etc/vinnetou/vinnetou.toml`
4. Čistá in-memory FHS výchozí konfigurace (bez jakéhokoli zápisu do CWD).

---

## 4. `systemd`, signály a `logrotate`

- Unit soubor [vinnetou.service](file:///C:/Users/kryst/OneDrive/Dokumenty/programov%C3%A1n%C3%AD/vinnetou/vinnetou_linux/systemd/vinnetou.service) využívá `Type=notify` (`READY=1`, `RELOADING=1` + `MONOTONIC_USEC`, `STOPPING=1` přes `$NOTIFY_SOCKET`), `RuntimeDirectory=vinnetou`, `RuntimeDirectoryMode=0755`, `LimitNOFILE=524288` a `Restart=on-failure`.
- **`SIGHUP`** (`sudo systemctl reload vinnetou` nebo `vinnetou reload -c /etc/vinnetou/vinnetou.toml`): Atomicky přenačte `/etc/vinnetou/vinnetou.toml` + `conf.d` + `sites-enabled` bez přerušení aktivních spojení.
- **`SIGUSR1`** (`vinnetou reopen-logs`): Okamžitě znovu otevře `/var/log/vinnetou/access.log` i `error.log` pro bezvýpadkovou spolupráci s [logrotate](file:///C:/Users/kryst/OneDrive/Dokumenty/programov%C3%A1n%C3%AD/vinnetou/vinnetou_linux/etc/logrotate.d/vinnetou).
- **Admin control plane & kompletní odinstalace**: Web Control Plane je ve výchozí linuxové šabloně dostupný na loopbacku `http://127.0.0.1:9090` i přes Unix socket `/run/vinnetou/admin.sock` (`0660`, s fallbackem na Unix socket při kolizi portu). V sekci **Server & Runtime -> Danger Zone** (API `POST /api/v1/uninstall`) i na CLI (`sudo vinnetou uninstall`) lze Vinnetou kompletně odinstalovat beze zbytku (služba `systemd`, balíček `pacman`/`dpkg`, binárky, `/etc/vinnetou`, `/srv/www/vinnetou`, `/var/lib/vinnetou`, `/var/log/vinnetou`, `/run/vinnetou`, `tmpfiles.d`, `logrotate` i `~/.config/vinnetou`).
- **Příprava na modulární uzamčení heslem (`OnUninstall`)**: Externí `.vpkg` modul přihlášený k hooku `HookStage::OnUninstall` (`on_uninstall`) může přes `/api/v1/uninstall/status` vynutit pole pro heslo (`x-vinnetou-uninstall-password` / `vinnetou uninstall --password`) bez jakéhokoli bobtnání jádra binárky.

### Překlad ze zdrojových kódů (`gnu` + statický `musl`)
```bash
bash vinnetou_linux/scripts/build-linux.sh
# Volitelně jemalloc místo mimalloc:
cargo build --release -p vinnetou-linux --no-default-features --features "jemalloc-alloc,uring"
```

---

## 5. Naměřené linuxové benchmarky

Testovací prostředí: **AMD Ryzen 5 7600X (6C/12T), Linux kernel `6.6.87.2` (Docker `rust:bookworm`, `--ulimit nofile=524288`, izolované porty)**, zátěžový generátor `oha 1.17.0` proti statické `index.html` bez přístupového logu (`keep-alive`, warm-up `c=32`, měření `8 s` při `-c 100` a `-c 1000`, `100 %` HTTP `200 OK` bez chyb).

| Varianta serveru | Startup (medián 5×) | `VmRSS` klid | `VmRSS` / `VmHWM` při `c=1000` | `-c 100` Req/s | `-c 100` `p50` / `p99` | `-c 1000` Req/s | `-c 1000` `p50` / `p99` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Baseline** (`vinnetou-linux-x86_64`, s `127.0.0.0/8` exempt) | — *(daemon fork)* | `16,6 MB` *(parent)* | — *(daemon)* | `37 636` | `2,58 ms` / `5,51 ms` | `34 288` | `19,40 ms` / `85,80 ms` |
| **vinnetou-linux `musl` (`auto`, minimal)** | `74,7 ms` | **`50,8 MB`** | **`89,0 MB`** / `89,0 MB` | **`232 643`** | `0,32 ms` / `4,15 ms` | **`269 232`** | `3,35 ms` / **`8,69 ms`** |
| **vinnetou-linux `musl` (`auto`, plný WAF + RateLimit + Headers + Comp)** | `81,7 ms` | **`50,5 MB`** | **`92,7 MB`** / `93,2 MB` | `225 398` | `0,32 ms` / `4,13 ms` | **`251 059`** | `3,61 ms` / **`9,22 ms`** |
| **vinnetou-linux `gnu` (`auto`, minimal)** | `80,1 ms` | `52,7 MB` | `91,5 MB` / `91,5 MB` | `225 160` | `0,32 ms` / `4,18 ms` | **`267 543`** | `3,38 ms` / **`8,85 ms`** |
| **vinnetou-linux `gnu` (`auto`, plný WAF + RateLimit + Headers + Comp)** | `78,8 ms` | `52,8 MB` | `93,4 MB` / `93,6 MB` | `211 102` | `0,31 ms` / `4,20 ms` | `219 531` | `4,08 ms` / `11,60 ms` |
| **Nginx `1.22.1`** (`reuseport`, `access_log off`, bez WAF/RL) | **`10,5 ms`** | `115,7 MB` | `119,9 MB` / `119,9 MB` | `230 290` | **`0,26 ms`** / **`2,70 ms`** | `248 416` | **`3,05 ms`** / `13,17 ms` |

### Poznámka ke srovnání `io_uring` vs `tokio SO_REUSEPORT` (`LocalSet`)
- V zahřátém režimu (`-c 100` po warm-upu) dosáhl `io_uring` na `gnu` až `80 779 req/s` (`p99 = 2,59 ms`, oproti `75 005 req/s` pro Tokio ve stejné smyčce).
- Pod okamžitým studeným nárazem `-c 1000` (bez předchozího warm-upu) však současná implementace `uring_engine.rs` (jedna `Accept` SQE operace na jádro) klesla na `15,8k–18,0k req/s` (`p99 ~ 432–446 ms`), zatímco `tokio` `SO_REUSEPORT` `LocalSet` okamžitě škáloval na **`264,9k–269,9k req/s`** (`p99 = 8,6–9,2 ms`) s nižším `VmRSS`. Proto režim `auto` spouští `SO_REUSEPORT` `LocalSet` a `--engine io-uring` zůstává volitelný pro specializované scénáře.
