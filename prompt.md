# Optimalizace výkonu Vinnetou Web Serveru na Linuxu (Orchestrator Carbon)

## 1. Kontext a naměřená data (Linux vs. Nginx)

Na systému **Arch Linux (x86_64, 8 CPU jader, 15 GiB RAM)** byly provedeny benchmarky binárky `vinnetou-linux-x86_64` (v0.1.0, `static-pie linked, stripped`, cross-kompilováno z Windows) oproti `nginx 1.30.8` pomocí nástroje `oha 1.17.0` (statický `index.html`, HTTP/1.1 keep-alive, `127.0.0.1`, vypnutý access log, `RLIMIT_NOFILE = 524288`).

Na Windows je Vinnetou přibližně **2× rychlejší ve všech metrikách** než tato linuxová binárka. Hlavní příčinou je, že **projekt je primárně stavěný a laděný pro Windows a pro Linux byl pouze cross-kompilován (`x86_64-unknown-linux-musl`) bez linuxově specifických optimalizací a systémové architektury**. Cílem je analyzovat příčiny zpomalení na Linuxu v kódu a postavit plnohodnotnou, pro Linux optimalizovanou verzi.

### Naměřené hodnoty na Linuxu

| Metrika | Vinnetou (výchozí) | Vinnetou (bez WAF / komprese / rate-limitu) | Nginx (`1.30.8`) |
| --- | --- | --- | --- |
| **Propustnost** (`-c 100 -z 10s`) | 37 828 req/s | 59 389 req/s | 243 175 req/s |
| **Propustnost** (`-c 1000 -z 10s`) | 32 161 req/s | 49 128 req/s | 196 644 req/s |
| **Latence p50** (`c=100` / `c=1000`) | 2.62 ms / 22.26 ms | 1.66 ms / 14.77 ms | 0.35 ms / 3.49 ms |
| **Latence p99** (`c=100` / `c=1000`) | 5.19 ms / 75.52 ms | 3.30 ms / 53.60 ms | 0.93 ms / 12.88 ms |
| **RAM v klidu (RSS)** | 14.30 MiB | 14.39 MiB | 88.60 MiB |
| **RAM pod zátěží (`c=1000`)** | 87.68 MiB avg / 123.09 MiB peak | 110.24 MiB avg / 165.27 MiB peak | 93.11 MiB avg / 93.12 MiB peak |
| **Čas startu** (medián z 5 běhů) | 11.78 ms | 12.01 ms | 9.99 ms |
| **Max. souběžných spojení** | 1 352 *(výchozí IP rate-limit)* | 50 000+ | 50 000+ |

---

## 2. Analýza příčin zpomalení na Linuxu (proč prostá cross-kompilace z Windows nestačí)

Z inspekce binárky (`C:\Users\...\cargo\...`, `static-pie linked, stripped`) a chování pod zátěží vyplývá, proč prostý překlad Windows kódu na Linux způsobuje ~2× zpomalení oproti Windows a ~4× odstup za Nginxem:

1. **Rozdílný systémový alokátor (Windows Segment Heap/LFH vs. `musl mallocng`):** Kód na Windows těží z moderního Windows Heap, který dobře zvládá vícevláknové malé alokace. Po prosté cross-kompilaci na `musl` ale binárka bez vlastního alokátoru spadne do `musl mallocng`, který pod paralelní zátěží trpí extrémní zámkovou kontencí.
2. **Rozdílný I/O model (Windows IOCP vs. Linux `epoll` v `multi_thread`):** Na Windows běží Tokio nad **IOCP** (asynchronní completion model řízený jádrem). Na Linuxu tentýž generický Tokio kód spadá do **`epoll`** se sdíleným listenerem a work-stealingem mezi vlákny, aniž by využíval linuxově nativní `SO_REUSEPORT`, thread-per-core nebo `io_uring`/`sendfile`.
3. **Chybějící linuxové výchozí chování a konvence:** Kód používá vývojové/Windows relativní cesty (`./public`, `./.vinnetou-data`) a generické abstrakce místo nativní linuxové integrace (FHS adresáře, `systemd`, `RLIMIT_NOFILE`, `TCP_NODELAY`).

Konkrétní úzká hrdla zjištěná při měření (seřazeno podle dopadu):

### A. Alokátor paměti `musl` (`mallocng`) – hlavní podezřelý ~2× zpomalení oproti Windows
- Binárka je `static-pie linked` a byla cross-kompilována z Windows (`C:\Users\...\cargo\...`), tedy téměř jistě pro target `x86_64-unknown-linux-musl`.
- V binárce nejsou přítomny symboly žádného výkonného alokátoru (`mimalloc`, `jemalloc`, `snmalloc`).
- Výchozí alokátor v `musl` (`mallocng`) používá hrubé zamykání a pod vícevláknovou zátěží (8 Tokio workerů + Hyper H1 alokace na každý request/response) trpí **masivní lock contention** – typicky je 2–5× pomalejší než Windows Heap nebo `mimalloc`/`jemalloc`.
- Důsledek je vidět i na paměti: při `c=1000` vyskočilo RSS z `14.3 MiB` až na `165.3 MiB` (fragmentace a držení uvolněné paměti v arénách pod kontencí).

### B. Chybějící `SO_REUSEPORT` a cross-thread kontence v Tokio `multi_thread`
- Binárka používá `tokio 1.54.1` (`multi_thread` work-stealing scheduler) a `hyper 1.13.0` nad `epoll`.
- Na Linuxu jediný sdílený `TcpListener` v `multi_thread` runtime způsobuje, že se tasky a spojení přelévají mezi vlákny (work-stealing), což ničí L1/L2 CPU cache lokalitu a zvyšuje počet cross-thread `eventfd` wakeupů.
- Ačkoliv konfigurace v `ServerSection` definuje `io_engine = "auto" | "tokio" | "io_uring"`, v binárce není skutečný `io_uring` async runtime (např. `monoio` / `compio` / `tokio-uring`).

### C. Overhead výchozí bezpečnostní a kompresní pipeline (~36 % ztráta výkonu)
- Rozdíl mezi výchozím nastavením (`37 828 req/s`) a vypnutým WAF + kompresí + rate-limitem (`59 389 req/s`) je **~36 % propustnosti**.
- Každý příchozí HTTP požadavek zřejmě alokuje a prochází regexy/inspekce WAF, rate-limiter (zámek/dashmap nad IP) a kontrolu komprese i pro malé/statické soubory nebo `127.0.0.1`.
- Výchozí `rate_limiting.max_concurrent_per_ip = 128` navíc zastropoval test na `1 352` spojeních při použití více lokálních IP adres (`127.0.0.2`–`127.0.0.10` nebyly v `exempt_cidrs`).

### D. Hot-path alokace, `TCP_NODELAY` a práce se soubory
- V `hyper` + vlastním middleware se pravděpodobně zbytečně klonují `HeaderMap`, `Bytes`, `String` cesty a vytvářejí nové buffery pro každý statický požadavek místo servírování sdíleného `Bytes` (zero-copy `Arc`/refcount) z paměťové cache.
- Pokud není na každém přijatém `TcpStream` explicitně nastaveno `set_nodelay(true)` (`TCP_NODELAY`), dochází na Linuxu k interakci Nagleova algoritmu a Delayed ACK (skoky v p99 latenci).
- Pokud se při cache-hitu volá `tokio::fs` nebo blocking `stat` na každý požadavek, zbytečně se probouzí `blocking` thread pool.

---

## 3. Zadání pro Orchestrator Carbon (co prověřit a opravit)

Vytvoř v projektu nový dedikovaný adresář **`vinnetou_linux/`** (případně samostatný crate / linuxovou větev v rámci workspace), který bude určen **výhradně pro optimalizovaný běh a integraci Vinnetou na Linuxu**. Projdi zdrojový kód Vinnetou, změř jednotlivé body a proveď optimalizace tak, aby se linuxová verze výkonem minimálně vyrovnala (a ideálně překonala) Windows verzi a přiblížila se Nginxu, a zároveň se na Linuxu chovala jako standardní systémový webový server:

1. **Globální alokátor paměti (`mimalloc` / `jemalloc`)**:
   - Ověř v `Cargo.toml` a `src/main.rs`, jaký alokátor je použit pro `target_os = "linux"` (zejména `musl`).
   - Přidej `mimalloc` (nebo `tikv-jemallocator` na Linuxu) jako `#[global_allocator]` pro všechny release buildy na Linuxu (`musl` i `gnu`).
   - Otestuj také build proti `x86_64-unknown-linux-gnu` vs `x86_64-unknown-linux-musl` s `mimalloc`.

2. **Thread-per-core / `SO_REUSEPORT` architektura na Linuxu**:
   - Ověř, jak se spouští HTTP listener a Tokio runtime.
   - Na Linuxu implementuj pro každý worker vlastní `TcpListener` se `SO_REUSEPORT` (`socket2`) připnutý na dedikované vlákno s `tokio::runtime::Builder::new_current_thread()` (bez cross-thread work-stealingu pro přijatá spojení), případně skutečný `io_uring` backend pro `io_engine = "io_uring"`.
   - Ujisti se, že je na listeneru dostatečný `backlog` (např. `16384`+) a na každém přijatém socketu `stream.set_nodelay(true)`.

3. **Optimalizace hot-path pro statické soubory a HTTP pipeline**:
   - Ověř `cache` (in-memory static cache): při cache-hitu nesmí docházet k žádnému diskovému I/O ani alokaci nového bufferu – response body musí být zero-copy `Bytes::clone()` (pouze inkrementace refcountu).
   - Prohlédni middleware pipeline (WAF, dotfile protection, path traversal, rate-limiting, security headers):
     - Eliminuj zbytečné alokace (`String`, `Vec`, `Regex` kompilace/klonování) na hot-path.
     - Předpočítané `HeaderName` / `HeaderValue` (statické konstanty).
     - Pro WAF použij rychlý pre-filter (`aho-corasick` / `memchr` nebo `RegexSet` bez alokací), a u statických GET požadavků bez query stringu a bez těla přeskoč zbytečné inspekce (SQLi/XSS/RCE na prázdném těle).
     - U `rate_limiting` zvaž lock-free atomics / shardované tabulky a do výchozího `exempt_cidrs` přidej `127.0.0.0/8` (nebo zdokumentuj chování pro lokální benchmarky).

4. **Optimalizace release profilu (`Cargo.toml`)**:
   - Zkontroluj `[profile.release]`: nastav `lto = "fat"` (nebo `"thin"`), `codegen-units = 1`, `panic = "abort"`, `strip = true`, a zvaž cílení na `x86-64-v2` / `x86-64-v3` (pokud je to akceptovatelné pro distribuci).

5. **Verifikace a měření**:
   - Po každé úpravě změř výkon na Linuxu stejným scénářem pomocí `oha`:
     - `oha --no-tui -c 100 -z 10s http://127.0.0.1:18080/`
     - `oha --no-tui -c 1000 -z 10s http://127.0.0.1:18080/`
   - Sleduj nejen `req/s`, ale i `p50`, `p99` a `VmRSS` pod zátěží (`c=1000`). Cílem je odstranit `musl` alokační bottleneck, snížit špičkovou spotřebu RAM pod zátěží a dosáhnout výrazného nárůstu propustnosti na úroveň srovnatelnou s Windows / Nginxem.

6. **Struktura `vinnetou_linux/` a standardní linuxové chování (FHS & systemd)**:
   - Veškeré linuxové optimalizace, build skripty, systémové konfigurace a výchozí cesty soustřeď do nového adresáře `vinnetou_linux/` (aniž by se rozbila Windows verze).
   - **Standardní výchozí adresáře (FHS – Filesystem Hierarchy Standard)** místo lokálních relativních cest typu `./public` nebo `./.vinnetou-data`:
     - Konfigurace: `/etc/vinnetou/vinnetou.toml` (plus podpora `/etc/vinnetou/conf.d/*.toml` nebo `sites-enabled/` přes `includes`), s fallbackem na `./vinnetou.toml` pouze pokud je předán `-c` nebo při lokálním dev spuštění.
     - Výchozí web root: `/var/www/html` (případně `/srv/http` nebo `/var/www/vinnetou`).
     - Perzistentní data (ACME certifikáty, Local CA): `/var/lib/vinnetou/` (např. `/var/lib/vinnetou/acme`, `/var/lib/vinnetou/local-ca`).
     - Logy (pokud jsou směrovány do souborů): `/var/log/vinnetou/access.log` a `/var/log/vinnetou/error.log` (s podporou `logrotate` / signálu `SIGUSR1` pro reopen logů).
     - Runtime soubory (PID soubor, Unix socket pro Admin API): `/run/vinnetou/vinnetou.pid` a `/run/vinnetou/admin.sock`.
   - **Systémová integrace v `vinnetou_linux/`**:
     - Připrav `systemd` unit soubor (`vinnetou.service`) s `LimitNOFILE=524288`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` (pro bindování portů `80`/`443` pod neprivilegovaným uživatelem `vinnetou` / `www-data`), `ExecReload=/bin/kill -HUP $MAINPID` (nebo `vinnetou reload`), `Restart=on-failure` a bezpečnostním hardeningem (`NoNewPrivileges=true`, `ProtectSystem=strict`, `ReadWritePaths=/var/log/vinnetou /var/lib/vinnetou /run/vinnetou`).
     - Připrav výchozí produkční `vinnetou.toml` pro Linux a instalační / packaging skript (např. `install.sh`, případně `PKGBUILD` / `.deb` strukturu), který vytvoří systémového uživatele, příslušné adresáře s korektními právy a nainstaluje binárku do `/usr/local/bin/vinnetou` (nebo `/usr/bin/vinnetou`).

---

## 4. Detailní kritika současného chování Vinnetou (co v kódu a výchozím chování opravit)

Kromě výše uvedeného alokátoru a `SO_REUSEPORT` má současná implementace Vinnetou řadu konkrétních architektonických a UX/provozních nedostatků, které se projevily při testování:

1. **Znečišťování pracovního adresáře (`.vinnetou-data/`) a agresivní výchozí porty:**
   - Ve výchozí konfiguraci je zapnuto `tls.mode = "local"`, `https_listen = "0.0.0.0:8443"`, `http3_enabled = true`, `admin_ui.enabled = true` (`127.0.0.1:9090`) a `prometheus.enabled = true`.
   - Pouhé spuštění binárky v libovolném adresáři (např. `~/Downloads`) automaticky vygeneruje skrytou složku `.vinnetou-data/` s CA certifikáty a otevře několik TCP i UDP (QUIC) portů, i když uživatel chce jen obyčejný HTTP server.
   - **Oprava:** Na Linuxu oddělit vývojový režim od produkčního – výchozí data ukládat do `/var/lib/vinnetou/` a v produkční konfiguraci mít `admin_ui`, lokální CA i HTTP/3 volitelné (nebo explicitně zapínané), ne vytvářené pokaždé v CWD.

2. **Výchozí `access_log` na `stdout` ve formátu `json`:**
   - Ve výchozím nastavení (`observability.access_log`) je zapnuto logování každého požadavku jako JSON na `stdout`. Pod reálnou zátěží to znamená obrovský I/O a serializační overhead.
   - **Oprava:** Používat buď efektivní buffered/async zápis do `/var/log/vinnetou/access.log` (s jednoduchým formátem nebo vypnutým logem v high-perf profilu), a neblokovat worker vlákna serializací JSONu na `stdout`.

3. **Nefunkční / neimplementovaná volba `io_engine = "io_uring"`:**
   - Konfigurační schéma i Web UI nabízejí `io_engine = "auto" | "tokio" | "io_uring"`, ale v binárce není žádný `io_uring` backend (`tokio-uring` / `monoio` / `compio`) – je tam pouze `tokio` + `hyper`.
   - **Oprava:** Buď v `vinnetou_linux/` reálně implementovat `io_uring` (včetně `sendfile` / zero-copy zápisu), nebo tuto volbu ze schématu/UI dočasně odstranit, aby neklamala uživatele.

4. **Vysoká tail latency (`p99`) a nafukování paměti pod zátěží:**
   - Zatímco Nginx drží paměť pod zátěží `c=1000` zcela konstantní (`93.11–93.12 MiB`) a má `p99 = 12.88 ms`, Vinnetou nafoukne RSS 8–11× (`14.3 MiB → 123–165 MiB`) a `p99` letí na `53–75 ms`.
   - **Oprava:** Kromě výměny `musl` alokátoru za `mimalloc`/`jemalloc` je potřeba omezit per-connection buffery, zavést pooling/recyklaci bufferů a odstranit frontování v Tokio scheduleru (`SO_REUSEPORT` + `current_thread` na jádro).

5. **Chybějící cachování předkomprimovaných odpovědí a výchozí komprese od 512 B:**
   - `compression.enabled = true` s `level = 5` od `512 B` při absenci paměťové cache pro zkomprimované varianty zbytečně pálí CPU opakovanou kompresí stejného souboru při každém GET požadavku.
   - **Oprava:** V `CacheSection` ukládat do paměti již předkomprimované varianty (`br`, `zstd`, `gzip`) per klíč `(path, encoding)`, aby se komprese provedla jen jednou, ne při každém požadavku.

6. **Nevhodný daemonizační model pro Linux (`start`/`stop` přes Admin API místo `systemd`):**
   - Vinnetou se při `start` sám daemonizuje a spoléhá na Admin API (`stop`, `reload`). Pro linuxové správce a `systemd` je to neidiomatické.
   - **Oprava:** V `vinnetou_linux/` podporovat čistý foreground běh pro `systemd` (`Type=notify` přes `sd_notify` s `READY=1` / `RELOADING=1`), graceful reload na `SIGHUP` a reopen logů na `SIGUSR1` (pro `logrotate`).

7. **Příliš restriktivní výchozí `rate_limiting` a chybějící `Cache-Control` pro statiku:**
   - Výchozí `max_concurrent_per_ip = 128` s výjimkou jen pro `127.0.0.1/32` a `::1/128` zablokuje legitimní provoz za reverse proxy / NATem nebo lokální testy přes `127.0.0.x` (v testu stop na `1 352` spojeních).
   - `vhosts[].static_max_age_secs` je ve výchozím stavu `null` (žádná `Cache-Control` hlavička).
   - **Oprava:** Rozšířit výchozí `exempt_cidrs` minimálně o `127.0.0.0/8`, v dokumentaci jasně oddělit chování za proxy (`trusted_proxies`) a umožnit rozumné výchozí hlavičky pro statický obsah.
