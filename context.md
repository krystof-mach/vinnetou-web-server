# Context pro další agent session — Vinnetou (v0.1.0)

Poslední aktualizace: `2026-11-28`

## 1. Přehled projektu a aktuální stav
- **Workspace**: `C:\Users\kryst\OneDrive\Dokumenty\programování\vinnetou`
- **Architektura**: Lightweight single-binary HTTP/HTTPS webserver v Rustu (`#![forbid(unsafe_code)]` napříč craty), postavený na `tokio` + `hyper` + `tokio-rustls` + `arc-swap`.
- **Stav testů**: `cargo test --workspace` naposledy prošel **48/48** (`0` selhání, `0` varování):
  - `vinnetou-config`: 8, `vinnetou-core`: 3, `vinnetou-http`: 15, `vinnetou-plugins`: 4, `vinnetou-proxy`: 5, `vinnetou-sdk`: 1, `vinnetou-security`: 5, `vinnetou-tls`: 3, `vinnetou-ui`: 4.
- **Konfigurace & CLI**: `vinnetou check` prošel s `0 errors, 0 warnings` na `vinnetou.toml` i `Vinnetou export\vinnetou.toml`.
- **Git / Mirror**:
  - Lokální git repozitář / mirror je v podadresáři `vinnetou-web-server\`.
  - Je synchronizován se stavem workspace (přes `robocopy`), **záměrně bez `git commit` a `git push`** (nedělat automaticky, pokud si to uživatel výslovně nevyžádá).

---

## 2. Klíčové funkční a výkonnostní změny v kódu

### Bezpečnost, VHosty, Slowloris a FastCGI
- **Per-VHost porty (`[[vhosts]]`)**: Podpora vlastních portů na úrovni virtual hostu s izolací mezi porty, sdílením listenerů pro stejný port a validací v `vinnetou check` + `vinnetou schema` + `vinnetou reload`.
- **Okamžité uvolnění portu při `hot_reload`**: `ActiveListener` v `crates/vinnetou-http/src/server.rs` používá `stop_tx: watch::Sender<bool>`, takže `spawn_accept_loop` okamžitě opustí `tokio::select!` bez čekání na timeout.
- **Slowloris ochrana**: Vynucení `header_read_timeout_secs` a `min_throughput_bps` (vč. per-vhost override) s vrácením `408 Request Timeout` a okamžitým uzavřením spojení.
- **FastCGI (`crates/vinnetou-proxy/src/fastcgi.rs`)**: Předávání standardních FastCGI parametrů, healthchecky pro `protocol = "fast_cgi"`, a persistentní pool spojení s `FCGI_KEEP_CONN = 1` (`build_fastcgi_request_stream_opts`, `send_and_read_fastcgi_on_stream`, `forward_fastcgi_via_pool`).

### Výkonnostní a paměťové optimalizace (P0/P1/P2)
- **`crates/vinnetou-http/src/cache.rs`**:
  - Předpočítané `base_headers: http::HeaderMap`, `raw_len_hdr` a komprimované `HeaderValue` na `CachedStaticAsset`.
  - Zero-alloc `url_cache` (`lookup_url` / `insert_url` v rámci `stat_ttl_ms`) v `StaticAssetCache` — odstranila hlavní úzké hrdlo (opakované blokující NTFS `std::fs::metadata` syscally na `/` a `index.html`).
- **`crates/vinnetou-http/src/static_files.rs`**:
  - Zero-alloc `is_blocked_script_source` (`eq_ignore_ascii_case`), sjednocené jedno `metadata` volání v `resolve_static_target`, stack-formátované `len_header_value`.
  - `serve_static_hyper_fast` vracející `HyperStaticOutcome::Response` nebo `HyperStaticOutcome::StreamFile` (chunkovaný async streaming přes `ServerBody::FileStream` v 64 KB blocích pro velké soubory a `206 Range` bez načítání celého souboru do `Vec<u8>`).
- **`crates/vinnetou-http/src/server.rs`**:
  - `try_handle_hyper_fast`: zero-alloc fast path pro statické requesty; bezstavové štíty (`size_limits`, `path_traversal`, `dotfile`, `waf`) se vyhodnocují **před** `rate_limiter().check_request_compiled(...)`, aby WAF-blokovaný fallback request nespotřeboval GCRA token dvakrát.
  - Rozdělení `serve_tcp_connection` na štíhlou `serve_http1_plain_connection` (`http1::Builder`) a `serve_tls_connection` (`http2::Builder` / `http1::Builder`) namísto `auto::Builder`.
  - `load_guard` / `VinnetouConfig` se zahazuje **před** `.await`, takže 1 000 spojení nedrží 1 000 kopií VHost konfigurace v async tasku (odstraněno `O(conns × vhosts)` nafukování RAM).
  - Odstraněny `[0u8; 4096]` stack buffery v `guard_http1_headers` a `redirect_plain_http_on_tls_port`.
  - `finalize_response_with_post_hooks` přeskakuje redundantní sken dynamické komprese u statických odpovědí.
- **`crates/vinnetou-http/src/router.rs`**:
  - Bez-alokační `split_host_port_borrowed`, předpočítané `PrebuiltHttpSecHeaders`, `wildcard_dot_suffixes`, `is_catchall_domain` a `prebuilt_cache_control` na `CompiledVhost`; `RouterTable::resolve_vhost_on_port` bez `Vec`/`String` alokací.
- **`crates/vinnetou-http/src/htaccess_cache.rs`**:
  - Sdílený `Arc<CompiledDirectoryRules>` a čistě lexikální průchod rodičovskými adresáři před fallbackem na `std::fs::canonicalize`.
- **`crates/vinnetou-security/src/waf.rs`**:
  - Zero-alloc `WafEngine::inspect_iter_compiled` skenující URI, hlavičky a body přímo přes `AhoCorasick` bez skládání `haystack: String`.
- **`crates/vinnetou-security/src/hardening.rs` & `lib.rs`**:
  - Zero-alloc fast path v `evaluate_dotfile_compiled` a předpočítané `prebuilt_sec_headers_http`, `prebuilt_sec_headers_https` a `server_banner`.
- **`crates/vinnetou-security/src/rate_limit.rs`**:
  - Lock-free CAS `DashMap<IpAddr, AtomicU64>` místo `Mutex<u64>` + periodická evikce (`maybe_evict` každých 4 096 operací při `len > 4096`).
- **`crates/vinnetou-proxy/src/http_proxy.rs`**:
  - Odstranění per-header `format!` alokací v `build_http1_request`.
- **`crates/vinnetou-core/src/metrics.rs`**:
  - `#[repr(align(64))] pub struct CachePadded<T>` kolem horkých atomických čítačů v `TelemetryRegistry` proti multi-core false sharingu.
- **`crates/vinnetou-cli/src/main.rs`**:
  - Explicitní `tokio::runtime::Builder::new_multi_thread()` respektující `cfg.server.workers` a `tokio::sync::Barrier` v `run_live_tcp_bench` před startem časovače.
- **`crates/vinnetou-http/src/lib.rs`**:
  - Přidány integrační testy `hyper_fast_path_url_cache_streaming_and_shields` a `fastcgi_keep_conn_reuses_single_tcp_connection`.

### Co se neosvědčilo (revertováno)
- **Vlastní `httparse` + `ConnBufPool` smyčka**: Experimentálně vyzkoušena a čistě revertována — na Windows pod 1 000 Keep-Alive spojeními měla prakticky totožnou RAM (`41,1 MB` WS / `42,9 MB` Priv), protože ~28 KB WS / ~34 KB Priv na spojení je spodní limit samotných Windows socketů a IOCP/Tokio tasku, ale kvůli mutexu buffer poolu snížila propustnost cca o 13 %.

---

## 3. Ověřené benchmarky na stejném PC
Hardware/OS: **AMD Ryzen 5 7600X (6C/12T), 48 GB RAM, Windows 11 Pro**, `vinnetou bench` s `-j 32` (32 souběžných Keep-Alive klientů, medián ze 3 běhů po 9 984 requestech, vypnutý `access_log`).

| Metrika | Vinnetou (před) | Vinnetou (po optimalizaci) | Nginx 1.27.4 (Win64) | Apache 2.4.58 (Win64 WinNT) |
| --- | --- | --- | --- | --- |
| Live TCP propustnost | `19 519 req/s` | **`114 723 req/s`** *(špička jiného běhu: `131 693 req/s`)* | `58 490 req/s` | `6 828 req/s` |
| Pipeline (in-memory) | `2,24M req/s` (`p50: 3 µs`) | **`2,45M req/s`** (`p50: 2 µs`, `p99: 6 µs`) | — | — |
| Latence `p50` (TCP) | `1 574 µs` (`1,57 ms`) | **`262 µs` (`0,26 ms`)** | `499 µs` (`0,50 ms`) | `4 763 µs` (`4,76 ms`) |
| Latence `p99` (TCP) | `2 617 µs` (`2,62 ms`) | **`580 µs` (`0,58 ms`)** | `1 045 µs` (`1,05 ms`) | `5 486 µs` (`5,49 ms`) |
| Reload konfigurace | `0 ms` (`17,0 ms` API) | **`0 ms` výpadek** (`15,5 ms` API `arc-swap`) | `26,9 ms` (`nginx -s reload`) | `671,5 ms` (restart) |
| Čas startu (medián 5×) | `219,9 ms` | `218,3 ms` | **`202,8 ms`** | `453,1 ms` |
| Velikost distribuce | `12,4 – 14,5 MB` | **`12,5 – 14,6 MB`** (`13,9 MB` Win64, 1 soubor) | `5,52 MB` (33 souborů) | `65,4 MB` (193 souborů) |
| RAM v klidu (`WorkingSet64`) | `12,9 MB` | **`12,7 MB`** (`13,8 MB` s Admin GUI, 1 proces) | `20,2 MB` (2 procesy) | `43,8 MB` (2 procesy) |
| RAM @ 500 / 1 000 spojení | `37,6 MB` / `60,7 MB` | `27,3 MB` / `40,4 MB` *(50 VHostů: `39,7 MB`)* | `20,6 MB` / **`21,0 MB`** | `88,9 MB` / `135,0 MB` |

---

## 4. Aktuální release exporty (`Vinnetou export\`)
Všechny 4 binárky, `vinnetou.schema.json` a `SHA256SUMS.txt` jsou vygenerované v `Vinnetou export\`:
- `vinnetou.exe` — `14 604 800 B` (`13.9 MB`) — SHA-256: `248eb86bea191965875c7106625c4335e7aba38fc0c1dc412e1658702de09731`
- `vinnetou-linux-x86_64` — `15 350 224 B` (`14.6 MB`) — SHA-256: `65848cd17844fe9d8c2a91cdf357f0b88413f815ea07dc8d974384985e38c93b`
- `vinnetou-macos-arm64` — `13 074 624 B` (`12.5 MB`) — SHA-256: `2524a4269ab3cf725af759de926bb06e42de756757480612bc501f7b980ef2aa`
- `vinnetou-macos-x86_64` — `14 092 336 B` (`13.4 MB`) — SHA-256: `21bf92362654e3b0e56511800464736f40a166479b5d942fadba8d75f1d39ad5`

---

## 5. Produkční web a nasazení na serveru (`ssh server`)
- **Host / cesta**: SSH alias `server`, adresář `/mnt/disk/server/hosting/vinnetou-web/`
- **Docker kontejner**: `vinnetou-web` (`nginxinc/nginx-unprivileged:1.27-alpine`), mapovaný na `8003->8080`.
- **Stav**:
  - Do `/mnt/disk/server/hosting/vinnetou-web/site/downloads/` jsou nahrány všechny 4 aktuální binárky + `SHA256SUMS.txt` (`sha256sum -c SHA256SUMS.txt` prošel `OK` pro všechny 4 soubory).
  - `/mnt/disk/server/hosting/vinnetou-web/site/index.html` obsahuje aktuální tabulky srovnání, velikosti (`13.9 MB`, `14.6 MB`, `12.5 MB`, `13.4 MB`) i nové SHA-256 otisky.
  - `docker compose up -d --build` proběhl úspěšně, `http://127.0.0.1:8003/` i `/downloads/SHA256SUMS.txt` vrací `HTTP/1.1 200 OK`.

---

## 6. Důležité provozní poznámky a pasti pro dalšího agenta
1. **PowerShell 5.1 syntaxe**: Top-level příkazy neřetězit přes `&&` (v PS 5.1 to hází parser error); používat `;` nebo `if ($LASTEXITCODE -ne 0) { throw ... }`.
2. **SSH + Python skripty z PowerShellu**: Nepředávat složitě escapované uvozovky přes `ssh server "python3 -c '...'"` (PowerShell rozbije vnitřní uvozovky). Vždy pipovat přes `@' ... '@ | ssh server "python3 -"`.
3. **Zálohy mimo `site/`**: Při úpravách `index.html` na serveru ukládat případné `.bak` soubory do `/tmp/`, nikdy do `/mnt/disk/server/hosting/vinnetou-web/site/`, jinak se zapečou do Docker image.
4. **Synchronizace `vinnetou-web-server\`**: Nikdy nespouštět `robocopy . .\vinnetou-web-server /MIR` na kořen (smazalo by `.git` uvnitř `vinnetou-web-server`). Synchronizovat po jednotlivých složkách (`crates`, `examples`, `docs`, `public`, `Vinnetou export`) a root souborech (`Cargo.toml`, `Cargo.lock`, `vinnetou.toml`).
5. **`vinnetou bench` CLI flagy**: `-c` znamená `--config`, souběžnost je `-j` (`--concurrency`).
