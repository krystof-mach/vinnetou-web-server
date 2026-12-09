Jsi orchestrátor Carbon pro projekt Vinnetou Web Server (Rust HTTP/HTTPS/HTTP3 server, reverse proxy a Control Plane GUI).

Rozšiř a oprav Vinnetou podle následujících požadavků a nálezů z testování běžící instance:

1. Podpora PHP out-of-the-box & bezpečnost `.php` souborů:
   - Přidej podporu pro spouštění PHP bez nutnosti ruční konfigurace FastCGI poolu:
     a) Pokud je v systému `php-fpm` nebo `php-cgi`, automaticky ho detekuj / spravuj (nebo nabídni v `vinnetou.toml` a Control Plane GUI volbu `php.enabled = true` / auto-spawn `php-cgi` FastCGI workerů), případně integruj fallback přes PHP SAPI / Wasm PHP runtime, aby `.php` fungovalo ihned po zapnutí.
     b) KRITICKÁ OPRAVA: Pokud pro daný vhost/cestu není aktivní PHP/FastCGI handler, nesmí static file server nikdy vydat `.php` soubor jako `application/octet-stream` ke stažení (únik zdrojového kódu). Místo toho vrať `403 Forbidden` (nebo `404`), případně jasnou chybu v logu, že chybí PHP handler.
   - Přidej výchozí `index.php` podporu a v Control Plane GUI přehlednou sekci pro zapnutí PHP na vhostu včetně kontroly, zda je v systému dostupný PHP runtime.

2. Oprava HTTP komprese (Brotli / Zstd / Gzip):
   - V testu na statickém souboru `1487 B` (nad limitem `min_size_bytes = 512`) s hlavičkou `Accept-Encoding: br, zstd, gzip` server přidal `vary: Accept-Encoding`, ale nevrátil `Content-Encoding` a poslal nekomprimovaných `1487 B`.
   - Oprav kompresní middleware pro statické soubory i dynamické odpovědi a přidej integrační test ověřující `Content-Encoding` (`br` / `zstd` / `gzip`) a menší velikost payloadu.

3. Zabezpečení `/metrics` endpointu:
   - Endpoint `/metrics` (Prometheus) je nyní dostupný přímo na aplikačních vhostech (např. `:8091/metrics`) bez autentizace.
   - Přesuň `/metrics` výchozím nastavením pouze na Admin/Control Plane listener (`127.0.0.1:9090/metrics`), případně přidej do `[observability.prometheus]` volbu `listen = "admin"` / `allow_ips` / `require_auth`, aby se interní metriky nevystavovaly veřejně.

4. HTTP/3 (`alt-svc`) a nepoužívané globální porty:
   - Na HTTPS portu `:8443` při `http3_enabled = true` server nyní vrací `alt-svc: clear` místo inzerce HTTP/3 (`h3=":8443"; ma=86400`). Oprav generování hlavičky `Alt-Svc`.
   - Pokud žádný vhost nepoužívá globální porty `[server].listen` (`8080`) / `https_listen` (`8443`), buď je neotevírej, nebo při `vinnetou check` vypiš varování a v Admin GUI zobraz informaci, že na portu není namapovaný žádný vhost.

5. Control Plane GUI & validace konfigurace:
   - Ověř a oprav ukládání pole `index_files` pro jednotlivé vhosty z Admin GUI do `vinnetou.toml` a hot-reload.
   - Přidej v `vinnetou check` varování, pokud `index_files` obsahuje `index.php`, ale vhost nemá nakonfigurovaný žádný `fast_cgi` / PHP handler.
   - Do `[security.default_security_headers]` přidej volitelnou výchozí podporu pro `Content-Security-Policy` a `Permissions-Policy`.

Po implementaci každé části napiš automatické unit a integrační testy (včetně testu komprese, blokování surového `.php` bez handleru, `/metrics` izolace a reloadu `index_files`) a ověř, že `cargo test` i `vinnetou check` projdou bez chyb.
