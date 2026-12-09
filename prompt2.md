Oprav a sjednoť instalační proces pro Vinnetou Web Server (`vinnetou-linux-x86_64`) a vytvoř oficiální Arch Linux balíček (`PKGBUILD` + `.pkg.tar.zst`) jako verzi **V1.1.0** (`pkgver=1.1.0`, verze binárky `1.1.0`). Instalace musí být jednoznačná, přímočará a fungovat na první pokus bez ručního dohledávání kroků.

### Zjištěné problémy, které je potřeba vyřešit:
1. **Chybějící systemd služba (`vinnetou.service not found`)**:
   - Příkaz `vinnetou init` sice vytvoří FHS adresáře (`/etc/vinnetou`, `/var/www/html`, `/var/lib/vinnetou`, `/var/log/vinnetou`, `/run/vinnetou`) a `vinnetou.toml`, ale nenainstaluje binárku do PATH ani nevytvoří `vinnetou.service`.
   - Po instalaci musí okamžitě fungovat `systemctl enable --now vinnetou.service`.
2. **Perzistence `/run/vinnetou` po restartu**:
   - Konfigurace používá `pid_file = "/run/vinnetou/vinnetou.pid"` a `unix_socket = "/run/vinnetou/admin.sock"`.
   - Systemd unit musí obsahovat `RuntimeDirectory=vinnetou` (a pro Arch balíček i `tmpfiles.d` pravidlo), aby adresář `/run/vinnetou` existoval po každém restartu.
3. **Bug v `start -d`**:
   - Prověř a oprav `vinnetou start -d` (např. s `--engine io-uring` vypíše `Started vinnetou-linux daemon (PID ...)`, ale proces na pozadí nezůstane běžet, zatímco `run` funguje).
4. **Délka cesty `unix_socket`**:
   - Při cestě delší než `SUN_LEN` spadne celý Admin UI listener včetně TCP části. Přidej jasnou validační chybu nebo oddělenou inicializaci TCP a Unix socketu.

---

### Požadované výstupy pro V1.1.0:

#### 1. Jednoznačný instalátor (pro obecné Linuxy / mimo správce balíčků)
- Vytvoř / oprav `install.sh` (případně rozšiř CLI o `vinnetou install`), který v jednom kroku:
  1. Zkopíruje binárku do `/usr/local/bin/vinnetou` (`0755`).
  2. Inicializuje FHS adresáře a výchozí `/etc/vinnetou/vinnetou.toml` (existující konfiguraci při reinstalaci/upgradu nepřepíše).
  3. Nainstaluje `/etc/systemd/system/vinnetou.service` (`Type=notify`, `RuntimeDirectory=vinnetou`, `LimitNOFILE=524288`, `ExecStart=/usr/local/bin/vinnetou run -c /etc/vinnetou/vinnetou.toml`, `ExecReload=/usr/local/bin/vinnetou reload -c /etc/vinnetou/vinnetou.toml`, `Restart=on-failure`).
  4. Spustí `systemctl daemon-reload` a nabídne / provede `systemctl enable --now vinnetou.service`.
  5. Vypíše stručný přehled, kde co leží a jak službu ovládat.

#### 2. Arch Linux balíček (`PKGBUILD` + `.pkg.tar.zst`) — V1.1.0
- Vytvoř `PKGBUILD` (`pkgver=1.1.0`, `pkgrel=1`) a `vinnetou.install`, který vygeneruje čistý `vinnetou-1.1.0-1-x86_64.pkg.tar.zst` balíček podle Arch standardů:
  - Binárka v `/usr/bin/vinnetou`
  - Systemd unit v `/usr/lib/systemd/system/vinnetou.service`
  - `tmpfiles.d` v `/usr/lib/tmpfiles.d/vinnetou.conf` (`d /run/vinnetou 0755 root root -`)
  - Konfigurace v `/etc/vinnetou/vinnetou.toml` označená v `backup=('etc/vinnetou/vinnetou.toml')`
  - Adresáře `/etc/vinnetou/conf.d`, `/etc/vinnetou/sites-enabled`, `/var/www/html`, `/var/lib/vinnetou`, `/var/log/vinnetou`
  - V `post_install` krátká, jasná instrukce: `sudo systemctl enable --now vinnetou.service`
- Balíček rovnou sestav pomocí `makepkg`, zkontroluj jeho obsah (`pacman -Qlp`, případně `namcap`) a ověř, že se v něm nenachází žádné konflikty souborů ani rozbité cesty v `vinnetou.service`.

#### 3. Verzování, dokumentace a ověření
- Aktualizuj verzi na **V1.1.0** (`--version` i metadata balíčku).
- Uprav README / nápovědu tak, aby v ní byly jasně oddělené a přímočaré 2 cesty instalace:
  - Arch Linux: `sudo pacman -U vinnetou-1.1.0-1-x86_64.pkg.tar.zst && sudo systemctl enable --now vinnetou.service`
  - Obecný Linux: `sudo ./install.sh`
- Ověř funkčnost `vinnetou.service`, `reload`, `stop` a základní HTTP odpověď po instalaci.
