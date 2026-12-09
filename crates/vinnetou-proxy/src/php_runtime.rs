#![forbid(unsafe_code)]
//! Zero-config PHP runtime discovery (`php-fpm`, `php-cgi`, `php` CLI) and managed FastCGI worker lifecycle.

use crate::balancer::BalancerRegistry;
use crate::embedded_php::execute_embedded_php;
use crate::fastcgi::{execute_fastcgi, forward_fastcgi_request, parse_cgi_stdout_to_response};
use crate::http_proxy::ProxiedResponse;
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use vinnetou_config::PhpConfig;
use vinnetou_core::{Result, VinnetouError};

/// Detected PHP runtime availability and preferred execution mode on the host.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PhpRuntimeStatus {
    pub available: bool,
    pub mode: String,
    pub embedded_available: bool,
    pub fpm_tcp_9000_listening: bool,
    pub php_cgi_path: Option<String>,
    pub php_fpm_path: Option<String>,
    pub php_cli_path: Option<String>,
    pub version: Option<String>,
}

/// Probes the host for an active PHP-FPM TCP listener (`127.0.0.1:9000`) and local PHP binaries.
pub fn detect_php_runtime() -> PhpRuntimeStatus {
    let fpm_addr = SocketAddr::from(([127, 0, 0, 1], 9000));
    let fpm_tcp_9000_listening =
        std::net::TcpStream::connect_timeout(&fpm_addr, Duration::from_millis(60)).is_ok();

    let cgi_names: &[&str] = if cfg!(windows) {
        &["php-cgi.exe"]
    } else {
        &["php-cgi", "php-cgi8.4", "php-cgi8.3", "php-cgi8.2"]
    };
    let fpm_names: &[&str] = if cfg!(windows) {
        &["php-fpm.exe"]
    } else {
        &["php-fpm", "php-fpm8.4", "php-fpm8.3", "php-fpm8.2"]
    };
    let cli_names: &[&str] = if cfg!(windows) {
        &["php.exe"]
    } else {
        &["php", "php8.4", "php8.3", "php8.2"]
    };

    let php_cgi_path = find_binary(cgi_names).map(|p| p.to_string_lossy().into_owned());
    let php_fpm_path = find_binary(fpm_names).map(|p| p.to_string_lossy().into_owned());
    let php_cli_path = find_binary(cli_names).map(|p| p.to_string_lossy().into_owned());

    let version = php_cgi_path
        .as_deref()
        .or(php_cli_path.as_deref())
        .or(php_fpm_path.as_deref())
        .and_then(probe_php_version);

    let mode = if fpm_tcp_9000_listening {
        "fpm_tcp"
    } else if php_cgi_path.is_some() {
        "php_cgi"
    } else if php_cli_path.is_some() {
        "php_cli"
    } else {
        "embedded_php"
    }
    .to_string();

    let version = version.or_else(|| {
        if mode == "embedded_php" {
            Some("Vinnetou Embedded PHP 8.3-compat (Pure Rust)".into())
        } else {
            None
        }
    });

    PhpRuntimeStatus {
        available: true,
        mode,
        embedded_available: true,
        fpm_tcp_9000_listening,
        php_cgi_path,
        php_fpm_path,
        php_cli_path,
        version,
    }
}

fn candidate_search_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(path_var) = std::env::var_os("PATH") {
        dirs.extend(std::env::split_paths(&path_var));
    }
    let extra: &[&str] = if cfg!(windows) {
        &[r"C:\php", r"C:\xampp\php", r"C:\laragon\bin\php"]
    } else {
        &[
            "/usr/bin",
            "/usr/sbin",
            "/usr/local/bin",
            "/usr/local/sbin",
            "/opt/homebrew/bin",
        ]
    };
    for d in extra {
        let p = PathBuf::from(d);
        if !dirs.contains(&p) {
            dirs.push(p);
        }
    }
    dirs
}

fn find_binary(names: &[&str]) -> Option<PathBuf> {
    let dirs = candidate_search_dirs();
    for name in names {
        for dir in &dirs {
            let cand = dir.join(name);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

fn probe_php_version(bin: &str) -> Option<String> {
    let out = Command::new(bin)
        .arg("-v")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let txt = String::from_utf8_lossy(&out.stdout);
    let first = txt.lines().next()?.trim();
    if first.is_empty() {
        None
    } else {
        Some(first.to_string())
    }
}

struct ManagedPhpCgi {
    child: Child,
    addr: SocketAddr,
}

impl Drop for ManagedPhpCgi {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Manages auto-spawned `php-cgi` FastCGI workers, PHP-FPM routing, and `php` CLI fallback.
pub struct PhpRuntimeManager {
    managed_cgi: Mutex<HashMap<(String, u16), ManagedPhpCgi>>,
    spawn_lock: tokio::sync::Mutex<()>,
    cached_status: RwLock<Option<(Instant, PhpRuntimeStatus)>>,
}

impl Default for PhpRuntimeManager {
    fn default() -> Self {
        Self::new()
    }
}

impl PhpRuntimeManager {
    pub fn new() -> Self {
        Self {
            managed_cgi: Mutex::new(HashMap::new()),
            spawn_lock: tokio::sync::Mutex::new(()),
            cached_status: RwLock::new(None),
        }
    }

    /// Terminates any managed `php-cgi` child worker processes cleanly without holding the map lock.
    pub fn shutdown_all(&self) {
        let drained: Vec<_> = self.managed_cgi.lock().drain().collect();
        drop(drained);
    }

    async fn detect_cached(&self) -> PhpRuntimeStatus {
        {
            let guard = self.cached_status.read();
            if let Some((ts, ref status)) = *guard {
                if ts.elapsed() < Duration::from_secs(30) {
                    return status.clone();
                }
            }
        }
        let detected = tokio::task::spawn_blocking(detect_php_runtime)
            .await
            .unwrap_or_else(|_| detect_php_runtime());
        *self.cached_status.write() = Some((Instant::now(), detected.clone()));
        detected
    }

    /// Executes a PHP script via configured FastCGI pool/address, detected `php-fpm` (`127.0.0.1:9000`),
    /// auto-spawned `php-cgi` FastCGI worker, or `php` CLI CGI shim fallback.
    pub async fn execute_php(
        &self,
        php_cfg: &PhpConfig,
        balancers: &BalancerRegistry,
        client_ip: IpAddr,
        params: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<ProxiedResponse> {
        if let Some(ref target) = php_cfg.fastcgi_addr {
            let trimmed = target.trim();
            if !trimmed.is_empty() {
                return forward_fastcgi_request(balancers, trimmed, client_ip, params, body).await;
            }
        }

        if php_cfg.binary_path.is_none()
            && tokio::time::timeout(
                Duration::from_millis(80),
                TcpStream::connect("127.0.0.1:9000"),
            )
            .await
            .is_ok_and(|r| r.is_ok())
        {
            return execute_fastcgi("127.0.0.1:9000", params, body, Duration::from_secs(30)).await;
        }

        let bin_path = if let Some(ref custom) = php_cfg.binary_path {
            let trimmed = custom.trim();
            if trimmed.eq_ignore_ascii_case("embedded")
                || trimmed.eq_ignore_ascii_case("builtin")
            {
                let p_clone = params.clone();
                let b_clone = body.to_vec();
                return tokio::task::spawn_blocking(move || {
                    execute_embedded_php(&p_clone, &b_clone)
                })
                .await
                .map_err(|e| {
                    VinnetouError::Proxy(format!("Embedded PHP task failed: {e}"))
                })?;
            }
            trimmed.to_string()
        } else {
            let detected = self.detect_cached().await;
            if let Some(host_bin) = detected.php_cgi_path.or(detected.php_cli_path) {
                host_bin
            } else {
                let p_clone = params.clone();
                let b_clone = body.to_vec();
                return tokio::task::spawn_blocking(move || {
                    execute_embedded_php(&p_clone, &b_clone)
                })
                .await
                .map_err(|e| {
                    VinnetouError::Proxy(format!("Embedded PHP task failed: {e}"))
                })?;
            }
        };

        let bin_name = Path::new(&bin_path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(&bin_path)
            .to_ascii_lowercase();

        if bin_name.contains("cgi") {
            let workers = php_cfg.workers.max(1);
            let fcgi_addr = self.ensure_php_cgi_worker(&bin_path, workers).await?;
            return execute_fastcgi(
                &fcgi_addr.to_string(),
                params,
                body,
                Duration::from_secs(30),
            )
            .await;
        }

        execute_php_cli_fallback(&bin_path, params, body).await
    }

    async fn ensure_php_cgi_worker(&self, bin_path: &str, workers: u16) -> Result<SocketAddr> {
        let key = (bin_path.to_string(), workers);
        let check_existing = || {
            let mut guard = self.managed_cgi.lock();
            if let Some(entry) = guard.get_mut(&key) {
                match entry.child.try_wait() {
                    Ok(None) => Some(entry.addr),
                    _ => guard.remove(&key).and(None),
                }
            } else {
                None
            }
        };

        if let Some(addr) = check_existing() {
            return Ok(addr);
        }

        let _spawn_guard = self.spawn_lock.lock().await;
        if let Some(addr) = check_existing() {
            return Ok(addr);
        }

        let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .map_err(|e| VinnetouError::Proxy(format!("Failed to allocate php-cgi port: {e}")))?;
        let addr = listener.local_addr()?;
        drop(listener);

        let mut cmd = Command::new(bin_path);
        cmd.arg("-b")
            .arg(addr.to_string())
            .env("PHP_FCGI_CHILDREN", workers.to_string())
            .env("PHP_FCGI_MAX_REQUESTS", "10000")
            .env("REDIRECT_STATUS", "200")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        let child = cmd.spawn().map_err(|e| {
            VinnetouError::Proxy(format!("Failed to spawn php-cgi '{bin_path}': {e}"))
        })?;

        {
            let mut guard = self.managed_cgi.lock();
            guard.insert(key, ManagedPhpCgi { child, addr });
        }

        for _ in 0..60 {
            if TcpStream::connect(addr).await.is_ok() {
                return Ok(addr);
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }

        Err(VinnetouError::Proxy(format!(
            "Timed out waiting for managed php-cgi on {addr}"
        )))
    }
}

async fn execute_php_cli_fallback(
    bin_path: &str,
    params: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ProxiedResponse> {
    const CLI_SHIM: &str = r#"
foreach ($_ENV as $k => $v) { $_SERVER[$k] = $v; }
if (function_exists('getenv')) {
    foreach (['SCRIPT_FILENAME','DOCUMENT_ROOT','SCRIPT_NAME','REQUEST_METHOD','QUERY_STRING','CONTENT_TYPE','CONTENT_LENGTH','REQUEST_URI','SERVER_NAME','SERVER_PORT','REMOTE_ADDR','HTTPS','REDIRECT_STATUS'] as $k) {
        $v = getenv($k);
        if ($v !== false) { $_SERVER[$k] = $v; }
    }
}
parse_str((string)($_SERVER['QUERY_STRING'] ?? ''), $_GET);
$__raw = file_get_contents('php://stdin');
$__ct = strtolower((string)($_SERVER['CONTENT_TYPE'] ?? ''));
if ($__raw !== '' && str_starts_with($__ct, 'application/x-www-form-urlencoded')) {
    parse_str($__raw, $_POST);
}
$_REQUEST = array_merge($_GET, $_POST);
$__script = (string)($_SERVER['SCRIPT_FILENAME'] ?? '');
if ($__script !== '' && is_file($__script)) {
    chdir(dirname($__script));
}
ob_start();
include $__script;
$__out = ob_get_clean();
$__code = http_response_code();
if ($__code === false) { $__code = 200; }
echo "Status: {$__code}\r\n";
$__has_ct = false;
if (function_exists('headers_list')) {
    foreach (headers_list() as $__h) {
        echo $__h . "\r\n";
        if (stripos($__h, 'content-type:') === 0) { $__has_ct = true; }
    }
}
if (!$__has_ct) { echo "Content-Type: text/html; charset=UTF-8\r\n"; }
echo "\r\n" . $__out;
"#;

    let mut cmd = tokio::process::Command::new(bin_path);
    cmd.arg("-d")
        .arg("display_errors=0")
        .arg("-r")
        .arg(CLI_SHIM)
        .env("REDIRECT_STATUS", "200")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    for (k, v) in params {
        cmd.env(k, v);
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| VinnetouError::Proxy(format!("Failed to execute PHP CLI '{bin_path}': {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        if !body.is_empty() {
            let _ = stdin.write_all(body).await;
        }
    }

    let output = tokio::time::timeout(Duration::from_secs(30), child.wait_with_output())
        .await
        .map_err(|_| VinnetouError::Proxy("PHP CLI execution timed out".into()))?
        .map_err(|e| VinnetouError::Proxy(format!("PHP CLI execution failed: {e}")))?;

    if !output.status.success() && output.stdout.is_empty() {
        let err_msg = String::from_utf8_lossy(&output.stderr);
        return Err(VinnetouError::Proxy(format!(
            "PHP CLI exited with {}: {err_msg}",
            output.status
        )));
    }

    Ok(parse_cgi_stdout_to_response(&output.stdout))
}
