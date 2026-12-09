//! Linux Filesystem Hierarchy Standard (FHS) path resolution, bootstrap helpers, and drop-in config loading.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use vinnetou_config::{IoEngineMode, TlsMode, VinnetouConfig};
use vinnetou_core::{Result, VinnetouError};

pub const DEFAULT_SERVER_ROOT: &str = "/etc/vinnetou";
pub const DEFAULT_CONFIG_PATH: &str = "/etc/vinnetou/vinnetou.toml";
pub const DEFAULT_CONF_DIR: &str = "/etc/vinnetou/conf.d";
pub const DEFAULT_SITES_DIR: &str = "/etc/vinnetou/sites-enabled";
pub const DEFAULT_WWW_ROOT: &str = "/srv/www/vinnetou";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/vinnetou";
pub const DEFAULT_ACME_DIR: &str = "/var/lib/vinnetou/acme";
pub const DEFAULT_CA_DIR: &str = "/var/lib/vinnetou/local-ca";
pub const DEFAULT_LOG_DIR: &str = "/var/log/vinnetou";
pub const DEFAULT_ACCESS_LOG: &str = "/var/log/vinnetou/access.log";
pub const DEFAULT_ERROR_LOG: &str = "/var/log/vinnetou/error.log";
pub const DEFAULT_RUN_DIR: &str = "/run/vinnetou";
pub const DEFAULT_PID_FILE: &str = "/run/vinnetou/vinnetou.pid";
pub const DEFAULT_ADMIN_SOCK: &str = "/run/vinnetou/admin.sock";

/// Loaded Linux configuration with resolved source paths (for diagnostics & live reload).
#[derive(Debug, Clone)]
pub struct ResolvedLinuxConfig {
    pub primary_path: Option<PathBuf>,
    pub include_files: Vec<PathBuf>,
    pub config: VinnetouConfig,
}

/// Returns true when a config file contains only whitespace or `#` comments.
pub fn is_effectively_empty_toml(raw: &str) -> bool {
    raw.lines().all(|line| {
        let trimmed = line.trim();
        trimmed.is_empty() || trimmed.starts_with('#')
    })
}

/// Returns an in-memory FHS-compliant default `VinnetouConfig` for Linux (`no CWD writes`).
pub fn linux_default_config() -> VinnetouConfig {
    let mut cfg = VinnetouConfig::default();
    cfg.server.listen = "0.0.0.0:80".to_string();
    cfg.server.https_listen = None;
    cfg.server.http3_enabled = false;
    cfg.server.workers = 0; // auto = num_cpus logical cores
    cfg.server.io_engine = IoEngineMode::Auto;
    cfg.server.pid_file = Some(DEFAULT_PID_FILE.to_string());
    cfg.server.graceful_shutdown_secs = 30;

    cfg.admin_ui.enabled = true;
    cfg.admin_ui.bind_addr = "127.0.0.1:9090".to_string();
    cfg.admin_ui.unix_socket = Some(DEFAULT_ADMIN_SOCK.to_string());
    cfg.admin_ui.allow_remote = false;

    cfg.tls.mode = TlsMode::Off;
    cfg.tls.acme.storage_dir = DEFAULT_ACME_DIR.to_string();
    cfg.tls.local_ca.storage_dir = DEFAULT_CA_DIR.to_string();

    cfg.observability.access_log.enabled = true;
    cfg.observability.access_log.path = DEFAULT_ACCESS_LOG.to_string();
    cfg.observability.access_log.buffer_capacity = 32_768;
    cfg.observability.error_log.level = "info".to_string();
    cfg.observability.error_log.path = DEFAULT_ERROR_LOG.to_string();

    if let Some(vh) = cfg.vhosts.first_mut() {
        vh.domains = vec!["*".to_string()];
        vh.root_dir = Some(DEFAULT_WWW_ROOT.to_string());
    }
    cfg
}

/// Default welcome page written to an empty document root on first initialization.
pub const DEFAULT_INDEX_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Vinnetou Web Server</title></head><body><h1>Vinnetou Web Server on Linux</h1><p>Status: Online</p></body></html>\n";

/// Ensures standard FHS server root (`/etc/vinnetou`), document root (`/srv/www/vinnetou`),
/// state/log/runtime directories, starter `index.html`, and a non-empty `vinnetou.toml` exist.
pub fn bootstrap_fhs_layout(config_path: &Path, force: bool) -> Result<()> {
    let dirs = [
        Path::new(DEFAULT_SERVER_ROOT),
        Path::new(DEFAULT_CONF_DIR),
        Path::new(DEFAULT_SITES_DIR),
        Path::new(DEFAULT_WWW_ROOT),
        Path::new(DEFAULT_STATE_DIR),
        Path::new(DEFAULT_ACME_DIR),
        Path::new(DEFAULT_CA_DIR),
        Path::new(DEFAULT_LOG_DIR),
        Path::new(DEFAULT_RUN_DIR),
    ];
    for d in dirs {
        std::fs::create_dir_all(d)?;
    }
    if let Some(parent) = config_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let needs_write = if force || !config_path.exists() {
        true
    } else {
        std::fs::read_to_string(config_path)
            .map(|s| is_effectively_empty_toml(&s))
            .unwrap_or(false)
    };
    if needs_write {
        std::fs::write(config_path, linux_production_template_toml())?;
    }

    let index = Path::new(DEFAULT_WWW_ROOT).join("index.html");
    if force || !index.exists() {
        std::fs::write(&index, DEFAULT_INDEX_HTML)?;
    }
    Ok(())
}

/// Renders a complete unprivileged Linux configuration targeting user-writable directories.
pub fn user_local_template_toml(config_dir: &Path, web_root: &Path) -> String {
    let cfg_dir = config_dir.display();
    let doc_root = web_root.display();
    format!(
        r#"# Vinnetou Web Server — User-Local Linux Configuration
# Server Root   : {cfg_dir}
# Document Root : {doc_root}

[server]
listen = "127.0.0.1:8080"
http3_enabled = false
workers = 0
max_connections = 100000
io_engine = "auto"
keep_alive_timeout_secs = 65
graceful_shutdown_secs = 15
includes = []
pid_file = "{cfg_dir}/run/vinnetou.pid"

[cache]
enabled = true
max_entries = 4096
max_file_bytes = 524288
stat_ttl_ms = 500
proxy_microcache_enabled = true

[tls]
mode = "off"

[tls.local_ca]
storage_dir = "{cfg_dir}/data/local-ca"
common_name = "Vinnetou Local Development Root CA"
organization = "Vinnetou Local PKI"
validity_days = 3650
auto_trust_os = false

[tls.acme]
directory_url = "https://acme-v02.api.letsencrypt.org/directory"
challenge = "http01"
storage_dir = "{cfg_dir}/data/acme"
renew_before_days = 30
staging = false

[security.slowloris_protection]
enabled = true
header_read_timeout_secs = 10
min_throughput_bps = 100

[security.size_limits]
enabled = true
max_uri_bytes = 8192
max_header_bytes = 16384
max_body_bytes = 104857600

[security.path_traversal_protection]
enabled = true
block_encoded_traversal = true
block_null_bytes = true

[security.dotfile_protection]
enabled = true
blocked_patterns = [".git*", ".env*", ".htaccess", ".vinnetou.toml", "*.bak", "*.swp"]
allow_patterns = [".well-known/*"]

[security.default_security_headers]
enabled = true
x_content_type_options = true
x_frame_options = "SAMEORIGIN"
referrer_policy = "strict-origin-when-cross-origin"
strict_transport_security = true
server_banner_masking = true

[security.rate_limiting]
enabled = true
requests_per_second = 10000
burst = 20000
max_concurrent_per_ip = 4096
exempt_cidrs = ["127.0.0.0/8", "::1/128"]

[security.waf]
mode = "standard"
sqli = true
xss = true
rce = true
path_injection = true
bad_bots = true
inspect_body_bytes = 65536

[security.auth]
enabled = false

[admin_ui]
enabled = true
bind_addr = "127.0.0.1:9090"
unix_socket = "{cfg_dir}/run/admin.sock"
allow_remote = false

[observability.access_log]
enabled = true
path = "{cfg_dir}/logs/access.log"
format = "json"
buffer_capacity = 32768

[observability.error_log]
level = "info"
path = "{cfg_dir}/logs/error.log"

[observability.prometheus]
enabled = true
path = "/vinnetou-metrics"
listen = "admin"

[[vhosts]]
id = "default"
domains = ["*"]
root_dir = "{doc_root}"
index_files = ["index.html", "index.htm"]
autoindex = {{ enabled = false, format = "html", show_hidden = false }}

[vhosts.compression]
enabled = true
brotli = true
zstd = true
gzip = true
deflate = true
precompressed_files = true
min_size_bytes = 512
level = 5
"#
    )
}

/// Resolves configuration for `vinnetou-linux` without creating any files in the working directory.
///
/// Resolution priority when `explicit_path` is `None`:
/// 1. `VINNETOU_CONFIG` environment variable (must exist when set).
/// 2. `/etc/vinnetou/vinnetou.toml` (when it exists).
/// 3. Pure in-memory FHS fallback (`linux_default_config()`), overlaid with any `/etc/vinnetou/{conf.d,sites-enabled}/*.toml`.
pub fn resolve_linux_config(explicit_path: Option<&Path>) -> Result<ResolvedLinuxConfig> {
    let env_path = std::env::var_os("VINNETOU_CONFIG")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let chosen_primary = match explicit_path {
        Some(p) => {
            if !p.exists() {
                return Err(VinnetouError::Config(format!(
                    "Configuration file does not exist: {}",
                    p.display()
                )));
            }
            Some(p.to_path_buf())
        }
        None => match env_path {
            Some(p) => {
                if !p.exists() {
                    return Err(VinnetouError::Config(format!(
                        "VINNETOU_CONFIG points to missing file: {}",
                        p.display()
                    )));
                }
                Some(p)
            }
            None => {
                let fhs = PathBuf::from(DEFAULT_CONFIG_PATH);
                if fhs.exists() {
                    Some(fhs)
                } else {
                    None
                }
            }
        },
    };

    let base_defaults = linux_default_config();
    let mut base_value = toml::Value::try_from(&base_defaults).map_err(|e| {
        VinnetouError::Config(format!("Failed to prepare default FHS config: {e}"))
    })?;

    let dropin_dirs = if let Some(ref primary) = chosen_primary {
        let raw = std::fs::read_to_string(primary).map_err(|e| {
            VinnetouError::Config(format!(
                "Failed to read config '{}': {e}",
                primary.display()
            ))
        })?;

        if is_effectively_empty_toml(&raw) {
            // Auto-populate empty vinnetou.toml so operators never inspect a blank file
            if let Err(err) = std::fs::write(primary, linux_production_template_toml()) {
                tracing::warn!(
                    "Config '{}' is empty and could not be auto-populated ({err}); using FHS defaults",
                    primary.display()
                );
            } else {
                tracing::info!(
                    "Populated empty config '{}' with standard FHS defaults (document root {})",
                    primary.display(),
                    DEFAULT_WWW_ROOT
                );
            }
        } else {
            let patch: toml::Value = toml::from_str(&raw).map_err(|e| {
                VinnetouError::Config(format!(
                    "TOML syntax error in '{}': {e}",
                    primary.display()
                ))
            })?;
            merge_primary_toml(&mut base_value, patch);
        }

        match primary.parent() {
            Some(parent) => vec![parent.join("conf.d"), parent.join("sites-enabled")],
            None => Vec::new(),
        }
    } else {
        vec![
            PathBuf::from(DEFAULT_CONF_DIR),
            PathBuf::from(DEFAULT_SITES_DIR),
        ]
    };

    let dropins = collect_dropin_toml_files(&dropin_dirs);
    for file in &dropins {
        let raw = std::fs::read_to_string(file).map_err(|e| {
            VinnetouError::Config(format!(
                "Failed to read Linux drop-in config '{}': {e}",
                file.display()
            ))
        })?;
        let patch: toml::Value = toml::from_str(&raw).map_err(|e| {
            VinnetouError::Config(format!(
                "Invalid TOML syntax in drop-in '{}': {e}",
                file.display()
            ))
        })?;
        merge_toml_value(&mut base_value, patch, None);
    }

    let final_toml = toml::to_string(&base_value).map_err(|e| {
        VinnetouError::Config(format!("Failed to serialize merged Linux configuration: {e}"))
    })?;
    let mut config: VinnetouConfig = toml::from_str(&final_toml).map_err(|e| {
        VinnetouError::Config(format!(
            "Merged Linux configuration failed schema decoding: {e}"
        ))
    })?;

    if let Some(ref primary) = chosen_primary {
        let base_dir = primary.parent().unwrap_or_else(|| Path::new("."));
        config.expand_includes(base_dir)?;
    }

    for vh in &mut config.vhosts {
        let missing_root = vh
            .root_dir
            .as_deref()
            .is_none_or(|r| r.trim().is_empty());
        if missing_root {
            vh.root_dir = Some(DEFAULT_WWW_ROOT.to_string());
        }
    }

    Ok(ResolvedLinuxConfig {
        primary_path: chosen_primary,
        include_files: dropins,
        config,
    })
}

fn collect_dropin_toml_files(dirs: &[PathBuf]) -> Vec<PathBuf> {
    let mut unique = BTreeSet::new();
    for dir in dirs {
        if !dir.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut files: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
            })
            .collect();
        files.sort();
        for f in files {
            unique.insert(f);
        }
    }
    unique.into_iter().collect()
}

fn merge_primary_toml(dst: &mut toml::Value, src: toml::Value) {
    match (dst, src) {
        (toml::Value::Table(dst_map), toml::Value::Table(src_map)) => {
            for (k, v) in src_map {
                if k == "vhosts" {
                    dst_map.insert(k, v);
                    continue;
                }
                match dst_map.get_mut(&k) {
                    Some(existing) => merge_primary_toml(existing, v),
                    None => {
                        dst_map.insert(k, v);
                    }
                }
            }
        }
        (dst_slot, src_val) => {
            *dst_slot = src_val;
        }
    }
}

fn merge_toml_value(dst: &mut toml::Value, src: toml::Value, key_name: Option<&str>) {
    match (dst, src) {
        (toml::Value::Table(dst_map), toml::Value::Table(src_map)) => {
            for (k, v) in src_map {
                match dst_map.get_mut(&k) {
                    Some(existing) => merge_toml_value(existing, v, Some(k.as_str())),
                    None => {
                        dst_map.insert(k, v);
                    }
                }
            }
        }
        (toml::Value::Array(dst_arr), toml::Value::Array(src_arr))
            if key_name == Some("vhosts") =>
        {
            dst_arr.extend(src_arr);
        }
        (dst_slot, src_val) => {
            *dst_slot = src_val;
        }
    }
}

/// Production FHS `/etc/vinnetou/vinnetou.toml` template emitted by `vinnetou init`.
pub fn linux_production_template_toml() -> &'static str {
    include_str!("../etc/vinnetou.toml")
}
