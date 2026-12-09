#![forbid(unsafe_code)]
//! Strongly-typed configuration structures for `vinnetou.toml` and `schemars` JSON Schema generation.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use vinnetou_core::{Result, VinnetouError};
use vinnetou_sdk::HookStage;

/// Top-level `vinnetou.toml` configuration model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct VinnetouConfig {
    pub server: ServerSection,
    pub tls: TlsSection,
    pub security: SecuritySection,
    pub cache: CacheSection,
    pub vhosts: Vec<VirtualHostConfig>,
    pub upstreams: Vec<UpstreamPoolConfig>,
    pub plugins: Vec<PluginEntryConfig>,
    pub license: LicenseSection,
    pub observability: ObservabilitySection,
    pub admin_ui: AdminUiSection,
}

impl Default for VinnetouConfig {
    fn default() -> Self {
        Self {
            server: ServerSection::default(),
            tls: TlsSection::default(),
            security: SecuritySection::default(),
            cache: CacheSection::default(),
            vhosts: vec![VirtualHostConfig::default()],
            upstreams: Vec::new(),
            plugins: Vec::new(),
            license: LicenseSection::default(),
            observability: ObservabilitySection::default(),
            admin_ui: AdminUiSection::default(),
        }
    }
}

/// High-speed in-memory static asset cache & edge dynamic micro-cache settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CacheSection {
    pub enabled: bool,
    pub max_entries: usize,
    pub max_file_bytes: usize,
    pub stat_ttl_ms: u64,
    pub proxy_microcache_enabled: bool,
}

impl Default for CacheSection {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 2048,
            max_file_bytes: 524_288,
            stat_ttl_ms: 500,
            proxy_microcache_enabled: true,
        }
    }
}

impl VinnetouConfig {
    /// Parses `vinnetou.toml` from a file path and expands any `server.includes` glob patterns.
    pub fn load_from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let raw = std::fs::read_to_string(path_ref).map_err(|e| {
            VinnetouError::Config(format!(
                "Failed to read config '{}': {e}",
                path_ref.display()
            ))
        })?;
        let mut cfg: VinnetouConfig = toml::from_str(&raw).map_err(|e| {
            VinnetouError::Config(format!(
                "TOML syntax error in '{}': {e}",
                path_ref.display()
            ))
        })?;

        let base_dir = path_ref.parent().unwrap_or_else(|| Path::new("."));
        cfg.expand_includes(base_dir)?;

        Ok(cfg)
    }

    /// Expands any `server.includes` glob patterns relative to `base_dir`.
    pub fn expand_includes(&mut self, base_dir: &Path) -> Result<()> {
        let include_globs = self.server.includes.clone();
        for pattern in include_globs {
            let full_pattern = if Path::new(&pattern).is_absolute() {
                pattern
            } else {
                base_dir.join(&pattern).to_string_lossy().into_owned()
            };
            let entries = glob::glob(&full_pattern).map_err(|e| {
                VinnetouError::Config(format!("Invalid include glob '{full_pattern}': {e}"))
            })?;
            for entry in entries {
                let inc_path = entry
                    .map_err(|e| VinnetouError::Config(format!("Glob iteration error: {e}")))?;
                if inc_path.is_file() {
                    let inc_raw = std::fs::read_to_string(&inc_path)?;
                    let partial: IncludeFileConfig = toml::from_str(&inc_raw).map_err(|e| {
                        VinnetouError::Config(format!(
                            "TOML error in included file '{}': {e}",
                            inc_path.display()
                        ))
                    })?;
                    self.vhosts.extend(partial.vhosts);
                    self.upstreams.extend(partial.upstreams);
                    self.plugins.extend(partial.plugins);
                }
            }
        }
        Ok(())
    }

    /// Serializes configuration to pretty TOML.
    pub fn to_toml_string(&self) -> Result<String> {
        toml::to_string_pretty(self).map_err(|e| VinnetouError::Serialization(e.to_string()))
    }
}

/// Partial configuration schema supported in `include = ["sites-enabled/*.toml"]` files.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct IncludeFileConfig {
    pub vhosts: Vec<VirtualHostConfig>,
    pub upstreams: Vec<UpstreamPoolConfig>,
    pub plugins: Vec<PluginEntryConfig>,
}

/// Global server listener, worker runtime, trusted proxies, and `include` configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ServerSection {
    pub listen: String,
    pub https_listen: Option<String>,
    pub http3_enabled: bool,
    pub workers: usize,
    pub max_connections: usize,
    pub io_engine: IoEngineMode,
    pub keep_alive_timeout_secs: u64,
    pub graceful_shutdown_secs: u64,
    #[serde(alias = "include")]
    pub includes: Vec<String>,
    pub trusted_proxies: Vec<String>,
    #[serde(default = "default_real_ip_header")]
    pub real_ip_header: String,
    #[serde(default = "default_true")]
    pub bind_unused_global_ports: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid_file: Option<String>,
}

fn default_real_ip_header() -> String {
    "x-forwarded-for".to_string()
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:8080".to_string(),
            https_listen: Some("0.0.0.0:8443".to_string()),
            http3_enabled: true,
            workers: 0,
            max_connections: 100_000,
            io_engine: IoEngineMode::Auto,
            keep_alive_timeout_secs: 65,
            graceful_shutdown_secs: 15,
            includes: Vec::new(),
            trusted_proxies: Vec::new(),
            real_ip_header: default_real_ip_header(),
            bind_unused_global_ports: true,
            pid_file: None,
        }
    }
}

/// Async I/O backend preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum IoEngineMode {
    #[default]
    Auto,
    Tokio,
    IoUring,
}

/// Universal TLS mode (`auto`, `local`, `custom`, or `off`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum TlsMode {
    Auto,
    #[default]
    Local,
    Custom,
    Off,
}

/// Supported TLS protocol versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum TlsVersion {
    #[serde(rename = "1.2")]
    Tls12,
    #[serde(rename = "1.3")]
    Tls13,
}

/// Complete TLS/HTTPS engine settings (global or per-VHost).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct TlsSection {
    pub mode: TlsMode,
    pub acme: AcmeConfig,
    pub local_ca: LocalCaConfig,
    pub custom: CustomTlsConfig,
    pub min_version: TlsVersion,
    pub max_version: TlsVersion,
    pub cipher_suites: Vec<String>,
    pub ocsp_stapling: bool,
    pub http_to_https_redirect: bool,
    pub hsts: HstsConfig,
}

impl Default for TlsSection {
    fn default() -> Self {
        Self {
            mode: TlsMode::Local,
            acme: AcmeConfig::default(),
            local_ca: LocalCaConfig::default(),
            custom: CustomTlsConfig::default(),
            min_version: TlsVersion::Tls12,
            max_version: TlsVersion::Tls13,
            cipher_suites: Vec::new(),
            ocsp_stapling: true,
            http_to_https_redirect: false,
            hsts: HstsConfig::default(),
        }
    }
}

/// ACME challenge method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum AcmeChallengeType {
    #[default]
    Http01,
    TlsAlpn01,
    Dns01,
}

/// Automated ACME certificate issuance/renewal configuration (`tls.mode = "auto"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AcmeConfig {
    pub directory_url: String,
    pub email: Option<String>,
    pub challenge: AcmeChallengeType,
    pub dns_provider: Option<String>,
    pub storage_dir: String,
    pub renew_before_days: u32,
    pub staging: bool,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            directory_url: "https://acme-v02.api.letsencrypt.org/directory".to_string(),
            email: None,
            challenge: AcmeChallengeType::Http01,
            dns_provider: None,
            storage_dir: ".vinnetou-data/acme".to_string(),
            renew_before_days: 30,
            staging: false,
        }
    }
}

/// Internal Root CA PKI settings (`tls.mode = "local"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct LocalCaConfig {
    pub storage_dir: String,
    pub common_name: String,
    pub organization: String,
    pub validity_days: u32,
    pub auto_trust_os: bool,
}

impl Default for LocalCaConfig {
    fn default() -> Self {
        Self {
            storage_dir: ".vinnetou-data/local-ca".to_string(),
            common_name: "Vinnetou Local Development Root CA".to_string(),
            organization: "Vinnetou Local PKI".to_string(),
            validity_days: 3650,
            auto_trust_os: false,
        }
    }
}

/// Bring-your-own certificate configuration (`tls.mode = "custom"`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct CustomTlsConfig {
    pub cert_file: Option<String>,
    pub key_file: Option<String>,
    pub client_ca_file: Option<String>,
    pub watch_reload: bool,
}

/// HTTP Strict Transport Security header policy.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct HstsConfig {
    pub enabled: bool,
    pub max_age_secs: u64,
    pub include_subdomains: bool,
    pub preload: bool,
}

impl Default for HstsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_age_secs: 31_536_000,
            include_subdomains: true,
            preload: false,
        }
    }
}

/// Granular "Secure-by-Default" security shield settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct SecuritySection {
    pub slowloris_protection: SlowlorisConfig,
    pub size_limits: SizeLimitsConfig,
    pub path_traversal_protection: PathTraversalConfig,
    pub dotfile_protection: DotfileConfig,
    pub default_security_headers: SecurityHeadersConfig,
    pub rate_limiting: RateLimitConfig,
    pub waf: WafConfig,
    pub auth: AuthConfig,
}

impl SecuritySection {
    /// Applies a partial per-VHost or per-Route security override onto this base configuration.
    pub fn merged_with(&self, ov: &SecurityOverrideConfig) -> Self {
        let mut out = self.clone();
        if let Some(ref v) = ov.slowloris_protection {
            out.slowloris_protection = v.clone();
        }
        if let Some(ref v) = ov.size_limits {
            out.size_limits = v.clone();
        }
        if let Some(ref v) = ov.path_traversal_protection {
            out.path_traversal_protection = v.clone();
        }
        if let Some(ref v) = ov.dotfile_protection {
            out.dotfile_protection = v.clone();
        }
        if let Some(ref v) = ov.default_security_headers {
            out.default_security_headers = v.clone();
        }
        if let Some(ref v) = ov.rate_limiting {
            out.rate_limiting = v.clone();
        }
        if let Some(ref v) = ov.waf {
            out.waf = v.clone();
        }
        if let Some(ref v) = ov.auth {
            out.auth = v.clone();
        }
        out
    }
}

/// Optional security overrides usable at VirtualHost, Route, or `.vinnetou.toml` scope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct SecurityOverrideConfig {
    pub slowloris_protection: Option<SlowlorisConfig>,
    pub size_limits: Option<SizeLimitsConfig>,
    pub path_traversal_protection: Option<PathTraversalConfig>,
    pub dotfile_protection: Option<DotfileConfig>,
    pub default_security_headers: Option<SecurityHeadersConfig>,
    pub rate_limiting: Option<RateLimitConfig>,
    pub waf: Option<WafConfig>,
    pub auth: Option<AuthConfig>,
}

/// Slowloris and slow-read mitigation configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SlowlorisConfig {
    pub enabled: bool,
    pub header_read_timeout_secs: u64,
    pub min_throughput_bps: u64,
}

impl Default for SlowlorisConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            header_read_timeout_secs: 5,
            min_throughput_bps: 100,
        }
    }
}

/// Request URI, header, and body size boundaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SizeLimitsConfig {
    pub enabled: bool,
    pub max_uri_bytes: usize,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
}

impl Default for SizeLimitsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_uri_bytes: 8_192,
            max_header_bytes: 16_384,
            max_body_bytes: 10 * 1024 * 1024,
        }
    }
}

/// Path traversal and canonicalization escape protections.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PathTraversalConfig {
    pub enabled: bool,
    pub block_encoded_traversal: bool,
    pub block_null_bytes: bool,
}

impl Default for PathTraversalConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            block_encoded_traversal: true,
            block_null_bytes: true,
        }
    }
}

/// Sensitive dotfile / hidden file exposure protection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct DotfileConfig {
    pub enabled: bool,
    pub blocked_patterns: Vec<String>,
    pub allow_patterns: Vec<String>,
}

impl Default for DotfileConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            blocked_patterns: vec![
                ".git*".into(),
                ".env*".into(),
                ".htaccess".into(),
                ".vinnetou.toml".into(),
                "*.bak".into(),
                "*.swp".into(),
            ],
            allow_patterns: vec![".well-known/*".into()],
        }
    }
}

/// Individually toggleable default HTTP security headers and server banner masking.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct SecurityHeadersConfig {
    pub enabled: bool,
    pub x_content_type_options: bool,
    pub x_frame_options: Option<String>,
    pub referrer_policy: Option<String>,
    pub strict_transport_security: bool,
    pub content_security_policy: Option<String>,
    pub permissions_policy: Option<String>,
    pub server_banner_masking: bool,
    pub custom_server_banner: Option<String>,
}

impl Default for SecurityHeadersConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            x_content_type_options: true,
            x_frame_options: Some("SAMEORIGIN".to_string()),
            referrer_policy: Some("strict-origin-when-cross-origin".to_string()),
            strict_transport_security: true,
            content_security_policy: None,
            permissions_policy: None,
            server_banner_masking: true,
            custom_server_banner: None,
        }
    }
}

/// Adaptive GCRA rate limiting and concurrent connection throttling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct RateLimitConfig {
    pub enabled: bool,
    pub requests_per_second: u32,
    pub burst: u32,
    pub max_concurrent_per_ip: u32,
    pub exempt_cidrs: Vec<String>,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            requests_per_second: 100,
            burst: 200,
            max_concurrent_per_ip: 128,
            exempt_cidrs: vec!["127.0.0.0/8".into(), "::1/128".into()],
        }
    }
}

/// Web Application Firewall operating mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum WafMode {
    Off,
    Detect,
    #[default]
    Standard,
    Strict,
}

/// Built-in lightweight Aho-Corasick + Regex WAF ruleset toggles.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct WafConfig {
    pub mode: WafMode,
    pub sqli: bool,
    pub xss: bool,
    pub rce: bool,
    pub path_injection: bool,
    pub bad_bots: bool,
    pub custom_patterns: Vec<String>,
    pub inspect_body_bytes: usize,
}

impl Default for WafConfig {
    fn default() -> Self {
        Self {
            mode: WafMode::Standard,
            sqli: true,
            xss: true,
            rce: true,
            path_injection: true,
            bad_bots: true,
            custom_patterns: Vec::new(),
            inspect_body_bytes: 65_536,
        }
    }
}

/// Authentication & CIDR IP access control settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct AuthConfig {
    pub enabled: bool,
    pub ip_allowlist: Vec<String>,
    pub ip_denylist: Vec<String>,
    pub basic_realm: Option<String>,
    pub basic_users: Vec<BasicAuthUser>,
    pub jwt: Option<JwtAuthConfig>,
    pub forward_auth: Option<ForwardAuthConfig>,
}

/// Static Basic Auth user entry (`password` may be plaintext or `sha256:<hex>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BasicAuthUser {
    pub username: String,
    pub password: String,
}

/// Bearer / HMAC-SHA256 JWT authentication settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct JwtAuthConfig {
    pub hs256_secret: String,
    pub issuer: Option<String>,
    pub audience: Option<String>,
}

/// Subrequest authentication to an external identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ForwardAuthConfig {
    pub url: String,
    #[serde(default)]
    pub copy_headers: Vec<String>,
    #[serde(default = "default_forward_auth_timeout")]
    pub timeout_ms: u64,
}

fn default_forward_auth_timeout() -> u64 {
    3000
}

/// Out-of-the-box PHP runtime configuration for a Virtual Host (`[vhosts.php]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PhpConfig {
    pub enabled: bool,
    pub fastcgi_addr: Option<String>,
    pub binary_path: Option<String>,
    pub workers: u16,
    pub index_script: String,
}

impl Default for PhpConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            fastcgi_addr: None,
            binary_path: None,
            workers: 4,
            index_script: "index.php".to_string(),
        }
    }
}

/// Virtual Host definition (name-based, IP-based, and port-based).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct VirtualHostConfig {
    pub id: String,
    pub domains: Vec<String>,
    pub listen_ips: Vec<String>,
    #[serde(default, alias = "port", deserialize_with = "deserialize_port_list")]
    pub ports: Vec<u16>,
    #[serde(default, alias = "https_port", deserialize_with = "deserialize_port_list")]
    pub https_ports: Vec<u16>,
    pub root_dir: Option<String>,
    pub index_files: Vec<String>,
    pub try_files: Vec<String>,
    pub static_max_age_secs: Option<u64>,
    pub immutable_assets: bool,
    pub autoindex: AutoIndexConfig,
    pub compression: CompressionConfig,
    pub php: PhpConfig,
    pub allow_directory_overrides: bool,
    pub tls: Option<TlsSection>,
    pub security: Option<SecurityOverrideConfig>,
    pub cors: Option<CorsConfig>,
    pub maintenance: Option<MaintenanceConfig>,
    pub routes: Vec<RouteConfig>,
    pub rewrites: Vec<RewriteRuleConfig>,
    pub headers: Vec<HeaderRuleConfig>,
    pub error_pages: BTreeMap<String, String>,
}

/// Declarative Cross-Origin Resource Sharing (CORS) policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CorsConfig {
    pub enabled: bool,
    pub allow_origins: Vec<String>,
    pub allow_methods: Vec<String>,
    pub allow_headers: Vec<String>,
    pub expose_headers: Vec<String>,
    pub allow_credentials: bool,
    pub max_age_secs: u64,
}

impl Default for CorsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_origins: vec!["*".to_string()],
            allow_methods: vec![
                "GET".into(),
                "HEAD".into(),
                "POST".into(),
                "PUT".into(),
                "PATCH".into(),
                "DELETE".into(),
                "OPTIONS".into(),
            ],
            allow_headers: vec![
                "Content-Type".into(),
                "Authorization".into(),
                "X-Requested-With".into(),
                "X-Request-ID".into(),
            ],
            expose_headers: Vec::new(),
            allow_credentials: false,
            max_age_secs: 86_400,
        }
    }
}

/// Instant per-VHost maintenance mode (`503 Service Unavailable` + `Retry-After`) with CIDR allowlist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct MaintenanceConfig {
    pub enabled: bool,
    pub status: u16,
    pub retry_after_secs: u64,
    pub message: Option<String>,
    pub allow_ips: Vec<String>,
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            status: 503,
            retry_after_secs: 60,
            message: None,
            allow_ips: Vec::new(),
        }
    }
}

fn deserialize_port_list<'de, D>(deserializer: D) -> std::result::Result<Vec<u16>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(u16),
        Many(Vec<u16>),
    }

    match Option::<OneOrMany>::deserialize(deserializer)? {
        None => Ok(Vec::new()),
        Some(OneOrMany::One(p)) => Ok(vec![p]),
        Some(OneOrMany::Many(ps)) => Ok(ps),
    }
}

impl VirtualHostConfig {
    /// Returns deduplicated HTTP ports configured for this virtual host via `ports`
    /// or `ip:port` entries in `listen_ips`.
    pub fn effective_http_ports(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for &p in &self.ports {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        for entry in &self.listen_ips {
            if let Ok(sock) = entry.parse::<std::net::SocketAddr>() {
                if !out.contains(&sock.port()) {
                    out.push(sock.port());
                }
            }
        }
        out
    }

    /// Returns deduplicated HTTPS ports configured for this virtual host via `https_ports`.
    pub fn effective_https_ports(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for &p in &self.https_ports {
            if !out.contains(&p) {
                out.push(p);
            }
        }
        out
    }

    /// Returns true if this virtual host specifies any custom HTTP or HTTPS ports.
    pub fn has_custom_ports(&self) -> bool {
        !self.ports.is_empty()
            || !self.https_ports.is_empty()
            || self
                .listen_ips
                .iter()
                .any(|entry| entry.parse::<std::net::SocketAddr>().is_ok())
    }

    /// Parses deduplicated bind IP addresses from `listen_ips` (supporting `ip` and `ip:port`).
    pub fn effective_bind_ips(&self) -> Vec<std::net::IpAddr> {
        let mut out = Vec::new();
        for entry in &self.listen_ips {
            let ip = entry
                .parse::<std::net::IpAddr>()
                .ok()
                .or_else(|| entry.parse::<std::net::SocketAddr>().ok().map(|s| s.ip()));
            if let Some(ip) = ip {
                if !out.contains(&ip) {
                    out.push(ip);
                }
            }
        }
        out
    }
}

/// Platform-standard default web document root (`/srv/www/vinnetou` on Linux, `./public` elsewhere).
pub fn default_web_root() -> &'static str {
    #[cfg(target_os = "linux")]
    {
        "/srv/www/vinnetou"
    }
    #[cfg(not(target_os = "linux"))]
    {
        "./public"
    }
}

impl Default for VirtualHostConfig {
    fn default() -> Self {
        Self {
            id: "default".to_string(),
            domains: vec!["localhost".to_string(), "127.0.0.1".to_string()],
            listen_ips: Vec::new(),
            ports: Vec::new(),
            https_ports: Vec::new(),
            root_dir: Some(default_web_root().to_string()),
            index_files: vec!["index.html".to_string(), "index.htm".to_string()],
            try_files: Vec::new(),
            static_max_age_secs: None,
            immutable_assets: false,
            autoindex: AutoIndexConfig::default(),
            compression: CompressionConfig::default(),
            php: PhpConfig::default(),
            allow_directory_overrides: true,
            tls: None,
            security: None,
            cors: None,
            maintenance: None,
            routes: Vec::new(),
            rewrites: Vec::new(),
            headers: Vec::new(),
            error_pages: BTreeMap::new(),
        }
    }
}

/// Directory listing format (`mod_autoindex` replacement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum AutoIndexFormat {
    #[default]
    Html,
    Json,
}

/// Directory listing settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct AutoIndexConfig {
    pub enabled: bool,
    pub format: AutoIndexFormat,
    pub show_hidden: bool,
}

/// Content compression negotiation settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CompressionConfig {
    pub enabled: bool,
    pub brotli: bool,
    pub zstd: bool,
    pub gzip: bool,
    pub deflate: bool,
    pub precompressed_files: bool,
    pub min_size_bytes: usize,
    pub level: u32,
}

impl Default for CompressionConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            brotli: true,
            zstd: true,
            gzip: true,
            deflate: true,
            precompressed_files: true,
            min_size_bytes: 512,
            level: 5,
        }
    }
}

/// Route action target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RouteHandlerConfig {
    Static {
        root_dir: Option<String>,
        strip_prefix: Option<String>,
        #[serde(default)]
        try_files: Vec<String>,
    },
    Proxy {
        upstream: String,
        strip_prefix: Option<String>,
        preserve_host: bool,
        websocket: bool,
    },
    FastCgi {
        upstream: String,
        document_root: Option<String>,
        index_script: Option<String>,
    },
    Redirect {
        location: String,
        status: u16,
    },
    Respond {
        status: u16,
        body: String,
        content_type: Option<String>,
    },
}

/// Radix-router route rule inside a Virtual Host.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct RouteConfig {
    pub path: String,
    #[serde(default)]
    pub methods: Vec<String>,
    pub handler: RouteHandlerConfig,
    #[serde(default)]
    pub rewrites: Vec<RewriteRuleConfig>,
    #[serde(default)]
    pub headers: Vec<HeaderRuleConfig>,
    #[serde(default)]
    pub security: Option<SecurityOverrideConfig>,
    #[serde(default)]
    pub cors: Option<CorsConfig>,
    #[serde(default)]
    pub cache_ttl_secs: Option<u64>,
    #[serde(default)]
    pub lua_script: Option<String>,
}

/// Regex URL rewrite or redirect rule (`mod_rewrite` replacement).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RewriteRuleConfig {
    pub pattern: String,
    pub replacement: String,
    #[serde(default)]
    pub redirect_status: Option<u16>,
    #[serde(default = "default_true")]
    pub stop: bool,
}

fn default_true() -> bool {
    true
}

/// Header manipulation operation (`mod_headers` replacement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HeaderOp {
    Set,
    Add,
    Append,
    Unset,
}

/// Direction of a header rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum HeaderTarget {
    Request,
    #[default]
    Response,
}

/// Request/response header rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HeaderRuleConfig {
    #[serde(default)]
    pub target: HeaderTarget,
    pub op: HeaderOp,
    pub name: String,
    #[serde(default)]
    pub value: Option<String>,
    #[serde(default)]
    pub condition_header: Option<String>,
}

/// Directory-level override file (`.vinnetou.toml`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct DirectoryOverrideConfig {
    pub rewrites: Vec<RewriteRuleConfig>,
    pub headers: Vec<HeaderRuleConfig>,
    pub autoindex: Option<AutoIndexConfig>,
    pub compression: Option<CompressionConfig>,
    pub security: Option<SecurityOverrideConfig>,
}

/// Backend wire protocol supported by upstream pools.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamProtocol {
    #[default]
    Http1,
    Http2,
    Grpc,
    FastCgi,
    Scgi,
    Uwsgi,
    WebSocket,
}

/// Load-balancing algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum LoadBalanceStrategy {
    #[default]
    RoundRobin,
    LeastConnections,
    IpHash,
    Weighted,
}

/// Upstream pool configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct UpstreamPoolConfig {
    pub name: String,
    pub protocol: UpstreamProtocol,
    pub strategy: LoadBalanceStrategy,
    pub servers: Vec<BackendServerConfig>,
    pub health_check: HealthCheckConfig,
    pub circuit_breaker: CircuitBreakerConfig,
    pub retries: u32,
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
    #[serde(default = "default_keepalive_conns")]
    pub keepalive_connections: usize,
}

fn default_keepalive_conns() -> usize {
    32
}

impl Default for UpstreamPoolConfig {
    fn default() -> Self {
        Self {
            name: "default_backend".to_string(),
            protocol: UpstreamProtocol::Http1,
            strategy: LoadBalanceStrategy::RoundRobin,
            servers: Vec::new(),
            health_check: HealthCheckConfig::default(),
            circuit_breaker: CircuitBreakerConfig::default(),
            retries: 1,
            connect_timeout_ms: 2_000,
            request_timeout_ms: 30_000,
            keepalive_connections: default_keepalive_conns(),
        }
    }
}

/// Single upstream backend target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BackendServerConfig {
    pub address: String,
    #[serde(default = "default_weight")]
    pub weight: u32,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_weight() -> u32 {
    1
}

/// Active/passive health check configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct HealthCheckConfig {
    pub enabled: bool,
    pub path: String,
    pub interval_secs: u64,
    pub timeout_ms: u64,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
}

impl Default for HealthCheckConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/healthz".to_string(),
            interval_secs: 10,
            timeout_ms: 1_500,
            unhealthy_threshold: 3,
            healthy_threshold: 2,
        }
    }
}

/// Circuit breaker thresholds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct CircuitBreakerConfig {
    pub enabled: bool,
    pub failure_threshold: u32,
    pub open_duration_secs: u64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 5,
            open_duration_secs: 30,
        }
    }
}

/// Installed or inline plugin entry in `vinnetou.toml`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PluginEntryConfig {
    pub id: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub lua_inline: Option<String>,
    #[serde(default)]
    pub hooks: Vec<HookStage>,
    #[serde(default)]
    pub settings: serde_json::Value,
}

/// Offline commercial Pro license configuration (`[license]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct LicenseSection {
    pub key: Option<String>,
    pub public_key_b64: Option<String>,
}

/// Access log wire format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum AccessLogFormat {
    #[default]
    Json,
    ApacheCombined,
    ApacheCommon,
}

/// Observability, logging, Prometheus, and OpenTelemetry configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(default)]
pub struct ObservabilitySection {
    pub access_log: AccessLogConfig,
    pub error_log: ErrorLogConfig,
    pub prometheus: PrometheusConfig,
    pub opentelemetry: OpenTelemetryConfig,
}

/// Non-blocking buffered access log settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AccessLogConfig {
    pub enabled: bool,
    pub path: String,
    pub format: AccessLogFormat,
    pub buffer_capacity: usize,
}

impl Default for AccessLogConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "stdout".to_string(),
            format: AccessLogFormat::Json,
            buffer_capacity: 4096,
        }
    }
}

/// Error log level & destination.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ErrorLogConfig {
    pub level: String,
    pub path: String,
}

impl Default for ErrorLogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            path: "stderr".to_string(),
        }
    }
}

/// Listener scope for the Prometheus `/metrics` endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum PrometheusListenScope {
    #[default]
    Admin,
    Public,
}

/// Prometheus `/metrics` endpoint settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct PrometheusConfig {
    pub enabled: bool,
    pub path: String,
    pub listen: PrometheusListenScope,
    pub allow_ips: Vec<String>,
    pub require_auth: bool,
    pub auth_token: Option<String>,
}

impl Default for PrometheusConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            path: "/metrics".to_string(),
            listen: PrometheusListenScope::Admin,
            allow_ips: Vec::new(),
            require_auth: false,
            auth_token: None,
        }
    }
}

/// OpenTelemetry tracing export settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct OpenTelemetryConfig {
    pub enabled: bool,
    pub endpoint: String,
    pub service_name: String,
    pub sample_rate_percent: u8,
}

impl Default for OpenTelemetryConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            endpoint: "http://127.0.0.1:4318/v1/traces".to_string(),
            service_name: "vinnetou".to_string(),
            sample_rate_percent: 10,
        }
    }
}

/// Strictly-local embedded Web GUI (`vinnetou-ui`) settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AdminUiSection {
    pub enabled: bool,
    pub bind_addr: String,
    pub unix_socket: Option<String>,
    pub auth_token: Option<String>,
    pub allow_remote: bool,
}

impl Default for AdminUiSection {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_addr: "127.0.0.1:9090".to_string(),
            unix_socket: None,
            auth_token: None,
            allow_remote: false,
        }
    }
}
