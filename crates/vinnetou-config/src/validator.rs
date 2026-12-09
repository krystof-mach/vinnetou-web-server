#![forbid(unsafe_code)]
//! Compiler-style configuration diagnostics and validation engine (`vinnetou check`).

use crate::model::{
    PrometheusListenScope, RouteHandlerConfig, TlsMode, UpstreamProtocol, VinnetouConfig,
    VirtualHostConfig,
};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;

/// Severity level for configuration diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DiagnosticSeverity {
    Error,
    Warning,
    Info,
}

/// Single diagnostic emitted by `validate_config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiagnostic {
    pub code: String,
    pub severity: DiagnosticSeverity,
    pub field_path: String,
    pub message: String,
    pub hint: Option<String>,
}

/// Aggregated validation result for a `VinnetouConfig`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationReport {
    pub diagnostics: Vec<ConfigDiagnostic>,
}

impl ValidationReport {
    /// Returns true if no `Error` diagnostics were recorded.
    pub fn is_valid(&self) -> bool {
        !self
            .diagnostics
            .iter()
            .any(|d| d.severity == DiagnosticSeverity::Error)
    }

    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == DiagnosticSeverity::Warning)
            .count()
    }

    /// Renders Rust-compiler-style colorized terminal diagnostics.
    pub fn format_pretty(&self, use_color: bool) -> String {
        if self.diagnostics.is_empty() {
            return if use_color {
                "\x1b[32;1mok\x1b[0m: vinnetou configuration is valid (0 errors, 0 warnings)".into()
            } else {
                "ok: vinnetou configuration is valid (0 errors, 0 warnings)".into()
            };
        }

        let mut out = String::new();
        for d in &self.diagnostics {
            let label = match (d.severity, use_color) {
                (DiagnosticSeverity::Error, true) => "\x1b[31;1merror\x1b[0m",
                (DiagnosticSeverity::Error, false) => "error",
                (DiagnosticSeverity::Warning, true) => "\x1b[33;1mwarning\x1b[0m",
                (DiagnosticSeverity::Warning, false) => "warning",
                (DiagnosticSeverity::Info, true) => "\x1b[36;1minfo\x1b[0m",
                (DiagnosticSeverity::Info, false) => "info",
            };
            out.push_str(&format!("{label}[{}]: {}\n", d.code, d.message));
            out.push_str(&format!("  --> {}\n", d.field_path));
            if let Some(ref hint) = d.hint {
                out.push_str(&format!("   = help: {hint}\n"));
            }
        }
        out.push_str(&format!(
            "summary: {} error(s), {} warning(s)\n",
            self.error_count(),
            self.warning_count()
        ));
        out
    }
}

/// Maximum Unix domain socket path byte length before hitting OS `SUN_LEN` (`sockaddr_un.sun_path` - 1).
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 103;

/// Maximum Unix domain socket path byte length before hitting OS `SUN_LEN` (`sockaddr_un.sun_path` - 1).
#[cfg(not(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
pub const MAX_UNIX_SOCKET_PATH_BYTES: usize = 107;

fn max_unix_socket_path_bytes() -> usize {
    MAX_UNIX_SOCKET_PATH_BYTES
}

/// Validates every section of `VinnetouConfig` and emits actionable diagnostics.
pub fn validate_config(config: &VinnetouConfig) -> ValidationReport {
    let mut diags = Vec::new();

    // 1. Validate listener addresses
    if config.server.listen.parse::<SocketAddr>().is_err() {
        diags.push(ConfigDiagnostic {
            code: "E001".into(),
            severity: DiagnosticSeverity::Error,
            field_path: "server.listen".into(),
            message: format!("Invalid socket address '{}'", config.server.listen),
            hint: Some("Use host:port format such as '0.0.0.0:8080'".into()),
        });
    }
    if let Some(ref https_listen) = config.server.https_listen {
        if https_listen.parse::<SocketAddr>().is_err() {
            diags.push(ConfigDiagnostic {
                code: "E002".into(),
                severity: DiagnosticSeverity::Error,
                field_path: "server.https_listen".into(),
                message: format!("Invalid HTTPS socket address '{https_listen}'"),
                hint: Some("Use host:port format such as '0.0.0.0:8443'".into()),
            });
        }
    }
    if config.server.max_connections == 0 {
        diags.push(ConfigDiagnostic {
            code: "E003".into(),
            severity: DiagnosticSeverity::Error,
            field_path: "server.max_connections".into(),
            message: "server.max_connections must be greater than 0".into(),
            hint: Some("Recommended value is 100000".into()),
        });
    }

    // 2. Validate global TLS & Admin UI safety
    validate_tls_section("tls", &config.tls, &mut diags);

    if config.admin_ui.enabled {
        let bind_trimmed = config.admin_ui.bind_addr.trim();
        let unix_only_mode = config.admin_ui.unix_socket.is_some()
            && (bind_trimmed.is_empty() || bind_trimmed.eq_ignore_ascii_case("unix"));
        if !unix_only_mode {
            if let Ok(addr) = config.admin_ui.bind_addr.parse::<SocketAddr>() {
                if !addr.ip().is_loopback() && !config.admin_ui.allow_remote {
                    diags.push(ConfigDiagnostic {
                        code: "E010".into(),
                        severity: DiagnosticSeverity::Error,
                        field_path: "admin_ui.bind_addr".into(),
                        message: format!(
                            "Admin UI bind_addr '{}' is non-loopback while allow_remote = false",
                            addr
                        ),
                        hint: Some(
                            "Bind to 127.0.0.1:9090 or explicitly set admin_ui.allow_remote = true"
                                .into(),
                        ),
                    });
                }
            } else {
                diags.push(ConfigDiagnostic {
                    code: "E011".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: "admin_ui.bind_addr".into(),
                    message: format!("Invalid admin_ui.bind_addr '{}'", config.admin_ui.bind_addr),
                    hint: Some("Use '127.0.0.1:9090' or 'unix' when admin_ui.unix_socket is set".into()),
                });
            }
        }

        if let Some(ref sock) = config.admin_ui.unix_socket {
            let trimmed = sock.trim();
            let max_bytes = max_unix_socket_path_bytes();
            if !trimmed.is_empty() && trimmed.len() > max_bytes {
                diags.push(ConfigDiagnostic {
                    code: "E013".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: "admin_ui.unix_socket".into(),
                    message: format!(
                        "admin_ui.unix_socket path '{}' is {} bytes, exceeding OS SUN_LEN limit ({max_bytes} bytes)",
                        trimmed,
                        trimmed.len()
                    ),
                    hint: Some(format!(
                        "Use a shorter Unix socket path (<= {max_bytes} bytes), e.g. '/run/vinnetou/admin.sock'"
                    )),
                });
            }
        }

        if config.admin_ui.allow_remote && config.admin_ui.auth_token.is_none() {
            diags.push(ConfigDiagnostic {
                code: "W012".into(),
                severity: DiagnosticSeverity::Warning,
                field_path: "admin_ui.auth_token".into(),
                message: "Admin UI has allow_remote = true without a static auth_token".into(),
                hint: Some("Set a strong admin_ui.auth_token when exposing Admin UI remotely".into()),
            });
        }
    }

    // 3. Validate Security Shield CIDR lists and regexes
    for (idx, pattern) in config.security.waf.custom_patterns.iter().enumerate() {
        if let Err(err) = Regex::new(pattern) {
            diags.push(ConfigDiagnostic {
                code: "E020".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("security.waf.custom_patterns[{idx}]"),
                message: format!("Invalid WAF regex '{pattern}': {err}"),
                hint: None,
            });
        }
    }

    validate_cidr_list("server.trusted_proxies", &config.server.trusted_proxies, &mut diags);
    validate_cidr_list("observability.prometheus.allow_ips", &config.observability.prometheus.allow_ips, &mut diags);
    if config.observability.prometheus.enabled
        && config.observability.prometheus.listen == PrometheusListenScope::Public
        && config.observability.prometheus.allow_ips.is_empty()
        && !config.observability.prometheus.require_auth
    {
        diags.push(ConfigDiagnostic {
            code: "W064".into(),
            severity: DiagnosticSeverity::Warning,
            field_path: "observability.prometheus.listen".into(),
            message: "Prometheus /metrics is exposed on public listeners without allow_ips or require_auth".into(),
            hint: Some("Set observability.prometheus.listen = \"admin\" (recommended), or configure allow_ips / require_auth = true".into()),
        });
    }
    validate_cidr_list("security.rate_limiting.exempt_cidrs", &config.security.rate_limiting.exempt_cidrs, &mut diags);
    validate_cidr_list("security.auth.ip_allowlist", &config.security.auth.ip_allowlist, &mut diags);
    validate_cidr_list("security.auth.ip_denylist", &config.security.auth.ip_denylist, &mut diags);

    // 4. Validate Upstream Pools
    let mut upstream_names = HashSet::new();
    let mut upstream_protocols = HashMap::new();
    for (idx, pool) in config.upstreams.iter().enumerate() {
        if !upstream_names.insert(pool.name.clone()) {
            diags.push(ConfigDiagnostic {
                code: "E030".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("upstreams[{idx}].name"),
                message: format!("Duplicate upstream pool name '{}'", pool.name),
                hint: None,
            });
        } else {
            upstream_protocols.insert(pool.name.clone(), pool.protocol);
        }
        if pool.servers.is_empty() {
            diags.push(ConfigDiagnostic {
                code: "W031".into(),
                severity: DiagnosticSeverity::Warning,
                field_path: format!("upstreams[{idx}].servers"),
                message: format!("Upstream pool '{}' has no backend servers configured", pool.name),
                hint: Some("Add at least one backend address e.g. '127.0.0.1:3000'".into()),
            });
        }
    }

    // 5. Validate Virtual Hosts, per-vhost ports, duplicate domains per port, routes, and rewrites
    let global_http_port = config
        .server
        .listen
        .parse::<SocketAddr>()
        .ok()
        .map(|a| a.port());
    let global_https_port = config
        .server
        .https_listen
        .as_deref()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .map(|a| a.port());
    let admin_port = if config.admin_ui.enabled {
        config
            .admin_ui
            .bind_addr
            .parse::<SocketAddr>()
            .ok()
            .map(|a| a.port())
    } else {
        None
    };

    let any_vhost_uses_global_http = !config.vhosts.is_empty()
        && global_http_port.is_some_and(|gp| {
            config.vhosts.iter().any(|vh| {
                !vh.has_custom_ports() || vh.effective_http_ports().contains(&gp)
            })
        });
    let any_vhost_uses_global_https = !config.vhosts.is_empty()
        && global_https_port.is_some_and(|gsp| {
            config.vhosts.iter().any(|vh| {
                let effective_tls = vh.tls.as_ref().map(|t| t.mode).unwrap_or(config.tls.mode);
                effective_tls != TlsMode::Off
                    && (!vh.has_custom_ports() || vh.effective_https_ports().contains(&gsp))
            })
        });

    let mut http_ports_in_use = HashSet::new();
    let mut https_ports_in_use = HashSet::new();
    if let Some(p) = global_http_port {
        if config.server.bind_unused_global_ports || config.vhosts.is_empty() || any_vhost_uses_global_http {
            http_ports_in_use.insert(p);
        }
    }
    if config.tls.mode != TlsMode::Off {
        if let Some(p) = global_https_port {
            if config.server.bind_unused_global_ports || config.vhosts.is_empty() || any_vhost_uses_global_https {
                https_ports_in_use.insert(p);
            }
        }
    }

    if !config.vhosts.is_empty() && config.server.bind_unused_global_ports {
        if global_http_port.is_some() && !any_vhost_uses_global_http {
            diags.push(ConfigDiagnostic {
                code: "W062".into(),
                severity: DiagnosticSeverity::Warning,
                field_path: "server.listen".into(),
                message: format!(
                    "No VirtualHost is mapped to global HTTP listener '{}' (all vhosts define custom ports)",
                    config.server.listen
                ),
                hint: Some("Map a VirtualHost to the global port or set server.bind_unused_global_ports = false".into()),
            });
        }
        if config.tls.mode != TlsMode::Off {
            if let Some(ref https_listen) = config.server.https_listen {
                if !any_vhost_uses_global_https {
                    diags.push(ConfigDiagnostic {
                        code: "W062".into(),
                        severity: DiagnosticSeverity::Warning,
                        field_path: "server.https_listen".into(),
                        message: format!(
                            "No VirtualHost is mapped to global HTTPS listener '{}' (all vhosts define custom ports)",
                            https_listen
                        ),
                        hint: Some("Map a VirtualHost to the global HTTPS port or set server.bind_unused_global_ports = false".into()),
                    });
                }
            }
        }
    }

    let mut reported_port_conflicts = HashSet::new();
    if let (Some(hp), Some(sp)) = (global_http_port, global_https_port) {
        if config.tls.mode != TlsMode::Off && hp == sp && reported_port_conflicts.insert(hp) {
            diags.push(ConfigDiagnostic {
                code: "E058".into(),
                severity: DiagnosticSeverity::Error,
                field_path: "server.https_listen".into(),
                message: format!("Port {hp} cannot be used for both HTTP and HTTPS listeners"),
                hint: Some("Use distinct ports for HTTP and HTTPS".into()),
            });
        }
    }
    if let Some(ap) = admin_port {
        if global_http_port == Some(ap) && reported_port_conflicts.insert(ap) {
            diags.push(ConfigDiagnostic {
                code: "E058".into(),
                severity: DiagnosticSeverity::Error,
                field_path: "admin_ui.bind_addr".into(),
                message: format!("Admin UI port {ap} conflicts with server.listen"),
                hint: Some("Use a dedicated port for admin_ui.bind_addr".into()),
            });
        }
        if config.tls.mode != TlsMode::Off
            && global_https_port == Some(ap)
            && reported_port_conflicts.insert(ap)
        {
            diags.push(ConfigDiagnostic {
                code: "E058".into(),
                severity: DiagnosticSeverity::Error,
                field_path: "admin_ui.bind_addr".into(),
                message: format!("Admin UI port {ap} conflicts with server.https_listen"),
                hint: Some("Use a dedicated port for admin_ui.bind_addr".into()),
            });
        }
    }

    let mut domain_owners: HashMap<(bool, u16, String), String> = HashMap::new();
    let mut port_ctx = VhostValidationContext {
        global_tls_mode: config.tls.mode,
        global_http_port,
        global_https_port,
        admin_port,
        http_ports_in_use: &mut http_ports_in_use,
        https_ports_in_use: &mut https_ports_in_use,
        reported_port_conflicts: &mut reported_port_conflicts,
        upstream_names: &upstream_names,
        upstream_protocols: &upstream_protocols,
        domain_owners: &mut domain_owners,
    };
    for (v_idx, vhost) in config.vhosts.iter().enumerate() {
        validate_vhost(v_idx, vhost, &mut port_ctx, &mut diags);
    }

    ValidationReport { diagnostics: diags }
}

fn validate_tls_section(prefix: &str, tls: &crate::model::TlsSection, diags: &mut Vec<ConfigDiagnostic>) {
    match tls.mode {
        TlsMode::Auto => {
            if !tls.acme.directory_url.starts_with("https://") {
                diags.push(ConfigDiagnostic {
                    code: "E040".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!("{prefix}.acme.directory_url"),
                    message: "ACME directory_url must use https://".into(),
                    hint: Some("Default: https://acme-v02.api.letsencrypt.org/directory".into()),
                });
            }
            if tls.acme.email.is_none() {
                diags.push(ConfigDiagnostic {
                    code: "W041".into(),
                    severity: DiagnosticSeverity::Warning,
                    field_path: format!("{prefix}.acme.email"),
                    message: "ACME email is unset; certificate expiration notices will not be delivered".into(),
                    hint: Some("Set an operational contact email in tls.acme.email".into()),
                });
            }
        }
        TlsMode::Custom => {
            if tls.custom.cert_file.is_none() || tls.custom.key_file.is_none() {
                diags.push(ConfigDiagnostic {
                    code: "E042".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!("{prefix}.custom"),
                    message: "tls.mode = 'custom' requires both cert_file and key_file".into(),
                    hint: None,
                });
            } else {
                if let Some(ref cert) = tls.custom.cert_file {
                    if !Path::new(cert).exists() {
                        diags.push(ConfigDiagnostic {
                            code: "W043".into(),
                            severity: DiagnosticSeverity::Warning,
                            field_path: format!("{prefix}.custom.cert_file"),
                            message: format!("Configured certificate file '{cert}' does not exist on disk yet"),
                            hint: None,
                        });
                    }
                }
                if let Some(ref key) = tls.custom.key_file {
                    if !Path::new(key).exists() {
                        diags.push(ConfigDiagnostic {
                            code: "W044".into(),
                            severity: DiagnosticSeverity::Warning,
                            field_path: format!("{prefix}.custom.key_file"),
                            message: format!("Configured private key file '{key}' does not exist on disk yet"),
                            hint: None,
                        });
                    }
                }
            }
        }
        TlsMode::Local | TlsMode::Off => {}
    }
}

struct VhostValidationContext<'a> {
    global_tls_mode: TlsMode,
    global_http_port: Option<u16>,
    global_https_port: Option<u16>,
    admin_port: Option<u16>,
    http_ports_in_use: &'a mut HashSet<u16>,
    https_ports_in_use: &'a mut HashSet<u16>,
    reported_port_conflicts: &'a mut HashSet<u16>,
    upstream_names: &'a HashSet<String>,
    upstream_protocols: &'a HashMap<String, UpstreamProtocol>,
    domain_owners: &'a mut HashMap<(bool, u16, String), String>,
}

fn validate_vhost(
    v_idx: usize,
    vhost: &VirtualHostConfig,
    ctx: &mut VhostValidationContext<'_>,
    diags: &mut Vec<ConfigDiagnostic>,
) {
    if vhost.domains.is_empty() && vhost.listen_ips.is_empty() && !vhost.has_custom_ports() {
        diags.push(ConfigDiagnostic {
            code: "W050".into(),
            severity: DiagnosticSeverity::Warning,
            field_path: format!("vhosts[{v_idx}].domains"),
            message: format!("VirtualHost '{}' has no domains, listen_ips, or ports", vhost.id),
            hint: Some("Add at least one hostname such as 'localhost' or '*'".into()),
        });
    }

    // Validate listen_ips entries (either IP or IP:port)
    for (ip_idx, entry) in vhost.listen_ips.iter().enumerate() {
        if let Ok(sock) = entry.parse::<SocketAddr>() {
            if sock.port() == 0 {
                diags.push(ConfigDiagnostic {
                    code: "E056".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!("vhosts[{v_idx}].listen_ips[{ip_idx}]"),
                    message: format!("Invalid port 0 in listen_ips '{entry}' for vhost '{}'", vhost.id),
                    hint: Some("Specify a non-zero TCP port (1-65535)".into()),
                });
            }
        } else if entry.parse::<IpAddr>().is_err() {
            diags.push(ConfigDiagnostic {
                code: "E057".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].listen_ips[{ip_idx}]"),
                message: format!("Invalid IP or socket address '{entry}' in listen_ips"),
                hint: Some("Use an IP address like '127.0.0.1' or socket address '127.0.0.1:8081'".into()),
            });
        }
    }

    // Validate ports and https_ports for 0 and duplicates
    let mut seen_http_ports = HashSet::new();
    for (p_idx, &port) in vhost.ports.iter().enumerate() {
        if port == 0 {
            diags.push(ConfigDiagnostic {
                code: "E056".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].ports[{p_idx}]"),
                message: format!("Invalid port 0 in vhost '{}'", vhost.id),
                hint: Some("Specify a valid TCP port in range 1..=65535".into()),
            });
        } else if !seen_http_ports.insert(port) {
            diags.push(ConfigDiagnostic {
                code: "E057".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].ports[{p_idx}]"),
                message: format!("Duplicate HTTP port {port} in vhost '{}'", vhost.id),
                hint: Some("Remove duplicate port numbers from vhost.ports".into()),
            });
        }
    }

    let mut seen_https_ports = HashSet::new();
    for (p_idx, &port) in vhost.https_ports.iter().enumerate() {
        if port == 0 {
            diags.push(ConfigDiagnostic {
                code: "E056".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].https_ports[{p_idx}]"),
                message: format!("Invalid HTTPS port 0 in vhost '{}'", vhost.id),
                hint: Some("Specify a valid TCP port in range 1..=65535".into()),
            });
        } else if !seen_https_ports.insert(port) {
            diags.push(ConfigDiagnostic {
                code: "E057".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].https_ports[{p_idx}]"),
                message: format!("Duplicate HTTPS port {port} in vhost '{}'", vhost.id),
                hint: Some("Remove duplicate port numbers from vhost.https_ports".into()),
            });
        }
    }

    let effective_tls_mode = vhost.tls.as_ref().map(|t| t.mode).unwrap_or(ctx.global_tls_mode);
    let custom_https_ports = vhost.effective_https_ports();
    if !custom_https_ports.is_empty() && effective_tls_mode == TlsMode::Off {
        diags.push(ConfigDiagnostic {
            code: "E059".into(),
            severity: DiagnosticSeverity::Error,
            field_path: format!("vhosts[{v_idx}].https_ports"),
            message: format!(
                "VirtualHost '{}' defines https_ports {:?} while effective TLS mode is 'off'",
                vhost.id, custom_https_ports
            ),
            hint: Some("Set tls.mode to 'local', 'auto', or 'custom', or remove https_ports".into()),
        });
    }

    let (vh_http_ports, vh_https_ports) = if vhost.has_custom_ports() {
        (
            vhost.effective_http_ports(),
            if effective_tls_mode != TlsMode::Off {
                custom_https_ports
            } else {
                Vec::new()
            },
        )
    } else {
        (
            ctx.global_http_port.into_iter().collect(),
            if effective_tls_mode != TlsMode::Off {
                ctx.global_https_port.into_iter().collect()
            } else {
                Vec::new()
            },
        )
    };

    for &port in &vh_http_ports {
        ctx.http_ports_in_use.insert(port);
        if ctx.https_ports_in_use.contains(&port) && ctx.reported_port_conflicts.insert(port) {
            diags.push(ConfigDiagnostic {
                code: "E058".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].ports"),
                message: format!(
                    "Port {port} in vhost '{}' conflicts with an active HTTPS listener port",
                    vhost.id
                ),
                hint: Some("Use distinct ports for HTTP and HTTPS listeners".into()),
            });
        }
        if ctx.admin_port == Some(port) && ctx.reported_port_conflicts.insert(port) {
            diags.push(ConfigDiagnostic {
                code: "E058".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].ports"),
                message: format!(
                    "Port {port} in vhost '{}' conflicts with admin_ui.bind_addr",
                    vhost.id
                ),
                hint: Some("Choose a port not used by Admin UI".into()),
            });
        }
    }

    for &port in &vh_https_ports {
        ctx.https_ports_in_use.insert(port);
        if ctx.http_ports_in_use.contains(&port) && ctx.reported_port_conflicts.insert(port) {
            diags.push(ConfigDiagnostic {
                code: "E058".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].https_ports"),
                message: format!(
                    "HTTPS port {port} in vhost '{}' conflicts with an active HTTP listener port",
                    vhost.id
                ),
                hint: Some("Use distinct ports for HTTP and HTTPS listeners".into()),
            });
        }
        if ctx.admin_port == Some(port) && ctx.reported_port_conflicts.insert(port) {
            diags.push(ConfigDiagnostic {
                code: "E058".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].https_ports"),
                message: format!(
                    "HTTPS port {port} in vhost '{}' conflicts with admin_ui.bind_addr",
                    vhost.id
                ),
                hint: Some("Choose a port not used by Admin UI".into()),
            });
        }
    }

    for domain in &vhost.domains {
        let lower = domain.to_ascii_lowercase();
        let mut checked_any_port = false;
        for &port in &vh_http_ports {
            checked_any_port = true;
            if let Some(prev_vhost) = ctx.domain_owners.insert((false, port, lower.clone()), vhost.id.clone()) {
                diags.push(ConfigDiagnostic {
                    code: "E051".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!("vhosts[{v_idx}].domains"),
                    message: format!(
                        "Domain '{lower}' on HTTP port {port} in vhost '{}' conflicts with vhost '{prev_vhost}'",
                        vhost.id
                    ),
                    hint: Some("Use distinct domains on a shared port, or assign distinct ports".into()),
                });
            }
        }
        for &port in &vh_https_ports {
            checked_any_port = true;
            if let Some(prev_vhost) = ctx.domain_owners.insert((true, port, lower.clone()), vhost.id.clone()) {
                diags.push(ConfigDiagnostic {
                    code: "E051".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!("vhosts[{v_idx}].domains"),
                    message: format!(
                        "Domain '{lower}' on HTTPS port {port} in vhost '{}' conflicts with vhost '{prev_vhost}'",
                        vhost.id
                    ),
                    hint: Some("Use distinct domains on a shared port, or assign distinct ports".into()),
                });
            }
        }
        if !checked_any_port {
            if let Some(prev_vhost) = ctx.domain_owners.insert((false, 0, lower.clone()), vhost.id.clone()) {
                diags.push(ConfigDiagnostic {
                    code: "E051".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!("vhosts[{v_idx}].domains"),
                    message: format!(
                        "Domain '{lower}' in vhost '{}' conflicts with vhost '{prev_vhost}'",
                        vhost.id
                    ),
                    hint: Some("Ensure each domain maps to a unique VirtualHost per port".into()),
                });
            }
        }
    }

    if let Some(ref tls) = vhost.tls {
        validate_tls_section(&format!("vhosts[{v_idx}].tls"), tls, diags);
    }

    if let Some(ref maint) = vhost.maintenance {
        validate_cidr_list(
            &format!("vhosts[{v_idx}].maintenance.allow_ips"),
            &maint.allow_ips,
            diags,
        );
    }

    for (tf_idx, token) in vhost.try_files.iter().enumerate() {
        if !token.starts_with('$') && !token.starts_with('/') && !token.starts_with('=') {
            diags.push(ConfigDiagnostic {
                code: "E060".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].try_files[{tf_idx}]"),
                message: format!("Invalid try_files token '{token}'"),
                hint: Some("Tokens must start with '$' (e.g. '$uri'), '/' (e.g. '/index.html'), or '=' (e.g. '=404')".into()),
            });
        }
    }

    if let Some(ref cors) = vhost.cors {
        if cors.enabled && cors.allow_credentials && cors.allow_origins.iter().any(|o| o == "*") {
            diags.push(ConfigDiagnostic {
                code: "W061".into(),
                severity: DiagnosticSeverity::Warning,
                field_path: format!("vhosts[{v_idx}].cors.allow_origins"),
                message: "CORS allow_credentials = true with wildcard '*' origin is rejected by browsers".into(),
                hint: Some("Specify explicit allowed origin URLs when allow_credentials = true".into()),
            });
        }
    }

    if vhost.php.enabled {
        if let Some(ref addr) = vhost.php.fastcgi_addr {
            if !addr.trim().is_empty() && !ctx.upstream_names.contains(addr) && !addr.contains(':') {
                diags.push(ConfigDiagnostic {
                    code: "E054".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!("vhosts[{v_idx}].php.fastcgi_addr"),
                    message: format!(
                        "PHP fastcgi_addr '{addr}' is neither a defined [[upstreams]] pool nor a valid host:port address"
                    ),
                    hint: Some("Leave fastcgi_addr unset for auto php-fpm/php-cgi detection, or provide e.g. '127.0.0.1:9000'".into()),
                });
            }
        }
    }

    let has_php_index = vhost.index_files.iter().any(|f| {
        let l = f.to_ascii_lowercase();
        l.ends_with(".php") || l.ends_with(".phtml")
    });
    let has_php_handler = vhost.php.enabled
        || vhost
            .routes
            .iter()
            .any(|r| matches!(r.handler, RouteHandlerConfig::FastCgi { .. }));
    if has_php_index && !has_php_handler {
        diags.push(ConfigDiagnostic {
            code: "W063".into(),
            severity: DiagnosticSeverity::Warning,
            field_path: format!("vhosts[{v_idx}].index_files"),
            message: format!(
                "VirtualHost '{}' lists a PHP index file in index_files without an active PHP/FastCGI handler",
                vhost.id
            ),
            hint: Some("Enable [vhosts.php] (php.enabled = true) or add a '*.php' FastCGI route; otherwise static requests to .php files are blocked with 403 Forbidden".into()),
        });
    }

    for (r_idx, rw) in vhost.rewrites.iter().enumerate() {
        if let Err(err) = Regex::new(&rw.pattern) {
            diags.push(ConfigDiagnostic {
                code: "E052".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].rewrites[{r_idx}].pattern"),
                message: format!("Invalid rewrite regex '{}': {err}", rw.pattern),
                hint: None,
            });
        }
    }

    for (rt_idx, route) in vhost.routes.iter().enumerate() {
        if !route.path.starts_with('/') && !route.path.starts_with("*.") {
            diags.push(ConfigDiagnostic {
                code: "E053".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].routes[{rt_idx}].path"),
                message: format!("Route path '{}' must start with '/' or '*.'", route.path),
                hint: None,
            });
        }

        match &route.handler {
            RouteHandlerConfig::Static { try_files, .. } => {
                for (tf_idx, token) in try_files.iter().enumerate() {
                    if !token.starts_with('$') && !token.starts_with('/') && !token.starts_with('=') {
                        diags.push(ConfigDiagnostic {
                            code: "E060".into(),
                            severity: DiagnosticSeverity::Error,
                            field_path: format!("vhosts[{v_idx}].routes[{rt_idx}].handler.try_files[{tf_idx}]"),
                            message: format!("Invalid try_files token '{token}'"),
                            hint: Some("Tokens must start with '$', '/', or '='".into()),
                        });
                    }
                }
            }
            RouteHandlerConfig::Proxy { upstream, .. } => {
                if !ctx.upstream_names.contains(upstream) && !upstream.contains(':') {
                    diags.push(ConfigDiagnostic {
                        code: "E054".into(),
                        severity: DiagnosticSeverity::Error,
                        field_path: format!("vhosts[{v_idx}].routes[{rt_idx}].handler.upstream"),
                        message: format!(
                            "Referenced upstream '{upstream}' is not defined in [upstreams] and is not a direct host:port"
                        ),
                        hint: Some("Define [[upstreams]] with matching name or provide host:port".into()),
                    });
                }
            }
            RouteHandlerConfig::FastCgi { upstream, .. } => {
                if !ctx.upstream_names.contains(upstream) && !upstream.contains(':') {
                    diags.push(ConfigDiagnostic {
                        code: "E054".into(),
                        severity: DiagnosticSeverity::Error,
                        field_path: format!("vhosts[{v_idx}].routes[{rt_idx}].handler.upstream"),
                        message: format!(
                            "Referenced upstream '{upstream}' is not defined in [upstreams] and is not a direct host:port"
                        ),
                        hint: Some("Define [[upstreams]] with matching name or provide host:port".into()),
                    });
                } else if let Some(&proto) = ctx.upstream_protocols.get(upstream) {
                    if proto != UpstreamProtocol::FastCgi {
                        diags.push(ConfigDiagnostic {
                            code: "W055".into(),
                            severity: DiagnosticSeverity::Warning,
                            field_path: format!("vhosts[{v_idx}].routes[{rt_idx}].handler.upstream"),
                            message: format!(
                                "FastCGI route references upstream '{upstream}' with protocol '{proto:?}' instead of 'fast_cgi'"
                            ),
                            hint: Some("Set protocol = \"fast_cgi\" on the [[upstreams]] pool to disable HTTP health probes".into()),
                        });
                    }
                }
            }
            _ => {}
        }

        for (rw_idx, rw) in route.rewrites.iter().enumerate() {
            if let Err(err) = Regex::new(&rw.pattern) {
                diags.push(ConfigDiagnostic {
                    code: "E055".into(),
                    severity: DiagnosticSeverity::Error,
                    field_path: format!(
                        "vhosts[{v_idx}].routes[{rt_idx}].rewrites[{rw_idx}].pattern"
                    ),
                    message: format!("Invalid route rewrite regex '{}': {err}", rw.pattern),
                    hint: None,
                });
            }
        }
    }
}

fn validate_cidr_list(field_path: &str, cidrs: &[String], diags: &mut Vec<ConfigDiagnostic>) {
    for (idx, cidr) in cidrs.iter().enumerate() {
        if !is_valid_cidr_or_ip(cidr) {
            diags.push(ConfigDiagnostic {
                code: "E021".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("{field_path}[{idx}]"),
                message: format!("Invalid IP or CIDR notation '{cidr}'"),
                hint: Some("Use IPv4/IPv6 CIDR e.g. '10.0.0.0/8' or '192.168.1.5'".into()),
            });
        }
    }
}

/// Checks whether a string is a valid IP address or `IP/prefix` CIDR specification.
pub fn is_valid_cidr_or_ip(s: &str) -> bool {
    if let Some((ip_part, prefix_part)) = s.split_once('/') {
        let Ok(ip) = ip_part.parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_part.parse::<u8>() else {
            return false;
        };
        match ip {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(_) => prefix <= 128,
        }
    } else {
        s.parse::<IpAddr>().is_ok()
    }
}
