#![forbid(unsafe_code)]
//! Compiler-style configuration diagnostics and validation engine (`vinnetou check`).

use crate::model::{RouteHandlerConfig, TlsMode, VinnetouConfig, VirtualHostConfig};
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
        } else if config.admin_ui.unix_socket.is_none() {
            diags.push(ConfigDiagnostic {
                code: "E011".into(),
                severity: DiagnosticSeverity::Error,
                field_path: "admin_ui.bind_addr".into(),
                message: format!("Invalid admin_ui.bind_addr '{}'", config.admin_ui.bind_addr),
                hint: Some("Use '127.0.0.1:9090'".into()),
            });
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

    validate_cidr_list("security.rate_limiting.exempt_cidrs", &config.security.rate_limiting.exempt_cidrs, &mut diags);
    validate_cidr_list("security.auth.ip_allowlist", &config.security.auth.ip_allowlist, &mut diags);
    validate_cidr_list("security.auth.ip_denylist", &config.security.auth.ip_denylist, &mut diags);

    // 4. Validate Upstream Pools
    let mut upstream_names = HashSet::new();
    for (idx, pool) in config.upstreams.iter().enumerate() {
        if !upstream_names.insert(pool.name.clone()) {
            diags.push(ConfigDiagnostic {
                code: "E030".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("upstreams[{idx}].name"),
                message: format!("Duplicate upstream pool name '{}'", pool.name),
                hint: None,
            });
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

    // 5. Validate Virtual Hosts, duplicate domains, routes, and rewrites
    let mut domain_owners: HashMap<String, String> = HashMap::new();
    for (v_idx, vhost) in config.vhosts.iter().enumerate() {
        validate_vhost(v_idx, vhost, &upstream_names, &mut domain_owners, &mut diags);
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

fn validate_vhost(
    v_idx: usize,
    vhost: &VirtualHostConfig,
    upstreams: &HashSet<String>,
    domain_owners: &mut HashMap<String, String>,
    diags: &mut Vec<ConfigDiagnostic>,
) {
    if vhost.domains.is_empty() && vhost.listen_ips.is_empty() {
        diags.push(ConfigDiagnostic {
            code: "W050".into(),
            severity: DiagnosticSeverity::Warning,
            field_path: format!("vhosts[{v_idx}].domains"),
            message: format!("VirtualHost '{}' has no domains or listen_ips", vhost.id),
            hint: Some("Add at least one hostname such as 'localhost' or '*'".into()),
        });
    }

    for domain in &vhost.domains {
        let lower = domain.to_ascii_lowercase();
        if let Some(prev_vhost) = domain_owners.insert(lower.clone(), vhost.id.clone()) {
            diags.push(ConfigDiagnostic {
                code: "W051".into(),
                severity: DiagnosticSeverity::Warning,
                field_path: format!("vhosts[{v_idx}].domains"),
                message: format!(
                    "Domain '{lower}' in vhost '{}' shadows earlier vhost '{prev_vhost}'",
                    vhost.id
                ),
                hint: Some("Ensure each domain maps to a unique VirtualHost".into()),
            });
        }
    }

    if let Some(ref tls) = vhost.tls {
        validate_tls_section(&format!("vhosts[{v_idx}].tls"), tls, diags);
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
        if !route.path.starts_with('/') {
            diags.push(ConfigDiagnostic {
                code: "E053".into(),
                severity: DiagnosticSeverity::Error,
                field_path: format!("vhosts[{v_idx}].routes[{rt_idx}].path"),
                message: format!("Route path '{}' must start with '/'", route.path),
                hint: None,
            });
        }

        match &route.handler {
            RouteHandlerConfig::Proxy { upstream, .. }
            | RouteHandlerConfig::FastCgi { upstream, .. } => {
                if !upstreams.contains(upstream) && !upstream.contains(':') {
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
