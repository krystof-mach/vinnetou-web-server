#![forbid(unsafe_code)]
//! Apache2 (`apache2.conf` / `httpd.conf` / `.htaccess`) to `vinnetou.toml` migration transpiler.

use crate::model::{
    AuthConfig, AutoIndexConfig, BackendServerConfig, CompressionConfig,
    DirectoryOverrideConfig, HeaderOp, HeaderRuleConfig, HeaderTarget, LoadBalanceStrategy,
    RewriteRuleConfig, RouteConfig, RouteHandlerConfig, SecurityOverrideConfig, TlsMode,
    TlsSection, UpstreamPoolConfig, UpstreamProtocol, VinnetouConfig, VirtualHostConfig,
};
use serde::{Deserialize, Serialize};
use vinnetou_core::Result;

/// Unsupported or partial Apache directive flagged during migration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MigrationWarning {
    pub line: usize,
    pub directive: String,
    pub reason: String,
}

/// Complete output of the Apache2 migration transpiler.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MigrationResult {
    pub config: VinnetouConfig,
    pub toml_output: String,
    pub converted_directives: usize,
    pub warnings: Vec<MigrationWarning>,
}

#[derive(Debug, Clone)]
enum BlockScope {
    Global,
    VirtualHost(usize),
    ProxyBalancer(usize),
    DirectoryOrLocation(Option<usize>),
}

/// Parses an Apache2 / httpd config (`apache2.conf`, sites-enabled vhosts) and translates it
/// into a strongly-typed `VinnetouConfig` + formatted `vinnetou.toml` + migration warnings.
pub fn migrate_apache_config(apache_src: &str) -> Result<MigrationResult> {
    let mut cfg = VinnetouConfig::default();
    cfg.vhosts.clear();

    let mut stack: Vec<BlockScope> = vec![BlockScope::Global];
    let mut warnings = Vec::new();
    let mut converted_directives = 0usize;

    for (idx, raw_line) in apache_src.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        // Handle block openings / closings
        if line.starts_with("</") && line.ends_with('>') {
            if stack.len() > 1 {
                stack.pop();
            }
            continue;
        }

        if line.starts_with('<') && line.ends_with('>') {
            let inner = &line[1..line.len() - 1].trim();
            let parts = tokenize_apache_args(inner);
            let tag = parts.first().map(|s| s.to_ascii_lowercase()).unwrap_or_default();
            match tag.as_str() {
                "virtualhost" => {
                    let vhost_idx = cfg.vhosts.len();
                    let mut vh = VirtualHostConfig {
                        id: format!("apache_vhost_{}", vhost_idx + 1),
                        domains: Vec::new(),
                        ..VirtualHostConfig::default()
                    };
                    if let Some(arg) = parts.get(1) {
                        if let Some((ip, _port)) = arg.rsplit_once(':') {
                            if ip != "*" && ip != "_default_" {
                                vh.listen_ips.push(ip.to_string());
                            }
                        }
                    }
                    cfg.vhosts.push(vh);
                    stack.push(BlockScope::VirtualHost(vhost_idx));
                    converted_directives += 1;
                }
                "proxy" => {
                    let target = parts.get(1).cloned().unwrap_or_default();
                    let pool_name = target
                        .strip_prefix("balancer://")
                        .unwrap_or(&target)
                        .trim_end_matches('/')
                        .to_string();
                    let pool_idx = cfg.upstreams.len();
                    cfg.upstreams.push(UpstreamPoolConfig {
                        name: if pool_name.is_empty() {
                            format!("balancer_{pool_idx}")
                        } else {
                            pool_name
                        },
                        protocol: UpstreamProtocol::Http1,
                        strategy: LoadBalanceStrategy::RoundRobin,
                        ..UpstreamPoolConfig::default()
                    });
                    stack.push(BlockScope::ProxyBalancer(pool_idx));
                    converted_directives += 1;
                }
                "directory" | "location" | "locationmatch" | "filesmatch" => {
                    let current_vh = find_current_vhost(&stack);
                    stack.push(BlockScope::DirectoryOrLocation(current_vh));
                    converted_directives += 1;
                }
                "ifmodule" => {
                    let current_vh = find_current_vhost(&stack);
                    stack.push(BlockScope::DirectoryOrLocation(current_vh));
                }
                other => {
                    warnings.push(MigrationWarning {
                        line: line_no,
                        directive: line.to_string(),
                        reason: format!("Unsupported Apache container block '<{other}>'"),
                    });
                    let current_vh = find_current_vhost(&stack);
                    stack.push(BlockScope::DirectoryOrLocation(current_vh));
                }
            }
            continue;
        }

        let tokens = tokenize_apache_args(line);
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_ascii_lowercase();
        let args = &tokens[1..];

        let scope = stack.last().cloned().unwrap_or(BlockScope::Global);
        let active_vhost_idx = find_current_vhost(&stack);

        match (&scope, directive.as_str()) {
            (BlockScope::ProxyBalancer(pool_idx), "balancermember") => {
                if let Some(addr) = args.first() {
                    let clean = strip_scheme(addr);
                    let weight = args
                        .iter()
                        .find_map(|a| a.strip_prefix("loadfactor="))
                        .and_then(|w| w.parse::<u32>().ok())
                        .unwrap_or(1);
                    if let Some(pool) = cfg.upstreams.get_mut(*pool_idx) {
                        pool.servers.push(BackendServerConfig {
                            address: clean,
                            weight,
                            enabled: true,
                        });
                        converted_directives += 1;
                    }
                }
            }
            (BlockScope::ProxyBalancer(pool_idx), "proxyset") => {
                if let Some(pool) = cfg.upstreams.get_mut(*pool_idx) {
                    for a in args {
                        if let Some(lb) = a.strip_prefix("lbmethod=") {
                            pool.strategy = match lb {
                                "bybusyness" => LoadBalanceStrategy::LeastConnections,
                                "bytraffic" => LoadBalanceStrategy::Weighted,
                                _ => LoadBalanceStrategy::RoundRobin,
                            };
                            converted_directives += 1;
                        }
                    }
                }
            }
            (_, "listen") => {
                if let Some(addr) = args.first() {
                    let listen_str = if addr.contains(':') {
                        addr.clone()
                    } else {
                        format!("0.0.0.0:{addr}")
                    };
                    if listen_str.ends_with(":443") || listen_str.ends_with(":8443") {
                        cfg.server.https_listen = Some(listen_str);
                    } else {
                        cfg.server.listen = listen_str;
                    }
                    converted_directives += 1;
                }
            }
            (_, "servername") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                if let Some(name) = args.first() {
                    vh.domains.push(name.clone());
                    vh.id = sanitize_id(name);
                    converted_directives += 1;
                }
            }
            (_, "serveralias") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                vh.domains.extend(args.iter().cloned());
                converted_directives += 1;
            }
            (_, "documentroot") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                if let Some(root) = args.first() {
                    vh.root_dir = Some(root.clone());
                    converted_directives += 1;
                }
            }
            (_, "directoryindex") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                vh.index_files = args.to_vec();
                converted_directives += 1;
            }
            (_, "sslengine") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                let on = args
                    .first()
                    .map(|v| v.eq_ignore_ascii_case("on"))
                    .unwrap_or(false);
                let tls = vh.tls.get_or_insert_with(TlsSection::default);
                tls.mode = if on { TlsMode::Custom } else { TlsMode::Off };
                converted_directives += 1;
            }
            (_, "sslcertificatefile") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                if let Some(file) = args.first() {
                    let tls = vh.tls.get_or_insert_with(TlsSection::default);
                    tls.mode = TlsMode::Custom;
                    tls.custom.cert_file = Some(file.clone());
                    converted_directives += 1;
                }
            }
            (_, "sslcertificatekeyfile") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                if let Some(file) = args.first() {
                    let tls = vh.tls.get_or_insert_with(TlsSection::default);
                    tls.mode = TlsMode::Custom;
                    tls.custom.key_file = Some(file.clone());
                    converted_directives += 1;
                }
            }
            (_, "sslcacertificatefile") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                if let Some(file) = args.first() {
                    let tls = vh.tls.get_or_insert_with(TlsSection::default);
                    tls.custom.client_ca_file = Some(file.clone());
                    converted_directives += 1;
                }
            }
            (_, "proxypass") => {
                if args.len() >= 2 {
                    let path = args[0].clone();
                    let target = args[1].clone();
                    let upstream_ref = if let Some(b) = target.strip_prefix("balancer://") {
                        b.trim_end_matches('/').to_string()
                    } else if target.starts_with("fcgi://") || target.starts_with("unix:") {
                        let pool_name = register_inline_pool(
                            &mut cfg,
                            &target,
                            UpstreamProtocol::FastCgi,
                        );
                        let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                        vh.routes.push(RouteConfig {
                            path: normalize_matchit_path(&path),
                            methods: Vec::new(),
                            handler: RouteHandlerConfig::FastCgi {
                                upstream: pool_name,
                                document_root: vh.root_dir.clone(),
                                index_script: Some("index.php".to_string()),
                            },
                            rewrites: Vec::new(),
                            headers: Vec::new(),
                            security: None,
                            cors: None,
                            cache_ttl_secs: None,
                            lua_script: None,
                        });
                        converted_directives += 1;
                        continue;
                    } else {
                        let proto = if target.starts_with("ws://") || target.starts_with("wss://")
                        {
                            UpstreamProtocol::WebSocket
                        } else {
                            UpstreamProtocol::Http1
                        };
                        register_inline_pool(&mut cfg, &target, proto)
                    };

                    let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                    vh.routes.push(RouteConfig {
                        path: normalize_matchit_path(&path),
                        methods: Vec::new(),
                        handler: RouteHandlerConfig::Proxy {
                            upstream: upstream_ref,
                            strip_prefix: None,
                            preserve_host: true,
                            websocket: target.starts_with("ws"),
                        },
                        rewrites: Vec::new(),
                        headers: Vec::new(),
                        security: None,
                        cors: None,
                        cache_ttl_secs: None,
                        lua_script: None,
                    });
                    converted_directives += 1;
                }
            }
            (_, "proxypassreverse" | "proxypreservehost" | "rewriteengine") => {
                converted_directives += 1;
            }
            (_, "rewriterule") => {
                if let Some(rule) = parse_rewrite_rule(args) {
                    let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                    vh.rewrites.push(rule);
                    converted_directives += 1;
                } else {
                    warnings.push(MigrationWarning {
                        line: line_no,
                        directive: line.to_string(),
                        reason: "Could not parse RewriteRule arguments".into(),
                    });
                }
            }
            (_, "rewritecond") => {
                warnings.push(MigrationWarning {
                    line: line_no,
                    directive: line.to_string(),
                    reason: "RewriteCond requires manual condition review in route/Lua rules".into(),
                });
            }
            (_, "header" | "requestheader") => {
                let target = if directive == "requestheader" {
                    HeaderTarget::Request
                } else {
                    HeaderTarget::Response
                };
                if let Some(rule) = parse_header_rule(target, args) {
                    let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                    vh.headers.push(rule);
                    converted_directives += 1;
                } else {
                    warnings.push(MigrationWarning {
                        line: line_no,
                        directive: line.to_string(),
                        reason: "Unsupported Header operation".into(),
                    });
                }
            }
            (_, "errordocument") => {
                if args.len() >= 2 {
                    if let Ok(code) = args[0].parse::<u16>() {
                        let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                        vh.error_pages.insert(code.to_string(), args[1].clone());
                        converted_directives += 1;
                    }
                }
            }
            (_, "options") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                for opt in args {
                    if opt.eq_ignore_ascii_case("+Indexes") || opt.eq_ignore_ascii_case("Indexes") {
                        vh.autoindex.enabled = true;
                        converted_directives += 1;
                    } else if opt.eq_ignore_ascii_case("-Indexes") {
                        vh.autoindex.enabled = false;
                        converted_directives += 1;
                    }
                }
            }
            (_, "require") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                let sec = vh.security.get_or_insert_with(SecurityOverrideConfig::default);
                let auth = sec.auth.get_or_insert_with(AuthConfig::default);
                apply_require_directive(args, auth);
                converted_directives += 1;
            }
            (_, "sethandler") => {
                if let Some(handler_str) = args.first() {
                    if handler_str.contains("fcgi://") || handler_str.contains("php") {
                        let pool_name = register_inline_pool(
                            &mut cfg,
                            handler_str,
                            UpstreamProtocol::FastCgi,
                        );
                        let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                        vh.routes.push(RouteConfig {
                            path: "/{*rest}".to_string(),
                            methods: Vec::new(),
                            handler: RouteHandlerConfig::FastCgi {
                                upstream: pool_name,
                                document_root: vh.root_dir.clone(),
                                index_script: Some("index.php".to_string()),
                            },
                            rewrites: Vec::new(),
                            headers: Vec::new(),
                            security: None,
                            cors: None,
                            cache_ttl_secs: None,
                            lua_script: None,
                        });
                        converted_directives += 1;
                    }
                }
            }
            (_, "addoutputfilterbytype") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                vh.compression = CompressionConfig::default();
                vh.compression.enabled = true;
                converted_directives += 1;
            }
            (_, "allowoverride") => {
                let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                vh.allow_directory_overrides = !args
                    .first()
                    .map(|a| a.eq_ignore_ascii_case("none"))
                    .unwrap_or(false);
                converted_directives += 1;
            }
            (_, "fallbackresource") => {
                if let Some(target) = args.first() {
                    let vh = ensure_vhost(&mut cfg, active_vhost_idx);
                    let normalized = if target.starts_with('/') || target.starts_with('=') {
                        target.clone()
                    } else {
                        format!("/{target}")
                    };
                    vh.try_files = vec!["$uri".into(), "$uri/".into(), normalized];
                    converted_directives += 1;
                }
            }
            _ => {
                warnings.push(MigrationWarning {
                    line: line_no,
                    directive: line.to_string(),
                    reason: format!("Directive '{directive}' has no automatic mapping; review manually"),
                });
            }
        }
    }

    if cfg.vhosts.is_empty() {
        cfg.vhosts.push(VirtualHostConfig::default());
    }

    let toml_output = cfg.to_toml_string()?;
    Ok(MigrationResult {
        config: cfg,
        toml_output,
        converted_directives,
        warnings,
    })
}

/// Parses an Apache `.htaccess` file directly into Vinnetou's in-memory `DirectoryOverrideConfig`.
pub fn parse_htaccess_overrides(htaccess_src: &str) -> Result<DirectoryOverrideConfig> {
    let mut ov = DirectoryOverrideConfig::default();
    let mut auth = AuthConfig::default();
    let mut has_auth = false;

    for raw_line in htaccess_src.lines() {
        let line = strip_comment(raw_line).trim();
        if line.is_empty() || line.starts_with('<') {
            continue;
        }
        let tokens = tokenize_apache_args(line);
        if tokens.is_empty() {
            continue;
        }
        let directive = tokens[0].to_ascii_lowercase();
        let args = &tokens[1..];
        match directive.as_str() {
            "rewriterule" => {
                if let Some(rule) = parse_rewrite_rule(args) {
                    ov.rewrites.push(rule);
                }
            }
            "header" | "requestheader" => {
                let target = if directive == "requestheader" {
                    HeaderTarget::Request
                } else {
                    HeaderTarget::Response
                };
                if let Some(rule) = parse_header_rule(target, args) {
                    ov.headers.push(rule);
                }
            }
            "options" => {
                for opt in args {
                    if opt.eq_ignore_ascii_case("+Indexes") || opt.eq_ignore_ascii_case("Indexes") {
                        let ai = ov.autoindex.get_or_insert_with(AutoIndexConfig::default);
                        ai.enabled = true;
                    } else if opt.eq_ignore_ascii_case("-Indexes") {
                        let ai = ov.autoindex.get_or_insert_with(AutoIndexConfig::default);
                        ai.enabled = false;
                    }
                }
            }
            "require" => {
                has_auth = true;
                apply_require_directive(args, &mut auth);
            }
            _ => {}
        }
    }

    if has_auth {
        ov.security = Some(SecurityOverrideConfig {
            auth: Some(auth),
            ..SecurityOverrideConfig::default()
        });
    }

    Ok(ov)
}

fn find_current_vhost(stack: &[BlockScope]) -> Option<usize> {
    stack.iter().rev().find_map(|s| match s {
        BlockScope::VirtualHost(i) => Some(*i),
        BlockScope::DirectoryOrLocation(Some(i)) => Some(*i),
        _ => None,
    })
}

fn ensure_vhost(cfg: &mut VinnetouConfig, idx: Option<usize>) -> &mut VirtualHostConfig {
    match idx {
        Some(i) if i < cfg.vhosts.len() => &mut cfg.vhosts[i],
        _ => {
            if cfg.vhosts.is_empty() {
                cfg.vhosts.push(VirtualHostConfig::default());
            }
            &mut cfg.vhosts[0]
        }
    }
}

fn register_inline_pool(
    cfg: &mut VinnetouConfig,
    target: &str,
    protocol: UpstreamProtocol,
) -> String {
    let addr = strip_scheme(target);
    let pool_name = format!("upstream_{}", cfg.upstreams.len() + 1);
    cfg.upstreams.push(UpstreamPoolConfig {
        name: pool_name.clone(),
        protocol,
        strategy: LoadBalanceStrategy::RoundRobin,
        servers: vec![BackendServerConfig {
            address: addr,
            weight: 1,
            enabled: true,
        }],
        ..UpstreamPoolConfig::default()
    });
    pool_name
}

fn strip_scheme(raw: &str) -> String {
    let s = raw.trim().trim_matches('"');
    let without_proxy = s.strip_prefix("proxy:").unwrap_or(s);
    let core = without_proxy
        .split('|')
        .next()
        .unwrap_or(without_proxy)
        .trim();
    for prefix in [
        "http://",
        "https://",
        "ws://",
        "wss://",
        "fcgi://",
        "scgi://",
        "uwsgi://",
        "unix:",
    ] {
        if let Some(rest) = core.strip_prefix(prefix) {
            return rest.split('/').next().unwrap_or(rest).to_string();
        }
    }
    core.to_string()
}

fn normalize_matchit_path(path: &str) -> String {
    if path == "/" {
        "/".to_string()
    } else {
        let trimmed = path.trim_end_matches('/');
        format!("{trimmed}/{{*rest}}")
    }
}

fn parse_rewrite_rule(args: &[String]) -> Option<RewriteRuleConfig> {
    if args.len() < 2 {
        return None;
    }
    let pattern = args[0].clone();
    let replacement = args[1].clone();
    let mut redirect_status = None;
    let mut stop = true;

    if let Some(flags) = args.get(2) {
        let inner = flags.trim_matches(|c| c == '[' || c == ']');
        for flag in inner.split(',') {
            let f = flag.trim();
            if f.eq_ignore_ascii_case("R") || f.eq_ignore_ascii_case("R=302") {
                redirect_status = Some(302);
            } else if let Some(code_str) = f.strip_prefix("R=").or_else(|| f.strip_prefix("r=")) {
                redirect_status = code_str.parse::<u16>().ok().or(Some(302));
            } else if f.eq_ignore_ascii_case("L") {
                stop = true;
            }
        }
    }

    Some(RewriteRuleConfig {
        pattern,
        replacement,
        redirect_status,
        stop,
    })
}

fn parse_header_rule(target: HeaderTarget, args: &[String]) -> Option<HeaderRuleConfig> {
    if args.len() < 2 {
        return None;
    }
    let mut idx = 0;
    if args[0].eq_ignore_ascii_case("always") || args[0].eq_ignore_ascii_case("onsuccess") {
        idx += 1;
    }
    let op_str = args.get(idx)?.to_ascii_lowercase();
    let name = args.get(idx + 1)?.clone();
    let value = args.get(idx + 2).cloned();
    let op = match op_str.as_str() {
        "set" | "setifempty" => HeaderOp::Set,
        "add" => HeaderOp::Add,
        "append" | "merge" => HeaderOp::Append,
        "unset" => HeaderOp::Unset,
        _ => return None,
    };
    Some(HeaderRuleConfig {
        target,
        op,
        name,
        value,
        condition_header: None,
    })
}

fn apply_require_directive(args: &[String], auth: &mut AuthConfig) {
    if args.is_empty() {
        return;
    }
    let joined = args.join(" ").to_ascii_lowercase();
    if joined == "all denied" {
        auth.enabled = true;
        auth.ip_denylist.push("0.0.0.0/0".to_string());
    } else if args[0].eq_ignore_ascii_case("ip") {
        auth.enabled = true;
        auth.ip_allowlist.extend(args[1..].iter().cloned());
    } else if args[0].eq_ignore_ascii_case("not")
        && args.get(1).map(|s| s.eq_ignore_ascii_case("ip")).unwrap_or(false)
    {
        auth.enabled = true;
        auth.ip_denylist.extend(args[2..].iter().cloned());
    }
}

fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' if !in_quotes => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn tokenize_apache_args(line: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                in_quotes = !in_quotes;
            }
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

fn sanitize_id(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}
