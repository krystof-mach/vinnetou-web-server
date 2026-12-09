#![forbid(unsafe_code)]
//! Radix-tree (`matchit`) VHost router, compiled regex URL rewriter, and header manipulator.

use glob::Pattern;
use http::{HeaderName, HeaderValue};
use regex::Regex;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use vinnetou_config::{
    HeaderOp, HeaderRuleConfig, HeaderTarget, RewriteRuleConfig, RouteConfig, RouteHandlerConfig,
    SlowlorisConfig, TlsMode, VinnetouConfig, VirtualHostConfig,
};
use vinnetou_core::{Result, VinnetouError};
use vinnetou_security::{CompiledSecurityPolicy, IpCidr};

/// Pre-built `http::HeaderName`/`HeaderValue` security headers for zero-alloc Hyper responses.
#[derive(Clone)]
pub struct PrebuiltHttpSecHeaders {
    pub http: Vec<(HeaderName, HeaderValue)>,
    pub https: Vec<(HeaderName, HeaderValue)>,
    pub server_banner: Option<HeaderValue>,
}

impl PrebuiltHttpSecHeaders {
    pub fn from_policy(policy: &CompiledSecurityPolicy) -> Self {
        let to_pairs = |src: &[(&'static str, String)]| -> Vec<(HeaderName, HeaderValue)> {
            src.iter()
                .filter_map(|(k, v)| {
                    HeaderValue::from_str(v)
                        .ok()
                        .map(|hv| (HeaderName::from_static(k), hv))
                })
                .collect()
        };
        let server_banner = policy
            .server_banner
            .as_deref()
            .and_then(|b| HeaderValue::from_str(b).ok());
        Self {
            http: to_pairs(&policy.prebuilt_sec_headers_http),
            https: to_pairs(&policy.prebuilt_sec_headers_https),
            server_banner,
        }
    }
}

/// Compiled rewrite rule paired with its pre-compiled regex.
#[derive(Clone)]
pub struct CompiledRewrite {
    pub regex: Regex,
    pub replacement: String,
    pub redirect_status: Option<u16>,
    pub stop: bool,
}

/// Outcome of applying `RewriteEngine` to a request path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteOutcome {
    Unchanged(String),
    Rewritten(String),
    Redirect { location: String, status: u16 },
}

/// Pre-compiled Virtual Host router entry.
pub struct CompiledVhost {
    pub config: VirtualHostConfig,
    pub radix: matchit::Router<usize>,
    pub glob_routes: Vec<(Pattern, usize)>,
    pub rewrites: Vec<CompiledRewrite>,
    pub route_rewrites: Vec<Vec<CompiledRewrite>>,
    pub http_ports: Vec<u16>,
    pub https_ports: Vec<u16>,
    pub listen_ips: Vec<IpAddr>,
    pub security: CompiledSecurityPolicy,
    pub route_securities: Vec<Option<CompiledSecurityPolicy>>,
    pub prebuilt_sec: PrebuiltHttpSecHeaders,
    pub route_prebuilt_sec: Vec<Option<PrebuiltHttpSecHeaders>>,
    pub wildcard_dot_suffixes: Vec<String>,
    pub is_catchall_domain: bool,
    pub prebuilt_cache_control: Option<HeaderValue>,
    pub maintenance_allow: Vec<IpCidr>,
}

/// Multi-host Radix router compiled from `VinnetouConfig`.
pub struct RouterTable {
    global_http_port: u16,
    global_https_port: Option<u16>,
    pub global_security: CompiledSecurityPolicy,
    pub global_prebuilt_sec: PrebuiltHttpSecHeaders,
    pub trusted_proxies: Vec<IpCidr>,
    pub prometheus_allow_ips: Vec<IpCidr>,
    vhosts: Vec<CompiledVhost>,
}

/// Matched route resolution result.
pub struct RouteMatch<'a> {
    pub vhost_index: usize,
    pub vhost: &'a CompiledVhost,
    pub route: Option<&'a RouteConfig>,
    pub route_index: Option<usize>,
    pub params: BTreeMap<String, String>,
}

/// Zero-allocation borrowed split of a `Host` header into `(host, Option<port>)`.
#[inline]
pub fn split_host_port_borrowed(host_header: &str) -> (&str, Option<u16>) {
    let trimmed = host_header.trim();
    if trimmed.starts_with('[') {
        if let Some(end_bracket) = trimmed.find(']') {
            let host_part = &trimmed[..=end_bracket];
            let rest = &trimmed[end_bracket + 1..];
            let port = rest.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (host_part, port);
        }
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if !h.contains(':') {
            if let Ok(port) = p.parse::<u16>() {
                return (h, Some(port));
            }
        }
    }
    (trimmed, None)
}

/// Splits a `Host` header (IPv4, hostname, or bracketed IPv6) into `(lowercase_host, Option<port>)`.
pub fn split_host_port(host_header: &str) -> (String, Option<u16>) {
    let (h, p) = split_host_port_borrowed(host_header);
    (h.to_ascii_lowercase(), p)
}

impl RouterTable {
    /// Compiles all Virtual Hosts, `matchit` radix routes, glob extension routes,
    /// per-vhost port bindings, and regex rewrites into memory.
    pub fn compile(cfg: &VinnetouConfig) -> Result<Self> {
        let global_http_port = cfg
            .server
            .listen
            .parse::<std::net::SocketAddr>()
            .map(|a| a.port())
            .unwrap_or(8080);
        let global_https_port = cfg
            .server
            .https_listen
            .as_deref()
            .and_then(|s| s.parse::<std::net::SocketAddr>().ok())
            .map(|a| a.port());

        let mut vhosts = Vec::with_capacity(cfg.vhosts.len());
        let global_security = CompiledSecurityPolicy::compile(cfg.security.clone());
        let global_prebuilt_sec = PrebuiltHttpSecHeaders::from_policy(&global_security);
        let trusted_proxies: Vec<IpCidr> = cfg
            .server
            .trusted_proxies
            .iter()
            .filter_map(|s| IpCidr::parse(s).ok())
            .collect();
        let prometheus_allow_ips: Vec<IpCidr> = cfg
            .observability
            .prometheus
            .allow_ips
            .iter()
            .filter_map(|s| IpCidr::parse(s).ok())
            .collect();

        for vh in &cfg.vhosts {
            let effective_tls_mode = vh.tls.as_ref().map(|t| t.mode).unwrap_or(cfg.tls.mode);
            let (http_ports, https_ports) = if vh.has_custom_ports() {
                (
                    vh.effective_http_ports(),
                    if effective_tls_mode != TlsMode::Off {
                        vh.effective_https_ports()
                    } else {
                        Vec::new()
                    },
                )
            } else {
                (
                    vec![global_http_port],
                    if effective_tls_mode != TlsMode::Off {
                        global_https_port.into_iter().collect()
                    } else {
                        Vec::new()
                    },
                )
            };

            let mut radix = matchit::Router::new();
            let mut glob_routes = Vec::new();
            let mut route_rewrites = Vec::with_capacity(vh.routes.len());
            let mut route_securities = Vec::with_capacity(vh.routes.len());
            let vh_base_sec = match vh.security {
                Some(ref ov) => cfg.security.merged_with(ov),
                None => cfg.security.clone(),
            };
            let vh_security = CompiledSecurityPolicy::compile(vh_base_sec.clone());
            let maintenance_allow: Vec<IpCidr> = vh
                .maintenance
                .as_ref()
                .map(|m| {
                    m.allow_ips
                        .iter()
                        .filter_map(|s| IpCidr::parse(s).ok())
                        .collect()
                })
                .unwrap_or_default();

            for (r_idx, route) in vh.routes.iter().enumerate() {
                if !route.path.contains('{') && route.path.contains('*') {
                    let pattern = Pattern::new(&route.path).map_err(|e| {
                        VinnetouError::Config(format!(
                            "Invalid glob route pattern '{}' in vhost '{}': {e}",
                            route.path, vh.id
                        ))
                    })?;
                    glob_routes.push((pattern, r_idx));
                } else {
                    radix.insert(&route.path, r_idx).map_err(|e| {
                        VinnetouError::Config(format!(
                            "Radix router conflict on path '{}' in vhost '{}': {e}",
                            route.path, vh.id
                        ))
                    })?;
                }
                route_rewrites.push(compile_rewrites(&route.rewrites)?);
                route_securities.push(
                    route
                        .security
                        .as_ref()
                        .map(|ov| CompiledSecurityPolicy::compile(vh_base_sec.merged_with(ov))),
                );
            }

            let rewrites = compile_rewrites(&vh.rewrites)?;
            let listen_ips = vh.effective_bind_ips();
            let prebuilt_sec = PrebuiltHttpSecHeaders::from_policy(&vh_security);
            let route_prebuilt_sec: Vec<Option<PrebuiltHttpSecHeaders>> = route_securities
                .iter()
                .map(|opt| opt.as_ref().map(PrebuiltHttpSecHeaders::from_policy))
                .collect();
            let wildcard_dot_suffixes: Vec<String> = vh
                .domains
                .iter()
                .filter_map(|d| d.strip_prefix("*.").map(|s| format!(".{}", s.to_ascii_lowercase())))
                .collect();
            let is_catchall_domain =
                vh.domains.is_empty() || vh.domains.iter().any(|d| d == "*");
            let prebuilt_cache_control = vh.static_max_age_secs.and_then(|max_age| {
                let s = if vh.immutable_assets {
                    format!("public, max-age={max_age}, immutable")
                } else {
                    format!("public, max-age={max_age}")
                };
                HeaderValue::from_str(&s).ok()
            });
            vhosts.push(CompiledVhost {
                config: vh.clone(),
                radix,
                glob_routes,
                rewrites,
                route_rewrites,
                http_ports,
                https_ports,
                listen_ips,
                security: vh_security,
                route_securities,
                prebuilt_sec,
                route_prebuilt_sec,
                wildcard_dot_suffixes,
                is_catchall_domain,
                prebuilt_cache_control,
                maintenance_allow,
            });
        }

        Ok(Self {
            global_http_port,
            global_https_port,
            global_security,
            global_prebuilt_sec,
            trusted_proxies,
            prometheus_allow_ips,
            vhosts,
        })
    }

    #[inline]
    pub fn global_http_port(&self) -> u16 {
        self.global_http_port
    }

    #[inline]
    pub fn global_https_port(&self) -> Option<u16> {
        self.global_https_port
    }

    /// Computes initial Slowloris config & whether any vhost on `(listener_port, is_tls)` overrides it to enabled,
    /// without parsing socket addresses or allocating `Vec`s per TCP accept.
    pub fn port_slowloris_profile(&self, listener_port: u16, is_tls: bool) -> (SlowlorisConfig, bool) {
        let mut count = 0usize;
        let mut single_override: Option<&SlowlorisConfig> = None;
        let mut any_enabled_override = false;

        for vh in &self.vhosts {
            let uses_port = if is_tls {
                vh.https_ports.contains(&listener_port)
            } else {
                vh.http_ports.contains(&listener_port)
            };
            if !uses_port {
                continue;
            }
            count += 1;
            let ov = vh
                .config
                .security
                .as_ref()
                .and_then(|s| s.slowloris_protection.as_ref());
            if let Some(sl) = ov {
                if count == 1 {
                    single_override = Some(sl);
                }
                if sl.enabled {
                    any_enabled_override = true;
                }
            }
        }

        let initial = if count == 1 {
            single_override
                .cloned()
                .unwrap_or_else(|| self.global_security.config.slowloris_protection.clone())
        } else {
            self.global_security.config.slowloris_protection.clone()
        };
        (initial, any_enabled_override)
    }

    /// Resolves Virtual Host and route for a `(host_header, path, method)` tuple without port filter.
    pub fn resolve<'a>(&'a self, host: &str, path: &str, method: &str) -> Option<RouteMatch<'a>> {
        self.resolve_on_port(host, path, method, None, None)
    }

    /// Resolves Virtual Host and route for `(host_header, path, method)` scoped to a listener port and TLS state.
    pub fn resolve_on_port<'a>(
        &'a self,
        host: &str,
        path: &str,
        method: &str,
        local_port: Option<u16>,
        is_tls: Option<bool>,
    ) -> Option<RouteMatch<'a>> {
        let (vhost_index, vh) = self.resolve_vhost_on_port_idx(host, local_port, is_tls)?;

        // Check radix router first (holding aside generic catch-all `/{*rest}` so extension globs like `*.php` win)
        let radix_match = vh.radix.at(path).ok().and_then(|matched| {
            let route_idx = *matched.value;
            let route = &vh.config.routes[route_idx];
            if method_allowed(route, method) {
                let params: BTreeMap<String, String> = matched
                    .params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                Some((route_idx, route, params))
            } else {
                None
            }
        });

        let is_catchall_radix = radix_match
            .as_ref()
            .is_some_and(|(_, rt, _)| rt.path == "/{*rest}");

        if let Some((route_idx, route, params)) = radix_match.as_ref() {
            if !is_catchall_radix {
                return Some(RouteMatch {
                    vhost_index,
                    vhost: vh,
                    route: Some(route),
                    route_index: Some(*route_idx),
                    params: params.clone(),
                });
            }
        }

        if let Some((route_idx, route)) = self.match_glob_route(vh, path, method) {
            return Some(RouteMatch {
                vhost_index,
                vhost: vh,
                route: Some(route),
                route_index: Some(route_idx),
                params: BTreeMap::new(),
            });
        }

        if let Some((route_idx, route, params)) = radix_match {
            return Some(RouteMatch {
                vhost_index,
                vhost: vh,
                route: Some(route),
                route_index: Some(route_idx),
                params,
            });
        }

        Some(RouteMatch {
            vhost_index,
            vhost: vh,
            route: None,
            route_index: None,
            params: BTreeMap::new(),
        })
    }

    fn match_glob_route<'a>(
        &self,
        vh: &'a CompiledVhost,
        path: &str,
        method: &str,
    ) -> Option<(usize, &'a RouteConfig)> {
        if vh.glob_routes.is_empty() {
            return None;
        }
        let trimmed = path.trim_start_matches('/');
        for (pat, r_idx) in &vh.glob_routes {
            let route = &vh.config.routes[*r_idx];
            if !method_allowed(route, method) {
                continue;
            }
            if pat.matches(path) || pat.matches(trimmed) {
                return Some((*r_idx, route));
            }
            if path.ends_with('/') {
                if let Some(candidate) = self.directory_glob_candidate(vh, route, path, pat) {
                    if pat.matches(&candidate) || pat.matches(candidate.trim_start_matches('/')) {
                        return Some((*r_idx, route));
                    }
                }
            }
        }
        None
    }

    fn directory_glob_candidate(
        &self,
        vh: &CompiledVhost,
        route: &RouteConfig,
        dir_path: &str,
        pat: &Pattern,
    ) -> Option<String> {
        let index_script = match &route.handler {
            RouteHandlerConfig::FastCgi { index_script, .. } => index_script.as_deref(),
            _ => None,
        };
        let root_dir = match &route.handler {
            RouteHandlerConfig::FastCgi { document_root, .. } => {
                document_root.as_deref().or(vh.config.root_dir.as_deref())
            }
            _ => vh.config.root_dir.as_deref(),
        };

        if let Some(root) = root_dir {
            let root_p = Path::new(root);
            if root_p.exists() {
                let rel_dir = dir_path.trim_start_matches('/');
                let target_dir = if rel_dir.is_empty() {
                    root_p.to_path_buf()
                } else {
                    root_p.join(rel_dir)
                };
                if target_dir.is_dir() {
                    for idx in &vh.config.index_files {
                        if target_dir.join(idx).is_file() {
                            let cand = format!("{dir_path}{idx}");
                            return if pat.matches(&cand) || pat.matches(cand.trim_start_matches('/')) {
                                Some(cand)
                            } else {
                                None
                            };
                        }
                    }
                    if let Some(script) = index_script {
                        if target_dir.join(script).is_file() {
                            return Some(format!("{dir_path}{script}"));
                        }
                    }
                    if vh.config.autoindex.enabled {
                        return None;
                    }
                }
            }
        }

        if let Some(script) = index_script {
            return Some(format!("{dir_path}{script}"));
        }
        for idx in &vh.config.index_files {
            let cand = format!("{dir_path}{idx}");
            if pat.matches(&cand) || pat.matches(cand.trim_start_matches('/')) {
                return Some(cand);
            }
        }
        None
    }

    /// Resolves Virtual Host by exact host, wildcard host, or fallback without port filter.
    pub fn resolve_vhost(&self, host_header: &str) -> Option<&CompiledVhost> {
        self.resolve_vhost_on_port(host_header, None, None)
    }

    /// Resolves Virtual Host scoped strictly to `(local_port, is_tls)` with zero heap allocations.
    /// A request on a port never falls back to a vhost configured only for a different port.
    pub fn resolve_vhost_on_port(
        &self,
        host_header: &str,
        local_port: Option<u16>,
        is_tls: Option<bool>,
    ) -> Option<&CompiledVhost> {
        self.resolve_vhost_on_port_idx(host_header, local_port, is_tls)
            .map(|(_, vh)| vh)
    }

    fn resolve_vhost_on_port_idx(
        &self,
        host_header: &str,
        local_port: Option<u16>,
        is_tls: Option<bool>,
    ) -> Option<(usize, &CompiledVhost)> {
        let (host_only, host_port) = split_host_port_borrowed(host_header);
        if let (Some(lp), Some(hp)) = (local_port, host_port) {
            if lp != hp {
                return None;
            }
        }

        let effective_port = local_port.or(host_port);
        let host_bytes = host_only.as_bytes();
        let mut first_eligible: Option<(usize, &CompiledVhost)> = None;

        // 1. Exact domain match (single scan also captures first_eligible)
        for (idx, vh) in self.vhosts.iter().enumerate() {
            if !self.vhost_accepts_port(vh, effective_port, is_tls) {
                continue;
            }
            if first_eligible.is_none() {
                first_eligible = Some((idx, vh));
            }
            if vh
                .config
                .domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(host_only))
            {
                return Some((idx, vh));
            }
        }

        first_eligible?;

        // 2. Wildcard domain match (`*.example.com`)
        for (idx, vh) in self.vhosts.iter().enumerate() {
            if !self.vhost_accepts_port(vh, effective_port, is_tls) {
                continue;
            }
            for sfx in &vh.wildcard_dot_suffixes {
                let sfx_bytes = sfx.as_bytes();
                if host_bytes.len() > sfx_bytes.len()
                    && host_bytes[host_bytes.len() - sfx_bytes.len()..]
                        .eq_ignore_ascii_case(sfx_bytes)
                    && !host_bytes[..host_bytes.len() - sfx_bytes.len()].contains(&b'.')
                {
                    return Some((idx, vh));
                }
            }
        }

        // 3. Explicit catch-all (`*` or empty domains list)
        for (idx, vh) in self.vhosts.iter().enumerate() {
            if self.vhost_accepts_port(vh, effective_port, is_tls) && vh.is_catchall_domain {
                return Some((idx, vh));
            }
        }

        // 4. Only preserve implicit fallback when no explicit port is bound (legacy/unit path)
        if local_port.is_none() && host_port.is_none() {
            return first_eligible;
        }

        None
    }

    fn vhost_accepts_port(
        &self,
        vh: &CompiledVhost,
        effective_port: Option<u16>,
        is_tls: Option<bool>,
    ) -> bool {
        match (effective_port, is_tls) {
            (Some(p), Some(false)) => vh.http_ports.contains(&p),
            (Some(p), Some(true)) => vh.https_ports.contains(&p),
            (Some(p), None) => vh.http_ports.contains(&p) || vh.https_ports.contains(&p),
            (None, Some(false)) => vh.http_ports.contains(&self.global_http_port),
            (None, Some(true)) => self
                .global_https_port
                .map(|gp| vh.https_ports.contains(&gp))
                .unwrap_or(!vh.config.has_custom_ports()),
            (None, None) => !vh.config.has_custom_ports(),
        }
    }
}

fn method_allowed(route: &RouteConfig, method: &str) -> bool {
    route.methods.is_empty()
        || route
            .methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(method))
}

/// Compiles rewrite rules into regex matchers.
pub fn compile_rewrites(rules: &[RewriteRuleConfig]) -> Result<Vec<CompiledRewrite>> {
    rules
        .iter()
        .map(|r| {
            let regex = Regex::new(&r.pattern).map_err(|e| {
                VinnetouError::Config(format!("Invalid rewrite regex '{}': {e}", r.pattern))
            })?;
            Ok(CompiledRewrite {
                regex,
                replacement: r.replacement.clone(),
                redirect_status: r.redirect_status,
                stop: r.stop,
            })
        })
        .collect()
}

/// Applies compiled regex rewrite rules sequentially to a path.
pub fn apply_rewrites(rules: &[CompiledRewrite], initial_path: &str) -> RewriteOutcome {
    let mut current = initial_path.to_string();
    let mut changed = false;

    for rule in rules {
        if rule.regex.is_match(&current) {
            let rewritten = rule
                .regex
                .replace(&current, rule.replacement.as_str())
                .into_owned();
            if let Some(status) = rule.redirect_status {
                return RewriteOutcome::Redirect {
                    location: rewritten,
                    status,
                };
            }
            current = rewritten;
            changed = true;
            if rule.stop {
                break;
            }
        }
    }

    if changed {
        RewriteOutcome::Rewritten(current)
    } else {
        RewriteOutcome::Unchanged(current)
    }
}

/// Applies `HeaderRuleConfig` rules targeting either request or response headers.
pub fn apply_header_rules(
    rules: &[HeaderRuleConfig],
    target: HeaderTarget,
    headers: &mut BTreeMap<String, String>,
) {
    for rule in rules {
        if rule.target != target {
            continue;
        }
        if let Some(ref cond) = rule.condition_header {
            let cond_lower = cond.to_ascii_lowercase();
            if !headers.contains_key(&cond_lower) {
                continue;
            }
        }
        let key = rule.name.to_ascii_lowercase();
        let val = rule.value.clone().unwrap_or_default();
        match rule.op {
            HeaderOp::Set => {
                headers.insert(key, val);
            }
            HeaderOp::Add => {
                headers.entry(key).or_insert(val);
            }
            HeaderOp::Append => {
                headers
                    .entry(key)
                    .and_modify(|existing| {
                        existing.push_str(", ");
                        existing.push_str(&val);
                    })
                    .or_insert(val);
            }
            HeaderOp::Unset => {
                headers.remove(&key);
            }
        }
    }
}
