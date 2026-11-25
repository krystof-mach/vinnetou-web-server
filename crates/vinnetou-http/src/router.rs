#![forbid(unsafe_code)]
//! Radix-tree (`matchit`) VHost router, compiled regex URL rewriter, and header manipulator.

use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use vinnetou_config::{
    HeaderOp, HeaderRuleConfig, HeaderTarget, RewriteRuleConfig, RouteConfig, VinnetouConfig,
    VirtualHostConfig,
};
use vinnetou_core::{Result, VinnetouError};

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
    pub rewrites: Vec<CompiledRewrite>,
    pub route_rewrites: Vec<Vec<CompiledRewrite>>,
}

/// Multi-host Radix router compiled from `VinnetouConfig`.
pub struct RouterTable {
    exact_hosts: HashMap<String, usize>,
    wildcard_hosts: Vec<(String, usize)>,
    vhosts: Vec<CompiledVhost>,
}

/// Matched route resolution result.
pub struct RouteMatch<'a> {
    pub vhost: &'a CompiledVhost,
    pub route: Option<&'a RouteConfig>,
    pub route_index: Option<usize>,
    pub params: BTreeMap<String, String>,
}

impl RouterTable {
    /// Compiles all Virtual Hosts, `matchit` radix routes, and regex rewrites into memory.
    pub fn compile(cfg: &VinnetouConfig) -> Result<Self> {
        let mut exact_hosts = HashMap::new();
        let mut wildcard_hosts = Vec::new();
        let mut vhosts = Vec::with_capacity(cfg.vhosts.len());

        for (v_idx, vh) in cfg.vhosts.iter().enumerate() {
            for domain in &vh.domains {
                let lower = domain.to_ascii_lowercase();
                if let Some(suffix) = lower.strip_prefix("*.") {
                    wildcard_hosts.push((format!(".{suffix}"), v_idx));
                } else {
                    exact_hosts.insert(lower, v_idx);
                }
            }

            let mut radix = matchit::Router::new();
            let mut route_rewrites = Vec::with_capacity(vh.routes.len());
            for (r_idx, route) in vh.routes.iter().enumerate() {
                radix.insert(&route.path, r_idx).map_err(|e| {
                    VinnetouError::Config(format!(
                        "Radix router conflict on path '{}' in vhost '{}': {e}",
                        route.path, vh.id
                    ))
                })?;
                route_rewrites.push(compile_rewrites(&route.rewrites)?);
            }

            let rewrites = compile_rewrites(&vh.rewrites)?;
            vhosts.push(CompiledVhost {
                config: vh.clone(),
                radix,
                rewrites,
                route_rewrites,
            });
        }

        Ok(Self {
            exact_hosts,
            wildcard_hosts,
            vhosts,
        })
    }

    /// Resolves Virtual Host and Radix route for a `(host_header, path, method)` tuple.
    pub fn resolve<'a>(&'a self, host: &str, path: &str, method: &str) -> Option<RouteMatch<'a>> {
        let vh = self.resolve_vhost(host)?;
        if let Ok(matched) = vh.radix.at(path) {
            let route_idx = *matched.value;
            let route = &vh.config.routes[route_idx];
            if route.methods.is_empty()
                || route
                    .methods
                    .iter()
                    .any(|m| m.eq_ignore_ascii_case(method))
            {
                let params = matched
                    .params
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.to_string()))
                    .collect();
                return Some(RouteMatch {
                    vhost: vh,
                    route: Some(route),
                    route_index: Some(route_idx),
                    params,
                });
            }
        }

        Some(RouteMatch {
            vhost: vh,
            route: None,
            route_index: None,
            params: BTreeMap::new(),
        })
    }

    /// Resolves Virtual Host by exact host, wildcard host, or fallback to first vhost.
    pub fn resolve_vhost(&self, host_header: &str) -> Option<&CompiledVhost> {
        let host_only = host_header
            .split(':')
            .next()
            .unwrap_or(host_header)
            .to_ascii_lowercase();

        if let Some(&idx) = self.exact_hosts.get(&host_only) {
            return self.vhosts.get(idx);
        }
        for (suffix, idx) in &self.wildcard_hosts {
            if host_only.ends_with(suffix.as_str()) {
                return self.vhosts.get(*idx);
            }
        }
        if let Some(&idx) = self.exact_hosts.get("*") {
            return self.vhosts.get(idx);
        }
        self.vhosts.first()
    }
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
