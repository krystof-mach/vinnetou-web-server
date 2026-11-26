#![forbid(unsafe_code)]
//! Vinnetou Multi-Protocol HTTP/1.1, HTTP/2 & HTTP/3 Request Engine and Listeners.

use crate::cache::{EdgeMicroCache, StaticAssetCache};
use crate::htaccess_cache::DirectoryOverrideCache;
use crate::router::{apply_header_rules, apply_rewrites, split_host_port, RewriteOutcome, RouterTable};
use crate::static_files::{safe_resolve_path, serve_static_fast};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use vinnetou_config::{
    CorsConfig, HeaderTarget, RouteHandlerConfig, SlowlorisConfig, TlsMode, VinnetouConfig,
};
use vinnetou_core::{
    HotReloadEngine, Result, RuntimeGeneration, SecurityBlockEvent, TelemetryRegistry,
    VinnetouError,
};
use vinnetou_plugins::PluginManager;
use vinnetou_proxy::{forward_fastcgi_request, forward_http_request, BalancerRegistry};
use vinnetou_sdk::{HookDecision, HookStage, HttpRequestContext, HttpResponseContext};
use vinnetou_security::{
    evaluate_slowloris, resolve_real_client_ip, CompiledSecurityPolicy, HardeningDecision,
    SecurityShield, ShieldOutcome,
};
use vinnetou_tls::{build_rustls_server_config, DynamicSniResolver};

/// Structured access log record emitted asynchronously without blocking the request path.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccessLogEntry {
    pub timestamp: DateTime<Utc>,
    pub client_ip: String,
    pub host: String,
    pub method: String,
    pub uri: String,
    pub protocol: String,
    pub status: u16,
    pub bytes_sent: usize,
    pub latency_us: u64,
    pub user_agent: String,
    pub referer: String,
}

/// Complete HTTP response returned by `VinnetouServer::handle_http_request`.
#[derive(Debug, Clone)]
pub struct HttpServerResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

/// Zero-copy `Bytes`-backed HTTP response used on the live server hot path and benchmarks.
#[derive(Debug, Clone)]
pub struct BytesHttpServerResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Bytes,
}

/// Immutable compiled routing + configuration snapshot swapped lock-free on hot reload.
pub struct VinnetouRuntimeState {
    pub config: VinnetouConfig,
    pub router: RouterTable,
}

struct ActiveListener {
    tasks: Vec<JoinHandle<()>>,
}

/// Core multi-protocol Vinnetou HTTP/HTTPS/HTTP3 server orchestrator.
pub struct VinnetouServer {
    pub runtime: Arc<HotReloadEngine<VinnetouRuntimeState>>,
    pub tls_resolver: Arc<DynamicSniResolver>,
    pub security: Arc<SecurityShield>,
    pub balancers: Arc<BalancerRegistry>,
    pub plugins: Arc<PluginManager>,
    pub dir_cache: Arc<DirectoryOverrideCache>,
    pub static_cache: Arc<StaticAssetCache>,
    pub micro_cache: Arc<EdgeMicroCache>,
    pub telemetry: Arc<TelemetryRegistry>,
    access_log_tx: Option<mpsc::UnboundedSender<AccessLogEntry>>,
    active_listeners: Mutex<HashMap<(SocketAddr, bool), ActiveListener>>,
    listeners_active: AtomicBool,
    shutdown_rx: Mutex<Option<watch::Receiver<bool>>>,
    req_seq: AtomicU64,
}

impl VinnetouServer {
    /// Initializes all subsystems and pre-compiles routing, upstreams, and directory override caches.
    pub fn new(
        config: VinnetouConfig,
        tls_resolver: Arc<DynamicSniResolver>,
        plugins: Arc<PluginManager>,
        telemetry: Arc<TelemetryRegistry>,
        access_log_tx: Option<mpsc::UnboundedSender<AccessLogEntry>>,
    ) -> Result<Self> {
        let router = RouterTable::compile(&config)?;
        let balancers = Arc::new(BalancerRegistry::new_with_vhosts(
            &config.upstreams,
            &config.vhosts,
        ));
        let security = Arc::new(SecurityShield::new(Arc::clone(&telemetry)));
        let dir_cache = Arc::new(DirectoryOverrideCache::new());
        let static_cache = Arc::new(StaticAssetCache::new());
        let micro_cache = Arc::new(EdgeMicroCache::new());

        let roots: Vec<PathBuf> = config
            .vhosts
            .iter()
            .filter_map(|v| v.root_dir.as_ref().map(PathBuf::from))
            .collect();
        let _ = dir_cache.scan_roots(&roots);

        let toml_fp = config.to_toml_string().unwrap_or_default();
        let vhost_count = config.vhosts.len();
        let plugin_count = plugins.list_plugins().len();

        let runtime = Arc::new(HotReloadEngine::new(
            VinnetouRuntimeState { config, router },
            toml_fp.as_bytes(),
            vhost_count,
            plugin_count,
        ));

        Ok(Self {
            runtime,
            tls_resolver,
            security,
            balancers,
            plugins,
            dir_cache,
            static_cache,
            micro_cache,
            telemetry,
            access_log_tx,
            active_listeners: Mutex::new(HashMap::new()),
            listeners_active: AtomicBool::new(false),
            shutdown_rx: Mutex::new(None),
            req_seq: AtomicU64::new(1),
        })
    }

    /// Returns currently bound `(SocketAddr, is_tls)` listener addresses.
    pub fn active_listener_addrs(&self) -> Vec<(SocketAddr, bool)> {
        self.active_listeners.lock().keys().copied().collect()
    }

    /// Atomically swaps in a new `VinnetouConfig` with zero downtime (`ArcSwap`),
    /// dynamically adding/removing per-vhost port listeners if `serve_forever` is running.
    pub fn hot_reload(
        self: &Arc<Self>,
        new_config: VinnetouConfig,
        reason: &str,
    ) -> Result<RuntimeGeneration> {
        let router = RouterTable::compile(&new_config)?;
        self.tls_resolver.reload_from_config(&new_config)?;
        self.balancers
            .reload_with_vhosts(&new_config.upstreams, &new_config.vhosts);
        let _ = self.plugins.reload_from_config(&new_config.plugins);
        self.static_cache.clear();
        self.micro_cache.clear();

        let roots: Vec<PathBuf> = new_config
            .vhosts
            .iter()
            .filter_map(|v| v.root_dir.as_ref().map(PathBuf::from))
            .collect();
        let _ = self.dir_cache.scan_roots(&roots);

        let fp = new_config.to_toml_string().unwrap_or_default();
        let vhost_count = new_config.vhosts.len();
        let plugin_count = self.plugins.list_plugins().len();

        let gen = self.runtime.hot_swap(
            VinnetouRuntimeState {
                config: new_config.clone(),
                router,
            },
            fp.as_bytes(),
            vhost_count,
            plugin_count,
            reason,
        );

        if self.listeners_active.load(Ordering::Acquire) {
            self.sync_listeners(&new_config)?;
        }

        Ok(gen)
    }

    /// Processes a single logical HTTP request without listener port context.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_http_request(
        &self,
        client_ip: IpAddr,
        is_tls: bool,
        method: &str,
        raw_uri: &str,
        protocol: &str,
        req_headers: BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> HttpServerResponse {
        self.handle_http_request_on_port(
            client_ip,
            None,
            is_tls,
            method,
            raw_uri,
            protocol,
            req_headers,
            body,
        )
        .await
    }

    /// Processes a single logical HTTP request scoped to an optional listener `local_port`.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_http_request_on_port(
        &self,
        client_ip: IpAddr,
        local_port: Option<u16>,
        is_tls: bool,
        method: &str,
        raw_uri: &str,
        protocol: &str,
        req_headers: BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> HttpServerResponse {
        let res = self
            .handle_http_request_bytes(
                client_ip,
                local_port,
                is_tls,
                method,
                raw_uri,
                protocol,
                req_headers,
                body,
            )
            .await;
        HttpServerResponse {
            status: res.status,
            headers: res.headers,
            body: res.body.to_vec(),
        }
    }

    /// Zero-copy `Bytes` request pipeline with wait-free `load_guard()`, pre-compiled security,
    /// RAM static asset cache, edge micro-cache, `try_files`, CORS, maintenance mode, and real-IP.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_http_request_bytes(
        &self,
        peer_ip: IpAddr,
        local_port: Option<u16>,
        is_tls: bool,
        method: &str,
        raw_uri: &str,
        protocol: &str,
        mut req_headers: BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> BytesHttpServerResponse {
        let started = Instant::now();
        let snap = self.runtime.load_guard();
        let cfg = &snap.inner.config;
        let router = &snap.inner.router;

        let (raw_path, query) = match raw_uri.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (raw_uri, None),
        };
        let host: String = req_headers
            .get("host")
            .cloned()
            .or_else(|| {
                req_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                    .map(|(_, v)| v.clone())
            })
            .unwrap_or_else(|| "localhost".to_string());

        let client_ip = resolve_real_client_ip(
            peer_ip,
            &router.trusted_proxies,
            &cfg.server.real_ip_header,
            &req_headers,
        );

        let req_id = if let Some(existing) = req_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("x-request-id"))
            .map(|(_, v)| v.clone())
        {
            existing
        } else {
            let id = format!("vnt-{:x}", self.req_seq.fetch_add(1, Ordering::Relaxed));
            req_headers.insert("x-request-id".into(), id.clone());
            id
        };

        // 1. ACME HTTP-01 challenge responder
        if let Some(token) = raw_path.strip_prefix("/.well-known/acme-challenge/") {
            if let Some(key_auth) = self.tls_resolver.acme().get_http01_response(token) {
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain".into());
                return self.finalize_response_bytes(
                    &cfg.security,
                    is_tls,
                    client_ip,
                    &host,
                    method,
                    raw_uri,
                    protocol,
                    &req_headers,
                    body.len(),
                    started,
                    200,
                    h,
                    Bytes::from(key_auth.into_bytes()),
                    req_id,
                );
            }
        }

        // 2. Native Prometheus /metrics endpoint
        if cfg.observability.prometheus.enabled && raw_path == cfg.observability.prometheus.path {
            let mut h = BTreeMap::new();
            h.insert(
                "content-type".into(),
                "text/plain; version=0.0.4; charset=utf-8".into(),
            );
            return self.finalize_response_bytes(
                &cfg.security,
                is_tls,
                client_ip,
                &host,
                method,
                raw_uri,
                protocol,
                &req_headers,
                body.len(),
                started,
                200,
                h,
                Bytes::from(self.telemetry.to_prometheus().into_bytes()),
                req_id,
            );
        }

        // 3. Port-aware VHost & Radix/Glob Route resolution + optional Directory Override lookup
        let route_match = router.resolve_on_port(&host, raw_path, method, local_port, Some(is_tls));
        let vhost_compiled = route_match.as_ref().map(|m| m.vhost);
        let vhost_cfg = vhost_compiled.map(|v| &v.config);
        let route_cfg = route_match.as_ref().and_then(|m| m.route);
        let route_idx = route_match.as_ref().and_then(|m| m.route_index);

        let dir_override = if !self.dir_cache.is_empty() {
            vhost_cfg.and_then(|vh| {
                if !vh.allow_directory_overrides {
                    return None;
                }
                let root = vh.root_dir.as_deref().map(Path::new)?;
                let target = safe_resolve_path(root, raw_path)?;
                let dir = if target.is_dir() {
                    target
                } else {
                    target.parent()?.to_path_buf()
                };
                self.dir_cache.lookup_for_path(&dir, root)
            })
        } else {
            None
        };

        // Select pre-compiled security policy (zero-alloc unless .htaccess has a security override)
        let base_policy: &CompiledSecurityPolicy = match (vhost_compiled, route_idx) {
            (Some(vh), Some(idx)) => vh
                .route_securities
                .get(idx)
                .and_then(|o| o.as_ref())
                .unwrap_or(&vh.security),
            (Some(vh), None) => &vh.security,
            (None, _) => &router.global_security,
        };
        let owned_policy: Option<CompiledSecurityPolicy> = dir_override
            .as_ref()
            .and_then(|dov| dov.config.security.as_ref())
            .map(|ov| CompiledSecurityPolicy::compile(base_policy.config.merged_with(ov)));
        let effective_policy: &CompiledSecurityPolicy =
            owned_policy.as_ref().unwrap_or(base_policy);
        let effective_security = &effective_policy.config;

        // 4. Security Shield inspection (compiled fast path)
        let header_bytes: usize = req_headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
        let extra_rate_headers;
        match self
            .security
            .inspect_request_compiled(
                effective_policy,
                client_ip,
                &host,
                method,
                raw_uri,
                header_bytes,
                &req_headers,
                &body,
            )
            .await
        {
            ShieldOutcome::Allow {
                rate_headers,
                auth_headers,
            } => {
                if !auth_headers.is_empty() {
                    req_headers.extend(auth_headers);
                }
                extra_rate_headers = rate_headers;
            }
            ShieldOutcome::Reject {
                status,
                mut headers,
                reason,
                rule: _,
            } => {
                headers
                    .entry("content-type".into())
                    .or_insert_with(|| "text/plain; charset=utf-8".into());
                return self.finalize_response_bytes(
                    effective_security,
                    is_tls,
                    client_ip,
                    &host,
                    method,
                    raw_uri,
                    protocol,
                    &req_headers,
                    body.len(),
                    started,
                    status,
                    headers,
                    Bytes::from(reason.into_bytes()),
                    req_id,
                );
            }
        }

        // 4.5. Per-VHost Maintenance Mode (`503 Service Unavailable` + `Retry-After` with CIDR bypass)
        if let Some(vh_c) = vhost_compiled {
            if let Some(ref maint) = vh_c.config.maintenance {
                if maint.enabled
                    && !vh_c.maintenance_allow.iter().any(|c| c.contains(client_ip))
                {
                    let mut h = BTreeMap::new();
                    h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                    h.insert("retry-after".into(), maint.retry_after_secs.to_string());
                    h.insert("cache-control".into(), "no-store".into());
                    let msg = maint
                        .message
                        .clone()
                        .unwrap_or_else(|| "503 Service Unavailable: Maintenance in progress".into());
                    return self.finalize_response_bytes(
                        effective_security,
                        is_tls,
                        client_ip,
                        &host,
                        method,
                        raw_uri,
                        protocol,
                        &req_headers,
                        body.len(),
                        started,
                        maint.status,
                        h,
                        Bytes::from(msg.into_bytes()),
                        req_id,
                    );
                }
            }
        }

        // 4.6. Declarative CORS Preflight (`OPTIONS`) handling
        let effective_cors = route_cfg
            .and_then(|r| r.cors.as_ref())
            .or_else(|| vhost_cfg.and_then(|v| v.cors.as_ref()));
        let req_origin = req_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
            .map(|(_, v)| v.as_str());
        if let Some(cors) = effective_cors {
            if cors.enabled
                && method.eq_ignore_ascii_case("OPTIONS")
                && req_headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("access-control-request-method"))
            {
                let mut h = BTreeMap::new();
                apply_cors_headers(cors, req_origin, true, &mut h);
                return self.finalize_response_bytes(
                    effective_security,
                    is_tls,
                    client_ip,
                    &host,
                    method,
                    raw_uri,
                    protocol,
                    &req_headers,
                    body.len(),
                    started,
                    204,
                    h,
                    Bytes::new(),
                    req_id,
                );
            }
        }

        // 5. HTTP -> HTTPS automatic redirect if configured
        let effective_tls = vhost_cfg.and_then(|v| v.tls.as_ref()).unwrap_or(&cfg.tls);
        if !is_tls
            && effective_tls.mode != TlsMode::Off
            && effective_tls.http_to_https_redirect
        {
            let target_https_port = vhost_cfg
                .and_then(|v| v.effective_https_ports().into_iter().next())
                .map(|p| p.to_string())
                .or_else(|| {
                    cfg.server
                        .https_listen
                        .as_deref()
                        .and_then(|s| s.rsplit_once(':'))
                        .map(|(_, p)| p.to_string())
                });
            if let Some(https_port) = target_https_port {
                let (host_only, _) = split_host_port(&host);
                let target_host = if https_port == "443" {
                    host_only
                } else {
                    format!("{host_only}:{https_port}")
                };
                let mut h = BTreeMap::new();
                h.insert("location".into(), format!("https://{target_host}{raw_uri}"));
                return self.finalize_response_bytes(
                    effective_security,
                    is_tls,
                    client_ip,
                    &host,
                    method,
                    raw_uri,
                    protocol,
                    &req_headers,
                    body.len(),
                    started,
                    301,
                    h,
                    Bytes::new(),
                    req_id,
                );
            }
        }

        // 6. Execute Plugins (`OnRequestHeaders`) and Route Inline Lua ONLY when active
        let need_plugin_ctx = self.plugins.has_enabled_plugins()
            || route_cfg.is_some_and(|r| r.lua_script.is_some());
        let mut plugin_req_ctx: Option<HttpRequestContext> = None;
        let mut effective_path_cow: Cow<'_, str> = Cow::Borrowed(raw_path);

        if need_plugin_ctx {
            let mut req_ctx = HttpRequestContext {
                request_id: req_id.clone(),
                client_ip: client_ip.to_string(),
                host: host.to_string(),
                method: method.to_string(),
                uri: raw_uri.to_string(),
                path: raw_path.to_string(),
                query: query.map(str::to_string),
                protocol: protocol.to_string(),
                tls: is_tls,
                headers: req_headers.clone(),
                body: body.clone(),
                matched_vhost: vhost_cfg.map(|v| v.id.clone()),
                matched_route: route_cfg.map(|r| r.path.clone()),
                selected_upstream: None,
                metadata: BTreeMap::new(),
            };

            let mut early_resp: Option<HttpResponseContext> = None;
            if let Ok(Some(decision)) =
                self.plugins
                    .execute_stage(HookStage::OnRequestHeaders, &mut req_ctx, &mut early_resp)
            {
                if let Some(resp) = self.decision_to_http(decision) {
                    return self.finalize_response_bytes(
                        effective_security,
                        is_tls,
                        client_ip,
                        &host,
                        method,
                        raw_uri,
                        protocol,
                        &req_ctx.headers,
                        body.len(),
                        started,
                        resp.status,
                        resp.headers,
                        Bytes::from(resp.body),
                        req_id,
                    );
                }
            }

            if let Some(rt) = route_cfg {
                if let Some(ref lua_src) = rt.lua_script {
                    if let Ok(Some(decision)) = self.plugins.execute_inline_lua(
                        lua_src,
                        HookStage::OnRequestHeaders,
                        &mut req_ctx,
                        &mut early_resp,
                    ) {
                        if let Some(resp) = self.decision_to_http(decision) {
                            return self.finalize_response_bytes(
                                effective_security,
                                is_tls,
                                client_ip,
                                &host,
                                method,
                                raw_uri,
                                protocol,
                                &req_ctx.headers,
                                body.len(),
                                started,
                                resp.status,
                                resp.headers,
                                Bytes::from(resp.body),
                                req_id,
                            );
                        }
                    }
                }
            }

            req_headers = req_ctx.headers.clone();
            effective_path_cow = Cow::Owned(req_ctx.path.clone());
            plugin_req_ctx = Some(req_ctx);
        }

        // 7. Apply VHost + DirectoryOverride + Route regex rewrites & request header rules
        if let Some(ref m) = route_match {
            if !m.vhost.rewrites.is_empty() {
                match apply_rewrites(&m.vhost.rewrites, &effective_path_cow) {
                    RewriteOutcome::Redirect { location, status } => {
                        let mut h = BTreeMap::new();
                        h.insert("location".into(), location);
                        return self.finalize_response_bytes(
                            effective_security,
                            is_tls,
                            client_ip,
                            &host,
                            method,
                            raw_uri,
                            protocol,
                            &req_headers,
                            body.len(),
                            started,
                            status,
                            h,
                            Bytes::new(),
                            req_id,
                        );
                    }
                    RewriteOutcome::Rewritten(p) => effective_path_cow = Cow::Owned(p),
                    RewriteOutcome::Unchanged(_) => {}
                }
            }
            if !m.vhost.config.headers.is_empty() {
                apply_header_rules(&m.vhost.config.headers, HeaderTarget::Request, &mut req_headers);
            }
        }

        if let Some(ref dov) = dir_override {
            if !dov.rewrites.is_empty() {
                match apply_rewrites(&dov.rewrites, &effective_path_cow) {
                    RewriteOutcome::Redirect { location, status } => {
                        let mut h = BTreeMap::new();
                        h.insert("location".into(), location);
                        return self.finalize_response_bytes(
                            effective_security,
                            is_tls,
                            client_ip,
                            &host,
                            method,
                            raw_uri,
                            protocol,
                            &req_headers,
                            body.len(),
                            started,
                            status,
                            h,
                            Bytes::new(),
                            req_id,
                        );
                    }
                    RewriteOutcome::Rewritten(p) => effective_path_cow = Cow::Owned(p),
                    RewriteOutcome::Unchanged(_) => {}
                }
            }
            if !dov.config.headers.is_empty() {
                apply_header_rules(&dov.config.headers, HeaderTarget::Request, &mut req_headers);
            }
        }

        if let Some(rt) = route_cfg {
            if !rt.headers.is_empty() {
                apply_header_rules(&rt.headers, HeaderTarget::Request, &mut req_headers);
            }
        }

        let effective_path = effective_path_cow.as_ref();

        // 8. Dispatch matched Route Handler (with optional Edge Micro-Cache) or fallback to VHost static root
        let (mut status, mut resp_headers, mut resp_body): (u16, BTreeMap<String, String>, Bytes) =
            if let Some(rt) = route_cfg {
                let cache_ttl = rt.cache_ttl_secs.filter(|&t| {
                    t > 0
                        && cfg.cache.enabled
                        && cfg.cache.proxy_microcache_enabled
                        && (method.eq_ignore_ascii_case("GET")
                            || method.eq_ignore_ascii_case("HEAD"))
                });
                let has_auth_hdr = req_headers
                    .keys()
                    .any(|k| k.eq_ignore_ascii_case("authorization"));
                let micro_key = if cache_ttl.is_some() && !has_auth_hdr {
                    Some(format!("{host}|{method}|{raw_uri}"))
                } else {
                    None
                };

                if let Some(ref key) = micro_key {
                    if let Some(hit) = self.micro_cache.get(key, &cfg.cache) {
                        let mut h = hit.headers;
                        h.insert("x-cache-status".into(), "HIT".into());
                        return self.finalize_response_with_post_hooks(
                            effective_security,
                            vhost_cfg,
                            dir_override.as_ref(),
                            Some(rt),
                            effective_cors,
                            req_headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                                .map(|(_, v)| v.as_str()),
                            &extra_rate_headers,
                            plugin_req_ctx,
                            is_tls,
                            client_ip,
                            &host,
                            method,
                            raw_uri,
                            protocol,
                            &req_headers,
                            body.len(),
                            started,
                            hit.status,
                            h,
                            hit.body,
                            req_id,
                        );
                    }
                }

                let (st, mut hdrs, bdy) = match &rt.handler {
                    RouteHandlerConfig::Redirect { location, status } => {
                        let mut h = BTreeMap::new();
                        h.insert("location".into(), location.clone());
                        (*status, h, Bytes::new())
                    }
                    RouteHandlerConfig::Respond {
                        status,
                        body: text,
                        content_type,
                    } => {
                        let mut h = BTreeMap::new();
                        h.insert(
                            "content-type".into(),
                            content_type
                                .clone()
                                .unwrap_or_else(|| "text/plain; charset=utf-8".into()),
                        );
                        (*status, h, Bytes::copy_from_slice(text.as_bytes()))
                    }
                    RouteHandlerConfig::Static {
                        root_dir,
                        strip_prefix,
                        try_files,
                    } => {
                        let rel = strip_prefix
                            .as_deref()
                            .and_then(|pfx| effective_path.strip_prefix(pfx))
                            .unwrap_or(effective_path);
                        let root = root_dir
                            .as_deref()
                            .or_else(|| vhost_cfg.and_then(|v| v.root_dir.as_deref()))
                            .unwrap_or("./public");
                        let tf = if try_files.is_empty() {
                            vhost_cfg.map(|v| v.try_files.as_slice()).unwrap_or(&[])
                        } else {
                            try_files.as_slice()
                        };
                        self.serve_static_fast_or_404(
                            vhost_cfg,
                            dir_override.as_ref(),
                            Path::new(root),
                            rel,
                            method,
                            &req_headers,
                            tf,
                            &cfg.cache,
                        )
                    }
                    RouteHandlerConfig::Proxy {
                        upstream,
                        strip_prefix,
                        preserve_host,
                        websocket: _,
                    } => {
                        let target_path = strip_prefix
                            .as_deref()
                            .and_then(|pfx| effective_path.strip_prefix(pfx))
                            .unwrap_or(effective_path);
                        let target_uri: Cow<'_, str> = match query {
                            Some(q) => Cow::Owned(format!("{target_path}?{q}")),
                            None => Cow::Borrowed(target_path),
                        };
                        match forward_http_request(
                            &self.balancers,
                            upstream,
                            client_ip,
                            is_tls,
                            method,
                            &target_uri,
                            &host,
                            *preserve_host,
                            &req_headers,
                            &body,
                        )
                        .await
                        {
                            Ok(pr) => (pr.status, pr.headers, Bytes::from(pr.body)),
                            Err(e) => {
                                let mut h = BTreeMap::new();
                                h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                                (502, h, Bytes::from(format!("502 Bad Gateway: {e}").into_bytes()))
                            }
                        }
                    }
                    RouteHandlerConfig::FastCgi {
                        upstream,
                        document_root,
                        index_script,
                    } => {
                        let doc_root_raw = document_root
                            .as_deref()
                            .or_else(|| vhost_cfg.and_then(|v| v.root_dir.as_deref()))
                            .unwrap_or("/var/www/html");
                        let doc_root = if doc_root_raw.len() > 1 {
                            doc_root_raw.trim_end_matches(['/', '\\'])
                        } else {
                            doc_root_raw
                        };
                        let idx_name = index_script
                            .as_deref()
                            .unwrap_or("index.php")
                            .trim_start_matches('/');
                        let normalized_path: Cow<'_, str> = if effective_path.starts_with('/') {
                            Cow::Borrowed(effective_path)
                        } else {
                            Cow::Owned(format!("/{effective_path}"))
                        };
                        let is_dir_on_disk = Path::new(doc_root)
                            .join(normalized_path.trim_start_matches('/'))
                            .is_dir();
                        let script_name = if normalized_path == "/"
                            || normalized_path.ends_with('/')
                            || is_dir_on_disk
                        {
                            let base = normalized_path.trim_end_matches('/');
                            format!("{base}/{idx_name}")
                        } else {
                            normalized_path.into_owned()
                        };
                        let script_filename = if doc_root == "/" {
                            script_name.clone()
                        } else {
                            format!("{doc_root}{script_name}")
                        };

                        let (server_name, host_port) = split_host_port(&host);
                        let server_port = local_port
                            .or(host_port)
                            .unwrap_or(if is_tls { 443 } else { 80 });

                        let mut params = BTreeMap::new();
                        params.insert("GATEWAY_INTERFACE".into(), "CGI/1.1".into());
                        params.insert("REQUEST_METHOD".into(), method.to_string());
                        params.insert("SCRIPT_NAME".into(), script_name.clone());
                        params.insert("DOCUMENT_URI".into(), script_name);
                        params.insert("SCRIPT_FILENAME".into(), script_filename);
                        params.insert("REQUEST_URI".into(), raw_uri.to_string());
                        params.insert("QUERY_STRING".into(), query.unwrap_or("").to_string());
                        params.insert("DOCUMENT_ROOT".into(), doc_root.to_string());
                        params.insert("SERVER_SOFTWARE".into(), "Vinnetou".into());
                        params.insert("SERVER_PROTOCOL".into(), protocol.to_string());
                        params.insert("REDIRECT_STATUS".into(), "200".into());
                        params.insert("REMOTE_ADDR".into(), client_ip.to_string());
                        params.insert("SERVER_NAME".into(), server_name);
                        params.insert("SERVER_PORT".into(), server_port.to_string());
                        params.insert(
                            "CONTENT_TYPE".into(),
                            req_headers.get("content-type").cloned().unwrap_or_default(),
                        );
                        params.insert("CONTENT_LENGTH".into(), body.len().to_string());
                        if is_tls {
                            params.insert("HTTPS".into(), "on".into());
                        }
                        for (k, v) in &req_headers {
                            if k.eq_ignore_ascii_case("content-type")
                                || k.eq_ignore_ascii_case("content-length")
                            {
                                continue;
                            }
                            let cgi_key =
                                format!("HTTP_{}", k.to_ascii_uppercase().replace('-', "_"));
                            params.insert(cgi_key, v.clone());
                        }

                        match forward_fastcgi_request(
                            &self.balancers,
                            upstream,
                            client_ip,
                            &params,
                            &body,
                        )
                        .await
                        {
                            Ok(pr) => (pr.status, pr.headers, Bytes::from(pr.body)),
                            Err(e) => {
                                let mut h = BTreeMap::new();
                                h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                                (
                                    502,
                                    h,
                                    Bytes::from(format!("502 FastCGI Error: {e}").into_bytes()),
                                )
                            }
                        }
                    }
                };

                if let Some(ttl) = cache_ttl {
                    if let Some(key) = micro_key {
                        let resp_cacheable = st == 200
                            && !hdrs.contains_key("set-cookie")
                            && !hdrs
                                .get("cache-control")
                                .map(|cc| {
                                    let l = cc.to_ascii_lowercase();
                                    l.contains("no-store") || l.contains("private")
                                })
                                .unwrap_or(false);
                        if resp_cacheable {
                            self.micro_cache.put(
                                key,
                                st,
                                hdrs.clone(),
                                bdy.clone(),
                                ttl,
                                &cfg.cache,
                            );
                        }
                        hdrs.insert("x-cache-status".into(), "MISS".into());
                    } else if has_auth_hdr {
                        hdrs.insert("x-cache-status".into(), "BYPASS".into());
                    }
                }

                (st, hdrs, bdy)
            } else if let Some(vh) = vhost_cfg {
                let root = vh.root_dir.as_deref().unwrap_or("./public");
                self.serve_static_fast_or_404(
                    Some(vh),
                    dir_override.as_ref(),
                    Path::new(root),
                    effective_path,
                    method,
                    &req_headers,
                    &vh.try_files,
                    &cfg.cache,
                )
            } else {
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                (404, h, Bytes::from_static(b"404 Not Found"))
            };

        let _ = (&mut status, &mut resp_headers, &mut resp_body);
        self.finalize_response_with_post_hooks(
            effective_security,
            vhost_cfg,
            dir_override.as_ref(),
            route_cfg,
            effective_cors,
            req_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                .map(|(_, v)| v.as_str()),
            &extra_rate_headers,
            plugin_req_ctx,
            is_tls,
            client_ip,
            &host,
            method,
            raw_uri,
            protocol,
            &req_headers,
            body.len(),
            started,
            status,
            resp_headers,
            resp_body,
            req_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_response_with_post_hooks(
        &self,
        effective_security: &vinnetou_config::SecuritySection,
        vhost_cfg: Option<&vinnetou_config::VirtualHostConfig>,
        dir_override: Option<&crate::htaccess_cache::CompiledDirectoryRules>,
        route_cfg: Option<&vinnetou_config::RouteConfig>,
        effective_cors: Option<&CorsConfig>,
        req_origin: Option<&str>,
        extra_rate_headers: &BTreeMap<String, String>,
        plugin_req_ctx: Option<HttpRequestContext>,
        is_tls: bool,
        client_ip: IpAddr,
        host: &str,
        method: &str,
        raw_uri: &str,
        protocol: &str,
        req_headers: &BTreeMap<String, String>,
        bytes_in: usize,
        started: Instant,
        mut status: u16,
        mut resp_headers: BTreeMap<String, String>,
        mut resp_body: Bytes,
        req_id: String,
    ) -> BytesHttpServerResponse {
        if let Some(vh) = vhost_cfg {
            if status >= 400 {
                if let Some(err_page_path) = vh.error_pages.get(&status.to_string()) {
                    if let Some(root) = vh.root_dir.as_deref() {
                        if let Some(custom_p) = safe_resolve_path(Path::new(root), err_page_path) {
                            if let Ok(bytes) = std::fs::read(custom_p) {
                                resp_body = Bytes::from(bytes);
                                resp_headers.insert(
                                    "content-type".into(),
                                    "text/html; charset=utf-8".into(),
                                );
                            }
                        }
                    }
                }
            }
            if !vh.headers.is_empty() {
                apply_header_rules(&vh.headers, HeaderTarget::Response, &mut resp_headers);
            }
        }
        if let Some(dov) = dir_override {
            if !dov.config.headers.is_empty() {
                apply_header_rules(&dov.config.headers, HeaderTarget::Response, &mut resp_headers);
            }
        }
        if let Some(rt) = route_cfg {
            if !rt.headers.is_empty() {
                apply_header_rules(&rt.headers, HeaderTarget::Response, &mut resp_headers);
            }
        }

        if let Some(cors) = effective_cors {
            if cors.enabled {
                apply_cors_headers(cors, req_origin, false, &mut resp_headers);
            }
        }

        for (k, v) in extra_rate_headers {
            resp_headers.entry(k.clone()).or_insert_with(|| v.clone());
        }

        if is_tls {
            resp_headers
                .entry("alt-svc".into())
                .or_insert_with(|| "clear".into());
        }

        if let Some(mut req_ctx) = plugin_req_ctx {
            let mut resp_ctx = Some(HttpResponseContext {
                status,
                headers: resp_headers.clone(),
                body: resp_body.to_vec(),
            });
            if let Ok(Some(HookDecision::ImmediateResponse(r))) =
                self.plugins
                    .execute_stage(HookStage::OnResponseHeaders, &mut req_ctx, &mut resp_ctx)
            {
                status = r.status;
                resp_headers = r.headers;
                resp_body = Bytes::from(r.body);
            } else if let Some(mutated) = resp_ctx {
                status = mutated.status;
                resp_headers = mutated.headers;
                resp_body = Bytes::from(mutated.body);
            }
        }

        self.finalize_response_bytes(
            effective_security,
            is_tls,
            client_ip,
            host,
            method,
            raw_uri,
            protocol,
            req_headers,
            bytes_in,
            started,
            status,
            resp_headers,
            resp_body,
            req_id,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn serve_static_fast_or_404(
        &self,
        vhost: Option<&vinnetou_config::VirtualHostConfig>,
        dir_override: Option<&crate::htaccess_cache::CompiledDirectoryRules>,
        root: &Path,
        path: &str,
        method: &str,
        req_headers: &BTreeMap<String, String>,
        try_files: &[String],
        cache_cfg: &vinnetou_config::CacheSection,
    ) -> (u16, BTreeMap<String, String>, Bytes) {
        let default_idx = ["index.html".to_string(), "index.htm".to_string()];
        let index_files = vhost.map(|v| v.index_files.as_slice()).unwrap_or(&default_idx);
        let static_max_age = vhost.and_then(|v| v.static_max_age_secs);
        let immutable_assets = vhost.is_some_and(|v| v.immutable_assets);

        let default_autoindex = vinnetou_config::AutoIndexConfig::default();
        let autoindex = dir_override
            .and_then(|d| d.config.autoindex.as_ref())
            .or_else(|| vhost.map(|v| &v.autoindex))
            .unwrap_or(&default_autoindex);
        let default_compression = vinnetou_config::CompressionConfig::default();
        let compression = dir_override
            .and_then(|d| d.config.compression.as_ref())
            .or_else(|| vhost.map(|v| &v.compression))
            .unwrap_or(&default_compression);

        if let Some(sr) = serve_static_fast(
            root,
            path,
            method,
            index_files,
            try_files,
            autoindex,
            compression,
            req_headers,
            Some(&self.static_cache),
            cache_cfg,
            static_max_age,
            immutable_assets,
        ) {
            (sr.status, sr.headers, sr.body)
        } else {
            let mut h = BTreeMap::new();
            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
            (404, h, Bytes::from_static(b"404 Not Found"))
        }
    }

    fn decision_to_http(&self, decision: HookDecision) -> Option<HttpServerResponse> {
        match decision {
            HookDecision::ImmediateResponse(r) => Some(HttpServerResponse {
                status: r.status,
                headers: r.headers,
                body: r.body,
            }),
            HookDecision::Redirect { location, status } => {
                let mut headers = BTreeMap::new();
                headers.insert("location".into(), location);
                Some(HttpServerResponse {
                    status,
                    headers,
                    body: Vec::new(),
                })
            }
            HookDecision::Deny { status, reason } => {
                let mut headers = BTreeMap::new();
                headers.insert("content-type".into(), "text/plain; charset=utf-8".into());
                Some(HttpServerResponse {
                    status,
                    headers,
                    body: reason.into_bytes(),
                })
            }
            _ => None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_response_bytes(
        &self,
        sec: &vinnetou_config::SecuritySection,
        is_tls: bool,
        client_ip: IpAddr,
        host: &str,
        method: &str,
        uri: &str,
        protocol: &str,
        req_headers: &BTreeMap<String, String>,
        bytes_in: usize,
        started: Instant,
        status: u16,
        mut headers: BTreeMap<String, String>,
        body: Bytes,
        req_id: String,
    ) -> BytesHttpServerResponse {
        headers.entry("x-request-id".into()).or_insert(req_id);
        self.security.decorate_response_headers(sec, is_tls, &mut headers);

        let latency_us = started.elapsed().as_micros() as u64;
        self.telemetry
            .record_request(status, bytes_in as u64, body.len() as u64, latency_us);

        if let Some(ref tx) = self.access_log_tx {
            let ua = req_headers
                .get("user-agent")
                .cloned()
                .unwrap_or_else(|| "-".into());
            let referer = req_headers
                .get("referer")
                .cloned()
                .unwrap_or_else(|| "-".into());
            let _ = tx.send(AccessLogEntry {
                timestamp: Utc::now(),
                client_ip: client_ip.to_string(),
                host: host.to_string(),
                method: method.to_string(),
                uri: uri.to_string(),
                protocol: protocol.to_string(),
                status,
                bytes_sent: body.len(),
                latency_us,
                user_agent: ua,
                referer,
            });
        }

        BytesHttpServerResponse {
            status,
            headers,
            body,
        }
    }

    /// Starts all configured global and per-vhost HTTP/HTTPS TCP listeners and background
    /// upstream health-check loop until `shutdown` signals true.
    pub async fn serve_forever(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        *self.shutdown_rx.lock() = Some(shutdown.clone());
        let initial_cfg = self.runtime.load().inner.config.clone();

        self.sync_listeners(&initial_cfg)?;
        self.listeners_active.store(true, Ordering::Release);

        // Background active upstream health check task
        let balancers = Arc::clone(&self.balancers);
        let mut hc_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            loop {
                tokio::select! {
                    _ = hc_shutdown.changed() => break,
                    _ = interval.tick() => {
                        for pool in balancers.all_pools() {
                            pool.run_health_checks_once().await;
                        }
                    }
                }
            }
        });

        let _ = shutdown.changed().await;
        self.listeners_active.store(false, Ordering::Release);
        let mut map = self.active_listeners.lock();
        for (_, listener) in map.drain() {
            for t in listener.tasks {
                t.abort();
            }
        }
        Ok(())
    }

    fn sync_listeners(self: &Arc<Self>, cfg: &VinnetouConfig) -> Result<()> {
        let desired = compute_desired_listeners(cfg)?;
        let desired_set: HashSet<(SocketAddr, bool)> = desired.iter().copied().collect();

        let has_https = desired.iter().any(|(_, is_tls)| *is_tls);
        let tls_acceptor = if has_https {
            Some(TlsAcceptor::from(build_rustls_server_config(
                Arc::clone(&self.tls_resolver),
                cfg,
            )?))
        } else {
            None
        };

        let shutdown_base = self.shutdown_rx.lock().clone();
        let mut guard = self.active_listeners.lock();

        // Remove and abort listeners no longer needed
        let to_remove: Vec<(SocketAddr, bool)> = guard
            .keys()
            .filter(|k| !desired_set.contains(k))
            .copied()
            .collect();
        for key in to_remove {
            if let Some(removed) = guard.remove(&key) {
                tracing::info!(
                    "Stopped {} listener on {}",
                    if key.1 { "HTTPS" } else { "HTTP" },
                    key.0
                );
                for t in removed.tasks {
                    t.abort();
                }
            }
        }

        // Bind and spawn newly added listeners
        for (addr, is_tls) in desired {
            if guard.contains_key(&(addr, is_tls)) {
                continue;
            }

            let std_listener = std::net::TcpListener::bind(addr).map_err(|e| {
                VinnetouError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "Failed to bind {} listener '{}': {e}",
                        if is_tls { "HTTPS" } else { "HTTP" },
                        addr
                    ),
                ))
            })?;
            std_listener.set_nonblocking(true)?;
            let tcp_listener = TcpListener::from_std(std_listener)?;
            let local_port = tcp_listener.local_addr()?.port();

            let v6_listener = if addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                std::net::TcpListener::bind(SocketAddr::new(
                    IpAddr::V6(Ipv6Addr::LOCALHOST),
                    local_port,
                ))
                .ok()
                .and_then(|l| {
                    l.set_nonblocking(true).ok()?;
                    TcpListener::from_std(l).ok()
                })
            } else {
                None
            };

            let proto_label = if is_tls { "HTTPS (HTTP/1.1 + HTTP/2)" } else { "HTTP" };
            tracing::info!(
                "Vinnetou {proto_label} listener active on {}://{addr}",
                if is_tls { "https" } else { "http" }
            );

            let acc = if is_tls { tls_acceptor.clone() } else { None };
            let mut tasks = Vec::new();
            tasks.push(self.spawn_accept_loop(
                tcp_listener,
                local_port,
                is_tls,
                acc.clone(),
                shutdown_base.clone(),
            ));
            if let Some(v6_l) = v6_listener {
                tasks.push(self.spawn_accept_loop(
                    v6_l,
                    local_port,
                    is_tls,
                    acc,
                    shutdown_base.clone(),
                ));
            }

            guard.insert((addr, is_tls), ActiveListener { tasks });
        }

        Ok(())
    }

    fn spawn_accept_loop(
        self: &Arc<Self>,
        listener: TcpListener,
        listener_port: u16,
        is_tls: bool,
        acceptor: Option<TlsAcceptor>,
        shutdown_opt: Option<watch::Receiver<bool>>,
    ) -> JoinHandle<()> {
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            let mut rx = shutdown_opt;
            loop {
                let accept_res = if let Some(ref mut sd) = rx {
                    tokio::select! {
                        _ = sd.changed() => break,
                        res = listener.accept() => res,
                    }
                } else {
                    listener.accept().await
                };

                if let Ok((stream, peer)) = accept_res {
                    let srv_conn = Arc::clone(&srv);
                    let acc_conn = acceptor.clone();
                    tokio::spawn(async move {
                        srv_conn
                            .serve_tcp_connection(stream, peer, listener_port, is_tls, acc_conn)
                            .await;
                    });
                }
            }
        })
    }

    async fn serve_tcp_connection(
        self: Arc<Self>,
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
        is_tls: bool,
        acceptor: Option<TlsAcceptor>,
    ) {
        let _ = stream.set_nodelay(true);
        let snap = self.runtime.load();
        let cfg_clone = snap.inner.config.clone();
        let rate_cfg = cfg_clone.security.rate_limiting.clone();
        let initial_slowloris = initial_slowloris_for_port(&cfg_clone, listener_port, is_tls);
        drop(snap);

        let Ok(_permit) = self.security.rate_limiter().acquire_connection(peer.ip(), &rate_cfg) else {
            let body = b"429 Too Many Requests";
            let resp = format!(
                "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes()).await;
            let _ = stream.write_all(body).await;
            let _ = stream.shutdown().await;
            self.telemetry.record_security_event(SecurityBlockEvent {
                timestamp: Utc::now(),
                client_ip: peer.ip().to_string(),
                host: format!(":{listener_port}"),
                path: "/".into(),
                rule: "rate_limiting.max_concurrent_per_ip".into(),
                category: "rate_limit".into(),
                status: 429,
                action: "drop".into(),
            });
            return;
        };

        self.telemetry.inc_connections();
        let telemetry_guard = ConnectionTelemetryGuard(Arc::clone(&self.telemetry));
        let start = Instant::now();

        if let Some(acc) = acceptor {
            let mut first_byte = [0u8; 1];
            let handshake_timeout = Duration::from_secs(if initial_slowloris.enabled {
                initial_slowloris.header_read_timeout_secs.max(1)
            } else {
                10
            });
            match tokio::time::timeout(handshake_timeout, stream.peek(&mut first_byte)).await {
                Ok(Ok(1)) if first_byte[0] != 0x16 => {
                    redirect_plain_http_on_tls_port(stream, &cfg_clone, listener_port).await;
                    return;
                }
                Ok(Ok(1)) => {}
                Err(_) if initial_slowloris.enabled => {
                    self.send_slowloris_408(&mut stream, peer.ip(), listener_port, 0, start)
                        .await;
                    return;
                }
                _ => return,
            }

            let tls_stream = match tokio::time::timeout(handshake_timeout, acc.accept(stream)).await {
                Ok(Ok(s)) => {
                    self.telemetry
                        .tls_handshakes
                        .fetch_add(1, Ordering::Relaxed);
                    s
                }
                _ => return,
            };

            let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
            if is_h2 {
                let srv = Arc::clone(&self);
                let service = service_fn(move |req: Request<Incoming>| {
                    let srv_inner = Arc::clone(&srv);
                    let client_ip = peer.ip();
                    async move {
                        srv_inner
                            .handle_hyper_request(req, client_ip, listener_port, is_tls)
                            .await
                    }
                });

                let io = TokioIo::new(tls_stream);
                let _ = auto::Builder::new(TokioExecutor::new())
                    .serve_connection_with_upgrades(io, service)
                    .await;
            } else {
                let Some((prefixed_stream, resolved_slowloris)) = self
                    .guard_http1_headers(tls_stream, peer.ip(), listener_port, true, initial_slowloris)
                    .await
                else {
                    return;
                };

                let srv = Arc::clone(&self);
                let service = service_fn(move |req: Request<Incoming>| {
                    let srv_inner = Arc::clone(&srv);
                    let client_ip = peer.ip();
                    async move {
                        srv_inner
                            .handle_hyper_request(req, client_ip, listener_port, is_tls)
                            .await
                    }
                });

                let io = TokioIo::new(prefixed_stream);
                let mut builder = auto::Builder::new(TokioExecutor::new());
                if resolved_slowloris.enabled {
                    builder
                        .http1()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(
                            resolved_slowloris.header_read_timeout_secs.max(1),
                        ));
                }
                let _ = builder.serve_connection_with_upgrades(io, service).await;
            }
        } else {
            let Some((prefixed_stream, resolved_slowloris)) = self
                .guard_http1_headers(stream, peer.ip(), listener_port, false, initial_slowloris)
                .await
            else {
                return;
            };

            let srv = Arc::clone(&self);
            let service = service_fn(move |req: Request<Incoming>| {
                let srv_inner = Arc::clone(&srv);
                let client_ip = peer.ip();
                async move {
                    srv_inner
                        .handle_hyper_request(req, client_ip, listener_port, false)
                        .await
                }
            });

            let io = TokioIo::new(prefixed_stream);
            let mut builder = auto::Builder::new(TokioExecutor::new());
            if resolved_slowloris.enabled {
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(Duration::from_secs(
                        resolved_slowloris.header_read_timeout_secs.max(1),
                    ));
            }
            let _ = builder.serve_connection_with_upgrades(io, service).await;
        }

        drop(telemetry_guard);
    }

    async fn guard_http1_headers<S>(
        &self,
        mut stream: S,
        client_ip: IpAddr,
        listener_port: u16,
        is_tls: bool,
        mut slowloris_cfg: SlowlorisConfig,
    ) -> Option<(PrefixedIo<S>, SlowlorisConfig)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let may_need_guard = slowloris_cfg.enabled
            || any_vhost_on_port_has_slowloris_override(&self.runtime.load().inner.config, listener_port, is_tls);

        if !may_need_guard {
            return Some((PrefixedIo::new(Vec::new(), stream), slowloris_cfg));
        }

        const MAX_GUARD_HEADER_BUF: usize = 256 * 1024;
        let started = Instant::now();
        let mut buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 4096];
        let mut chunks_read = 0usize;
        let mut vhost_resolved = false;

        loop {
            if find_header_end(&buf).is_some() || buf.len() >= MAX_GUARD_HEADER_BUF {
                break;
            }

            if !vhost_resolved {
                if let Some(host_val) = extract_complete_host_header(&buf) {
                    let snap = self.runtime.load();
                    if let Some(vh) = snap.inner.router.resolve_vhost_on_port(
                        &host_val,
                        Some(listener_port),
                        Some(is_tls),
                    ) {
                        if let Some(ref ov) = vh.config.security {
                            if let Some(ref sl) = ov.slowloris_protection {
                                slowloris_cfg = sl.clone();
                            }
                        }
                    }
                    vhost_resolved = true;
                    if !slowloris_cfg.enabled {
                        break;
                    }
                }
            }

            if !slowloris_cfg.enabled && vhost_resolved {
                break;
            }

            let timeout_dur = Duration::from_secs(slowloris_cfg.header_read_timeout_secs);
            let elapsed = started.elapsed();
            if elapsed >= timeout_dur {
                if slowloris_cfg.enabled {
                    self.send_slowloris_408(&mut stream, client_ip, listener_port, buf.len(), started)
                        .await;
                    return None;
                }
                break;
            }
            let remaining = timeout_dur.saturating_sub(elapsed);

            match tokio::time::timeout(remaining, stream.read(&mut chunk)).await {
                Ok(Ok(0)) => {
                    if buf.is_empty() {
                        return None;
                    }
                    break;
                }
                Ok(Ok(n)) => {
                    buf.extend_from_slice(&chunk[..n]);
                    chunks_read += 1;

                    if !vhost_resolved {
                        if let Some(host_val) = extract_complete_host_header(&buf) {
                            let snap = self.runtime.load();
                            if let Some(vh) = snap.inner.router.resolve_vhost_on_port(
                                &host_val,
                                Some(listener_port),
                                Some(is_tls),
                            ) {
                                if let Some(ref ov) = vh.config.security {
                                    if let Some(ref sl) = ov.slowloris_protection {
                                        slowloris_cfg = sl.clone();
                                    }
                                }
                            }
                            vhost_resolved = true;
                        }
                    }

                    if !slowloris_cfg.enabled {
                        break;
                    }

                    if find_header_end(&buf).is_some() {
                        break;
                    }

                    // Enforce min_throughput_bps on multi-chunk trickle headers
                    if chunks_read > 1 {
                        if let HardeningDecision::Block { .. } =
                            evaluate_slowloris(&slowloris_cfg, buf.len(), started.elapsed())
                        {
                            self.send_slowloris_408(
                                &mut stream,
                                client_ip,
                                listener_port,
                                buf.len(),
                                started,
                            )
                            .await;
                            return None;
                        }
                    }
                }
                Ok(Err(_)) => return None,
                Err(_) => {
                    if slowloris_cfg.enabled {
                        self.send_slowloris_408(
                            &mut stream,
                            client_ip,
                            listener_port,
                            buf.len(),
                            started,
                        )
                        .await;
                        return None;
                    }
                    break;
                }
            }
        }

        Some((PrefixedIo::new(buf, stream), slowloris_cfg))
    }

    async fn send_slowloris_408<S: AsyncWrite + Unpin>(
        &self,
        stream: &mut S,
        client_ip: IpAddr,
        listener_port: u16,
        bytes_in: usize,
        started: Instant,
    ) {
        let body = b"408 Request Timeout";
        let resp = format!(
            "HTTP/1.1 408 Request Timeout\r\nServer: Vinnetou\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        let _ = stream.write_all(body).await;
        let _ = stream.flush().await;
        let _ = stream.shutdown().await;

        let elapsed_us = started.elapsed().as_micros() as u64;
        self.telemetry
            .record_request(408, bytes_in as u64, (resp.len() + body.len()) as u64, elapsed_us);
        self.telemetry.record_security_event(SecurityBlockEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            host: format!(":{listener_port}"),
            path: "/".into(),
            rule: "slowloris_protection.header_read_timeout".into(),
            category: "slowloris".into(),
            status: 408,
            action: "timeout_close".into(),
        });
    }

    async fn handle_hyper_request(
        &self,
        req: Request<Incoming>,
        client_ip: IpAddr,
        listener_port: u16,
        is_tls: bool,
    ) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
        let method = req.method().as_str().to_string();
        let raw_uri = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let protocol = format!("{:?}", req.version());

        let mut req_headers = BTreeMap::new();
        for (k, v) in req.headers() {
            if let Ok(val) = v.to_str() {
                req_headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
            }
        }
        if !req_headers.contains_key("host") {
            if let Some(auth) = req.uri().authority() {
                req_headers.insert("host".into(), auth.as_str().to_string());
            }
        }

        let body_bytes = if req.body().is_end_stream() {
            Vec::new()
        } else {
            let host_for_cfg = req_headers
                .get("host")
                .cloned()
                .unwrap_or_else(|| "localhost".to_string());
            let slowloris_cfg = {
                let snap = self.runtime.load_guard();
                let mut sl = snap.inner.config.security.slowloris_protection.clone();
                if let Some(vh) = snap.inner.router.resolve_vhost_on_port(
                    &host_for_cfg,
                    Some(listener_port),
                    Some(is_tls),
                ) {
                    if let Some(ref ov) = vh.config.security {
                        if let Some(ref v_sl) = ov.slowloris_protection {
                            sl = v_sl.clone();
                        }
                    }
                }
                sl
            };

            if slowloris_cfg.enabled {
                let mut body = req.into_body();
                let mut collected = Vec::new();
                let frame_timeout =
                    Duration::from_secs(slowloris_cfg.header_read_timeout_secs.max(1));
                loop {
                    match tokio::time::timeout(frame_timeout, body.frame()).await {
                        Ok(Some(Ok(frame))) => {
                            if let Some(data) = frame.data_ref() {
                                collected.extend_from_slice(data);
                            }
                        }
                        Ok(Some(Err(_))) => break,
                        Ok(None) => break,
                        Err(_) => {
                            return Ok(Response::builder()
                                .status(StatusCode::REQUEST_TIMEOUT)
                                .header("content-type", "text/plain; charset=utf-8")
                                .header("connection", "close")
                                .body(Full::new(Bytes::from_static(b"408 Request Timeout")))
                                .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))));
                        }
                    }
                }
                collected
            } else {
                match req.into_body().collect().await {
                    Ok(collected) => collected.to_bytes().to_vec(),
                    Err(_) => Vec::new(),
                }
            }
        };

        let resp = self
            .handle_http_request_bytes(
                client_ip,
                Some(listener_port),
                is_tls,
                &method,
                &raw_uri,
                &protocol,
                req_headers,
                body_bytes,
            )
            .await;

        let mut builder =
            Response::builder().status(StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK));
        for (k, v) in resp.headers {
            builder = builder.header(k, v);
        }
        Ok(builder
            .body(Full::new(resp.body))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
    }
}

fn apply_cors_headers(
    cors: &CorsConfig,
    req_origin: Option<&str>,
    is_preflight: bool,
    headers: &mut BTreeMap<String, String>,
) {
    let allow_origin: Option<String> = if cors.allow_origins.iter().any(|o| o == "*") {
        if cors.allow_credentials {
            req_origin.map(str::to_string)
        } else {
            Some("*".to_string())
        }
    } else if let Some(orig) = req_origin {
        if cors
            .allow_origins
            .iter()
            .any(|o| o.eq_ignore_ascii_case(orig))
        {
            Some(orig.to_string())
        } else {
            None
        }
    } else {
        None
    };

    if let Some(origin_val) = allow_origin {
        headers.insert("access-control-allow-origin".into(), origin_val);
        headers
            .entry("vary".into())
            .and_modify(|v| {
                if !v.to_ascii_lowercase().contains("origin") {
                    v.push_str(", Origin");
                }
            })
            .or_insert_with(|| "Origin".into());
        if cors.allow_credentials {
            headers.insert("access-control-allow-credentials".into(), "true".into());
        }
        if !cors.expose_headers.is_empty() && !is_preflight {
            headers.insert(
                "access-control-expose-headers".into(),
                cors.expose_headers.join(", "),
            );
        }
        if is_preflight {
            if !cors.allow_methods.is_empty() {
                headers.insert(
                    "access-control-allow-methods".into(),
                    cors.allow_methods.join(", "),
                );
            }
            if !cors.allow_headers.is_empty() {
                headers.insert(
                    "access-control-allow-headers".into(),
                    cors.allow_headers.join(", "),
                );
            }
            headers.insert(
                "access-control-max-age".into(),
                cors.max_age_secs.to_string(),
            );
        }
    }
}

struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedIo<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            if self.pos >= self.prefix.len() {
                self.prefix = Vec::new();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn compute_desired_listeners(cfg: &VinnetouConfig) -> Result<Vec<(SocketAddr, bool)>> {
    let global_http: SocketAddr = cfg.server.listen.parse().map_err(|e| {
        VinnetouError::Config(format!("Invalid server.listen '{}': {e}", cfg.server.listen))
    })?;
    let global_https: Option<SocketAddr> = cfg
        .server
        .https_listen
        .as_deref()
        .map(|s| {
            s.parse::<SocketAddr>().map_err(|e| {
                VinnetouError::Config(format!("Invalid server.https_listen '{s}': {e}"))
            })
        })
        .transpose()?;

    let mut raw: Vec<(SocketAddr, bool)> = vec![(global_http, false)];

    let global_https_needed = global_https.is_some()
        && (cfg.tls.mode != TlsMode::Off
            || cfg.vhosts.iter().any(|v| {
                !v.has_custom_ports() && v.tls.as_ref().is_some_and(|t| t.mode != TlsMode::Off)
            }));
    if global_https_needed {
        if let Some(addr) = global_https {
            raw.push((addr, true));
        }
    }

    for vh in &cfg.vhosts {
        let bind_ips = vh.effective_bind_ips();
        for port in vh.effective_http_ports() {
            if bind_ips.is_empty() {
                raw.push((SocketAddr::new(global_http.ip(), port), false));
            } else {
                for ip in &bind_ips {
                    raw.push((SocketAddr::new(*ip, port), false));
                }
            }
        }

        let effective_tls = vh.tls.as_ref().map(|t| t.mode).unwrap_or(cfg.tls.mode);
        if effective_tls != TlsMode::Off {
            let default_https_ip = global_https
                .map(|a| a.ip())
                .unwrap_or_else(|| global_http.ip());
            for port in vh.effective_https_ports() {
                if bind_ips.is_empty() {
                    raw.push((SocketAddr::new(default_https_ip, port), true));
                } else {
                    for ip in &bind_ips {
                        raw.push((SocketAddr::new(*ip, port), true));
                    }
                }
            }
        }
    }

    // If any vhost/global listener binds 0.0.0.0:port (or [::]:port), coalesce specific
    // same-family IPs on the same (port, is_tls) to avoid duplicate bind conflicts.
    let mut wildcard_v4 = HashSet::new();
    let mut wildcard_v6 = HashSet::new();
    for (addr, is_tls) in &raw {
        match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => {
                wildcard_v4.insert((addr.port(), *is_tls));
            }
            IpAddr::V6(ip) if ip.is_unspecified() => {
                wildcard_v6.insert((addr.port(), *is_tls));
            }
            _ => {}
        }
    }

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (addr, is_tls) in raw {
        let skip = match addr.ip() {
            IpAddr::V4(ip) if !ip.is_unspecified() => wildcard_v4.contains(&(addr.port(), is_tls)),
            IpAddr::V6(ip) if !ip.is_unspecified() => wildcard_v6.contains(&(addr.port(), is_tls)),
            _ => false,
        };
        if !skip && seen.insert((addr, is_tls)) {
            out.push((addr, is_tls));
        }
    }
    Ok(out)
}

fn initial_slowloris_for_port(
    cfg: &VinnetouConfig,
    listener_port: u16,
    is_tls: bool,
) -> SlowlorisConfig {
    let global_http_port = cfg
        .server
        .listen
        .parse::<SocketAddr>()
        .map(|a| a.port())
        .unwrap_or(8080);
    let global_https_port = cfg
        .server
        .https_listen
        .as_deref()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .map(|a| a.port());

    let matching: Vec<_> = cfg
        .vhosts
        .iter()
        .filter(|vh| vhost_uses_port(vh, listener_port, is_tls, global_http_port, global_https_port, cfg.tls.mode))
        .collect();

    if matching.len() == 1 {
        if let Some(ref ov) = matching[0].security {
            if let Some(ref sl) = ov.slowloris_protection {
                return sl.clone();
            }
        }
    }
    cfg.security.slowloris_protection.clone()
}

fn any_vhost_on_port_has_slowloris_override(
    cfg: &VinnetouConfig,
    listener_port: u16,
    is_tls: bool,
) -> bool {
    let global_http_port = cfg
        .server
        .listen
        .parse::<SocketAddr>()
        .map(|a| a.port())
        .unwrap_or(8080);
    let global_https_port = cfg
        .server
        .https_listen
        .as_deref()
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .map(|a| a.port());

    cfg.vhosts.iter().any(|vh| {
        vhost_uses_port(
            vh,
            listener_port,
            is_tls,
            global_http_port,
            global_https_port,
            cfg.tls.mode,
        ) && vh
            .security
            .as_ref()
            .and_then(|s| s.slowloris_protection.as_ref())
            .is_some_and(|sl| sl.enabled)
    })
}

fn vhost_uses_port(
    vh: &vinnetou_config::VirtualHostConfig,
    listener_port: u16,
    is_tls: bool,
    global_http_port: u16,
    global_https_port: Option<u16>,
    global_tls_mode: TlsMode,
) -> bool {
    let tls_mode = vh.tls.as_ref().map(|t| t.mode).unwrap_or(global_tls_mode);
    if vh.has_custom_ports() {
        if is_tls {
            tls_mode != TlsMode::Off && vh.effective_https_ports().contains(&listener_port)
        } else {
            vh.effective_http_ports().contains(&listener_port)
        }
    } else if is_tls {
        tls_mode != TlsMode::Off && global_https_port == Some(listener_port)
    } else {
        global_http_port == listener_port
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    for i in 0..buf.len() {
        if i + 4 <= buf.len() && &buf[i..i + 4] == b"\r\n\r\n" {
            return Some(i + 4);
        }
        if i + 2 <= buf.len() && &buf[i..i + 2] == b"\n\n" {
            return Some(i + 2);
        }
    }
    None
}

fn extract_complete_host_header(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    for line in text.split('\n') {
        // Only treat as complete if terminated by '\n' in the buffer
        if line.len() == text.len() && !text.ends_with('\n') {
            continue;
        }
        let trimmed = line.trim_end_matches('\r');
        if let Some((k, v)) = trimmed.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

struct ConnectionTelemetryGuard(Arc<TelemetryRegistry>);

impl Drop for ConnectionTelemetryGuard {
    fn drop(&mut self) {
        self.0.dec_connections();
    }
}

/// Helper constructor creating a loopback IPv4 address.
pub fn loopback_ip() -> IpAddr {
    IpAddr::V4(Ipv4Addr::LOCALHOST)
}

async fn redirect_plain_http_on_tls_port(
    mut stream: tokio::net::TcpStream,
    _cfg: &VinnetouConfig,
    listener_port: u16,
) {
    let mut buf = [0u8; 4096];
    let n = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read(&mut buf),
    )
    .await
    {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };

    let req_str = String::from_utf8_lossy(&buf[..n]);
    let mut lines = req_str.lines();
    let first_line = lines.next().unwrap_or("");
    let raw_path = first_line.split_whitespace().nth(1).unwrap_or("/");
    let path = if raw_path.starts_with('/') {
        raw_path
    } else {
        "/"
    };

    let host = lines
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("host") {
                let (h, _) = split_host_port(v.trim());
                Some(if listener_port == 443 {
                    h
                } else {
                    format!("{h}:{listener_port}")
                })
            } else {
                None
            }
        })
        .unwrap_or_else(|| format!("localhost:{listener_port}"));

    let resp = format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{host}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}
