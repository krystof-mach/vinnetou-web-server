#![forbid(unsafe_code)]
//! Vinnetou Multi-Protocol HTTP/1.1, HTTP/2 & HTTP/3 Request Engine and Listeners.

use crate::htaccess_cache::DirectoryOverrideCache;
use crate::router::{apply_header_rules, apply_rewrites, split_host_port, RewriteOutcome, RouterTable};
use crate::static_files::{safe_resolve_path, serve_static_path};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use vinnetou_config::{
    HeaderTarget, RouteHandlerConfig, SlowlorisConfig, TlsMode, VinnetouConfig,
};
use vinnetou_core::{
    HotReloadEngine, Result, RuntimeGeneration, SecurityBlockEvent, TelemetryRegistry,
    VinnetouError,
};
use vinnetou_plugins::PluginManager;
use vinnetou_proxy::{forward_fastcgi_request, forward_http_request, BalancerRegistry};
use vinnetou_sdk::{HookDecision, HookStage, HttpRequestContext, HttpResponseContext};
use vinnetou_security::{evaluate_slowloris, HardeningDecision, SecurityShield, ShieldOutcome};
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
    pub telemetry: Arc<TelemetryRegistry>,
    access_log_tx: Option<mpsc::UnboundedSender<AccessLogEntry>>,
    active_listeners: Mutex<HashMap<(SocketAddr, bool), ActiveListener>>,
    listeners_active: AtomicBool,
    shutdown_rx: Mutex<Option<watch::Receiver<bool>>>,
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
            telemetry,
            access_log_tx,
            active_listeners: Mutex::new(HashMap::new()),
            listeners_active: AtomicBool::new(false),
            shutdown_rx: Mutex::new(None),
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
        mut req_headers: BTreeMap<String, String>,
        body: Vec<u8>,
    ) -> HttpServerResponse {
        let started = Instant::now();
        let snap = self.runtime.load();
        let cfg = &snap.inner.config;
        let router = &snap.inner.router;

        let (raw_path, query) = match raw_uri.split_once('?') {
            Some((p, q)) => (p.to_string(), Some(q.to_string())),
            None => (raw_uri.to_string(), None),
        };
        let host = req_headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.clone())
            .unwrap_or_else(|| "localhost".to_string());

        // 1. ACME HTTP-01 challenge responder
        if let Some(token) = raw_path.strip_prefix("/.well-known/acme-challenge/") {
            if let Some(key_auth) = self.tls_resolver.acme().get_http01_response(token) {
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain".into());
                return self.finalize_response(
                    cfg,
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
                    key_auth.into_bytes(),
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
            return self.finalize_response(
                cfg,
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
                self.telemetry.to_prometheus().into_bytes(),
            );
        }

        // 3. Port-aware VHost & Radix/Glob Route resolution + Directory Override Cache lookup (zero disk I/O)
        let route_match = router.resolve_on_port(&host, &raw_path, method, local_port, Some(is_tls));
        let vhost_cfg = route_match.as_ref().map(|m| &m.vhost.config);
        let route_cfg = route_match.as_ref().and_then(|m| m.route);

        let dir_override = vhost_cfg.and_then(|vh| {
            if !vh.allow_directory_overrides {
                return None;
            }
            let root = vh.root_dir.as_deref().map(Path::new)?;
            let target = safe_resolve_path(root, &raw_path)?;
            let dir = if target.is_dir() {
                target
            } else {
                target.parent()?.to_path_buf()
            };
            self.dir_cache.lookup_for_path(&dir, root)
        });

        // Merge security policy: Global -> VHost -> DirectoryOverride -> Route
        let mut effective_security = cfg.security.clone();
        if let Some(vh) = vhost_cfg {
            if let Some(ref ov) = vh.security {
                effective_security = effective_security.merged_with(ov);
            }
        }
        if let Some(ref dov) = dir_override {
            if let Some(ref ov) = dov.config.security {
                effective_security = effective_security.merged_with(ov);
            }
        }
        if let Some(rt) = route_cfg {
            if let Some(ref ov) = rt.security {
                effective_security = effective_security.merged_with(ov);
            }
        }

        // 4. Security Shield inspection
        let header_bytes: usize = req_headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
        let extra_rate_headers;
        match self
            .security
            .inspect_request(
                &effective_security,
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
                req_headers.extend(auth_headers);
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
                return self.finalize_response(
                    cfg,
                    &effective_security,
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
                    reason.into_bytes(),
                );
            }
        }

        // 5. HTTP -> HTTPS automatic redirect if configured
        let effective_tls = vhost_cfg.and_then(|v| v.tls.as_ref()).unwrap_or(&cfg.tls);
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
        if !is_tls
            && effective_tls.mode != TlsMode::Off
            && effective_tls.http_to_https_redirect
        {
            if let Some(https_port) = target_https_port {
                let (host_only, _) = split_host_port(&host);
                let target_host = if https_port == "443" {
                    host_only
                } else {
                    format!("{host_only}:{https_port}")
                };
                let mut h = BTreeMap::new();
                h.insert("location".into(), format!("https://{target_host}{raw_uri}"));
                return self.finalize_response(
                    cfg,
                    &effective_security,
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
                    Vec::new(),
                );
            }
        }

        // 6. Execute Plugins (`OnRequestHeaders`) and Route Inline Lua
        let mut req_ctx = HttpRequestContext {
            request_id: format!("req-{}", started.elapsed().as_nanos()),
            client_ip: client_ip.to_string(),
            host: host.clone(),
            method: method.to_string(),
            uri: raw_uri.to_string(),
            path: raw_path.clone(),
            query: query.clone(),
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
                return self.finalize_response(
                    cfg,
                    &effective_security,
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
                    resp.body,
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
                        return self.finalize_response(
                            cfg,
                            &effective_security,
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
                            resp.body,
                        );
                    }
                }
            }
        }

        req_headers = req_ctx.headers.clone();
        let mut effective_path = req_ctx.path.clone();

        // 7. Apply VHost + DirectoryOverride + Route regex rewrites & request header rules
        if let Some(ref m) = route_match {
            match apply_rewrites(&m.vhost.rewrites, &effective_path) {
                RewriteOutcome::Redirect { location, status } => {
                    let mut h = BTreeMap::new();
                    h.insert("location".into(), location);
                    return self.finalize_response(
                        cfg,
                        &effective_security,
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
                        Vec::new(),
                    );
                }
                RewriteOutcome::Rewritten(p) => effective_path = p,
                RewriteOutcome::Unchanged(_) => {}
            }
            apply_header_rules(&m.vhost.config.headers, HeaderTarget::Request, &mut req_headers);
        }

        if let Some(ref dov) = dir_override {
            match apply_rewrites(&dov.rewrites, &effective_path) {
                RewriteOutcome::Redirect { location, status } => {
                    let mut h = BTreeMap::new();
                    h.insert("location".into(), location);
                    return self.finalize_response(
                        cfg,
                        &effective_security,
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
                        Vec::new(),
                    );
                }
                RewriteOutcome::Rewritten(p) => effective_path = p,
                RewriteOutcome::Unchanged(_) => {}
            }
            apply_header_rules(&dov.config.headers, HeaderTarget::Request, &mut req_headers);
        }

        if let Some(rt) = route_cfg {
            apply_header_rules(&rt.headers, HeaderTarget::Request, &mut req_headers);
        }

        // 8. Dispatch matched Route Handler or fallback to VHost static document root
        let (mut status, mut resp_headers, mut resp_body) = if let Some(rt) = route_cfg {
            match &rt.handler {
                RouteHandlerConfig::Redirect { location, status } => {
                    let mut h = BTreeMap::new();
                    h.insert("location".into(), location.clone());
                    (*status, h, Vec::new())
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
                    (*status, h, text.as_bytes().to_vec())
                }
                RouteHandlerConfig::Static {
                    root_dir,
                    strip_prefix,
                } => {
                    let rel = strip_prefix
                        .as_deref()
                        .and_then(|pfx| effective_path.strip_prefix(pfx))
                        .unwrap_or(&effective_path);
                    let root = root_dir
                        .as_deref()
                        .or_else(|| vhost_cfg.and_then(|v| v.root_dir.as_deref()))
                        .unwrap_or("./public");
                    self.serve_static_or_404(vhost_cfg, dir_override.as_ref(), Path::new(root), rel, method, &req_headers)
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
                        .unwrap_or(&effective_path);
                    let target_uri = match &query {
                        Some(q) => format!("{target_path}?{q}"),
                        None => target_path.to_string(),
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
                        Ok(pr) => (pr.status, pr.headers, pr.body),
                        Err(e) => {
                            let mut h = BTreeMap::new();
                            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                            (502, h, format!("502 Bad Gateway: {e}").into_bytes())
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
                    let normalized_path = if effective_path.starts_with('/') {
                        effective_path.clone()
                    } else {
                        format!("/{effective_path}")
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
                        normalized_path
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
                    params.insert("QUERY_STRING".into(), query.clone().unwrap_or_default());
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
                        let cgi_key = format!("HTTP_{}", k.to_ascii_uppercase().replace('-', "_"));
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
                        Ok(pr) => (pr.status, pr.headers, pr.body),
                        Err(e) => {
                            let mut h = BTreeMap::new();
                            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                            (502, h, format!("502 FastCGI Error: {e}").into_bytes())
                        }
                    }
                }
            }
        } else if let Some(vh) = vhost_cfg {
            let root = vh.root_dir.as_deref().unwrap_or("./public");
            self.serve_static_or_404(
                Some(vh),
                dir_override.as_ref(),
                Path::new(root),
                &effective_path,
                method,
                &req_headers,
            )
        } else {
            let mut h = BTreeMap::new();
            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
            (404, h, b"404 Not Found".to_vec())
        };

        // 9. Apply Response Header Rules, Custom Error Pages, Alt-Svc & Plugin OnResponseHeaders
        if let Some(vh) = vhost_cfg {
            if status >= 400 {
                if let Some(err_page_path) = vh.error_pages.get(&status.to_string()) {
                    if let Some(root) = vh.root_dir.as_deref() {
                        if let Some(custom_p) = safe_resolve_path(Path::new(root), err_page_path) {
                            if let Ok(bytes) = std::fs::read(custom_p) {
                                resp_body = bytes;
                                resp_headers.insert("content-type".into(), "text/html; charset=utf-8".into());
                            }
                        }
                    }
                }
            }
            apply_header_rules(&vh.headers, HeaderTarget::Response, &mut resp_headers);
        }
        if let Some(ref dov) = dir_override {
            apply_header_rules(&dov.config.headers, HeaderTarget::Response, &mut resp_headers);
        }
        if let Some(rt) = route_cfg {
            apply_header_rules(&rt.headers, HeaderTarget::Response, &mut resp_headers);
        }

        for (k, v) in extra_rate_headers {
            resp_headers.entry(k).or_insert(v);
        }

        if is_tls {
            resp_headers
                .entry("alt-svc".into())
                .or_insert_with(|| "clear".into());
        }

        let mut resp_ctx = Some(HttpResponseContext {
            status,
            headers: resp_headers.clone(),
            body: resp_body.clone(),
        });
        if let Ok(Some(HookDecision::ImmediateResponse(r))) =
            self.plugins
                .execute_stage(HookStage::OnResponseHeaders, &mut req_ctx, &mut resp_ctx)
        {
            status = r.status;
            resp_headers = r.headers;
            resp_body = r.body;
        } else if let Some(mutated) = resp_ctx {
            status = mutated.status;
            resp_headers = mutated.headers;
            resp_body = mutated.body;
        }

        self.finalize_response(
            cfg,
            &effective_security,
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
        )
    }

    fn serve_static_or_404(
        &self,
        vhost: Option<&vinnetou_config::VirtualHostConfig>,
        dir_override: Option<&crate::htaccess_cache::CompiledDirectoryRules>,
        root: &Path,
        path: &str,
        method: &str,
        req_headers: &BTreeMap<String, String>,
    ) -> (u16, BTreeMap<String, String>, Vec<u8>) {
        let default_idx = vec!["index.html".to_string(), "index.htm".to_string()];
        let index_files = vhost.map(|v| v.index_files.as_slice()).unwrap_or(&default_idx);

        let autoindex = dir_override
            .and_then(|d| d.config.autoindex.clone())
            .or_else(|| vhost.map(|v| v.autoindex.clone()))
            .unwrap_or_default();
        let compression = dir_override
            .and_then(|d| d.config.compression.clone())
            .or_else(|| vhost.map(|v| v.compression.clone()))
            .unwrap_or_default();

        if let Some(sr) = serve_static_path(
            root,
            path,
            method,
            index_files,
            &autoindex,
            &compression,
            req_headers,
        ) {
            (sr.status, sr.headers, sr.body)
        } else {
            let mut h = BTreeMap::new();
            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
            (404, h, b"404 Not Found".to_vec())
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
    fn finalize_response(
        &self,
        _cfg: &VinnetouConfig,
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
        body: Vec<u8>,
    ) -> HttpServerResponse {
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

        HttpServerResponse {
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

        let host_for_cfg = req_headers
            .get("host")
            .cloned()
            .unwrap_or_else(|| "localhost".to_string());
        let slowloris_cfg = {
            let snap = self.runtime.load();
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

        let body_bytes = if slowloris_cfg.enabled {
            let mut body = req.into_body();
            let mut collected = Vec::new();
            let frame_timeout = Duration::from_secs(slowloris_cfg.header_read_timeout_secs.max(1));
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
        };

        let resp = self
            .handle_http_request_on_port(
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
            .body(Full::new(Bytes::from(resp.body)))
            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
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
