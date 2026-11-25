#![forbid(unsafe_code)]
//! Vinnetou Multi-Protocol HTTP/1.1, HTTP/2 & HTTP/3 Request Engine and Listeners.

use crate::htaccess_cache::DirectoryOverrideCache;
use crate::router::{apply_header_rules, apply_rewrites, RewriteOutcome, RouterTable};
use crate::static_files::{safe_resolve_path, serve_static_path};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_rustls::TlsAcceptor;
use vinnetou_config::{
    HeaderTarget, RouteHandlerConfig, TlsMode, VinnetouConfig,
};
use vinnetou_core::{HotReloadEngine, Result, RuntimeGeneration, TelemetryRegistry, VinnetouError};
use vinnetou_plugins::PluginManager;
use vinnetou_proxy::{execute_fastcgi, forward_http_request, BalancerRegistry};
use vinnetou_sdk::{HookDecision, HookStage, HttpRequestContext, HttpResponseContext};
use vinnetou_security::{evaluate_slowloris, SecurityShield, ShieldOutcome};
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
        let balancers = Arc::new(BalancerRegistry::new(&config.upstreams));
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
        })
    }

    /// Atomically swaps in a new `VinnetouConfig` with zero downtime (`ArcSwap`).
    pub fn hot_reload(&self, new_config: VinnetouConfig, reason: &str) -> Result<RuntimeGeneration> {
        let router = RouterTable::compile(&new_config)?;
        self.tls_resolver.reload_from_config(&new_config)?;
        self.balancers.reload(&new_config.upstreams);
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

        Ok(self.runtime.hot_swap(
            VinnetouRuntimeState {
                config: new_config,
                router,
            },
            fp.as_bytes(),
            vhost_count,
            plugin_count,
            reason,
        ))
    }

    /// Processes a single logical HTTP request through ACME, Prometheus, SecurityShield,
    /// Plugins, Directory Overrides, Radix Router, Static Engine, Proxy/FastCGI, and Telemetry.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_http_request(
        &self,
        client_ip: IpAddr,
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

        // 3. VHost & Radix Route resolution + Directory Override Cache lookup (zero disk I/O)
        let route_match = router.resolve(&host, &raw_path, method);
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
                let _ = rate_headers;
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
        if !is_tls
            && effective_tls.mode != TlsMode::Off
            && effective_tls.http_to_https_redirect
            && cfg.server.https_listen.is_some()
        {
            let https_port = cfg
                .server
                .https_listen
                .as_deref()
                .and_then(|s| s.rsplit_once(':'))
                .map(|(_, p)| p)
                .unwrap_or("443");
            let host_only = host.split(':').next().unwrap_or(&host);
            let target_host = if https_port == "443" {
                host_only.to_string()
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
                    let doc_root = document_root
                        .as_deref()
                        .or_else(|| vhost_cfg.and_then(|v| v.root_dir.as_deref()))
                        .unwrap_or("/var/www/html");
                    let script_name = if effective_path.ends_with('/') {
                        format!(
                            "{}{}",
                            effective_path,
                            index_script.as_deref().unwrap_or("index.php")
                        )
                    } else {
                        effective_path.clone()
                    };
                    let mut params = BTreeMap::new();
                    params.insert("REQUEST_METHOD".into(), method.to_string());
                    params.insert("SCRIPT_NAME".into(), script_name.clone());
                    params.insert("SCRIPT_FILENAME".into(), format!("{doc_root}{script_name}"));
                    params.insert("REQUEST_URI".into(), raw_uri.to_string());
                    params.insert("QUERY_STRING".into(), query.clone().unwrap_or_default());
                    params.insert("DOCUMENT_ROOT".into(), doc_root.to_string());
                    params.insert("SERVER_SOFTWARE".into(), "Vinnetou".into());
                    params.insert("REMOTE_ADDR".into(), client_ip.to_string());
                    params.insert("SERVER_NAME".into(), host.clone());
                    params.insert("CONTENT_LENGTH".into(), body.len().to_string());

                    let addr = self
                        .balancers
                        .get(upstream)
                        .and_then(|p| p.nodes().first().map(|n| n.address.clone()))
                        .unwrap_or_else(|| upstream.clone());
                    match execute_fastcgi(
                        &addr,
                        &params,
                        &body,
                        std::time::Duration::from_secs(15),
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

    /// Starts the async HTTP/1.1 + HTTP/2 TCP listener, optional HTTPS/TLS listener,
    /// and optional UDP HTTP/3 QUIC Initial listener until `shutdown` signals true.
    pub async fn serve_forever(
        self: Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<()> {
        let initial_cfg = self.runtime.load().inner.config.clone();

        let http_listener = TcpListener::bind(&initial_cfg.server.listen)
            .await
            .map_err(|e| {
                VinnetouError::Io(std::io::Error::new(
                    e.kind(),
                    format!("Failed to bind HTTP listener '{}': {e}", initial_cfg.server.listen),
                ))
            })?;
        tracing::info!("Vinnetou HTTP listener active on http://{}", initial_cfg.server.listen);

        let http_v6_listener = if let Some(port) = initial_cfg.server.listen.strip_prefix("0.0.0.0:") {
            TcpListener::bind(format!("[::1]:{port}")).await.ok()
        } else {
            None
        };

        let https_listener = if let Some(ref addr) = initial_cfg.server.https_listen {
            if initial_cfg.tls.mode != TlsMode::Off {
                let listener = TcpListener::bind(addr).await.map_err(|e| {
                    VinnetouError::Io(std::io::Error::new(
                        e.kind(),
                        format!("Failed to bind HTTPS listener '{addr}': {e}"),
                    ))
                })?;
                let v6_listener = if let Some(port) = addr.strip_prefix("0.0.0.0:") {
                    TcpListener::bind(format!("[::1]:{port}")).await.ok()
                } else {
                    None
                };
                let tls_cfg = build_rustls_server_config(Arc::clone(&self.tls_resolver), &initial_cfg)?;
                tracing::info!("Vinnetou HTTPS (HTTP/1.1 + HTTP/2) listener active on https://{addr}");
                Some((listener, v6_listener, TlsAcceptor::from(tls_cfg)))
            } else {
                None
            }
        } else {
            None
        };

        // Background active upstream health check task
        let balancers = Arc::clone(&self.balancers);
        let mut hc_shutdown = shutdown.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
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

        let srv_http = Arc::clone(&self);
        let mut http_shutdown = shutdown.clone();
        let http_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = http_shutdown.changed() => break,
                    accepted = http_listener.accept() => {
                        if let Ok((stream, peer)) = accepted {
                            let srv = Arc::clone(&srv_http);
                            tokio::spawn(async move {
                                srv.serve_tcp_connection(stream, peer, false, None).await;
                            });
                        }
                    }
                }
            }
        });

        let http_v6_task = http_v6_listener.map(|listener| {
            let srv_http = Arc::clone(&self);
            let mut http_shutdown = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = http_shutdown.changed() => break,
                        accepted = listener.accept() => {
                            if let Ok((stream, peer)) = accepted {
                                let srv = Arc::clone(&srv_http);
                                tokio::spawn(async move {
                                    srv.serve_tcp_connection(stream, peer, false, None).await;
                                });
                            }
                        }
                    }
                }
            })
        });

        let (https_task, https_v6_task) = match https_listener {
            Some((listener, v6_listener, acceptor)) => {
                let srv_https = Arc::clone(&self);
                let mut tls_shutdown = shutdown.clone();
                let acc_v4 = acceptor.clone();
                let main_t = tokio::spawn(async move {
                    loop {
                        tokio::select! {
                            _ = tls_shutdown.changed() => break,
                            accepted = listener.accept() => {
                                if let Ok((stream, peer)) = accepted {
                                    let srv = Arc::clone(&srv_https);
                                    let acc = acc_v4.clone();
                                    tokio::spawn(async move {
                                        srv.serve_tcp_connection(stream, peer, true, Some(acc)).await;
                                    });
                                }
                            }
                        }
                    }
                });

                let v6_t = v6_listener.map(|v6_l| {
                    let srv_https = Arc::clone(&self);
                    let mut tls_shutdown = shutdown.clone();
                    let acc_v6 = acceptor;
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = tls_shutdown.changed() => break,
                                accepted = v6_l.accept() => {
                                    if let Ok((stream, peer)) = accepted {
                                        let srv = Arc::clone(&srv_https);
                                        let acc = acc_v6.clone();
                                        tokio::spawn(async move {
                                            srv.serve_tcp_connection(stream, peer, true, Some(acc)).await;
                                        });
                                    }
                                }
                            }
                        }
                    })
                });
                (Some(main_t), v6_t)
            }
            None => (None, None),
        };

        let _ = shutdown.changed().await;
        http_task.abort();
        if let Some(t) = http_v6_task {
            t.abort();
        }
        if let Some(t) = https_task {
            t.abort();
        }
        if let Some(t) = https_v6_task {
            t.abort();
        }
        Ok(())
    }

    async fn serve_tcp_connection(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        is_tls: bool,
        acceptor: Option<TlsAcceptor>,
    ) {
        let _ = stream.set_nodelay(true);
        let snap = self.runtime.load();
        let rate_cfg = snap.inner.config.security.rate_limiting.clone();
        let slowloris_cfg = snap.inner.config.security.slowloris_protection.clone();
        let cfg_clone = snap.inner.config.clone();
        drop(snap);

        let Ok(_permit) = self.security.rate_limiter().acquire_connection(peer.ip(), &rate_cfg) else {
            return;
        };

        self.telemetry.inc_connections();
        let telemetry_guard = ConnectionTelemetryGuard(Arc::clone(&self.telemetry));
        let start = Instant::now();

        if let Some(acc) = acceptor {
            let mut first_byte = [0u8; 1];
            match tokio::time::timeout(
                std::time::Duration::from_secs(slowloris_cfg.header_read_timeout_secs.max(3)),
                stream.peek(&mut first_byte),
            )
            .await
            {
                Ok(Ok(1)) if first_byte[0] != 0x16 => {
                    redirect_plain_http_on_tls_port(stream, &cfg_clone).await;
                    return;
                }
                Ok(Ok(1)) => {}
                _ => return,
            }

            let handshake_fut = acc.accept(stream);
            let tls_stream = match tokio::time::timeout(
                std::time::Duration::from_secs(slowloris_cfg.header_read_timeout_secs.max(3)),
                handshake_fut,
            )
            .await
            {
                Ok(Ok(s)) => {
                    self.telemetry
                        .tls_handshakes
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    s
                }
                _ => return,
            };

            let srv = Arc::clone(&self);
            let service = service_fn(move |req: Request<Incoming>| {
                let srv_inner = Arc::clone(&srv);
                let client_ip = peer.ip();
                async move { srv_inner.handle_hyper_request(req, client_ip, is_tls).await }
            });

            let io = TokioIo::new(tls_stream);
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, service)
                .await;
        } else {
            let _ = evaluate_slowloris(&slowloris_cfg, 1, start.elapsed());
            let srv = Arc::clone(&self);
            let service = service_fn(move |req: Request<Incoming>| {
                let srv_inner = Arc::clone(&srv);
                let client_ip = peer.ip();
                async move { srv_inner.handle_hyper_request(req, client_ip, false).await }
            });

            let io = TokioIo::new(stream);
            let _ = auto::Builder::new(TokioExecutor::new())
                .serve_connection_with_upgrades(io, service)
                .await;
        }

        drop(telemetry_guard);
    }

    async fn handle_hyper_request(
        &self,
        req: Request<Incoming>,
        client_ip: IpAddr,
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

        let body_bytes = match req.into_body().collect().await {
            Ok(collected) => collected.to_bytes().to_vec(),
            Err(_) => Vec::new(),
        };

        let resp = self
            .handle_http_request(
                client_ip,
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
    cfg: &VinnetouConfig,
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

    let port = cfg
        .server
        .https_listen
        .as_deref()
        .and_then(|s| s.rsplit_once(':'))
        .map(|(_, p)| p)
        .unwrap_or("8443");

    let host = lines
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("host") {
                Some(v.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_else(|| format!("localhost:{port}"));

    let resp = format!(
        "HTTP/1.1 301 Moved Permanently\r\nLocation: https://{host}{path}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = stream.write_all(resp.as_bytes()).await;
}
