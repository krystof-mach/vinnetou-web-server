#![forbid(unsafe_code)]
//! Vinnetou Multi-Protocol HTTP/1.1, HTTP/2 & HTTP/3 Request Engine and Listeners.

use crate::cache::{l1_insert, l1_lookup, EdgeMicroCache, StaticAssetCache, MAX_L1_BODY_BYTES};
use crate::compression::{compress_bytes, negotiate_encodings_ordered};
use crate::htaccess_cache::DirectoryOverrideCache;
use crate::router::{
    apply_header_rules, apply_rewrites, split_host_port, split_host_port_borrowed,
    PrebuiltHttpSecHeaders, RewriteOutcome, RouterTable,
};
use crate::static_files::{
    is_blocked_script_source, is_compressible_mime, len_header_value, safe_resolve_path,
    serve_static_fast, serve_static_hyper_fast, HyperStaticOutcome,
};
use arc_swap::ArcSwap;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Incoming};
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{IoSlice, SeekFrom};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;
use vinnetou_config::{
    CompressionConfig, CorsConfig, HeaderTarget, PrometheusListenScope, RouteHandlerConfig,
    SlowlorisConfig, TlsMode, VinnetouConfig,
};
use vinnetou_core::{
    HotReloadEngine, Result, RuntimeGeneration, SecurityBlockEvent, TelemetryRegistry,
    VinnetouError,
};
use vinnetou_plugins::PluginManager;
use vinnetou_proxy::{
    connect_websocket_upstream, forward_fastcgi_request, forward_http_request, is_websocket_upgrade,
    BalancerRegistry, PhpRuntimeManager,
};
use vinnetou_sdk::{HookDecision, HookStage, HttpRequestContext, HttpResponseContext};
use vinnetou_security::{
    constant_time_eq, evaluate_dotfile_compiled, evaluate_path_traversal, evaluate_size_limits,
    evaluate_slowloris, percent_decode_cow, resolve_real_client_ip, CompiledSecurityPolicy,
    HardeningDecision, RateLimitDecision, SecurityShield, ShieldOutcome, WafVerdict,
};
use vinnetou_tls::{build_rustls_server_config, spawn_cert_file_watcher, DynamicSniResolver};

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

/// Streaming response body allowing both zero-copy in-RAM `Full<Bytes>` responses
/// and chunked `tokio::fs::File` streaming for large uncached assets (`> max_file_bytes`).
pub enum ServerBody {
    Full(Full<Bytes>),
    FileStream(Box<FileBodyStream>),
}

pub struct FileBodyStream {
    file: tokio::fs::File,
    remaining: u64,
    chunk_buf: Vec<u8>,
}

impl HttpBody for ServerBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            ServerBody::Full(inner) => match Pin::new(inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => Poll::Ready(Some(Ok(frame))),
                Poll::Ready(Some(Err(infallible))) => match infallible {},
                Poll::Ready(None) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            },
            ServerBody::FileStream(stream) => {
                if stream.remaining == 0 {
                    return Poll::Ready(None);
                }
                let max_read = (stream.remaining as usize).min(stream.chunk_buf.len());
                let mut read_buf = ReadBuf::new(&mut stream.chunk_buf[..max_read]);
                match Pin::new(&mut stream.file).poll_read(cx, &mut read_buf) {
                    Poll::Ready(Ok(())) => {
                        let filled = read_buf.filled();
                        if filled.is_empty() {
                            stream.remaining = 0;
                            Poll::Ready(None)
                        } else {
                            stream.remaining -= filled.len() as u64;
                            Poll::Ready(Some(Ok(hyper::body::Frame::data(
                                Bytes::copy_from_slice(filled),
                            ))))
                        }
                    }
                    Poll::Ready(Err(e)) => Poll::Ready(Some(Err(e))),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            ServerBody::Full(inner) => inner.is_end_stream(),
            ServerBody::FileStream(stream) => stream.remaining == 0,
        }
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        match self {
            ServerBody::Full(inner) => inner.size_hint(),
            ServerBody::FileStream(stream) => hyper::body::SizeHint::with_exact(stream.remaining),
        }
    }
}

struct StreamAccessLogInfo {
    client_ip: IpAddr,
    host: String,
    raw_uri: String,
    protocol: &'static str,
    user_agent: String,
    referer: String,
}

enum HyperFastResult {
    Response(Response<ServerBody>),
    StreamFile {
        status: StatusCode,
        headers: HeaderMap,
        path: PathBuf,
        offset: u64,
        len: u64,
        started: Instant,
        access_log: Option<Box<StreamAccessLogInfo>>,
    },
    Fallback,
}

/// Outcome of zero-copy raw HTTP/1.1 fast-path evaluation for `io_uring` workers.
pub enum RawHttp1FastOutcome {
    Response {
        head_prefix: Bytes,
        body: Bytes,
        req_id_seq: u64,
        client_req_id: Option<String>,
        rate_hdrs: Option<(u32, u32, u64)>,
        keep_alive: bool,
    },
    Fallback,
}

/// Complete HTTP response returned by `VinnetouServer::handle_http_request`.
#[derive(Debug, Clone)]
pub struct HttpServerResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
}

/// Zero-copy `Bytes`-backed HTTP response used on the live server hot path and benchmarks.
#[derive(Debug, Clone)]
pub struct BytesHttpServerResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub set_cookies: Vec<String>,
    pub body: Bytes,
}

/// Immutable compiled routing + configuration snapshot swapped lock-free on hot reload.
pub struct VinnetouRuntimeState {
    pub config: VinnetouConfig,
    pub router: RouterTable,
}

struct ActiveListener {
    tasks: Vec<JoinHandle<()>>,
    stop_tx: watch::Sender<bool>,
}

/// Core multi-protocol Vinnetou HTTP/HTTPS/HTTP3 server orchestrator.
pub struct VinnetouServer {
    pub runtime: Arc<HotReloadEngine<VinnetouRuntimeState>>,
    pub tls_resolver: Arc<DynamicSniResolver>,
    pub security: Arc<SecurityShield>,
    pub balancers: Arc<BalancerRegistry>,
    pub php_runtime: Arc<PhpRuntimeManager>,
    pub plugins: Arc<PluginManager>,
    pub dir_cache: Arc<DirectoryOverrideCache>,
    pub static_cache: Arc<StaticAssetCache>,
    pub micro_cache: Arc<EdgeMicroCache>,
    pub telemetry: Arc<TelemetryRegistry>,
    access_log_tx: Option<mpsc::Sender<AccessLogEntry>>,
    tls_acceptor: ArcSwap<Option<TlsAcceptor>>,
    active_listeners: Mutex<HashMap<(SocketAddr, bool), ActiveListener>>,
    external_reload_tx: Mutex<Option<watch::Sender<u64>>>,
    external_listener_addrs: Mutex<Vec<(SocketAddr, bool)>>,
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
        access_log_tx: Option<mpsc::Sender<AccessLogEntry>>,
    ) -> Result<Self> {
        let router = RouterTable::compile(&config)?;
        let balancers = Arc::new(BalancerRegistry::new_with_vhosts(
            &config.upstreams,
            &config.vhosts,
        ));
        let php_runtime = Arc::new(PhpRuntimeManager::new());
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
            php_runtime,
            plugins,
            dir_cache,
            static_cache,
            micro_cache,
            telemetry,
            access_log_tx,
            tls_acceptor: ArcSwap::from_pointee(None),
            active_listeners: Mutex::new(HashMap::new()),
            external_reload_tx: Mutex::new(None),
            external_listener_addrs: Mutex::new(Vec::new()),
            listeners_active: AtomicBool::new(false),
            shutdown_rx: Mutex::new(None),
            req_seq: AtomicU64::new(1),
        })
    }

    /// Computes deduplicated desired `(SocketAddr, is_tls)` listeners for a config.
    pub fn desired_listeners_for_config(cfg: &VinnetouConfig) -> Result<Vec<(SocketAddr, bool)>> {
        compute_desired_listeners(cfg)
    }

    /// Builds a `TlsAcceptor` when `cfg` requires at least one TLS listener.
    pub fn prepare_tls_acceptor(&self, cfg: &VinnetouConfig) -> Result<Option<TlsAcceptor>> {
        let desired = compute_desired_listeners(cfg)?;
        if desired.iter().any(|(_, is_tls)| *is_tls) {
            Ok(Some(TlsAcceptor::from(build_rustls_server_config(
                Arc::clone(&self.tls_resolver),
                cfg,
            )?)))
        } else {
            Ok(None)
        }
    }

    /// Returns the currently active `TlsAcceptor`, if any.
    pub fn current_tls_acceptor(&self) -> Option<TlsAcceptor> {
        (*self.tls_acceptor.load_full()).clone()
    }

    /// Registers an external generation watcher notified on `hot_reload` (used by `vinnetou-linux` workers).
    pub fn set_external_reload_notifier(&self, tx: watch::Sender<u64>) {
        *self.external_reload_tx.lock() = Some(tx);
    }

    /// Updates the reported listener addresses when listeners are managed externally (`SO_REUSEPORT` workers).
    pub fn set_external_listener_addrs(&self, addrs: Vec<(SocketAddr, bool)>) {
        *self.external_listener_addrs.lock() = addrs;
    }

    /// Returns currently bound `(SocketAddr, is_tls)` listener addresses.
    pub fn active_listener_addrs(&self) -> Vec<(SocketAddr, bool)> {
        let ext = self.external_listener_addrs.lock();
        if !ext.is_empty() {
            return ext.clone();
        }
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
        let desired = compute_desired_listeners(&new_config)?;
        let new_tls_acc = if desired.iter().any(|(_, is_tls)| *is_tls) {
            Some(TlsAcceptor::from(build_rustls_server_config(
                Arc::clone(&self.tls_resolver),
                &new_config,
            )?))
        } else {
            None
        };
        self.tls_acceptor.store(Arc::new(new_tls_acc));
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

        self.static_cache.clear();
        self.micro_cache.clear();
        self.php_runtime.shutdown_all();

        if self.listeners_active.load(Ordering::Acquire) {
            self.sync_listeners(&new_config)?;
        }
        if let Some(ref tx) = *self.external_reload_tx.lock() {
            tx.send_modify(|g| *g = g.wrapping_add(1));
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
            set_cookies: res.set_cookies,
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
            let id = format!("vnt-{:x}", next_req_seq(&self.req_seq));
            req_headers.insert("x-request-id".into(), id.clone());
            id
        };

        let access_log_enabled = cfg.observability.access_log.enabled;

        // 1. ACME HTTP-01 challenge responder
        if let Some(token) = raw_path.strip_prefix("/.well-known/acme-challenge/") {
            if let Some(key_auth) = self.tls_resolver.acme().get_http01_response(token) {
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain".into());
                return self.finalize_response_bytes(
                    &cfg.security,
                    access_log_enabled,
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
                    Vec::new(),
                    Bytes::from(key_auth.into_bytes()),
                    req_id,
                );
            }
        }

        // 2. Native Prometheus /metrics endpoint (only on public vhost ports when explicitly configured)
        if cfg.observability.prometheus.enabled
            && cfg.observability.prometheus.listen == PrometheusListenScope::Public
            && raw_path == cfg.observability.prometheus.path
        {
            if !router.prometheus_allow_ips.is_empty()
                && !router.prometheus_allow_ips.iter().any(|c| c.contains(client_ip))
            {
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                return self.finalize_response_bytes(
                    &cfg.security,
                    access_log_enabled,
                    is_tls,
                    client_ip,
                    &host,
                    method,
                    raw_uri,
                    protocol,
                    &req_headers,
                    body.len(),
                    started,
                    403,
                    h,
                    Vec::new(),
                    Bytes::from_static(b"403 Forbidden: metrics access denied"),
                    req_id,
                );
            }
            if cfg.observability.prometheus.require_auth {
                let expected = cfg
                    .observability
                    .prometheus
                    .auth_token
                    .as_deref()
                    .or(cfg.admin_ui.auth_token.as_deref());
                let provided = req_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("x-vinnetou-token"))
                    .map(|(_, v)| v.as_str())
                    .or_else(|| {
                        req_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                            .and_then(|(_, v)| v.strip_prefix("Bearer "))
                    });
                let authorized = matches!(
                    (expected, provided),
                    (Some(exp), Some(prov)) if constant_time_eq(prov.as_bytes(), exp.as_bytes())
                );
                if !authorized {
                    let mut h = BTreeMap::new();
                    h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                    return self.finalize_response_bytes(
                        &cfg.security,
                        access_log_enabled,
                        is_tls,
                        client_ip,
                        &host,
                        method,
                        raw_uri,
                        protocol,
                        &req_headers,
                        body.len(),
                        started,
                        401,
                        h,
                        Vec::new(),
                        Bytes::from_static(b"401 Unauthorized: metrics token required"),
                        req_id,
                    );
                }
            }
            let mut h = BTreeMap::new();
            h.insert(
                "content-type".into(),
                "text/plain; version=0.0.4; charset=utf-8".into(),
            );
            return self.finalize_response_bytes(
                &cfg.security,
                access_log_enabled,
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
                Vec::new(),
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
                    access_log_enabled,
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
                    Vec::new(),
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
                        access_log_enabled,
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
                        Vec::new(),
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
                    access_log_enabled,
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
                    Vec::new(),
                    Bytes::new(),
                    req_id,
                );
            }
        }

        // 5. HTTP -> HTTPS automatic redirect if configured (validates Host & URI against open redirects)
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
                let safe_host = resolve_safe_redirect_host(&host_only, vhost_cfg);
                let safe_uri = sanitize_redirect_uri(raw_uri);
                let target_host = if https_port == "443" {
                    safe_host
                } else {
                    format!("{safe_host}:{https_port}")
                };
                let mut h = BTreeMap::new();
                h.insert("location".into(), format!("https://{target_host}{safe_uri}"));
                return self.finalize_response_bytes(
                    effective_security,
                    access_log_enabled,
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
                        access_log_enabled,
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
                        resp.set_cookies,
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
                                access_log_enabled,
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
                                resp.set_cookies,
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
                            access_log_enabled,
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
                            access_log_enabled,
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

        let http3_enabled = cfg.server.http3_enabled;
        let global_https_port = router.global_https_port();

        // 8. Dispatch matched Route Handler (with optional Edge Micro-Cache) or fallback to VHost static/PHP root
        let mut is_static_handled = false;
        let (mut status, mut resp_headers, mut resp_set_cookies, mut resp_body): (
            u16,
            BTreeMap<String, String>,
            Vec<String>,
            Bytes,
        ) = if let Some(rt) = route_cfg {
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
                        access_log_enabled,
                        vhost_cfg,
                        dir_override.as_deref(),
                        Some(rt),
                        effective_cors,
                        req_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                            .map(|(_, v)| v.as_str()),
                        &extra_rate_headers,
                        plugin_req_ctx,
                        local_port,
                        http3_enabled,
                        global_https_port,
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
                        hit.set_cookies,
                        hit.body,
                        req_id,
                        false,
                    );
                }
            }

            let (st, mut hdrs, scs, bdy) = match &rt.handler {
                RouteHandlerConfig::Redirect { location, status } => {
                    let mut h = BTreeMap::new();
                    h.insert("location".into(), location.clone());
                    (*status, h, Vec::new(), Bytes::new())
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
                    (*status, h, Vec::new(), Bytes::copy_from_slice(text.as_bytes()))
                }
                RouteHandlerConfig::Static {
                    root_dir,
                    strip_prefix,
                    try_files,
                } => {
                    is_static_handled = true;
                    let rel = strip_prefix
                        .as_deref()
                        .and_then(|pfx| effective_path.strip_prefix(pfx))
                        .unwrap_or(effective_path);
                    let root = root_dir
                        .as_deref()
                        .or_else(|| vhost_cfg.and_then(|v| v.root_dir.as_deref()))
                        .unwrap_or(vinnetou_config::default_web_root());
                    let tf = if try_files.is_empty() {
                        vhost_cfg.map(|v| v.try_files.as_slice()).unwrap_or(&[])
                    } else {
                        try_files.as_slice()
                    };
                    let (s, h, b) = self.serve_static_fast_or_404(
                        vhost_cfg,
                        dir_override.as_deref(),
                        Path::new(root),
                        rel,
                        method,
                        &req_headers,
                        tf,
                        &cfg.cache,
                    );
                    (s, h, Vec::new(), b)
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
                        Ok(pr) => (pr.status, pr.headers, pr.set_cookies, Bytes::from(pr.body)),
                        Err(e) => {
                            let mut h = BTreeMap::new();
                            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                            (
                                502,
                                h,
                                Vec::new(),
                                Bytes::from(format!("502 Bad Gateway: {e}").into_bytes()),
                            )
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
                    let idx_name = index_script
                        .as_deref()
                        .unwrap_or("index.php")
                        .trim_start_matches('/');
                    let Some(normalized_path) = sanitize_fastcgi_rel_path(effective_path) else {
                        let mut h = BTreeMap::new();
                        h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                        return self.finalize_response_bytes(
                            effective_security,
                            access_log_enabled,
                            is_tls,
                            client_ip,
                            &host,
                            method,
                            raw_uri,
                            protocol,
                            &req_headers,
                            body.len(),
                            started,
                            403,
                            h,
                            Vec::new(),
                            Bytes::from_static(b"403 Forbidden: Unsafe FastCGI path"),
                            req_id,
                        );
                    };
                    let is_dir_on_disk = Path::new(doc_root_raw.trim_end_matches(['/', '\\']))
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
                    let params = build_cgi_params(
                        doc_root_raw,
                        &script_name,
                        local_port,
                        is_tls,
                        client_ip,
                        &host,
                        method,
                        raw_uri,
                        query,
                        protocol,
                        &req_headers,
                        body.len(),
                    );

                    match forward_fastcgi_request(
                        &self.balancers,
                        upstream,
                        client_ip,
                        &params,
                        &body,
                    )
                    .await
                    {
                        Ok(pr) => (pr.status, pr.headers, pr.set_cookies, Bytes::from(pr.body)),
                        Err(e) => {
                            let mut h = BTreeMap::new();
                            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                            (
                                502,
                                h,
                                Vec::new(),
                                Bytes::from(format!("502 FastCGI Error: {e}").into_bytes()),
                            )
                        }
                    }
                }
            };

            if let Some(ttl) = cache_ttl {
                if let Some(key) = micro_key {
                    let resp_cacheable = st == 200
                        && scs.is_empty()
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
                            scs.clone(),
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

            (st, hdrs, scs, bdy)
        } else if let Some(vh) = vhost_cfg {
            let root = vh
                .root_dir
                .as_deref()
                .unwrap_or(vinnetou_config::default_web_root());
            if let Some(php_resp) = self
                .try_dispatch_vhost_php(
                    vh,
                    Path::new(root),
                    effective_path,
                    raw_uri,
                    query,
                    local_port,
                    is_tls,
                    client_ip,
                    &host,
                    method,
                    protocol,
                    &req_headers,
                    &body,
                )
                .await
            {
                php_resp
            } else {
                is_static_handled = true;
                let (s, h, b) = self.serve_static_fast_or_404(
                    Some(vh),
                    dir_override.as_deref(),
                    Path::new(root),
                    effective_path,
                    method,
                    &req_headers,
                    &vh.try_files,
                    &cfg.cache,
                );
                (s, h, Vec::new(), b)
            }
        } else {
            let mut h = BTreeMap::new();
            h.insert("content-type".into(), "text/plain; charset=utf-8".into());
            (404, h, Vec::new(), Bytes::from_static(b"404 Not Found"))
        };

        let _ = (&mut status, &mut resp_headers, &mut resp_set_cookies, &mut resp_body);
        self.finalize_response_with_post_hooks(
            effective_security,
            access_log_enabled,
            vhost_cfg,
            dir_override.as_deref(),
            route_cfg,
            effective_cors,
            req_headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("origin"))
                .map(|(_, v)| v.as_str()),
            &extra_rate_headers,
            plugin_req_ctx,
            local_port,
            http3_enabled,
            global_https_port,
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
            resp_set_cookies,
            resp_body,
            req_id,
            is_static_handled,
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_dispatch_vhost_php(
        &self,
        vh: &vinnetou_config::VirtualHostConfig,
        root: &Path,
        effective_path: &str,
        raw_uri: &str,
        query: Option<&str>,
        local_port: Option<u16>,
        is_tls: bool,
        client_ip: IpAddr,
        host: &str,
        method: &str,
        protocol: &str,
        req_headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Option<(u16, BTreeMap<String, String>, Vec<String>, Bytes)> {
        if !vh.php.enabled {
            return None;
        }

        let normalized_path: Cow<'_, str> = if effective_path.starts_with('/') {
            Cow::Borrowed(effective_path)
        } else {
            Cow::Owned(format!("/{effective_path}"))
        };

        // 1. Direct request for a PHP script (`*.php` / `*.phtml`)
        let path_is_php = is_blocked_script_source(Path::new(normalized_path.as_ref()));
        let mut chosen_script_name: Option<String> = None;

        if path_is_php {
            let Some(resolved) = safe_resolve_path(root, normalized_path.as_ref()) else {
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                return Some((403, h, Vec::new(), Bytes::from_static(b"403 Forbidden")));
            };
            if !resolved.is_file() {
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                return Some((404, h, Vec::new(), Bytes::from_static(b"404 Not Found")));
            }
            chosen_script_name = Some(normalized_path.as_ref().to_string());
        } else if let Some(resolved) = safe_resolve_path(root, normalized_path.as_ref()) {
            // 2. Existing directory: resolve index_files or php.index_script
            if resolved.is_dir() {
                let base = normalized_path.trim_end_matches('/');
                let mut found_static_index = false;
                for idx in &vh.index_files {
                    let cand = resolved.join(idx);
                    if cand.is_file() {
                        if is_blocked_script_source(&cand) {
                            chosen_script_name =
                                Some(format!("{base}/{}", idx.trim_start_matches('/')));
                        } else {
                            found_static_index = true;
                        }
                        break;
                    }
                }
                if chosen_script_name.is_none() && !found_static_index {
                    let php_idx = vh.php.index_script.trim_start_matches('/');
                    if !php_idx.is_empty() && resolved.join(php_idx).is_file() {
                        chosen_script_name = Some(format!("{base}/{php_idx}"));
                    }
                }
            }
        }

        // 3. try_files front-controller fallback (e.g. `["$uri", "$uri/", "/index.php"]`)
        if chosen_script_name.is_none() && !vh.try_files.is_empty() {
            for token in &vh.try_files {
                if token == "$uri" {
                    if let Some(t) = safe_resolve_path(root, normalized_path.as_ref()) {
                        if t.is_file() {
                            break;
                        }
                    }
                } else if token == "$uri/" {
                    if let Some(t) = safe_resolve_path(root, normalized_path.as_ref()) {
                        if t.is_dir() && vh.index_files.iter().any(|idx| t.join(idx).is_file()) {
                            break;
                        }
                    }
                } else if token.starts_with('=') {
                    break;
                } else if token.starts_with('/') {
                    if is_blocked_script_source(Path::new(token)) {
                        if let Some(t) = safe_resolve_path(root, token) {
                            if t.is_file() {
                                chosen_script_name = Some(token.clone());
                                break;
                            }
                        }
                    }
                    break;
                }
            }
        }

        let script_name = chosen_script_name?;
        let doc_root_str = root.to_string_lossy();
        let params = build_cgi_params(
            &doc_root_str,
            &script_name,
            local_port,
            is_tls,
            client_ip,
            host,
            method,
            raw_uri,
            query,
            protocol,
            req_headers,
            body.len(),
        );

        match self
            .php_runtime
            .execute_php(&vh.php, &self.balancers, client_ip, &params, body)
            .await
        {
            Ok(pr) => Some((pr.status, pr.headers, pr.set_cookies, Bytes::from(pr.body))),
            Err(e) => {
                tracing::error!(vhost = %vh.id, script = %script_name, "Out-of-the-box PHP execution failed: {e}");
                let mut h = BTreeMap::new();
                h.insert("content-type".into(), "text/plain; charset=utf-8".into());
                Some((
                    503,
                    h,
                    Vec::new(),
                    Bytes::from(format!("503 PHP Execution Error: {e}").into_bytes()),
                ))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_response_with_post_hooks(
        &self,
        effective_security: &vinnetou_config::SecuritySection,
        access_log_enabled: bool,
        vhost_cfg: Option<&vinnetou_config::VirtualHostConfig>,
        dir_override: Option<&crate::htaccess_cache::CompiledDirectoryRules>,
        route_cfg: Option<&vinnetou_config::RouteConfig>,
        effective_cors: Option<&CorsConfig>,
        req_origin: Option<&str>,
        extra_rate_headers: &BTreeMap<String, String>,
        plugin_req_ctx: Option<HttpRequestContext>,
        local_port: Option<u16>,
        http3_enabled: bool,
        global_https_port: Option<u16>,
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
        resp_set_cookies: Vec<String>,
        mut resp_body: Bytes,
        req_id: String,
        is_static_handled: bool,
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

        if is_tls && http3_enabled {
            let h3_port = local_port
                .or_else(|| split_host_port(host).1)
                .or_else(|| vhost_cfg.and_then(|v| v.effective_https_ports().into_iter().next()))
                .or(global_https_port)
                .unwrap_or(443);
            resp_headers
                .entry("alt-svc".into())
                .or_insert_with(|| format!("h3=\":{h3_port}\"; ma=86400"));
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

        // Dynamic compression middleware (skip if static handler already negotiated compression)
        if !is_static_handled {
            let default_compression = CompressionConfig::default();
            let compression = dir_override
                .and_then(|d| d.config.compression.as_ref())
                .or_else(|| vhost_cfg.map(|v| &v.compression))
                .unwrap_or(&default_compression);
            if compression.enabled && !matches!(status, 204 | 206 | 304) {
                let content_type = resp_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                if is_compressible_mime(content_type) {
                    let already_encoded = resp_headers
                        .keys()
                        .any(|k| k.eq_ignore_ascii_case("content-encoding"));
                    resp_headers
                        .entry("vary".into())
                        .and_modify(|v| {
                            if !contains_ascii_ci(v, "accept-encoding") {
                                v.push_str(", Accept-Encoding");
                            }
                        })
                        .or_insert_with(|| "Accept-Encoding".into());

                    if !already_encoded
                        && !method.eq_ignore_ascii_case("HEAD")
                        && resp_body.len() >= compression.min_size_bytes
                    {
                        let accept_enc = req_headers
                            .iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case("accept-encoding"))
                            .map(|(_, v)| v.as_str());
                        for chosen_enc in negotiate_encodings_ordered(accept_enc, compression) {
                            if let Ok(compressed) =
                                compress_bytes(&resp_body, chosen_enc, compression.level)
                            {
                                if compressed.len() < resp_body.len() {
                                    if let Some(enc_name) = chosen_enc.header_value() {
                                        resp_headers
                                            .insert("content-encoding".into(), enc_name.into());
                                    }
                                    resp_headers.insert(
                                        "content-length".into(),
                                        compressed.len().to_string(),
                                    );
                                    if let Some(etag) = resp_headers.get_mut("etag") {
                                        if !etag.starts_with("W/") {
                                            *etag = format!("W/{etag}");
                                        }
                                    }
                                    resp_body = Bytes::from(compressed);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        self.finalize_response_bytes(
            effective_security,
            access_log_enabled,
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
            resp_set_cookies,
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
                set_cookies: Vec::new(),
                body: r.body,
            }),
            HookDecision::Redirect { location, status } => {
                let mut headers = BTreeMap::new();
                headers.insert("location".into(), location);
                Some(HttpServerResponse {
                    status,
                    headers,
                    set_cookies: Vec::new(),
                    body: Vec::new(),
                })
            }
            HookDecision::Deny { status, reason } => {
                let mut headers = BTreeMap::new();
                headers.insert("content-type".into(), "text/plain; charset=utf-8".into());
                Some(HttpServerResponse {
                    status,
                    headers,
                    set_cookies: Vec::new(),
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
        access_log_enabled: bool,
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
        set_cookies: Vec<String>,
        body: Bytes,
        req_id: String,
    ) -> BytesHttpServerResponse {
        headers.entry("x-request-id".into()).or_insert(req_id);
        self.security.decorate_response_headers(sec, is_tls, &mut headers);

        let latency_us = started.elapsed().as_micros() as u64;
        self.telemetry
            .record_request(status, bytes_in as u64, body.len() as u64, latency_us);

        if access_log_enabled {
            if let Some(ref tx) = self.access_log_tx {
                let ua = req_headers
                    .get("user-agent")
                    .cloned()
                    .unwrap_or_else(|| "-".into());
                let referer = req_headers
                    .get("referer")
                    .cloned()
                    .unwrap_or_else(|| "-".into());
                let _ = tx.try_send(AccessLogEntry {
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
        }

        BytesHttpServerResponse {
            status,
            headers,
            set_cookies,
            body,
        }
    }

    /// Starts background upstream health checks, `.htaccess` directory watcher, and custom TLS cert watcher.
    /// Keeps file watchers alive until `shutdown` signals true.
    pub fn spawn_background_services(self: &Arc<Self>, mut shutdown: watch::Receiver<bool>) {
        let initial_cfg = self.runtime.load().inner.config.clone();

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

        // Keep optional directory override watcher (.htaccess / .vinnetou.toml) alive
        let dir_roots: Vec<PathBuf> = initial_cfg
            .vhosts
            .iter()
            .filter(|v| v.allow_directory_overrides)
            .filter_map(|v| v.root_dir.as_ref().map(PathBuf::from))
            .collect();
        let dir_watcher = if !dir_roots.is_empty() {
            self.dir_cache.start_watcher(&dir_roots).ok()
        } else {
            None
        };

        // Keep optional custom TLS certificate watcher alive
        let mut watch_paths = Vec::new();
        if initial_cfg.tls.custom.watch_reload {
            if let Some(ref c) = initial_cfg.tls.custom.cert_file {
                watch_paths.push(PathBuf::from(c));
            }
            if let Some(ref k) = initial_cfg.tls.custom.key_file {
                watch_paths.push(PathBuf::from(k));
            }
        }
        for vh in &initial_cfg.vhosts {
            if let Some(ref t) = vh.tls {
                if t.custom.watch_reload {
                    if let Some(ref c) = t.custom.cert_file {
                        watch_paths.push(PathBuf::from(c));
                    }
                    if let Some(ref k) = t.custom.key_file {
                        watch_paths.push(PathBuf::from(k));
                    }
                }
            }
        }
        let cert_watcher = if !watch_paths.is_empty() {
            match spawn_cert_file_watcher(watch_paths) {
                Ok((watcher, mut rx)) => {
                    let srv_tls = Arc::clone(self);
                    let mut cert_sd = shutdown.clone();
                    tokio::spawn(async move {
                        loop {
                            tokio::select! {
                                _ = cert_sd.changed() => break,
                                maybe = rx.recv() => {
                                    let Some(_) = maybe else { break; };
                                    while rx.try_recv().is_ok() {}
                                    let cfg_now = srv_tls.runtime.load().inner.config.clone();
                                    if let Err(e) = srv_tls.tls_resolver.reload_from_config(&cfg_now) {
                                        tracing::warn!("TLS certificate watch reload failed: {e}");
                                    } else {
                                        tracing::info!("Reloaded custom TLS certificates after file change");
                                    }
                                }
                            }
                        }
                    });
                    Some(watcher)
                }
                Err(_) => None,
            }
        } else {
            None
        };

        tokio::spawn(async move {
            let _keep = (dir_watcher, cert_watcher);
            let _ = shutdown.changed().await;
        });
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

        self.spawn_background_services(shutdown.clone());

        let _ = shutdown.changed().await;
        self.listeners_active.store(false, Ordering::Release);
        {
            let mut map = self.active_listeners.lock();
            for (_, listener) in map.drain() {
                let _ = listener.stop_tx.send(true);
                for t in listener.tasks {
                    t.abort();
                }
            }
        }

        let graceful_secs = self.runtime.load_guard().inner.config.server.graceful_shutdown_secs;
        if graceful_secs > 0 {
            let deadline = Instant::now() + Duration::from_secs(graceful_secs);
            while self.telemetry.active_connections_approx() > 0 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }

        self.php_runtime.shutdown_all();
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
        self.tls_acceptor.store(Arc::new(tls_acceptor));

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
                let _ = removed.stop_tx.send(true);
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

            let std_listener = bind_tcp_listener_with_backlog(addr, 16384).map_err(|e| {
                VinnetouError::Io(std::io::Error::new(
                    e.kind(),
                    format!(
                        "Failed to bind {} listener '{}': {e}",
                        if is_tls { "HTTPS" } else { "HTTP" },
                        addr
                    ),
                ))
            })?;
            let tcp_listener = TcpListener::from_std(std_listener)?;
            let local_port = tcp_listener.local_addr()?.port();

            let v6_listener = if addr.ip() == IpAddr::V4(Ipv4Addr::UNSPECIFIED) {
                bind_tcp_listener_with_backlog(
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), local_port),
                    16384,
                )
                .ok()
                .and_then(|l| TcpListener::from_std(l).ok())
            } else {
                None
            };

            let proto_label = if is_tls { "HTTPS (HTTP/1.1 + HTTP/2)" } else { "HTTP" };
            tracing::info!(
                "Vinnetou {proto_label} listener active on {}://{addr}",
                if is_tls { "https" } else { "http" }
            );

            let (stop_tx, stop_rx) = watch::channel(false);
            let mut tasks = Vec::new();
            tasks.push(self.spawn_accept_loop(
                tcp_listener,
                local_port,
                is_tls,
                shutdown_base.clone(),
                stop_rx.clone(),
            ));
            if let Some(v6_l) = v6_listener {
                tasks.push(self.spawn_accept_loop(
                    v6_l,
                    local_port,
                    is_tls,
                    shutdown_base.clone(),
                    stop_rx,
                ));
            }

            guard.insert((addr, is_tls), ActiveListener { tasks, stop_tx });
        }

        Ok(())
    }

    fn spawn_accept_loop(
        self: &Arc<Self>,
        listener: TcpListener,
        listener_port: u16,
        is_tls: bool,
        shutdown_opt: Option<watch::Receiver<bool>>,
        mut listener_stop: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            let mut rx = shutdown_opt;
            loop {
                let accept_res = if let Some(ref mut sd) = rx {
                    tokio::select! {
                        _ = sd.changed() => break,
                        _ = listener_stop.changed() => break,
                        res = listener.accept() => res,
                    }
                } else {
                    tokio::select! {
                        _ = listener_stop.changed() => break,
                        res = listener.accept() => res,
                    }
                };

                if let Ok((stream, peer)) = accept_res {
                    let srv_conn = Arc::clone(&srv);
                    if is_tls {
                        if let Some(acc_conn) = (*srv.tls_acceptor.load_full()).clone() {
                            tokio::spawn(async move {
                                srv_conn
                                    .serve_tls_connection(stream, peer, listener_port, acc_conn)
                                    .await;
                            });
                        }
                    } else {
                        tokio::spawn(async move {
                            srv_conn
                                .serve_http1_plain_connection(stream, peer, listener_port)
                                .await;
                        });
                    }
                }
            }
        })
    }

    /// Serves a single plain HTTP/1.1 TCP stream on the current thread-local `LocalSet` (used by `vinnetou-linux`).
    pub async fn serve_plain_stream_local(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
    ) {
        self.serve_http1_plain_inner(stream, peer, listener_port, true)
            .await;
    }

    /// Serves a single plain HTTP/1.1 TCP stream that already has buffered prefix bytes (used by `io_uring` fallback).
    pub async fn serve_prefixed_plain_stream_local(
        self: Arc<Self>,
        prefix: Vec<u8>,
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
    ) {
        let _ = stream.set_nodelay(true);
        let (permit_res, initial_slowloris, max_hdr_bytes, keep_alive_secs, max_conns) = {
            let snap = self.runtime.load_guard();
            let cfg = &snap.inner.config;
            let router = &snap.inner.router;
            let permit = self.security.rate_limiter().acquire_connection_compiled(
                peer.ip(),
                &cfg.security.rate_limiting,
                &router.global_security.rate_exempt,
            );
            let (sl, _) = router.port_slowloris_profile(listener_port, false);
            let max_hdr = cfg.security.size_limits.max_header_bytes.max(8192);
            let ka = cfg.server.keep_alive_timeout_secs;
            let mc = cfg.server.max_connections.max(1);
            (permit, sl, max_hdr, ka, mc)
        };

        if self.telemetry.active_connections_approx() >= max_conns as i64 {
            send_conn_limit_503(&mut stream).await;
            return;
        }
        let Ok(_permit) = permit_res else {
            self.send_conn_limit_429(&mut stream, peer.ip(), listener_port)
                .await;
            return;
        };

        self.telemetry.inc_connections();
        let telemetry_guard = ConnectionTelemetryGuard(Arc::clone(&self.telemetry));
        self.serve_http1_io(
            TokioIo::new(PrefixedIo::new(prefix, stream)),
            peer.ip(),
            listener_port,
            false,
            initial_slowloris,
            max_hdr_bytes,
            keep_alive_secs,
        )
        .await;
        drop(telemetry_guard);
    }

    /// Serves a single TLS (HTTP/1.1 + HTTP/2) stream on the current thread-local `LocalSet` (used by `vinnetou-linux`).
    pub async fn serve_tls_stream_local(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
        acceptor: TlsAcceptor,
    ) {
        self.serve_tls_inner(stream, peer, listener_port, acceptor, true)
            .await;
    }

    async fn serve_http1_plain_connection(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
    ) {
        self.serve_http1_plain_inner(stream, peer, listener_port, false)
            .await;
    }

    async fn serve_http1_plain_inner(
        self: Arc<Self>,
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
        _use_local: bool,
    ) {
        let _ = stream.set_nodelay(true);
        // Extract only tiny Copy/scalar config synchronously and drop guard before any .await
        // so idle Keep-Alive connections NEVER hold a cloned VinnetouConfig in memory.
        let (permit_res, initial_slowloris, may_have_override, max_hdr_bytes, keep_alive_secs, max_conns) = {
            let snap = self.runtime.load_guard();
            let cfg = &snap.inner.config;
            let router = &snap.inner.router;
            let permit = self.security.rate_limiter().acquire_connection_compiled(
                peer.ip(),
                &cfg.security.rate_limiting,
                &router.global_security.rate_exempt,
            );
            let (sl, has_ov) = router.port_slowloris_profile(listener_port, false);
            let max_hdr = cfg.security.size_limits.max_header_bytes.max(8192);
            let ka = cfg.server.keep_alive_timeout_secs;
            let mc = cfg.server.max_connections.max(1);
            (permit, sl, has_ov, max_hdr, ka, mc)
        };

        if self.telemetry.active_connections_approx() >= max_conns as i64 {
            send_conn_limit_503(&mut stream).await;
            return;
        }

        let Ok(_permit) = permit_res else {
            self.send_conn_limit_429(&mut stream, peer.ip(), listener_port)
                .await;
            return;
        };

        self.telemetry.inc_connections();
        let telemetry_guard = ConnectionTelemetryGuard(Arc::clone(&self.telemetry));

        if initial_slowloris.enabled || may_have_override {
            let Some((prefixed_stream, resolved_slowloris)) = Box::pin(self.guard_http1_headers(
                stream,
                peer.ip(),
                listener_port,
                false,
                initial_slowloris,
                may_have_override,
            ))
            .await
            else {
                return;
            };
            self.serve_http1_io(
                TokioIo::new(prefixed_stream),
                peer.ip(),
                listener_port,
                false,
                resolved_slowloris,
                max_hdr_bytes,
                keep_alive_secs,
            )
            .await;
        } else {
            self.serve_http1_io(
                TokioIo::new(stream),
                peer.ip(),
                listener_port,
                false,
                initial_slowloris,
                max_hdr_bytes,
                keep_alive_secs,
            )
            .await;
        }

        drop(telemetry_guard);
    }

    async fn serve_tls_connection(
        self: Arc<Self>,
        stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
        acceptor: TlsAcceptor,
    ) {
        self.serve_tls_inner(stream, peer, listener_port, acceptor, false)
            .await;
    }

    async fn serve_tls_inner(
        self: Arc<Self>,
        mut stream: tokio::net::TcpStream,
        peer: SocketAddr,
        listener_port: u16,
        acceptor: TlsAcceptor,
        use_local: bool,
    ) {
        let _ = stream.set_nodelay(true);
        let (permit_res, initial_slowloris, may_have_override, max_hdr_bytes, keep_alive_secs, max_conns) = {
            let snap = self.runtime.load_guard();
            let cfg = &snap.inner.config;
            let router = &snap.inner.router;
            let permit = self.security.rate_limiter().acquire_connection_compiled(
                peer.ip(),
                &cfg.security.rate_limiting,
                &router.global_security.rate_exempt,
            );
            let (sl, has_ov) = router.port_slowloris_profile(listener_port, true);
            let max_hdr = cfg.security.size_limits.max_header_bytes.max(8192);
            let ka = cfg.server.keep_alive_timeout_secs;
            let mc = cfg.server.max_connections.max(1);
            (permit, sl, has_ov, max_hdr, ka, mc)
        };

        if self.telemetry.active_connections_approx() >= max_conns as i64 {
            send_conn_limit_503(&mut stream).await;
            return;
        }

        let Ok(_permit) = permit_res else {
            self.send_conn_limit_429(&mut stream, peer.ip(), listener_port)
                .await;
            return;
        };

        self.telemetry.inc_connections();
        let telemetry_guard = ConnectionTelemetryGuard(Arc::clone(&self.telemetry));
        let start = Instant::now();

        let handshake_timeout = Duration::from_secs(if initial_slowloris.enabled {
            initial_slowloris.header_read_timeout_secs.max(1)
        } else {
            10
        });
        let mut first_byte = [0u8; 1];
        match tokio::time::timeout(handshake_timeout, stream.peek(&mut first_byte)).await {
            Ok(Ok(1)) if first_byte[0] != 0x16 => {
                redirect_plain_http_on_tls_port(stream, listener_port).await;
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

        let tls_stream = match tokio::time::timeout(handshake_timeout, acceptor.accept(stream)).await
        {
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
            let client_ip = peer.ip();
            let service = service_fn(move |req: Request<Incoming>| {
                let srv_inner = Arc::clone(&srv);
                async move {
                    srv_inner
                        .handle_hyper_request(req, client_ip, listener_port, true)
                        .await
                }
            });
            let io = TokioIo::new(tls_stream);
            if use_local {
                let _ = http2::Builder::new(LocalTokioExecutor)
                    .serve_connection(io, service)
                    .await;
            } else {
                let _ = http2::Builder::new(TokioExecutor::new())
                    .serve_connection(io, service)
                    .await;
            }
        } else if initial_slowloris.enabled || may_have_override {
            let Some((prefixed_stream, resolved_slowloris)) = Box::pin(self.guard_http1_headers(
                tls_stream,
                peer.ip(),
                listener_port,
                true,
                initial_slowloris,
                may_have_override,
            ))
            .await
            else {
                return;
            };
            self.serve_http1_io(
                TokioIo::new(prefixed_stream),
                peer.ip(),
                listener_port,
                true,
                resolved_slowloris,
                max_hdr_bytes,
                keep_alive_secs,
            )
            .await;
        } else {
            self.serve_http1_io(
                TokioIo::new(tls_stream),
                peer.ip(),
                listener_port,
                true,
                initial_slowloris,
                max_hdr_bytes,
                keep_alive_secs,
            )
            .await;
        }

        drop(telemetry_guard);
    }

    #[allow(clippy::too_many_arguments)]
    async fn serve_http1_io<I>(
        self: &Arc<Self>,
        io: I,
        client_ip: IpAddr,
        listener_port: u16,
        is_tls: bool,
        resolved_slowloris: SlowlorisConfig,
        max_hdr_bytes: usize,
        keep_alive_secs: u64,
    ) where
        I: hyper::rt::Read + hyper::rt::Write + Unpin + Send + 'static,
    {
        let srv = Arc::clone(self);
        let service = service_fn(move |req: Request<Incoming>| {
            let srv_inner = Arc::clone(&srv);
            async move {
                srv_inner
                    .handle_hyper_request(req, client_ip, listener_port, is_tls)
                    .await
            }
        });

        let mut builder = http1::Builder::new();
        builder
            .keep_alive(keep_alive_secs > 0)
            .pipeline_flush(true)
            .writev(true)
            .max_buf_size(max_hdr_bytes);
        if resolved_slowloris.enabled {
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(
                    resolved_slowloris.header_read_timeout_secs.max(1),
                ));
        }
        let _ = builder.serve_connection(io, service).with_upgrades().await;
    }

    async fn send_conn_limit_429(
        &self,
        stream: &mut tokio::net::TcpStream,
        client_ip: IpAddr,
        listener_port: u16,
    ) {
        let body = b"429 Too Many Requests";
        let resp = b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 21\r\nConnection: close\r\n\r\n429 Too Many Requests";
        let _ = stream.write_all(resp).await;
        let _ = stream.shutdown().await;
        let _ = body;
        self.telemetry.record_security_event(SecurityBlockEvent {
            timestamp: Utc::now(),
            client_ip: client_ip.to_string(),
            host: format!(":{listener_port}"),
            path: "/".into(),
            rule: "rate_limiting.max_concurrent_per_ip".into(),
            category: "rate_limit".into(),
            status: 429,
            action: "drop".into(),
        });
    }

    async fn guard_http1_headers<S>(
        &self,
        mut stream: S,
        client_ip: IpAddr,
        listener_port: u16,
        is_tls: bool,
        mut slowloris_cfg: SlowlorisConfig,
        may_have_override: bool,
    ) -> Option<(PrefixedIo<S>, SlowlorisConfig)>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        if !slowloris_cfg.enabled && !may_have_override {
            return Some((PrefixedIo::new(Vec::new(), stream), slowloris_cfg));
        }

        const MAX_GUARD_HEADER_BUF: usize = 256 * 1024;
        let started = Instant::now();
        let mut buf = Vec::with_capacity(512);
        let mut chunks_read = 0usize;
        let mut vhost_resolved = false;

        loop {
            if find_header_end_from(&buf, buf.len()).is_some()
                || buf.len() >= MAX_GUARD_HEADER_BUF
            {
                break;
            }

            if !vhost_resolved {
                if let Some(host_val) = extract_complete_host_header(&buf) {
                    let snap = self.runtime.load_guard();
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
            let prev_len = buf.len();

            match tokio::time::timeout(remaining, stream.read_buf(&mut buf)).await {
                Ok(Ok(0)) => {
                    if buf.is_empty() {
                        return None;
                    }
                    break;
                }
                Ok(Ok(_n)) => {
                    chunks_read += 1;

                    if !vhost_resolved {
                        if let Some(host_val) = extract_complete_host_header(&buf) {
                            let snap = self.runtime.load_guard();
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

                    if find_header_end_from(&buf, prev_len).is_some() {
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

    /// Zero-allocation Hyper HTTP/1.1 & HTTP/2 fast path for clean GET/HEAD requests
    /// (evaluates size limits, traversal, dotfiles, GCRA rate limiting, and Aho-Corasick WAF natively).
    fn try_handle_hyper_fast(
        &self,
        req: &Request<Incoming>,
        peer_ip: IpAddr,
        listener_port: u16,
        is_tls: bool,
    ) -> HyperFastResult {
        if !req.body().is_end_stream()
            || !matches!(*req.method(), Method::GET | Method::HEAD)
            || self.plugins.has_enabled_plugins()
        {
            return HyperFastResult::Fallback;
        }

        let started = Instant::now();
        let snap = self.runtime.load_guard();
        let cfg = &snap.inner.config;
        let router = &snap.inner.router;

        let raw_uri = req.uri().path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
        let raw_path = raw_uri.split('?').next().unwrap_or(raw_uri);

        if raw_path.starts_with("/.well-known/acme-challenge/")
            || (cfg.observability.prometheus.enabled
                && cfg.observability.prometheus.listen == PrometheusListenScope::Public
                && raw_path == cfg.observability.prometheus.path)
        {
            return HyperFastResult::Fallback;
        }

        if !router.trusted_proxies.is_empty()
            && router.trusted_proxies.iter().any(|c| c.contains(peer_ip))
        {
            return HyperFastResult::Fallback;
        }
        let client_ip = peer_ip;

        let host_raw = req
            .headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .or_else(|| req.uri().authority().map(|a| a.as_str()))
            .unwrap_or("localhost");

        let Some(route_match) = router.resolve_on_port(
            host_raw,
            raw_path,
            req.method().as_str(),
            Some(listener_port),
            Some(is_tls),
        ) else {
            return HyperFastResult::Fallback;
        };

        let vh = route_match.vhost;
        if (vh.config.allow_directory_overrides && !self.dir_cache.is_empty())
            || !vh.rewrites.is_empty()
            || !vh.config.headers.is_empty()
            || !vh.config.error_pages.is_empty()
            || vh.config.maintenance.as_ref().is_some_and(|m| m.enabled)
        {
            return HyperFastResult::Fallback;
        }

        let effective_cors = route_match
            .route
            .and_then(|r| r.cors.as_ref())
            .or(vh.config.cors.as_ref());
        if effective_cors.is_some_and(|c| c.enabled) {
            return HyperFastResult::Fallback;
        }

        let effective_tls = vh.config.tls.as_ref().unwrap_or(&cfg.tls);
        if !is_tls && effective_tls.mode != TlsMode::Off && effective_tls.http_to_https_redirect {
            return HyperFastResult::Fallback;
        }

        let (effective_policy, prebuilt_sec): (&CompiledSecurityPolicy, &PrebuiltHttpSecHeaders) =
            match route_match.route_index {
                Some(idx) => (
                    vh.route_securities
                        .get(idx)
                        .and_then(|o| o.as_ref())
                        .unwrap_or(&vh.security),
                    vh.route_prebuilt_sec
                        .get(idx)
                        .and_then(|o| o.as_ref())
                        .unwrap_or(&vh.prebuilt_sec),
                ),
                None => (&vh.security, &vh.prebuilt_sec),
            };
        let sec = &effective_policy.config;
        if sec.auth.enabled {
            return HyperFastResult::Fallback;
        }

        if let Some(rt) = route_match.route {
            if rt.lua_script.is_some()
                || !rt.rewrites.is_empty()
                || !rt.headers.is_empty()
                || rt.cache_ttl_secs.is_some()
                || !matches!(
                    rt.handler,
                    RouteHandlerConfig::Static { .. }
                        | RouteHandlerConfig::Respond { .. }
                        | RouteHandlerConfig::Redirect { .. }
                )
            {
                return HyperFastResult::Fallback;
            }
        } else if vh.config.php.enabled {
            return HyperFastResult::Fallback;
        }

        // Security checks (100% zero-alloc for clean traffic)
        let header_bytes: usize = req
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
            .sum();
        if matches!(
            evaluate_size_limits(&sec.size_limits, raw_uri.len(), header_bytes, 0),
            HardeningDecision::Block { .. }
        ) {
            return HyperFastResult::Fallback;
        }
        if matches!(
            evaluate_path_traversal(&sec.path_traversal_protection, raw_uri),
            HardeningDecision::Block { .. }
        ) {
            return HyperFastResult::Fallback;
        }
        if matches!(
            evaluate_dotfile_compiled(&effective_policy.dotfile, raw_uri),
            HardeningDecision::Block { .. }
        ) {
            return HyperFastResult::Fallback;
        }

        fn map_hyper_header<'a>(
            (k, v): (&'a HeaderName, &'a HeaderValue),
        ) -> Option<(&'a str, &'a str)> {
            v.to_str().ok().map(|s| (k.as_str(), s))
        }

        let waf_verdict = self.security.waf().inspect_iter_compiled(
            &sec.waf,
            effective_policy.waf_custom.as_ref(),
            raw_uri,
            || req.headers().iter().filter_map(map_hyper_header),
            &[],
        );
        if waf_verdict != WafVerdict::Clean {
            return HyperFastResult::Fallback;
        }

        let access_log_enabled = cfg.observability.access_log.enabled && self.access_log_tx.is_some();

        let rate_hdrs = if effective_policy.is_rate_exempt(client_ip) {
            if sec.rate_limiting.enabled {
                Some((sec.rate_limiting.burst, sec.rate_limiting.burst, 0))
            } else {
                None
            }
        } else {
            match self.security.rate_limiter().check_request_compiled(
                client_ip,
                &sec.rate_limiting,
                &effective_policy.rate_exempt,
            ) {
                RateLimitDecision::Allowed {
                    limit,
                    remaining,
                    reset_secs,
                } => {
                    if sec.rate_limiting.enabled {
                        Some((limit, remaining, reset_secs))
                    } else {
                        None
                    }
                }
                RateLimitDecision::Rejected {
                    retry_after_secs,
                    reason,
                } => {
                    let mut h = HeaderMap::with_capacity(8);
                    h.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    h.insert(
                        header::RETRY_AFTER,
                        len_header_value(retry_after_secs as usize),
                    );
                    let body = Bytes::from(reason.into_bytes());
                    h.insert(header::CONTENT_LENGTH, len_header_value(body.len()));
                    let rid = req
                        .headers()
                        .get(&HEADER_X_REQUEST_ID)
                        .cloned()
                        .unwrap_or_else(|| format_req_id_hv(next_req_seq(&self.req_seq)));
                    h.insert(HEADER_X_REQUEST_ID.clone(), rid);
                    let sec_list = if is_tls {
                        &prebuilt_sec.https
                    } else {
                        &prebuilt_sec.http
                    };
                    for (k, v) in sec_list {
                        h.insert(k.clone(), v.clone());
                    }
                    if let Some(ref banner) = prebuilt_sec.server_banner {
                        h.insert(header::SERVER, banner.clone());
                    }
                    let latency_us = started.elapsed().as_micros() as u64;
                    self.telemetry
                        .record_request(429, 0, body.len() as u64, latency_us);
                    self.telemetry.record_security_event(SecurityBlockEvent {
                        timestamp: Utc::now(),
                        client_ip: client_ip.to_string(),
                        host: host_raw.to_string(),
                        path: raw_uri.to_string(),
                        rule: "gcra_rate_limit".into(),
                        category: "rate_limit".into(),
                        status: 429,
                        action: "drop".into(),
                    });
                    if access_log_enabled {
                        self.emit_access_log_hyper(
                            req,
                            client_ip,
                            host_raw,
                            raw_uri,
                            429,
                            body.len(),
                            latency_us,
                        );
                    }
                    let mut resp = Response::new(ServerBody::Full(Full::new(body)));
                    *resp.status_mut() = StatusCode::TOO_MANY_REQUESTS;
                    *resp.headers_mut() = h;
                    return HyperFastResult::Response(resp);
                }
            }
        };

        let is_l1_eligible = route_match.route.is_none()
            && *req.method() == Method::GET
            && !req.headers().contains_key(header::RANGE)
            && !req.headers().contains_key(header::IF_NONE_MATCH)
            && !req.headers().contains_key(header::IF_MODIFIED_SINCE);

        if is_l1_eligible {
            let accept_enc = req
                .headers()
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            if let Some((mut l1_headers, l1_body, _)) = l1_lookup(
                &self.static_cache,
                &cfg.cache,
                listener_port,
                is_tls,
                route_match.vhost_index,
                raw_path,
                accept_enc,
            ) {
                if let Some((limit, remaining, reset_secs)) = rate_hdrs {
                    l1_headers
                        .entry(HEADER_X_RATELIMIT_LIMIT.clone())
                        .or_insert_with(|| len_header_value(limit as usize));
                    l1_headers
                        .entry(HEADER_X_RATELIMIT_REMAINING.clone())
                        .or_insert_with(|| len_header_value(remaining as usize));
                    l1_headers
                        .entry(HEADER_X_RATELIMIT_RESET.clone())
                        .or_insert_with(|| len_header_value(reset_secs as usize));
                }
                let rid = if let Some(existing) = req.headers().get(&HEADER_X_REQUEST_ID) {
                    existing.clone()
                } else {
                    format_req_id_hv(next_req_seq(&self.req_seq))
                };
                l1_headers.insert(HEADER_X_REQUEST_ID.clone(), rid);
                let latency_us = started.elapsed().as_micros() as u64;
                self.telemetry
                    .record_request(200, 0, l1_body.len() as u64, latency_us);
                if access_log_enabled {
                    self.emit_access_log_hyper(
                        req,
                        client_ip,
                        host_raw,
                        raw_uri,
                        200,
                        l1_body.len(),
                        latency_us,
                    );
                }
                let mut resp = Response::new(ServerBody::Full(Full::new(l1_body)));
                *resp.status_mut() = StatusCode::OK;
                *resp.headers_mut() = l1_headers;
                return HyperFastResult::Response(resp);
            }
        }

        let (status, mut resp_headers, maybe_body, stream_info) = if let Some(rt) =
            route_match.route
        {
            match &rt.handler {
                RouteHandlerConfig::Redirect { location, status } => {
                    let mut h = HeaderMap::with_capacity(8);
                    let Ok(loc) = HeaderValue::from_str(location) else {
                        return HyperFastResult::Fallback;
                    };
                    h.insert(header::LOCATION, loc);
                    (
                        StatusCode::from_u16(*status).unwrap_or(StatusCode::FOUND),
                        h,
                        Bytes::new(),
                        None,
                    )
                }
                RouteHandlerConfig::Respond {
                    status,
                    body: text,
                    content_type,
                } => {
                    let mut h = HeaderMap::with_capacity(8);
                    let ct_str = content_type
                        .as_deref()
                        .unwrap_or("text/plain; charset=utf-8");
                    let ct_hv = HeaderValue::from_str(ct_str)
                        .unwrap_or_else(|_| HeaderValue::from_static("text/plain; charset=utf-8"));
                    h.insert(header::CONTENT_TYPE, ct_hv);
                    let mut body = Bytes::copy_from_slice(text.as_bytes());
                    let st = StatusCode::from_u16(*status).unwrap_or(StatusCode::OK);
                    if vh.config.compression.enabled
                        && !matches!(*status, 204 | 206 | 304)
                        && is_compressible_mime(ct_str)
                    {
                        h.insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
                        if *req.method() != Method::HEAD
                            && body.len() >= vh.config.compression.min_size_bytes
                        {
                            let accept_enc = req
                                .headers()
                                .get(header::ACCEPT_ENCODING)
                                .and_then(|v| v.to_str().ok());
                            for chosen in
                                negotiate_encodings_ordered(accept_enc, &vh.config.compression)
                            {
                                if let Ok(comp) =
                                    compress_bytes(&body, chosen, vh.config.compression.level)
                                {
                                    if comp.len() < body.len() {
                                        if let Some(enc_name) = chosen.header_value() {
                                            h.insert(
                                                header::CONTENT_ENCODING,
                                                HeaderValue::from_static(enc_name),
                                            );
                                        }
                                        body = Bytes::from(comp);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    h.insert(header::CONTENT_LENGTH, len_header_value(body.len()));
                    (st, h, body, None)
                }
                RouteHandlerConfig::Static {
                    root_dir,
                    strip_prefix,
                    try_files,
                } => {
                    let rel = strip_prefix
                        .as_deref()
                        .and_then(|pfx| raw_path.strip_prefix(pfx))
                        .unwrap_or(raw_path);
                    let root = root_dir
                        .as_deref()
                        .or_else(|| vh.config.root_dir.as_deref())
                        .unwrap_or(vinnetou_config::default_web_root());
                    let tf = if try_files.is_empty() {
                        vh.config.try_files.as_slice()
                    } else {
                        try_files.as_slice()
                    };
                    match serve_static_hyper_fast(
                        Path::new(root),
                        rel,
                        req.method(),
                        &vh.config.index_files,
                        tf,
                        &vh.config.autoindex,
                        &vh.config.compression,
                        req.headers(),
                        &self.static_cache,
                        &cfg.cache,
                        vh.prebuilt_cache_control.as_ref(),
                    ) {
                        HyperStaticOutcome::Response {
                            status,
                            headers,
                            body,
                        } => (status, headers, body, None),
                        HyperStaticOutcome::StreamFile {
                            status,
                            headers,
                            path,
                            offset,
                            len,
                        } => (status, headers, Bytes::new(), Some((path, offset, len))),
                        HyperStaticOutcome::NotFound => {
                            let mut h = HeaderMap::with_capacity(8);
                            h.insert(
                                header::CONTENT_TYPE,
                                HeaderValue::from_static("text/plain; charset=utf-8"),
                            );
                            let body = Bytes::from_static(b"404 Not Found");
                            h.insert(header::CONTENT_LENGTH, len_header_value(body.len()));
                            (StatusCode::NOT_FOUND, h, body, None)
                        }
                    }
                }
                _ => return HyperFastResult::Fallback,
            }
        } else {
            let root = vh
                .config
                .root_dir
                .as_deref()
                .unwrap_or(vinnetou_config::default_web_root());
            match serve_static_hyper_fast(
                Path::new(root),
                raw_path,
                req.method(),
                &vh.config.index_files,
                &vh.config.try_files,
                &vh.config.autoindex,
                &vh.config.compression,
                req.headers(),
                &self.static_cache,
                &cfg.cache,
                vh.prebuilt_cache_control.as_ref(),
            ) {
                HyperStaticOutcome::Response {
                    status,
                    headers,
                    body,
                } => (status, headers, body, None),
                HyperStaticOutcome::StreamFile {
                    status,
                    headers,
                    path,
                    offset,
                    len,
                } => (status, headers, Bytes::new(), Some((path, offset, len))),
                HyperStaticOutcome::NotFound => {
                    let mut h = HeaderMap::with_capacity(8);
                    h.insert(
                        header::CONTENT_TYPE,
                        HeaderValue::from_static("text/plain; charset=utf-8"),
                    );
                    let body = Bytes::from_static(b"404 Not Found");
                    h.insert(header::CONTENT_LENGTH, len_header_value(body.len()));
                    (StatusCode::NOT_FOUND, h, body, None)
                }
            }
        };

        if is_tls && cfg.server.http3_enabled && !resp_headers.contains_key(&HEADER_ALT_SVC) {
            if let Ok(av) = HeaderValue::from_str(&format!("h3=\":{listener_port}\"; ma=86400")) {
                resp_headers.insert(HEADER_ALT_SVC.clone(), av);
            }
        }

        let sec_list = if is_tls {
            &prebuilt_sec.https
        } else {
            &prebuilt_sec.http
        };
        for (k, v) in sec_list {
            if !resp_headers.contains_key(k) {
                resp_headers.insert(k.clone(), v.clone());
            }
        }
        if let Some(ref banner) = prebuilt_sec.server_banner {
            resp_headers.insert(header::SERVER, banner.clone());
        }

        if is_l1_eligible
            && status == StatusCode::OK
            && stream_info.is_none()
            && maybe_body.len() <= MAX_L1_BODY_BYTES
        {
            let accept_enc = req
                .headers()
                .get(header::ACCEPT_ENCODING)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("");
            l1_insert(
                &self.static_cache,
                &cfg.cache,
                listener_port,
                is_tls,
                route_match.vhost_index,
                raw_path,
                accept_enc,
                &resp_headers,
                &maybe_body,
            );
        }

        // Stamp per-request dynamic headers after L1 insertion
        if let Some((limit, remaining, reset_secs)) = rate_hdrs {
            resp_headers
                .entry(HEADER_X_RATELIMIT_LIMIT.clone())
                .or_insert_with(|| len_header_value(limit as usize));
            resp_headers
                .entry(HEADER_X_RATELIMIT_REMAINING.clone())
                .or_insert_with(|| len_header_value(remaining as usize));
            resp_headers
                .entry(HEADER_X_RATELIMIT_RESET.clone())
                .or_insert_with(|| len_header_value(reset_secs as usize));
        }

        if !resp_headers.contains_key(&HEADER_X_REQUEST_ID) {
            let rid = if let Some(existing) = req.headers().get(&HEADER_X_REQUEST_ID) {
                existing.clone()
            } else {
                format_req_id_hv(next_req_seq(&self.req_seq))
            };
            resp_headers.insert(HEADER_X_REQUEST_ID.clone(), rid);
        }

        if let Some((path, offset, len)) = stream_info {
            let access_log = if access_log_enabled {
                Some(Box::new(StreamAccessLogInfo {
                    client_ip,
                    host: host_raw.to_string(),
                    raw_uri: raw_uri.to_string(),
                    protocol: version_label(req.version()),
                    user_agent: req
                        .headers()
                        .get(header::USER_AGENT)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-")
                        .to_string(),
                    referer: req
                        .headers()
                        .get(header::REFERER)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("-")
                        .to_string(),
                }))
            } else {
                None
            };
            return HyperFastResult::StreamFile {
                status,
                headers: resp_headers,
                path,
                offset,
                len,
                started,
                access_log,
            };
        }

        let latency_us = started.elapsed().as_micros() as u64;
        self.telemetry.record_request(
            status.as_u16(),
            0,
            maybe_body.len() as u64,
            latency_us,
        );
        if access_log_enabled {
            self.emit_access_log_hyper(
                req,
                client_ip,
                host_raw,
                raw_uri,
                status.as_u16(),
                maybe_body.len(),
                latency_us,
            );
        }

        let mut resp = Response::new(ServerBody::Full(Full::new(maybe_body)));
        *resp.status_mut() = status;
        *resp.headers_mut() = resp_headers;
        HyperFastResult::Response(resp)
    }

    /// Zero-copy raw HTTP/1.1 fast path used by the Linux `io_uring` engine, sharing the exact
    /// router, security shield, WAF, rate limiter, and core-local L1 cache as the Hyper engine.
    #[allow(clippy::too_many_arguments)]
    pub fn try_handle_raw_http1_fast(
        &self,
        method: &str,
        raw_uri: &str,
        headers: &[(&str, &str)],
        has_body: bool,
        keep_alive: bool,
        peer_ip: IpAddr,
        listener_port: u16,
    ) -> RawHttp1FastOutcome {
        if has_body || method != "GET" || self.plugins.has_enabled_plugins() {
            return RawHttp1FastOutcome::Fallback;
        }

        let started = Instant::now();
        let snap = self.runtime.load_guard();
        let cfg = &snap.inner.config;
        let router = &snap.inner.router;
        let raw_path = raw_uri.split('?').next().unwrap_or(raw_uri);

        if raw_path.starts_with("/.well-known/acme-challenge/")
            || (cfg.observability.prometheus.enabled
                && cfg.observability.prometheus.listen == PrometheusListenScope::Public
                && raw_path == cfg.observability.prometheus.path)
        {
            return RawHttp1FastOutcome::Fallback;
        }

        if !router.trusted_proxies.is_empty()
            && router.trusted_proxies.iter().any(|c| c.contains(peer_ip))
        {
            return RawHttp1FastOutcome::Fallback;
        }
        let client_ip = peer_ip;

        let mut host_raw = "localhost";
        let mut accept_enc = "";
        let mut client_req_id: Option<&str> = None;
        let mut ua = "-";
        let mut referer = "-";
        let mut header_bytes = 0usize;

        for &(k, v) in headers {
            header_bytes += k.len() + v.len() + 4;
            if k.eq_ignore_ascii_case("host") {
                host_raw = v;
            } else if k.eq_ignore_ascii_case("accept-encoding") {
                accept_enc = v;
            } else if k.eq_ignore_ascii_case("range")
                || k.eq_ignore_ascii_case("if-none-match")
                || k.eq_ignore_ascii_case("if-modified-since")
                || k.eq_ignore_ascii_case("upgrade")
            {
                return RawHttp1FastOutcome::Fallback;
            } else if k.eq_ignore_ascii_case("x-request-id") {
                client_req_id = Some(v);
            } else if k.eq_ignore_ascii_case("user-agent") {
                ua = v;
            } else if k.eq_ignore_ascii_case("referer") {
                referer = v;
            }
        }

        let Some(route_match) = router.resolve_on_port(
            host_raw,
            raw_path,
            method,
            Some(listener_port),
            Some(false),
        ) else {
            return RawHttp1FastOutcome::Fallback;
        };

        let vh = route_match.vhost;
        if route_match.route.is_some()
            || vh.config.php.enabled
            || (vh.config.allow_directory_overrides && !self.dir_cache.is_empty())
            || !vh.rewrites.is_empty()
            || !vh.config.headers.is_empty()
            || !vh.config.error_pages.is_empty()
            || vh.config.maintenance.as_ref().is_some_and(|m| m.enabled)
            || vh.config.cors.as_ref().is_some_and(|c| c.enabled)
        {
            return RawHttp1FastOutcome::Fallback;
        }

        let effective_tls = vh.config.tls.as_ref().unwrap_or(&cfg.tls);
        if effective_tls.mode != TlsMode::Off && effective_tls.http_to_https_redirect {
            return RawHttp1FastOutcome::Fallback;
        }

        let effective_policy = &vh.security;
        let prebuilt_sec = &vh.prebuilt_sec;
        let sec = &effective_policy.config;
        if sec.auth.enabled {
            return RawHttp1FastOutcome::Fallback;
        }

        if matches!(
            evaluate_size_limits(&sec.size_limits, raw_uri.len(), header_bytes, 0),
            HardeningDecision::Block { .. }
        ) || matches!(
            evaluate_path_traversal(&sec.path_traversal_protection, raw_uri),
            HardeningDecision::Block { .. }
        ) || matches!(
            evaluate_dotfile_compiled(&effective_policy.dotfile, raw_uri),
            HardeningDecision::Block { .. }
        ) {
            return RawHttp1FastOutcome::Fallback;
        }

        let waf_verdict = self.security.waf().inspect_iter_compiled(
            &sec.waf,
            effective_policy.waf_custom.as_ref(),
            raw_uri,
            || headers.iter().copied(),
            &[],
        );
        if waf_verdict != WafVerdict::Clean {
            return RawHttp1FastOutcome::Fallback;
        }

        let rate_hdrs = if effective_policy.is_rate_exempt(client_ip) {
            if sec.rate_limiting.enabled {
                Some((sec.rate_limiting.burst, sec.rate_limiting.burst, 0))
            } else {
                None
            }
        } else {
            match self.security.rate_limiter().check_request_compiled(
                client_ip,
                &sec.rate_limiting,
                &effective_policy.rate_exempt,
            ) {
                RateLimitDecision::Allowed {
                    limit,
                    remaining,
                    reset_secs,
                } => {
                    if sec.rate_limiting.enabled {
                        Some((limit, remaining, reset_secs))
                    } else {
                        None
                    }
                }
                RateLimitDecision::Rejected { .. } => return RawHttp1FastOutcome::Fallback,
            }
        };

        let access_log_enabled = cfg.observability.access_log.enabled && self.access_log_tx.is_some();

        if let Some((_, l1_body, head_prefix)) = l1_lookup(
            &self.static_cache,
            &cfg.cache,
            listener_port,
            false,
            route_match.vhost_index,
            raw_path,
            accept_enc,
        ) {
            let latency_us = started.elapsed().as_micros() as u64;
            self.telemetry
                .record_request(200, 0, l1_body.len() as u64, latency_us);
            if access_log_enabled {
                if let Some(ref tx) = self.access_log_tx {
                    let _ = tx.try_send(AccessLogEntry {
                        timestamp: Utc::now(),
                        client_ip: client_ip.to_string(),
                        host: host_raw.to_string(),
                        method: method.to_string(),
                        uri: raw_uri.to_string(),
                        protocol: "HTTP/1.1".to_string(),
                        status: 200,
                        bytes_sent: l1_body.len(),
                        latency_us,
                        user_agent: ua.to_string(),
                        referer: referer.to_string(),
                    });
                }
            }
            return RawHttp1FastOutcome::Response {
                head_prefix,
                body: l1_body,
                req_id_seq: if client_req_id.is_none() {
                    next_req_seq(&self.req_seq)
                } else {
                    0
                },
                client_req_id: client_req_id.map(str::to_string),
                rate_hdrs,
                keep_alive,
            };
        }

        let mut req_hm = HeaderMap::with_capacity(2);
        if !accept_enc.is_empty() {
            if let Ok(hv) = HeaderValue::from_str(accept_enc) {
                req_hm.insert(header::ACCEPT_ENCODING, hv);
            }
        }
        let root = vh
            .config
            .root_dir
            .as_deref()
            .unwrap_or(vinnetou_config::default_web_root());
        let HyperStaticOutcome::Response {
            status,
            headers: mut resp_headers,
            body,
        } = serve_static_hyper_fast(
            Path::new(root),
            raw_path,
            &Method::GET,
            &vh.config.index_files,
            &vh.config.try_files,
            &vh.config.autoindex,
            &vh.config.compression,
            &req_hm,
            &self.static_cache,
            &cfg.cache,
            vh.prebuilt_cache_control.as_ref(),
        )
        else {
            return RawHttp1FastOutcome::Fallback;
        };

        if status != StatusCode::OK || body.len() > MAX_L1_BODY_BYTES {
            return RawHttp1FastOutcome::Fallback;
        }

        for (k, v) in &prebuilt_sec.http {
            if !resp_headers.contains_key(k) {
                resp_headers.insert(k.clone(), v.clone());
            }
        }
        if let Some(ref banner) = prebuilt_sec.server_banner {
            resp_headers.insert(header::SERVER, banner.clone());
        }

        l1_insert(
            &self.static_cache,
            &cfg.cache,
            listener_port,
            false,
            route_match.vhost_index,
            raw_path,
            accept_enc,
            &resp_headers,
            &body,
        );

        let Some((_, l1_body, head_prefix)) = l1_lookup(
            &self.static_cache,
            &cfg.cache,
            listener_port,
            false,
            route_match.vhost_index,
            raw_path,
            accept_enc,
        ) else {
            return RawHttp1FastOutcome::Fallback;
        };

        let latency_us = started.elapsed().as_micros() as u64;
        self.telemetry
            .record_request(200, 0, l1_body.len() as u64, latency_us);
        if access_log_enabled {
            if let Some(ref tx) = self.access_log_tx {
                let _ = tx.try_send(AccessLogEntry {
                    timestamp: Utc::now(),
                    client_ip: client_ip.to_string(),
                    host: host_raw.to_string(),
                    method: method.to_string(),
                    uri: raw_uri.to_string(),
                    protocol: "HTTP/1.1".to_string(),
                    status: 200,
                    bytes_sent: l1_body.len(),
                    latency_us,
                    user_agent: ua.to_string(),
                    referer: referer.to_string(),
                });
            }
        }

        RawHttp1FastOutcome::Response {
            head_prefix,
            body: l1_body,
            req_id_seq: if client_req_id.is_none() {
                next_req_seq(&self.req_seq)
            } else {
                0
            },
            client_req_id: client_req_id.map(str::to_string),
            rate_hdrs,
            keep_alive,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_access_log_hyper(
        &self,
        req: &Request<Incoming>,
        client_ip: IpAddr,
        host_raw: &str,
        raw_uri: &str,
        status: u16,
        bytes_sent: usize,
        latency_us: u64,
    ) {
        if let Some(ref tx) = self.access_log_tx {
            let ua = req
                .headers()
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string();
            let referer = req
                .headers()
                .get(header::REFERER)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string();
            let _ = tx.try_send(AccessLogEntry {
                timestamp: Utc::now(),
                client_ip: client_ip.to_string(),
                host: host_raw.to_string(),
                method: req.method().as_str().to_string(),
                uri: raw_uri.to_string(),
                protocol: version_label(req.version()).to_string(),
                status,
                bytes_sent,
                latency_us,
                user_agent: ua,
                referer,
            });
        }
    }

    async fn handle_hyper_request(
        &self,
        req: Request<Incoming>,
        client_ip: IpAddr,
        listener_port: u16,
        is_tls: bool,
    ) -> std::result::Result<Response<ServerBody>, hyper::Error> {
        match self.try_handle_hyper_fast(&req, client_ip, listener_port, is_tls) {
            HyperFastResult::Response(resp) => return Ok(resp),
            HyperFastResult::StreamFile {
                status,
                headers,
                path,
                offset,
                len,
                started,
                access_log,
            } => {
                if let Ok(mut file) = tokio::fs::File::open(&path).await {
                    let seek_ok = if offset > 0 {
                        file.seek(SeekFrom::Start(offset)).await.is_ok()
                    } else {
                        true
                    };
                    if seek_ok {
                        let latency_us = started.elapsed().as_micros() as u64;
                        self.telemetry.record_request(
                            status.as_u16(),
                            0,
                            len,
                            latency_us,
                        );
                        if let Some(al) = access_log {
                            if let Some(ref tx) = self.access_log_tx {
                                let _ = tx.try_send(AccessLogEntry {
                                    timestamp: Utc::now(),
                                    client_ip: al.client_ip.to_string(),
                                    host: al.host,
                                    method: req.method().as_str().to_string(),
                                    uri: al.raw_uri,
                                    protocol: al.protocol.to_string(),
                                    status: status.as_u16(),
                                    bytes_sent: len as usize,
                                    latency_us,
                                    user_agent: al.user_agent,
                                    referer: al.referer,
                                });
                            }
                        }
                        let buf_cap = (len as usize).clamp(1, 262_144);
                        let stream = FileBodyStream {
                            file,
                            remaining: len,
                            chunk_buf: vec![0u8; buf_cap],
                        };
                        let mut resp = Response::new(ServerBody::FileStream(Box::new(stream)));
                        *resp.status_mut() = status;
                        *resp.headers_mut() = headers;
                        return Ok(resp);
                    }
                }
                let mut err_resp =
                    Response::new(ServerBody::Full(Full::new(Bytes::from_static(b"404 Not Found"))));
                *err_resp.status_mut() = StatusCode::NOT_FOUND;
                return Ok(err_resp);
            }
            HyperFastResult::Fallback => {}
        }

        let method = req.method().as_str().to_string();
        let raw_uri = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str().to_string())
            .unwrap_or_else(|| "/".to_string());
        let protocol = version_label(req.version());

        let mut req_headers = BTreeMap::new();
        for (k, v) in req.headers() {
            if let Ok(val) = v.to_str() {
                // `http::HeaderName::as_str()` is already guaranteed lowercase
                req_headers.insert(k.as_str().to_string(), val.to_string());
            }
        }
        if !req_headers.contains_key("host") {
            if let Some(auth) = req.uri().authority() {
                req_headers.insert("host".into(), auth.as_str().to_string());
            }
        }

        // Handle WebSocket Upgrade on `websocket = true` Proxy routes
        if req.headers().contains_key(header::UPGRADE) && is_websocket_upgrade(&req_headers) {
            if let Some(ws_resp) = self
                .try_handle_websocket_upgrade(req, client_ip, listener_port, is_tls, &req_headers)
                .await
            {
                return Ok(ws_resp);
            }
            return Ok(Response::builder()
                .status(StatusCode::NOT_FOUND)
                .header("content-type", "text/plain; charset=utf-8")
                .body(ServerBody::Full(Full::new(Bytes::from_static(
                    b"404 WebSocket Route Not Found",
                ))))
                .unwrap_or_else(|_| Response::new(ServerBody::Full(Full::new(Bytes::new())))));
        }

        let body_bytes = if req.body().is_end_stream() {
            Vec::new()
        } else {
            let host_for_cfg = req_headers
                .get("host")
                .map(|s| s.as_str())
                .unwrap_or("localhost");
            let raw_path_only = raw_uri.split('?').next().unwrap_or(&raw_uri);
            let header_bytes: usize = req
                .headers()
                .iter()
                .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 4)
                .sum();
            let content_len_hint = req
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                .unwrap_or(0);

            let (slowloris_cfg, size_limits_cfg) = {
                let snap = self.runtime.load_guard();
                let mut sl = snap.inner.config.security.slowloris_protection.clone();
                let mut sz = snap.inner.config.security.size_limits.clone();
                if let Some(m) = snap.inner.router.resolve_on_port(
                    host_for_cfg,
                    raw_path_only,
                    &method,
                    Some(listener_port),
                    Some(is_tls),
                ) {
                    if let Some(ref ov) = m.vhost.config.security {
                        if let Some(ref v_sl) = ov.slowloris_protection {
                            sl = v_sl.clone();
                        }
                        if let Some(ref v_sz) = ov.size_limits {
                            sz = v_sz.clone();
                        }
                    }
                    if let Some(rt) = m.route {
                        if let Some(ref rt_sec) = rt.security {
                            if let Some(ref r_sl) = rt_sec.slowloris_protection {
                                sl = r_sl.clone();
                            }
                            if let Some(ref r_sz) = rt_sec.size_limits {
                                sz = r_sz.clone();
                            }
                        }
                    }
                }
                (sl, sz)
            };

            if let HardeningDecision::Block {
                status,
                rule,
                reason,
            } = evaluate_size_limits(&size_limits_cfg, raw_uri.len(), header_bytes, content_len_hint)
            {
                self.telemetry
                    .record_request(status, 0, reason.len() as u64, 0);
                self.telemetry.record_security_event(SecurityBlockEvent {
                    timestamp: Utc::now(),
                    client_ip: client_ip.to_string(),
                    host: host_for_cfg.to_string(),
                    path: raw_uri.clone(),
                    rule,
                    category: "hardening".into(),
                    status,
                    action: "block".into(),
                });
                return Ok(Response::builder()
                    .status(StatusCode::from_u16(status).unwrap_or(StatusCode::PAYLOAD_TOO_LARGE))
                    .header("content-type", "text/plain; charset=utf-8")
                    .header("connection", "close")
                    .body(ServerBody::Full(Full::new(Bytes::from(reason.into_bytes()))))
                    .unwrap_or_else(|_| Response::new(ServerBody::Full(Full::new(Bytes::new())))));
            }

            let started_body = Instant::now();
            let mut body = req.into_body();
            let mut collected = Vec::new();
            let mut chunks = 0usize;
            let frame_timeout =
                Duration::from_secs(slowloris_cfg.header_read_timeout_secs.max(1));

            loop {
                let next_frame = if slowloris_cfg.enabled {
                    match tokio::time::timeout(frame_timeout, body.frame()).await {
                        Ok(res) => res,
                        Err(_) => {
                            self.telemetry.record_request(408, collected.len() as u64, 19, 0);
                            self.telemetry.record_security_event(SecurityBlockEvent {
                                timestamp: Utc::now(),
                                client_ip: client_ip.to_string(),
                                host: host_for_cfg.to_string(),
                                path: raw_uri.clone(),
                                rule: "slowloris_protection.body_timeout".into(),
                                category: "slowloris".into(),
                                status: 408,
                                action: "timeout_close".into(),
                            });
                            return Ok(Response::builder()
                                .status(StatusCode::REQUEST_TIMEOUT)
                                .header("content-type", "text/plain; charset=utf-8")
                                .header("connection", "close")
                                .body(ServerBody::Full(Full::new(Bytes::from_static(
                                    b"408 Request Timeout",
                                ))))
                                .unwrap_or_else(|_| {
                                    Response::new(ServerBody::Full(Full::new(Bytes::new())))
                                }));
                        }
                    }
                } else {
                    body.frame().await
                };

                match next_frame {
                    Some(Ok(frame)) => {
                        if let Some(data) = frame.data_ref() {
                            chunks += 1;
                            if size_limits_cfg.enabled
                                && collected.len().saturating_add(data.len())
                                    > size_limits_cfg.max_body_bytes
                            {
                                let reason = format!(
                                    "Body size exceeds limit of {} bytes",
                                    size_limits_cfg.max_body_bytes
                                );
                                self.telemetry.record_request(
                                    413,
                                    collected.len() as u64,
                                    reason.len() as u64,
                                    0,
                                );
                                self.telemetry.record_security_event(SecurityBlockEvent {
                                    timestamp: Utc::now(),
                                    client_ip: client_ip.to_string(),
                                    host: host_for_cfg.to_string(),
                                    path: raw_uri.clone(),
                                    rule: "size_limits.max_body_bytes".into(),
                                    category: "hardening".into(),
                                    status: 413,
                                    action: "block".into(),
                                });
                                return Ok(Response::builder()
                                    .status(StatusCode::PAYLOAD_TOO_LARGE)
                                    .header("content-type", "text/plain; charset=utf-8")
                                    .header("connection", "close")
                                    .body(ServerBody::Full(Full::new(Bytes::from(
                                        reason.into_bytes(),
                                    ))))
                                    .unwrap_or_else(|_| {
                                        Response::new(ServerBody::Full(Full::new(Bytes::new())))
                                    }));
                            }
                            collected.extend_from_slice(data);
                            if slowloris_cfg.enabled && chunks > 1 {
                                if let HardeningDecision::Block { .. } = evaluate_slowloris(
                                    &slowloris_cfg,
                                    collected.len(),
                                    started_body.elapsed(),
                                ) {
                                    self.telemetry.record_request(408, collected.len() as u64, 19, 0);
                                    self.telemetry.record_security_event(SecurityBlockEvent {
                                        timestamp: Utc::now(),
                                        client_ip: client_ip.to_string(),
                                        host: host_for_cfg.to_string(),
                                        path: raw_uri.clone(),
                                        rule: "slowloris_protection.min_throughput".into(),
                                        category: "slowloris".into(),
                                        status: 408,
                                        action: "timeout_close".into(),
                                    });
                                    return Ok(Response::builder()
                                        .status(StatusCode::REQUEST_TIMEOUT)
                                        .header("content-type", "text/plain; charset=utf-8")
                                        .header("connection", "close")
                                        .body(ServerBody::Full(Full::new(Bytes::from_static(
                                            b"408 Request Timeout",
                                        ))))
                                        .unwrap_or_else(|_| {
                                            Response::new(ServerBody::Full(Full::new(Bytes::new())))
                                        }));
                                }
                            }
                        }
                    }
                    Some(Err(_)) | None => break,
                }
            }
            collected
        };

        let resp = self
            .handle_http_request_bytes(
                client_ip,
                Some(listener_port),
                is_tls,
                &method,
                &raw_uri,
                protocol,
                req_headers,
                body_bytes,
            )
            .await;

        let mut builder =
            Response::builder().status(StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK));
        let skip_single_cookie = !resp.set_cookies.is_empty();
        for (k, v) in resp.headers {
            if skip_single_cookie && k == "set-cookie" {
                continue;
            }
            builder = builder.header(k, v);
        }
        for cookie in resp.set_cookies {
            builder = builder.header(header::SET_COOKIE, cookie);
        }
        Ok(builder
            .body(ServerBody::Full(Full::new(resp.body)))
            .unwrap_or_else(|_| Response::new(ServerBody::Full(Full::new(Bytes::new())))))
    }

    async fn try_handle_websocket_upgrade(
        &self,
        req: Request<Incoming>,
        peer_ip: IpAddr,
        listener_port: u16,
        is_tls: bool,
        req_headers: &BTreeMap<String, String>,
    ) -> Option<Response<ServerBody>> {
        let raw_uri = req
            .uri()
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let (raw_path, query) = match raw_uri.split_once('?') {
            Some((p, q)) => (p, Some(q)),
            None => (raw_uri, None),
        };
        let host = req_headers
            .get("host")
            .cloned()
            .unwrap_or_else(|| "localhost".to_string());

        let (client_ip, upstream, target_uri, preserve_host, policy) = {
            let snap = self.runtime.load_guard();
            let cfg = &snap.inner.config;
            let router = &snap.inner.router;
            let real_ip = resolve_real_client_ip(
                peer_ip,
                &router.trusted_proxies,
                &cfg.server.real_ip_header,
                req_headers,
            );
            let m = router.resolve_on_port(
                &host,
                raw_path,
                req.method().as_str(),
                Some(listener_port),
                Some(is_tls),
            )?;
            let rt = m.route?;
            let RouteHandlerConfig::Proxy {
                upstream,
                strip_prefix,
                preserve_host,
                websocket: true,
            } = &rt.handler
            else {
                return None;
            };
            let target_path = strip_prefix
                .as_deref()
                .and_then(|pfx| raw_path.strip_prefix(pfx))
                .unwrap_or(raw_path);
            let target_uri = match query {
                Some(q) => format!("{target_path}?{q}"),
                None => target_path.to_string(),
            };
            let policy = m
                .route_index
                .and_then(|idx| m.vhost.route_securities.get(idx).and_then(|o| o.as_ref()))
                .unwrap_or(&m.vhost.security)
                .clone();
            (real_ip, upstream.clone(), target_uri, *preserve_host, policy)
        };

        let header_bytes: usize = req_headers.iter().map(|(k, v)| k.len() + v.len() + 4).sum();
        if let ShieldOutcome::Reject { status, reason, .. } = self
            .security
            .inspect_request_compiled(
                &policy,
                client_ip,
                &host,
                req.method().as_str(),
                raw_uri,
                header_bytes,
                req_headers,
                &[],
            )
            .await
        {
            return Some(
                Response::builder()
                    .status(StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN))
                    .header("content-type", "text/plain; charset=utf-8")
                    .body(ServerBody::Full(Full::new(Bytes::from(reason.into_bytes()))))
                    .unwrap_or_else(|_| Response::new(ServerBody::Full(Full::new(Bytes::new())))),
            );
        }

        let (mut upstream_stream, up_status, up_headers, up_cookies, leftover) =
            match connect_websocket_upstream(
                &self.balancers,
                &upstream,
                client_ip,
                is_tls,
                &target_uri,
                &host,
                preserve_host,
                req_headers,
            )
            .await
            {
                Ok(res) => res,
                Err(e) => {
                    return Some(
                        Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .header("content-type", "text/plain; charset=utf-8")
                            .body(ServerBody::Full(Full::new(Bytes::from(
                                format!("502 WebSocket Upstream Error: {e}").into_bytes(),
                            ))))
                            .unwrap_or_else(|_| {
                                Response::new(ServerBody::Full(Full::new(Bytes::new())))
                            }),
                    );
                }
            };

        let mut builder = Response::builder()
            .status(StatusCode::from_u16(up_status).unwrap_or(StatusCode::SWITCHING_PROTOCOLS));
        let skip_cookie = !up_cookies.is_empty();
        for (k, v) in up_headers {
            if skip_cookie && k == "set-cookie" {
                continue;
            }
            builder = builder.header(k, v);
        }
        for c in up_cookies {
            builder = builder.header(header::SET_COOKIE, c);
        }

        if up_status == 101 {
            let on_upgrade = hyper::upgrade::on(req);
            tokio::spawn(async move {
                if let Ok(upgraded) = on_upgrade.await {
                    let mut client_io = TokioIo::new(upgraded);
                    if !leftover.is_empty() {
                        if client_io.write_all(&leftover).await.is_err() {
                            return;
                        }
                    }
                    let _ = tokio::io::copy_bidirectional(&mut client_io, &mut upstream_stream).await;
                }
            });
        }

        Some(
            builder
                .body(ServerBody::Full(Full::new(Bytes::new())))
                .unwrap_or_else(|_| Response::new(ServerBody::Full(Full::new(Bytes::new())))),
        )
    }
}

#[inline]
fn next_req_seq(global: &AtomicU64) -> u64 {
    const BATCH: u64 = 4096;
    thread_local! {
        static NEXT_LOCAL_SEQ: Cell<u64> = const { Cell::new(0) };
        static END_LOCAL_SEQ: Cell<u64> = const { Cell::new(0) };
    }
    NEXT_LOCAL_SEQ.with(|cur| {
        END_LOCAL_SEQ.with(|end| {
            let v = cur.get();
            if v < end.get() {
                cur.set(v + 1);
                v
            } else {
                let base = global.fetch_add(BATCH, Ordering::Relaxed);
                cur.set(base + 1);
                end.set(base + BATCH);
                base
            }
        })
    })
}

#[derive(Clone, Copy)]
struct LocalTokioExecutor;

impl<F> hyper::rt::Executor<F> for LocalTokioExecutor
where
    F: std::future::Future + 'static,
    F::Output: 'static,
{
    fn execute(&self, fut: F) {
        tokio::task::spawn_local(fut);
    }
}

fn bind_tcp_listener_with_backlog(
    addr: SocketAddr,
    backlog: i32,
) -> std::io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        let _ = sock.set_only_v6(true);
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(backlog)?;
    Ok(sock.into())
}

#[inline]
fn version_label(v: http::Version) -> &'static str {
    match v {
        http::Version::HTTP_11 => "HTTP/1.1",
        http::Version::HTTP_2 => "HTTP/2.0",
        http::Version::HTTP_10 => "HTTP/1.0",
        http::Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

async fn send_conn_limit_503(stream: &mut tokio::net::TcpStream) {
    let resp = b"HTTP/1.1 503 Service Unavailable\r\nRetry-After: 1\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 23\r\nConnection: close\r\n\r\n503 Service Unavailable";
    let _ = stream.write_all(resp).await;
    let _ = stream.shutdown().await;
}

fn sanitize_fastcgi_rel_path(raw: &str) -> Option<String> {
    let decoded = percent_decode_cow(raw);
    let mut segs = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".."
            || seg.contains('\\')
            || seg.contains('\0')
            || seg.contains(':')
            || seg.ends_with('.')
            || seg.ends_with(' ')
        {
            return None;
        }
        segs.push(seg);
    }
    if segs.is_empty() {
        Some("/".to_string())
    } else if decoded.ends_with('/') {
        Some(format!("/{}/", segs.join("/")))
    } else {
        Some(format!("/{}", segs.join("/")))
    }
}

fn is_valid_redirect_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        return host[1..host.len() - 1].parse::<Ipv6Addr>().is_ok();
    }
    host.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn resolve_safe_redirect_host(
    host_only: &str,
    vhost_cfg: Option<&vinnetou_config::VirtualHostConfig>,
) -> String {
    if is_valid_redirect_host(host_only) {
        return host_only.to_string();
    }
    if let Some(vh) = vhost_cfg {
        if let Some(d) = vh.domains.iter().find(|d| !d.contains('*') && is_valid_redirect_host(d)) {
            return d.clone();
        }
    }
    "localhost".to_string()
}

fn sanitize_redirect_uri(raw_uri: &str) -> Cow<'_, str> {
    if raw_uri.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        let cleaned: String = raw_uri
            .chars()
            .filter(|&c| c != '\r' && c != '\n' && c != '\0')
            .collect();
        let trimmed = cleaned.trim_start_matches('/');
        return Cow::Owned(format!("/{trimmed}"));
    }
    if raw_uri.starts_with("//") {
        return Cow::Owned(format!("/{}", raw_uri.trim_start_matches('/')));
    }
    if raw_uri.starts_with('/') {
        Cow::Borrowed(raw_uri)
    } else {
        Cow::Owned(format!("/{raw_uri}"))
    }
}

static HEADER_X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
static HEADER_X_RATELIMIT_LIMIT: HeaderName = HeaderName::from_static("x-ratelimit-limit");
static HEADER_X_RATELIMIT_REMAINING: HeaderName = HeaderName::from_static("x-ratelimit-remaining");
static HEADER_X_RATELIMIT_RESET: HeaderName = HeaderName::from_static("x-ratelimit-reset");
static HEADER_ALT_SVC: HeaderName = HeaderName::from_static("alt-svc");

#[inline]
fn format_req_id_hv(seq: u64) -> HeaderValue {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut buf = [0u8; 20];
    buf[..4].copy_from_slice(b"vnt-");
    let mut pos = buf.len();
    let mut n = seq;
    if n == 0 {
        pos -= 1;
        buf[pos] = b'0';
    } else {
        while n > 0 {
            pos -= 1;
            buf[pos] = HEX[(n & 0xf) as usize];
            n >>= 4;
        }
    }
    let hex_len = buf.len() - pos;
    buf.copy_within(pos.., 4);
    HeaderValue::from_bytes(&buf[..4 + hex_len])
        .unwrap_or_else(|_| HeaderValue::from_static("vnt-0"))
}

#[inline]
fn contains_ascii_ci(haystack: &str, needle_lower: &str) -> bool {
    if needle_lower.len() > haystack.len() {
        return false;
    }
    haystack
        .as_bytes()
        .windows(needle_lower.len())
        .any(|w| w.eq_ignore_ascii_case(needle_lower.as_bytes()))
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
                if !contains_ascii_ci(v, "origin") {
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

#[allow(clippy::too_many_arguments)]
fn build_cgi_params(
    doc_root_raw: &str,
    script_name: &str,
    local_port: Option<u16>,
    is_tls: bool,
    client_ip: IpAddr,
    host: &str,
    method: &str,
    raw_uri: &str,
    query: Option<&str>,
    protocol: &str,
    req_headers: &BTreeMap<String, String>,
    body_len: usize,
) -> BTreeMap<String, String> {
    let doc_root = if doc_root_raw.len() > 1 {
        doc_root_raw.trim_end_matches(['/', '\\'])
    } else {
        doc_root_raw
    };
    let clean_script = if script_name.starts_with('/') {
        script_name.to_string()
    } else {
        format!("/{script_name}")
    };
    let script_filename = if doc_root == "/" {
        clean_script.clone()
    } else {
        format!("{doc_root}{clean_script}")
    };

    let (server_name, host_port) = split_host_port(host);
    let server_port = local_port
        .or(host_port)
        .unwrap_or(if is_tls { 443 } else { 80 });

    let mut params = BTreeMap::new();
    params.insert("GATEWAY_INTERFACE".into(), "CGI/1.1".into());
    params.insert("REQUEST_METHOD".into(), method.to_string());
    params.insert("SCRIPT_NAME".into(), clean_script.clone());
    params.insert("DOCUMENT_URI".into(), clean_script);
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
    params.insert("CONTENT_LENGTH".into(), body_len.to_string());
    if is_tls {
        params.insert("HTTPS".into(), "on".into());
    }
    for (k, v) in req_headers {
        if k.eq_ignore_ascii_case("content-type") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        let cgi_key = format!("HTTP_{}", k.to_ascii_uppercase().replace('-', "_"));
        params.insert(cgi_key, v.clone());
    }
    params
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

    let mut raw: Vec<(SocketAddr, bool)> = Vec::new();
    let any_vhost_uses_global_http = cfg.vhosts.is_empty()
        || cfg
            .vhosts
            .iter()
            .any(|v| !v.has_custom_ports() || v.effective_http_ports().contains(&global_http.port()));
    if cfg.server.bind_unused_global_ports || any_vhost_uses_global_http {
        raw.push((global_http, false));
    }

    let any_vhost_uses_global_https = global_https.is_some_and(|gsp| {
        cfg.vhosts.is_empty()
            || cfg.vhosts.iter().any(|v| {
                let effective_tls = v.tls.as_ref().map(|t| t.mode).unwrap_or(cfg.tls.mode);
                effective_tls != TlsMode::Off
                    && (!v.has_custom_ports() || v.effective_https_ports().contains(&gsp.port()))
            })
    });
    let global_https_needed = global_https.is_some()
        && ((cfg.server.bind_unused_global_ports
            && (cfg.tls.mode != TlsMode::Off
                || cfg.vhosts.iter().any(|v| {
                    !v.has_custom_ports() && v.tls.as_ref().is_some_and(|t| t.mode != TlsMode::Off)
                })))
            || any_vhost_uses_global_https);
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

fn find_header_end_from(buf: &[u8], start_idx: usize) -> Option<usize> {
    let from = start_idx.saturating_sub(3);
    for i in from..buf.len() {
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
    listener_port: u16,
) {
    let mut buf = Vec::with_capacity(1024);
    let n = match tokio::time::timeout(
        std::time::Duration::from_secs(2),
        stream.read_buf(&mut buf),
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
    let path = sanitize_redirect_uri(raw_path);

    let host = lines
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.trim().eq_ignore_ascii_case("host") {
                let (h, _) = split_host_port_borrowed(v.trim());
                let lower = h.to_ascii_lowercase();
                let safe_h = if is_valid_redirect_host(&lower) {
                    lower
                } else {
                    "localhost".to_string()
                };
                Some(if listener_port == 443 {
                    safe_h
                } else {
                    format!("{safe_h}:{listener_port}")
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
