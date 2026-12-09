#![forbid(unsafe_code)]
//! Embedded strictly-local Web GUI (`rust-embed`) and Management REST API (`127.0.0.1:9090`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::{Body as HttpBody, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use parking_lot::RwLock;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use vinnetou_config::{
    generate_full_json_schema, migrate_apache_config, save_config_atomically, validate_config,
    write_raw_atomically, VinnetouConfig,
};
use vinnetou_core::{
    OfflineLicenseVerifier, Result, RuntimeGeneration, TelemetryRegistry, VinnetouError,
};
use vinnetou_plugins::{PluginManager, UninstallAuthDecision};
use vinnetou_tls::{DynamicSniResolver, TrustStoreInstaller};

#[derive(RustEmbed)]
#[folder = "assets/"]
struct UiAssets;

/// Callback bridge connecting `vinnetou-ui` hot-reloads and lifecycle actions to the live server runtime.
pub trait RuntimeControlBridge: Send + Sync {
    fn current_generation(&self) -> RuntimeGeneration;
    fn hot_reload(&self, new_config: VinnetouConfig, reason: &str) -> Result<RuntimeGeneration>;
    fn request_shutdown(&self) {}
    fn supports_uninstall(&self) -> bool {
        false
    }
    fn uninstall_running_as_root(&self) -> bool {
        false
    }
    fn request_uninstall(&self) -> Result<()> {
        Err(VinnetouError::Config(
            "Complete uninstall is only supported by the Linux distribution runtime".into(),
        ))
    }
}

/// Shared state served by the local Admin Web GUI & REST API.
pub struct AdminUiState {
    pub config_path: PathBuf,
    pub config: RwLock<VinnetouConfig>,
    pub telemetry: Arc<TelemetryRegistry>,
    pub tls_resolver: Arc<DynamicSniResolver>,
    pub plugins: Arc<PluginManager>,
    pub bridge: Option<Arc<dyn RuntimeControlBridge>>,
}

#[derive(Debug, Deserialize)]
struct UpdateConfigRequest {
    config: Option<VinnetouConfig>,
    raw_toml: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CheckConfigRequest {
    config: VinnetouConfig,
}

#[derive(Debug, Deserialize)]
struct MigrateApacheRequest {
    apache_config: String,
}

#[derive(Debug, Deserialize)]
struct InstallPluginRequest {
    filename: Option<String>,
    vpkg_b64: String,
    #[serde(default)]
    settings: Value,
}

#[derive(Debug, Deserialize)]
struct TogglePluginRequest {
    id: String,
    enabled: bool,
}

#[derive(Debug, Deserialize)]
struct LicenseRequest {
    key: Option<String>,
    public_key_b64: Option<String>,
}

#[derive(Debug, Deserialize)]
struct UninstallRequest {
    confirm: String,
    #[serde(default)]
    password: Option<String>,
}

/// Pure HTTP API response produced by `handle_admin_request` (testable without sockets).
#[derive(Debug, Clone)]
pub struct AdminResponse {
    pub status: u16,
    pub content_type: &'static str,
    pub body: Vec<u8>,
}

impl AdminResponse {
    fn json(status: u16, val: &impl Serialize) -> Self {
        Self {
            status,
            content_type: "application/json; charset=utf-8",
            body: serde_json::to_vec_pretty(val).unwrap_or_else(|_| b"{}".to_vec()),
        }
    }

    fn err(status: u16, msg: impl Into<String>) -> Self {
        Self::json(status, &json!({ "error": msg.into() }))
    }
}

/// Processes a single Admin UI or `/api/v1/*` request enforcing mandatory token authentication
/// when `admin_ui.auth_token` is configured.
pub fn handle_admin_request(
    state: &AdminUiState,
    method: &str,
    path_and_query: &str,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> AdminResponse {
    let (path, query) = path_and_query
        .split_once('?')
        .unwrap_or((path_and_query, ""));

    // Enforce admin authentication on all API endpoints when auth_token is configured
    let cfg_snapshot = state.config.read().clone();
    // Cross-origin CSRF protection for mutating admin actions
    if !matches!(method, "GET" | "HEAD" | "OPTIONS") {
        if let Some(origin) = headers.get("origin") {
            if !is_allowed_admin_origin(origin, headers.get("host").map(String::as_str), cfg_snapshot.admin_ui.allow_remote) {
                return AdminResponse::err(403, "Cross-origin admin request blocked (CSRF protection)");
            }
        }
    }

    // Enforce admin authentication on all API endpoints when auth_token is configured
    if path.starts_with("/api/") {
        if let Some(ref expected) = cfg_snapshot.admin_ui.auth_token {
            let provided = headers
                .get("x-vinnetou-token")
                .map(String::as_str)
                .or_else(|| {
                    headers
                        .get("authorization")
                        .and_then(|v| v.strip_prefix("Bearer "))
                });
            let ok = provided.is_some_and(|p| constant_time_eq(p.as_bytes(), expected.as_bytes()));
            if !ok {
                return AdminResponse::err(401, "Unauthorized: invalid or missing admin token");
            }
        }
    }

    let prom_path = cfg_snapshot.observability.prometheus.path.as_str();
    if method == "GET" && (path == "/metrics" || path == prom_path) {
        if !cfg_snapshot.observability.prometheus.enabled {
            return AdminResponse::err(404, "Prometheus metrics exporter is disabled");
        }
        if cfg_snapshot.observability.prometheus.require_auth {
            let expected = cfg_snapshot
                .observability
                .prometheus
                .auth_token
                .as_deref()
                .or(cfg_snapshot.admin_ui.auth_token.as_deref());
            let provided = headers
                .get("x-vinnetou-token")
                .map(String::as_str)
                .or_else(|| {
                    headers
                        .get("authorization")
                        .and_then(|v| v.strip_prefix("Bearer "))
                });
            let ok = matches!(
                (expected, provided),
                (Some(exp), Some(prov)) if constant_time_eq(prov.as_bytes(), exp.as_bytes())
            );
            if !ok {
                return AdminResponse::err(401, "Unauthorized: invalid or missing metrics token");
            }
        }
        return AdminResponse {
            status: 200,
            content_type: "text/plain; version=0.0.4; charset=utf-8",
            body: state.telemetry.to_prometheus().into_bytes(),
        };
    }

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            if let Some(file) = UiAssets::get("index.html") {
                AdminResponse {
                    status: 200,
                    content_type: "text/html; charset=utf-8",
                    body: file.data.into_owned(),
                }
            } else {
                AdminResponse {
                    status: 404,
                    content_type: "text/plain; charset=utf-8",
                    body: b"UI asset missing".to_vec(),
                }
            }
        }
        ("GET", "/api/v1/php/status") => {
            let status = vinnetou_proxy::detect_php_runtime();
            AdminResponse::json(200, &status)
        }
        ("GET", "/api/v1/status") => {
            let gen = state
                .bridge
                .as_ref()
                .map(|b| b.current_generation())
                .unwrap_or_else(|| RuntimeGeneration {
                    generation_id: 1,
                    committed_at: chrono_now_fallback(),
                    config_hash: "standalone".into(),
                    vhost_count: cfg_snapshot.vhosts.len(),
                    plugin_count: state.plugins.list_plugins().len(),
                    reason: "initial".into(),
                });
            AdminResponse::json(
                200,
                &json!({
                    "version": env!("CARGO_PKG_VERSION"),
                    "platform": std::env::consts::OS,
                    "default_web_root": vinnetou_config::default_web_root(),
                    "generation": gen,
                    "telemetry": state.telemetry.snapshot(),
                    "active_license": state.plugins.active_license(),
                }),
            )
        }
        ("GET", "/api/v1/schema") => {
            let plugin_schemas = state.plugins.plugin_schemas();
            let master = generate_full_json_schema(&plugin_schemas);
            AdminResponse::json(200, &master)
        }
        ("GET", "/api/v1/config") => {
            let raw_toml = if state.config_path.exists() {
                std::fs::read_to_string(&state.config_path)
                    .unwrap_or_else(|_| cfg_snapshot.to_toml_string().unwrap_or_default())
            } else {
                cfg_snapshot.to_toml_string().unwrap_or_default()
            };
            AdminResponse::json(
                200,
                &json!({
                    "config": cfg_snapshot,
                    "toml": raw_toml,
                }),
            )
        }
        ("PUT", "/api/v1/config") => {
            let Ok(req) = serde_json::from_slice::<UpdateConfigRequest>(body) else {
                return AdminResponse::err(400, "Invalid JSON payload for config update");
            };
            let (new_cfg, raw_toml_opt) = if let Some(raw) = req.raw_toml {
                match toml::from_str::<VinnetouConfig>(&raw) {
                    Ok(mut parsed) => {
                        let base_dir = state.config_path.parent().unwrap_or_else(|| Path::new("."));
                        if let Err(e) = parsed.expand_includes(base_dir) {
                            return AdminResponse::err(400, format!("Include expansion error: {e}"));
                        }
                        (parsed, Some(raw))
                    }
                    Err(e) => return AdminResponse::err(400, format!("TOML syntax error: {e}")),
                }
            } else if let Some(c) = req.config {
                (c, None)
            } else {
                return AdminResponse::err(400, "Provide either 'config' or 'raw_toml'");
            };

            let report = validate_config(&new_cfg);
            if !report.is_valid() {
                return AdminResponse::json(
                    422,
                    &json!({
                        "error": "Validation failed",
                        "diagnostics": report.diagnostics,
                        "pretty": report.format_pretty(false),
                    }),
                );
            }

            let saved_toml = if let Some(raw) = raw_toml_opt {
                if let Err(e) = write_raw_atomically(&state.config_path, raw.as_bytes()) {
                    return AdminResponse::err(500, format!("Failed to persist config: {e}"));
                }
                raw
            } else {
                match save_config_atomically(&state.config_path, &new_cfg) {
                    Ok(t) => t,
                    Err(e) => return AdminResponse::err(500, format!("Failed to persist config: {e}")),
                }
            };

            let gen = if let Some(ref bridge) = state.bridge {
                match bridge.hot_reload(new_cfg.clone(), "web_gui_save") {
                    Ok(g) => g,
                    Err(e) => return AdminResponse::err(500, format!("Hot reload failed: {e}")),
                }
            } else {
                let _ = state.tls_resolver.reload_from_config(&new_cfg);
                let _ = state.plugins.reload_from_config(&new_cfg.plugins);
                RuntimeGeneration {
                    generation_id: 2,
                    committed_at: chrono_now_fallback(),
                    config_hash: "saved".into(),
                    vhost_count: new_cfg.vhosts.len(),
                    plugin_count: state.plugins.list_plugins().len(),
                    reason: "web_gui_save".into(),
                }
            };

            *state.config.write() = new_cfg;
            AdminResponse::json(200, &json!({ "generation": gen, "toml": saved_toml }))
        }
        ("POST", "/api/v1/config/check") => {
            let Ok(req) = serde_json::from_slice::<CheckConfigRequest>(body) else {
                return AdminResponse::err(400, "Invalid JSON payload");
            };
            let report = validate_config(&req.config);
            AdminResponse::json(
                200,
                &json!({
                    "valid": report.is_valid(),
                    "error_count": report.error_count(),
                    "warning_count": report.warning_count(),
                    "diagnostics": report.diagnostics,
                    "pretty": report.format_pretty(false),
                }),
            )
        }
        ("POST", "/api/v1/config/migrate-apache") => {
            let Ok(req) = serde_json::from_slice::<MigrateApacheRequest>(body) else {
                return AdminResponse::err(400, "Invalid JSON payload");
            };
            match migrate_apache_config(&req.apache_config) {
                Ok(res) => AdminResponse::json(200, &res),
                Err(e) => AdminResponse::err(400, format!("Migration error: {e}")),
            }
        }
        ("GET", "/api/v1/tls/status") => {
            let entries = state.tls_resolver.list_certificate_status();
            AdminResponse::json(200, &entries)
        }
        ("GET", "/api/v1/tls/ca.pem") => AdminResponse {
            status: 200,
            content_type: "application/x-pem-file",
            body: state.tls_resolver.local_ca().ca_cert_pem().as_bytes().to_vec(),
        },
        ("POST", "/api/v1/tls/trust") => {
            let ca_path = state.tls_resolver.local_ca().ca_cert_path();
            match TrustStoreInstaller::install_local_ca(&ca_path) {
                Ok(out) => AdminResponse::json(200, &out),
                Err(e) => AdminResponse::err(500, format!("Trust store install error: {e}")),
            }
        }
        ("GET", "/api/v1/plugins") => {
            let list = state.plugins.list_plugins();
            AdminResponse::json(200, &list)
        }
        ("POST", "/api/v1/plugins/install") => {
            let Ok(req) = serde_json::from_slice::<InstallPluginRequest>(body) else {
                return AdminResponse::err(400, "Invalid plugin install JSON");
            };
            let Ok(raw) = STANDARD.decode(req.vpkg_b64.trim()) else {
                return AdminResponse::err(400, "Invalid base64 .vpkg payload");
            };
            match state
                .plugins
                .install_vpkg_bytes(&raw, req.filename, req.settings)
            {
                Ok(summary) => AdminResponse::json(200, &summary),
                Err(e) => AdminResponse::err(400, e.to_string()),
            }
        }
        ("POST", "/api/v1/plugins/toggle") => {
            let Ok(req) = serde_json::from_slice::<TogglePluginRequest>(body) else {
                return AdminResponse::err(400, "Invalid plugin toggle JSON");
            };
            match state.plugins.toggle_plugin(&req.id, req.enabled) {
                Ok(()) => AdminResponse::json(200, &json!({ "ok": true })),
                Err(e) => AdminResponse::err(404, e.to_string()),
            }
        }
        ("DELETE", "/api/v1/plugins") => {
            let raw_id = query
                .split('&')
                .find_map(|p| p.strip_prefix("id="))
                .unwrap_or("");
            let id = percent_decode_query_param(raw_id);
            match state.plugins.remove_plugin(&id) {
                Ok(removed) => AdminResponse::json(200, &json!({ "removed": removed })),
                Err(e) => AdminResponse::err(400, e.to_string()),
            }
        }
        ("POST", "/api/v1/license") => {
            let Ok(req) = serde_json::from_slice::<LicenseRequest>(body) else {
                return AdminResponse::err(400, "Invalid license JSON");
            };
            let (Some(key), Some(pub_b64)) = (req.key, req.public_key_b64) else {
                state.plugins.set_active_license(None);
                return AdminResponse::json(200, &json!({ "status": "cleared" }));
            };
            match OfflineLicenseVerifier::from_base64(&pub_b64)
                .and_then(|v| {
                    let verified = v.verify_license_key(&key)?;
                    state.plugins.set_license_verifier(Some(v));
                    state.plugins.set_active_license(Some(verified.clone()));
                    Ok(verified)
                }) {
                Ok(lic) => AdminResponse::json(200, &lic),
                Err(e) => AdminResponse::err(400, e.to_string()),
            }
        }
        ("POST", "/api/v1/reload") | ("POST", "/api/reload") => {
            let new_cfg = match VinnetouConfig::load_from_file(&state.config_path) {
                Ok(c) => c,
                Err(e) => return AdminResponse::err(400, format!("Failed to load config: {e}")),
            };
            let report = validate_config(&new_cfg);
            if !report.is_valid() {
                return AdminResponse::json(
                    422,
                    &json!({
                        "error": "Validation failed",
                        "diagnostics": report.diagnostics,
                        "pretty": report.format_pretty(false),
                    }),
                );
            }
            let gen = if let Some(ref bridge) = state.bridge {
                match bridge.hot_reload(new_cfg.clone(), "api_reload") {
                    Ok(g) => g,
                    Err(e) => return AdminResponse::err(500, format!("Hot reload failed: {e}")),
                }
            } else {
                let _ = state.tls_resolver.reload_from_config(&new_cfg);
                let _ = state.plugins.reload_from_config(&new_cfg.plugins);
                RuntimeGeneration {
                    generation_id: 2,
                    committed_at: chrono_now_fallback(),
                    config_hash: "reloaded".into(),
                    vhost_count: new_cfg.vhosts.len(),
                    plugin_count: state.plugins.list_plugins().len(),
                    reason: "api_reload".into(),
                }
            };
            *state.config.write() = new_cfg;
            AdminResponse::json(200, &json!({ "generation": gen }))
        }
        ("POST", "/api/v1/shutdown") | ("POST", "/api/shutdown") => {
            if let Some(ref bridge) = state.bridge {
                bridge.request_shutdown();
            }
            AdminResponse::json(200, &json!({ "status": "shutting_down" }))
        }
        ("GET", "/api/v1/uninstall/status") => {
            let supported = state
                .bridge
                .as_ref()
                .is_some_and(|b| b.supports_uninstall());
            let running_as_root = state
                .bridge
                .as_ref()
                .is_some_and(|b| b.uninstall_running_as_root());
            let lock_module_id = state.plugins.uninstall_lock_module();
            let locked_by_module = lock_module_id.is_some();
            AdminResponse::json(
                200,
                &json!({
                    "supported": supported,
                    "platform": std::env::consts::OS,
                    "running_as_root": running_as_root,
                    "locked_by_module": locked_by_module,
                    "lock_module_id": lock_module_id,
                    "requires_password": locked_by_module,
                    "hook_stage": "on_uninstall",
                }),
            )
        }
        ("POST", "/api/v1/uninstall") => {
            let Some(ref bridge) = state.bridge else {
                return AdminResponse::err(
                    400,
                    "Complete uninstall is only supported when running the Linux server runtime",
                );
            };
            if !bridge.supports_uninstall() {
                return AdminResponse::err(
                    400,
                    "Complete uninstall is only supported on the Linux distribution",
                );
            }
            let Ok(req) = serde_json::from_slice::<UninstallRequest>(body) else {
                return AdminResponse::err(400, "Invalid JSON payload for uninstall request");
            };
            if req.confirm.trim() != "UNINSTALL" {
                return AdminResponse::err(
                    400,
                    "Uninstall aborted: confirmation string must equal 'UNINSTALL'",
                );
            }
            match state
                .plugins
                .authorize_uninstall(req.password.as_deref(), headers)
            {
                Ok(UninstallAuthDecision::Allowed) => {}
                Ok(UninstallAuthDecision::Denied { status, reason }) => {
                    return AdminResponse::err(status, reason);
                }
                Ok(UninstallAuthDecision::ImmediateResponse { status, body }) => {
                    return AdminResponse {
                        status,
                        content_type: "text/plain; charset=utf-8",
                        body,
                    };
                }
                Err(e) => {
                    return AdminResponse::err(
                        500,
                        format!("Uninstall authorization module failed: {e}"),
                    );
                }
            }
            match bridge.request_uninstall() {
                Ok(()) => AdminResponse::json(
                    200,
                    &json!({
                        "status": "uninstalling",
                        "message": "Complete Linux uninstall initiated. Vinnetou is stopping and removing all system and user files.",
                    }),
                ),
                Err(e) => AdminResponse::err(500, format!("Failed to initiate uninstall: {e}")),
            }
        }
        _ => AdminResponse::err(404, format!("Endpoint not found: {method} {path}")),
    }
}

fn serve_admin_stream<S>(state: Arc<AdminUiState>, stream: S)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    tokio::spawn(async move {
        let service = service_fn(move |req: Request<Incoming>| {
            let st_inner = Arc::clone(&state);
            async move {
                let method = req.method().as_str().to_string();
                let pq = req
                    .uri()
                    .path_and_query()
                    .map(|x| x.as_str().to_string())
                    .unwrap_or_else(|| "/".into());
                let mut hdrs = BTreeMap::new();
                for (k, v) in req.headers() {
                    if let Ok(s) = v.to_str() {
                        hdrs.insert(k.as_str().to_ascii_lowercase(), s.to_string());
                    }
                }
                const MAX_ADMIN_BODY_BYTES: usize = 32 * 1024 * 1024;
                let mut body_bytes = Vec::new();
                if !req.body().is_end_stream() {
                    let mut body = req.into_body();
                    let read_res = tokio::time::timeout(
                        std::time::Duration::from_secs(15),
                        async {
                            while let Some(frame_res) = body.frame().await {
                                let Ok(frame) = frame_res else {
                                    break;
                                };
                                if let Some(data) = frame.data_ref() {
                                    if body_bytes.len().saturating_add(data.len())
                                        > MAX_ADMIN_BODY_BYTES
                                    {
                                        return Err(());
                                    }
                                    body_bytes.extend_from_slice(data);
                                }
                            }
                            Ok(())
                        },
                    )
                    .await;
                    if !matches!(read_res, Ok(Ok(()))) {
                        let err_resp = AdminResponse::err(
                            413,
                            "Admin request body exceeded 32 MiB limit or timed out",
                        );
                        let http_resp = Response::builder()
                            .status(StatusCode::PAYLOAD_TOO_LARGE)
                            .header("content-type", err_resp.content_type)
                            .body(Full::new(Bytes::from(err_resp.body)))
                            .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                        return Ok::<_, hyper::Error>(http_resp);
                    }
                }

                let resp = handle_admin_request(&st_inner, &method, &pq, &hdrs, &body_bytes);
                let http_resp = Response::builder()
                    .status(StatusCode::from_u16(resp.status).unwrap_or(StatusCode::OK))
                    .header("content-type", resp.content_type)
                    .body(Full::new(Bytes::from(resp.body)))
                    .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())));
                Ok::<_, hyper::Error>(http_resp)
            }
        });
        let _ = auto::Builder::new(TokioExecutor::new())
            .serve_connection(TokioIo::new(stream), service)
            .await;
    });
}

async fn bind_admin_tcp_if_needed(
    bind_addr: &str,
    allow_remote: bool,
    has_unix_socket: bool,
) -> Result<Option<TcpListener>> {
    let trimmed = bind_addr.trim();
    if has_unix_socket && (trimmed.is_empty() || trimmed.eq_ignore_ascii_case("unix")) {
        return Ok(None);
    }
    let addr: SocketAddr = trimmed.parse().map_err(|e| {
        VinnetouError::Config(format!("Invalid admin_ui.bind_addr '{bind_addr}': {e}"))
    })?;
    if !addr.ip().is_loopback() && !allow_remote {
        return Err(VinnetouError::Security {
            rule: "admin_ui.loopback_only".into(),
            reason: format!(
                "Refusing to expose Admin Web GUI on non-loopback address {addr} without allow_remote = true"
            ),
        });
    }
    let listener = TcpListener::bind(addr).await?;
    tracing::info!("Vinnetou Local Web GUI active at http://{addr}");
    Ok(Some(listener))
}

/// Starts the strictly-local Admin Web GUI server (refusing non-loopback binds unless `allow_remote = true`).
/// On Unix, also supports binding `admin_ui.unix_socket` (alone when `bind_addr` is `""` or `"unix"`,
/// or alongside TCP loopback).
pub async fn serve_admin_ui(
    state: Arc<AdminUiState>,
    shutdown: watch::Receiver<bool>,
) -> Result<()> {
    serve_admin_ui_with_ready(state, shutdown, None).await
}

#[cfg(unix)]
fn bind_admin_unix_listener(sock_path: &std::path::Path) -> Result<tokio::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const MAX_SUN_LEN: usize = 103;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    const MAX_SUN_LEN: usize = 107;

    let path_len = sock_path.as_os_str().as_encoded_bytes().len();
    if path_len > MAX_SUN_LEN {
        return Err(VinnetouError::Config(format!(
            "Admin UI unix_socket '{}' ({path_len} bytes) exceeds SUN_LEN limit ({MAX_SUN_LEN} bytes)",
            sock_path.display()
        )));
    }
    if let Some(parent) = sock_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = tokio::net::UnixListener::bind(sock_path)?;
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(0o660));
    tracing::info!(
        "Vinnetou Admin Control socket active at {}",
        sock_path.display()
    );
    Ok(listener)
}

/// Starts the Admin Web GUI server and notifies `ready_tx` once active listeners are bound.
pub async fn serve_admin_ui_with_ready(
    state: Arc<AdminUiState>,
    mut shutdown: watch::Receiver<bool>,
    ready_tx: Option<tokio::sync::oneshot::Sender<()>>,
) -> Result<()> {
    let ui_cfg = state.config.read().admin_ui.clone();
    if !ui_cfg.enabled {
        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }
        return Ok(());
    }

    #[cfg(unix)]
    let unix_path: Option<PathBuf> = ui_cfg
        .unix_socket
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    #[cfg(not(unix))]
    let unix_path: Option<PathBuf> = None;

    let tcp_listener = match bind_admin_tcp_if_needed(
        &ui_cfg.bind_addr,
        ui_cfg.allow_remote,
        unix_path.is_some(),
    )
    .await
    {
        Ok(l) => l,
        Err(e) => {
            if unix_path.is_some() && matches!(&e, VinnetouError::Io(_)) {
                tracing::error!(
                    "Failed to bind Admin UI TCP listener '{}' ({e}); continuing with Unix Admin Control socket only",
                    ui_cfg.bind_addr
                );
                None
            } else {
                if let Some(tx) = ready_tx {
                    let _ = tx.send(());
                }
                return Err(e);
            }
        }
    };

    #[cfg(unix)]
    {
        let unix_listener = if let Some(ref sock_path) = unix_path {
            match bind_admin_unix_listener(sock_path) {
                Ok(listener) => Some(listener),
                Err(e) => {
                    if tcp_listener.is_some() {
                        tracing::error!(
                            "Failed to bind Admin UI Unix socket '{}' ({e}); continuing with TCP Admin UI listener only",
                            sock_path.display()
                        );
                        None
                    } else {
                        if let Some(tx) = ready_tx {
                            let _ = tx.send(());
                        }
                        return Err(e);
                    }
                }
            }
        } else {
            None
        };

        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }

        loop {
            match (&tcp_listener, &unix_listener) {
                (Some(tcp), Some(uds)) => {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        accepted = tcp.accept() => {
                            if let Ok((stream, _peer)) = accepted {
                                serve_admin_stream(Arc::clone(&state), stream);
                            }
                        }
                        accepted = uds.accept() => {
                            if let Ok((stream, _peer)) = accepted {
                                serve_admin_stream(Arc::clone(&state), stream);
                            }
                        }
                    }
                }
                (Some(tcp), None) => {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        accepted = tcp.accept() => {
                            if let Ok((stream, _peer)) = accepted {
                                serve_admin_stream(Arc::clone(&state), stream);
                            }
                        }
                    }
                }
                (None, Some(uds)) => {
                    tokio::select! {
                        _ = shutdown.changed() => break,
                        accepted = uds.accept() => {
                            if let Ok((stream, _peer)) = accepted {
                                serve_admin_stream(Arc::clone(&state), stream);
                            }
                        }
                    }
                }
                (None, None) => break,
            }
        }

        if unix_listener.is_some() {
            if let Some(ref sock_path) = unix_path {
                let _ = std::fs::remove_file(sock_path);
            }
        }
        return Ok(());
    }

    #[cfg(not(unix))]
    {
        if let Some(tx) = ready_tx {
            let _ = tx.send(());
        }
        if let Some(listener) = tcp_listener {
            loop {
                tokio::select! {
                    _ = shutdown.changed() => break,
                    accepted = listener.accept() => {
                        if let Ok((stream, _peer)) = accepted {
                            serve_admin_stream(Arc::clone(&state), stream);
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn chrono_now_fallback() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn is_allowed_admin_origin(origin: &str, req_host: Option<&str>, allow_remote: bool) -> bool {
    let trimmed = origin.trim();
    let after_scheme = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"));
    let Some(rest) = after_scheme else {
        return false;
    };
    let origin_authority = rest.split('/').next().unwrap_or("");
    if let Some(host) = req_host {
        if origin_authority.eq_ignore_ascii_case(host.trim()) {
            return true;
        }
    }
    if !allow_remote {
        let origin_host = origin_authority
            .strip_prefix('[')
            .and_then(|s| s.split(']').next())
            .unwrap_or_else(|| origin_authority.split(':').next().unwrap_or(""));
        return matches!(
            origin_host.to_ascii_lowercase().as_str(),
            "127.0.0.1" | "localhost" | "::1"
        );
    }
    false
}

fn percent_decode_query_param(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use vinnetou_config::LocalCaConfig;

    fn make_test_state(dir: &std::path::Path, auth_token: Option<String>) -> AdminUiState {
        let mut cfg = VinnetouConfig::default();
        cfg.tls.local_ca = LocalCaConfig {
            storage_dir: dir.join("ca").to_string_lossy().into_owned(),
            ..LocalCaConfig::default()
        };
        cfg.tls.acme.storage_dir = dir.join("acme").to_string_lossy().into_owned();
        cfg.admin_ui.auth_token = auth_token;

        let telemetry = Arc::new(TelemetryRegistry::new());
        let tls_resolver = Arc::new(DynamicSniResolver::from_config(&cfg).unwrap());
        let plugins = Arc::new(PluginManager::new(Arc::clone(&telemetry)));

        AdminUiState {
            config_path: dir.join("vinnetou.toml"),
            config: RwLock::new(cfg),
            telemetry,
            tls_resolver,
            plugins,
            bridge: None,
        }
    }

    #[test]
    fn embedded_web_gui_and_token_auth_work() {
        let dir = tempdir().unwrap();
        let st = make_test_state(dir.path(), Some("secret-tok".into()));

        // Index HTML serves embedded SPA without emojis
        let idx = handle_admin_request(&st, "GET", "/", &BTreeMap::new(), b"");
        assert_eq!(idx.status, 200);
        let html = String::from_utf8_lossy(&idx.body);
        assert!(html.contains("Vinnetou Control Plane"));
        assert!(
            !html.chars().any(|c| ('\u{1F300}'..='\u{1FAFF}').contains(&c)
                || ('\u{2600}'..='\u{27BF}').contains(&c)),
            "Dashboard HTML must not contain emoji characters"
        );

        // API rejects missing token
        let unauth = handle_admin_request(&st, "GET", "/api/v1/status", &BTreeMap::new(), b"");
        assert_eq!(unauth.status, 401);

        // API accepts valid token
        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-vinnetou-token".into(), "secret-tok".into());
        let ok = handle_admin_request(&st, "GET", "/api/v1/status", &hdrs, b"");
        assert_eq!(ok.status, 200);

        // Full schemars schema endpoint
        let sch = handle_admin_request(&st, "GET", "/api/v1/schema", &hdrs, b"");
        assert_eq!(sch.status, 200);
        assert!(String::from_utf8_lossy(&sch.body).contains("slowloris_protection"));
    }

    #[test]
    fn admin_api_updates_config_and_serves_local_ca_pem() {
        let dir = tempdir().unwrap();
        let st = make_test_state(dir.path(), None);

        std::fs::write(&st.config_path, "# Keep my comment\n[server]\nlisten = \"127.0.0.1:8080\"\n").unwrap();

        let mut new_cfg = st.config.read().clone();
        new_cfg.security.waf.mode = vinnetou_config::WafMode::Strict;
        let payload = serde_json::to_vec(&json!({ "config": new_cfg })).unwrap();

        let resp = handle_admin_request(&st, "PUT", "/api/v1/config", &BTreeMap::new(), &payload);
        assert_eq!(resp.status, 200);
        let persisted = std::fs::read_to_string(&st.config_path).unwrap();
        assert!(persisted.contains("# Keep my comment"));
        assert!(persisted.contains("mode = \"strict\""));

        let ca_resp = handle_admin_request(&st, "GET", "/api/v1/tls/ca.pem", &BTreeMap::new(), b"");
        assert_eq!(ca_resp.status, 200);
        assert!(String::from_utf8_lossy(&ca_resp.body).contains("BEGIN CERTIFICATE"));
    }

    #[test]
    fn shutdown_endpoint_requires_auth_and_triggers_bridge() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct MockBridge {
            shutdown_called: Arc<AtomicBool>,
        }

        impl RuntimeControlBridge for MockBridge {
            fn current_generation(&self) -> RuntimeGeneration {
                RuntimeGeneration {
                    generation_id: 1,
                    committed_at: chrono_now_fallback(),
                    config_hash: "test".into(),
                    vhost_count: 1,
                    plugin_count: 0,
                    reason: "test".into(),
                }
            }

            fn hot_reload(
                &self,
                _new_config: VinnetouConfig,
                _reason: &str,
            ) -> Result<RuntimeGeneration> {
                Ok(self.current_generation())
            }

            fn request_shutdown(&self) {
                self.shutdown_called.store(true, Ordering::SeqCst);
            }
        }

        let dir = tempdir().unwrap();
        let mut st = make_test_state(dir.path(), Some("tok123".into()));
        let flag = Arc::new(AtomicBool::new(false));
        st.bridge = Some(Arc::new(MockBridge {
            shutdown_called: Arc::clone(&flag),
        }));

        let unauth = handle_admin_request(&st, "POST", "/api/v1/shutdown", &BTreeMap::new(), b"");
        assert_eq!(unauth.status, 401);
        assert!(!flag.load(Ordering::SeqCst));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-vinnetou-token".into(), "tok123".into());
        let ok = handle_admin_request(&st, "POST", "/api/v1/shutdown", &hdrs, b"");
        assert_eq!(ok.status, 200);
        assert!(flag.load(Ordering::SeqCst));
        assert!(String::from_utf8_lossy(&ok.body).contains("shutting_down"));
    }

    #[test]
    fn admin_gui_saves_vhost_index_files_persists_toml_hot_reloads_and_serves_metrics() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct ReloadBridge {
            reloaded: Arc<AtomicBool>,
        }

        impl RuntimeControlBridge for ReloadBridge {
            fn current_generation(&self) -> RuntimeGeneration {
                RuntimeGeneration {
                    generation_id: 1,
                    committed_at: chrono_now_fallback(),
                    config_hash: "initial".into(),
                    vhost_count: 1,
                    plugin_count: 0,
                    reason: "init".into(),
                }
            }

            fn hot_reload(
                &self,
                new_config: VinnetouConfig,
                _reason: &str,
            ) -> Result<RuntimeGeneration> {
                assert_eq!(
                    new_config.vhosts[0].index_files,
                    vec!["index.php".to_string(), "home.html".to_string()]
                );
                assert!(new_config.vhosts[0].php.enabled);
                self.reloaded.store(true, Ordering::SeqCst);
                Ok(RuntimeGeneration {
                    generation_id: 2,
                    committed_at: chrono_now_fallback(),
                    config_hash: "reloaded".into(),
                    vhost_count: new_config.vhosts.len(),
                    plugin_count: 0,
                    reason: "web_gui_save".into(),
                })
            }
        }

        let dir = tempdir().unwrap();
        let mut st = make_test_state(dir.path(), Some("adm-tok".into()));
        let reloaded = Arc::new(AtomicBool::new(false));
        st.bridge = Some(Arc::new(ReloadBridge {
            reloaded: Arc::clone(&reloaded),
        }));

        // 1. /api/v1/php/status requires token and returns runtime probe JSON
        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-vinnetou-token".into(), "adm-tok".into());
        let php_st = handle_admin_request(&st, "GET", "/api/v1/php/status", &hdrs, b"");
        assert_eq!(php_st.status, 200);
        assert!(String::from_utf8_lossy(&php_st.body).contains("fpm_tcp_9000_listening"));

        // 2. Saving vhosts[0].index_files & php.enabled persists to vinnetou.toml and calls hot_reload
        let mut updated_cfg = st.config.read().clone();
        updated_cfg.vhosts[0].index_files = vec!["index.php".into(), "home.html".into()];
        updated_cfg.vhosts[0].php.enabled = true;
        let payload = serde_json::to_vec(&json!({ "config": updated_cfg })).unwrap();
        let save_resp = handle_admin_request(&st, "PUT", "/api/v1/config", &hdrs, &payload);
        assert_eq!(save_resp.status, 200);
        assert!(reloaded.load(Ordering::SeqCst));
        let disk_toml = std::fs::read_to_string(&st.config_path).unwrap();
        assert!(disk_toml.contains("index.php"), "{disk_toml}");
        assert!(disk_toml.contains("home.html"), "{disk_toml}");

        // 3. /metrics works on Admin UI listener and enforces require_auth when enabled
        let m_open = handle_admin_request(&st, "GET", "/metrics", &BTreeMap::new(), b"");
        assert_eq!(m_open.status, 200);
        assert!(String::from_utf8_lossy(&m_open.body).contains("vinnetou_"));

        st.config.write().observability.prometheus.require_auth = true;
        let m_unauth = handle_admin_request(&st, "GET", "/metrics", &BTreeMap::new(), b"");
        assert_eq!(m_unauth.status, 401);
        let m_auth = handle_admin_request(&st, "GET", "/metrics", &hdrs, b"");
        assert_eq!(m_auth.status, 200);
    }

    #[test]
    fn regression_admin_ui_csrf_and_xss_escaping() {
        let dir = tempdir().unwrap();
        let st = make_test_state(dir.path(), Some("adm-tok".to_string()));

        let mut hdrs = BTreeMap::new();
        hdrs.insert("x-vinnetou-token".into(), "adm-tok".into());
        hdrs.insert("origin".into(), "https://evil.example".into());
        let resp = handle_admin_request(&st, "PUT", "/api/v1/config", &hdrs, b"{}");
        assert_eq!(resp.status, 403);

        let html = String::from_utf8(
            UiAssets::get("index.html")
                .expect("embedded index.html")
                .data
                .into_owned(),
        )
        .unwrap();
        assert!(html.contains("esc(ev."));
        assert!(html.contains("esc(x."));
        assert!(html.contains("this.dataset.id"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn oversized_unix_socket_does_not_crash_tcp_admin_ui_listener() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempdir().unwrap();
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let st = make_test_state(dir.path(), Some("tcp-survives".into()));
        {
            let mut cfg = st.config.write();
            cfg.admin_ui.enabled = true;
            cfg.admin_ui.bind_addr = format!("127.0.0.1:{port}");
            cfg.admin_ui.unix_socket = Some(format!("/tmp/{}.sock", "x".repeat(130)));
        }
        let st = Arc::new(st);

        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let ui_task = tokio::spawn(serve_admin_ui_with_ready(
            Arc::clone(&st),
            shutdown_rx,
            Some(ready_tx),
        ));

        ready_rx.await.unwrap();

        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream
            .write_all(
                format!(
                    "GET /api/v1/status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Vinnetou-Token: tcp-survives\r\nConnection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        assert!(resp.contains("200 OK"), "TCP Admin UI failed: {resp}");

        let _ = shutdown_tx.send(true);
        ui_task.await.unwrap().unwrap();
    }

    #[test]
    fn uninstall_endpoints_respect_support_confirmation_and_on_uninstall_password_module() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use vinnetou_config::PluginEntryConfig;
        use vinnetou_plugins::HookStage;

        struct UninstallBridge {
            supported: bool,
            called: Arc<AtomicBool>,
        }

        impl RuntimeControlBridge for UninstallBridge {
            fn current_generation(&self) -> RuntimeGeneration {
                RuntimeGeneration {
                    generation_id: 1,
                    committed_at: chrono_now_fallback(),
                    config_hash: "test".into(),
                    vhost_count: 1,
                    plugin_count: 0,
                    reason: "test".into(),
                }
            }

            fn hot_reload(
                &self,
                _new_config: VinnetouConfig,
                _reason: &str,
            ) -> Result<RuntimeGeneration> {
                Ok(self.current_generation())
            }

            fn supports_uninstall(&self) -> bool {
                self.supported
            }

            fn uninstall_running_as_root(&self) -> bool {
                true
            }

            fn request_uninstall(&self) -> Result<()> {
                self.called.store(true, Ordering::SeqCst);
                Ok(())
            }
        }

        let dir = tempdir().unwrap();
        let mut st = make_test_state(dir.path(), None);

        // 1. Unsupported without Linux bridge
        let st_unsup = handle_admin_request(&st, "GET", "/api/v1/uninstall/status", &BTreeMap::new(), b"");
        assert_eq!(st_unsup.status, 200);
        assert!(String::from_utf8_lossy(&st_unsup.body).contains("\"supported\": false"));
        let post_unsup = handle_admin_request(
            &st,
            "POST",
            "/api/v1/uninstall",
            &BTreeMap::new(),
            br#"{"confirm":"UNINSTALL"}"#,
        );
        assert_eq!(post_unsup.status, 400);

        // 2. Supported & unlocked on Linux bridge
        let called = Arc::new(AtomicBool::new(false));
        st.bridge = Some(Arc::new(UninstallBridge {
            supported: true,
            called: Arc::clone(&called),
        }));

        let wrong_confirm = handle_admin_request(
            &st,
            "POST",
            "/api/v1/uninstall",
            &BTreeMap::new(),
            br#"{"confirm":"nope"}"#,
        );
        assert_eq!(wrong_confirm.status, 400);
        assert!(!called.load(Ordering::SeqCst));

        let ok_unlocked = handle_admin_request(
            &st,
            "POST",
            "/api/v1/uninstall",
            &BTreeMap::new(),
            br#"{"confirm":"UNINSTALL"}"#,
        );
        assert_eq!(ok_unlocked.status, 200);
        assert!(called.load(Ordering::SeqCst));

        // 3. Locked by lightweight OnUninstall module requiring password
        called.store(false, Ordering::SeqCst);
        let guard_lua = r#"
local pw = vinnetou.get_header("x-vinnetou-uninstall-password")
if pw ~= "master-pass" then
    vinnetou.deny(403, "Uninstall locked: invalid or missing password")
end
"#;
        st.plugins
            .reload_from_config(&[PluginEntryConfig {
                id: "uninstall-lock".into(),
                enabled: true,
                path: None,
                lua_inline: Some(guard_lua.into()),
                hooks: vec![HookStage::OnUninstall],
                settings: json!({}),
            }])
            .unwrap();

        let status_locked =
            handle_admin_request(&st, "GET", "/api/v1/uninstall/status", &BTreeMap::new(), b"");
        let status_str = String::from_utf8_lossy(&status_locked.body);
        assert_eq!(status_locked.status, 200);
        assert!(status_str.contains("\"locked_by_module\": true"), "{status_str}");
        assert!(status_str.contains("\"requires_password\": true"), "{status_str}");
        assert!(status_str.contains("uninstall-lock"), "{status_str}");

        let missing_pw = handle_admin_request(
            &st,
            "POST",
            "/api/v1/uninstall",
            &BTreeMap::new(),
            br#"{"confirm":"UNINSTALL"}"#,
        );
        assert_eq!(missing_pw.status, 403);
        assert!(!called.load(Ordering::SeqCst));

        let bad_pw = handle_admin_request(
            &st,
            "POST",
            "/api/v1/uninstall",
            &BTreeMap::new(),
            br#"{"confirm":"UNINSTALL","password":"wrong"}"#,
        );
        assert_eq!(bad_pw.status, 403);
        assert!(!called.load(Ordering::SeqCst));

        let valid_pw = handle_admin_request(
            &st,
            "POST",
            "/api/v1/uninstall",
            &BTreeMap::new(),
            br#"{"confirm":"UNINSTALL","password":"master-pass"}"#,
        );
        assert_eq!(valid_pw.status, 200);
        assert!(called.load(Ordering::SeqCst));
    }
}
