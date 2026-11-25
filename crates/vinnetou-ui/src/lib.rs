#![forbid(unsafe_code)]
//! Embedded strictly-local Web GUI (`rust-embed`) and Management REST API (`127.0.0.1:9090`).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto;
use parking_lot::RwLock;
use rust_embed::RustEmbed;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::watch;
use vinnetou_config::{
    generate_full_json_schema, migrate_apache_config, save_config_atomically, validate_config,
    VinnetouConfig,
};
use vinnetou_core::{
    OfflineLicenseVerifier, Result, RuntimeGeneration, TelemetryRegistry, VinnetouError,
};
use vinnetou_plugins::PluginManager;
use vinnetou_tls::{DynamicSniResolver, TrustStoreInstaller};

#[derive(RustEmbed)]
#[folder = "assets/"]
struct UiAssets;

/// Callback bridge connecting `vinnetou-ui` hot-reloads and lifecycle actions to the live server runtime.
pub trait RuntimeControlBridge: Send + Sync {
    fn current_generation(&self) -> RuntimeGeneration;
    fn hot_reload(&self, new_config: VinnetouConfig, reason: &str) -> Result<RuntimeGeneration>;
    fn request_shutdown(&self) {}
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
            if provided != Some(expected.as_str()) {
                return AdminResponse::err(401, "Unauthorized: invalid or missing admin token");
            }
        }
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
        ("GET", "/metrics") => AdminResponse {
            status: 200,
            content_type: "text/plain; version=0.0.4; charset=utf-8",
            body: state.telemetry.to_prometheus().into_bytes(),
        },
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
            let new_cfg = if let Some(raw) = req.raw_toml {
                match toml::from_str::<VinnetouConfig>(&raw) {
                    Ok(parsed) => parsed,
                    Err(e) => return AdminResponse::err(400, format!("TOML syntax error: {e}")),
                }
            } else if let Some(c) = req.config {
                c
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

            let saved_toml = match save_config_atomically(&state.config_path, &new_cfg) {
                Ok(t) => t,
                Err(e) => return AdminResponse::err(500, format!("Failed to persist config: {e}")),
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
            let id = query
                .split('&')
                .find_map(|p| p.strip_prefix("id="))
                .unwrap_or("");
            match state.plugins.remove_plugin(id) {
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
        ("POST", "/api/v1/shutdown") => {
            if let Some(ref bridge) = state.bridge {
                bridge.request_shutdown();
            }
            AdminResponse::json(200, &json!({ "status": "shutting_down" }))
        }
        _ => AdminResponse::err(404, format!("Endpoint not found: {method} {path}")),
    }
}

/// Starts the strictly-local Admin Web GUI server (refusing non-loopback binds unless `allow_remote = true`).
pub async fn serve_admin_ui(
    state: Arc<AdminUiState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let ui_cfg = state.config.read().admin_ui.clone();
    if !ui_cfg.enabled {
        return Ok(());
    }

    let addr: SocketAddr = ui_cfg.bind_addr.parse().map_err(|e| {
        VinnetouError::Config(format!("Invalid admin_ui.bind_addr '{}': {e}", ui_cfg.bind_addr))
    })?;
    if !addr.ip().is_loopback() && !ui_cfg.allow_remote {
        return Err(VinnetouError::Security {
            rule: "admin_ui.loopback_only".into(),
            reason: format!(
                "Refusing to expose Admin Web GUI on non-loopback address {addr} without allow_remote = true"
            ),
        });
    }

    let listener = TcpListener::bind(addr).await?;
    tracing::info!("Vinnetou Local Web GUI active at http://{addr}");

    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            accepted = listener.accept() => {
                if let Ok((stream, _peer)) = accepted {
                    let st = Arc::clone(&state);
                    tokio::spawn(async move {
                        let service = service_fn(move |req: Request<Incoming>| {
                            let st_inner = Arc::clone(&st);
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
                                let body_bytes = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes().to_vec())
                                    .unwrap_or_default();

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
            }
        }
    }
    Ok(())
}

fn chrono_now_fallback() -> chrono::DateTime<chrono::Utc> {
    chrono::Utc::now()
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
}
