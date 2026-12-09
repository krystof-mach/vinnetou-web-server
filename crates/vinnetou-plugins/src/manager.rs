#![forbid(unsafe_code)]
//! Lock-free `ArcSwap` Plugin Manager supporting zero-downtime hot installation,
//! removal, enable/disable, hook pipeline execution, dynamic schema injection,
//! and community plugin project scaffolding (`vinnetou plugin create`).

use crate::lua_runtime::LuaPluginRunner;
use crate::vpkg::{load_vpkg_file, parse_and_verify_vpkg};
use crate::wasm_runtime::WasmPluginInstance;
use arc_swap::ArcSwap;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use vinnetou_config::PluginEntryConfig;
use vinnetou_core::{OfflineLicenseVerifier, Result, TelemetryRegistry, VerifiedLicense, VinnetouError};
use vinnetou_sdk::{
    HookDecision, HookStage, HttpRequestContext, HttpResponseContext, LicenseTier, PluginManifest,
    PluginRuntimeKind, WASM_ABI_VERSION,
};

#[derive(Clone)]
enum LoadedPluginBackend {
    Wasm(WasmPluginInstance),
    Lua(LuaPluginRunner),
}

/// Active plugin entry stored in `PluginManager`.
#[derive(Clone)]
pub struct ActivePlugin {
    pub manifest: PluginManifest,
    pub enabled: bool,
    pub source_path: Option<String>,
    pub signature_verified: bool,
    pub settings: Value,
    backend: LoadedPluginBackend,
}

/// Public summary metadata returned to the Web GUI and CLI `vinnetou plugin list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginSummary {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    pub license_tier: LicenseTier,
    pub runtime: PluginRuntimeKind,
    pub hooks: Vec<HookStage>,
    pub enabled: bool,
    pub signature_verified: bool,
    pub source_path: Option<String>,
    pub settings_schema: Option<Value>,
}

/// Result returned by `PluginManager::authorize_uninstall` for external uninstall-guard modules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UninstallAuthDecision {
    Allowed,
    Denied { status: u16, reason: String },
    ImmediateResponse { status: u16, body: Vec<u8> },
}

/// Lock-free plugin registry enabling zero-downtime `.vpkg`, `.wasm`, and `.lua` hot-swaps.
pub struct PluginManager {
    plugins: ArcSwap<Vec<ActivePlugin>>,
    verifier: Mutex<Option<OfflineLicenseVerifier>>,
    active_license: Mutex<Option<VerifiedLicense>>,
    telemetry: Arc<TelemetryRegistry>,
}

impl PluginManager {
    pub fn new(telemetry: Arc<TelemetryRegistry>) -> Self {
        Self {
            plugins: ArcSwap::from_pointee(Vec::new()),
            verifier: Mutex::new(None),
            active_license: Mutex::new(None),
            telemetry,
        }
    }

    pub fn set_license_verifier(&self, verifier: Option<OfflineLicenseVerifier>) {
        *self.verifier.lock() = verifier;
    }

    pub fn set_active_license(&self, license: Option<VerifiedLicense>) {
        *self.active_license.lock() = license;
    }

    pub fn active_license(&self) -> Option<VerifiedLicense> {
        self.active_license.lock().clone()
    }

    /// Loads or reloads all configured plugins from `VinnetouConfig::plugins`.
    pub fn reload_from_config(&self, entries: &[PluginEntryConfig]) -> Result<()> {
        let mut next = Vec::new();
        for entry in entries {
            if let Some(ref lua_src) = entry.lua_inline {
                let manifest = PluginManifest {
                    id: entry.id.clone(),
                    name: entry.id.clone(),
                    version: "inline".into(),
                    author: "local-config".into(),
                    description: "Inline Lua plugin".into(),
                    license_tier: LicenseTier::CommunityFree,
                    abi_version: WASM_ABI_VERSION,
                    runtime: PluginRuntimeKind::Lua,
                    entry_file: "inline.lua".into(),
                    hooks: if entry.hooks.is_empty() {
                        vec![HookStage::OnRequestHeaders]
                    } else {
                        entry.hooks.clone()
                    },
                    settings_schema: None,
                    required_entitlements: Vec::new(),
                };
                let runner = LuaPluginRunner::from_plugin(manifest.clone(), lua_src.as_bytes())?;
                next.push(ActivePlugin {
                    manifest,
                    enabled: entry.enabled,
                    source_path: None,
                    signature_verified: true,
                    settings: entry.settings.clone(),
                    backend: LoadedPluginBackend::Lua(runner),
                });
            } else if let Some(ref path_str) = entry.path {
                let loaded = self.load_from_path(
                    path_str,
                    Some(&entry.id),
                    entry.enabled,
                    entry.settings.clone(),
                )?;
                next.push(loaded);
            }
        }
        self.plugins.store(Arc::new(next));
        Ok(())
    }

    fn load_from_path(
        &self,
        path_str: &str,
        id_override: Option<&str>,
        enabled: bool,
        settings: Value,
    ) -> Result<ActivePlugin> {
        let path = Path::new(path_str);
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if ext.eq_ignore_ascii_case("vpkg") {
            let v_guard = self.verifier.lock();
            let l_guard = self.active_license.lock();
            let unpacked = load_vpkg_file(path, v_guard.as_ref(), l_guard.as_ref())?;
            return self.instantiate_unpacked(
                unpacked.manifest,
                &unpacked.payload_bytes,
                enabled,
                Some(path_str.to_string()),
                unpacked.signature_verified,
                settings,
            );
        }

        let bytes = std::fs::read(path)?;
        let fallback_id = id_override.unwrap_or_else(|| {
            path.file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("plugin")
        });

        let runtime = if ext.eq_ignore_ascii_case("lua") {
            PluginRuntimeKind::Lua
        } else {
            PluginRuntimeKind::Wasm
        };

        let manifest = PluginManifest {
            id: fallback_id.to_string(),
            name: fallback_id.to_string(),
            version: "0.1.0".into(),
            author: "local".into(),
            description: format!("Local plugin loaded from {path_str}"),
            license_tier: LicenseTier::CommunityFree,
            abi_version: WASM_ABI_VERSION,
            runtime,
            entry_file: path_str.to_string(),
            hooks: vec![HookStage::OnRequestHeaders],
            settings_schema: None,
            required_entitlements: Vec::new(),
        };

        self.instantiate_unpacked(
            manifest,
            &bytes,
            enabled,
            Some(path_str.to_string()),
            false,
            settings,
        )
    }

    /// Hot-installs a `.vpkg` archive directly from raw bytes (e.g. Web GUI upload or CLI install).
    pub fn install_vpkg_bytes(
        &self,
        raw_vpkg: &[u8],
        source_label: Option<String>,
        settings: Value,
    ) -> Result<PluginSummary> {
        let unpacked = {
            let v_guard = self.verifier.lock();
            let l_guard = self.active_license.lock();
            parse_and_verify_vpkg(raw_vpkg, v_guard.as_ref(), l_guard.as_ref())?
        };

        let active = self.instantiate_unpacked(
            unpacked.manifest,
            &unpacked.payload_bytes,
            true,
            source_label,
            unpacked.signature_verified,
            settings,
        )?;
        let summary = Self::to_summary(&active);

        let mut list = (*self.plugins.load_full()).clone();
        list.retain(|p| p.manifest.id != active.manifest.id);
        list.push(active);
        self.plugins.store(Arc::new(list));
        Ok(summary)
    }

    /// Installs a `.vpkg`, `.wasm`, or `.lua` plugin from disk with zero-downtime `ArcSwap`.
    pub fn install_from_path(&self, path: &Path) -> Result<PluginSummary> {
        let active = self.load_from_path(
            &path.to_string_lossy(),
            None,
            true,
            Value::Object(Default::default()),
        )?;
        let summary = Self::to_summary(&active);
        let mut list = (*self.plugins.load_full()).clone();
        list.retain(|p| p.manifest.id != active.manifest.id);
        list.push(active);
        self.plugins.store(Arc::new(list));
        Ok(summary)
    }

    /// Enables or disables a loaded plugin without restarting the server.
    pub fn toggle_plugin(&self, id: &str, enabled: bool) -> Result<()> {
        let mut list = (*self.plugins.load_full()).clone();
        let entry = list
            .iter_mut()
            .find(|p| p.manifest.id == id)
            .ok_or_else(|| VinnetouError::Plugin(format!("Plugin '{id}' not found")))?;
        entry.enabled = enabled;
        self.plugins.store(Arc::new(list));
        Ok(())
    }

    /// Removes a plugin atomically from active traffic pipelines.
    pub fn remove_plugin(&self, id: &str) -> Result<bool> {
        let mut list = (*self.plugins.load_full()).clone();
        let before = list.len();
        list.retain(|p| p.manifest.id != id);
        let removed = list.len() < before;
        if removed {
            self.plugins.store(Arc::new(list));
        }
        Ok(removed)
    }

    /// Lists all registered plugins and their metadata/schemas.
    pub fn list_plugins(&self) -> Vec<PluginSummary> {
        self.plugins
            .load()
            .iter()
            .map(Self::to_summary)
            .collect()
    }

    /// Returns true if at least one plugin is currently enabled.
    #[inline]
    pub fn has_enabled_plugins(&self) -> bool {
        self.plugins.load().iter().any(|p| p.enabled)
    }

    /// Returns the ID of the first enabled plugin explicitly subscribing to `HookStage::OnUninstall`.
    pub fn uninstall_lock_module(&self) -> Option<String> {
        self.plugins.load().iter().find_map(|p| {
            if p.enabled && p.manifest.hooks.contains(&HookStage::OnUninstall) {
                Some(p.manifest.id.clone())
            } else {
                None
            }
        })
    }

    /// Executes any enabled plugin explicitly subscribing to `HookStage::OnUninstall`.
    /// Passes an optional password in `x-vinnetou-uninstall-password` header so an external
    /// `.vpkg` (Wasm or Lua) module can lock uninstallation behind a password with zero core bloat.
    pub fn authorize_uninstall(
        &self,
        password: Option<&str>,
        request_headers: &BTreeMap<String, String>,
    ) -> Result<UninstallAuthDecision> {
        let list = self.plugins.load();
        let mut req = HttpRequestContext::new("POST", "/api/v1/uninstall", "localhost");
        for (k, v) in request_headers {
            req.headers.insert(k.to_ascii_lowercase(), v.clone());
        }
        if let Some(pw) = password {
            if !pw.is_empty() {
                req.headers
                    .insert("x-vinnetou-uninstall-password".to_string(), pw.to_string());
            }
        }
        req.metadata
            .insert("uninstall_guard".to_string(), "true".to_string());

        for plugin in list.iter() {
            if !plugin.enabled || !plugin.manifest.hooks.contains(&HookStage::OnUninstall) {
                continue;
            }
            self.telemetry
                .plugin_invocations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

            let decision = match &plugin.backend {
                LoadedPluginBackend::Wasm(wasm) => {
                    wasm.execute_hook(HookStage::OnUninstall, &req, None)?
                }
                LoadedPluginBackend::Lua(lua) => {
                    lua.execute_hook(HookStage::OnUninstall, &req, None)?
                }
            };

            match decision {
                HookDecision::Continue => {}
                HookDecision::ModifiedRequest(new_req) => {
                    req = new_req;
                }
                HookDecision::ModifiedResponse(_) => {}
                HookDecision::ImmediateResponse(resp) => {
                    return Ok(UninstallAuthDecision::ImmediateResponse {
                        status: resp.status,
                        body: resp.body,
                    });
                }
                HookDecision::Redirect { location, .. } => {
                    return Ok(UninstallAuthDecision::Denied {
                        status: 403,
                        reason: format!("Uninstall blocked by module ({location})"),
                    });
                }
                HookDecision::Deny { status, reason } => {
                    return Ok(UninstallAuthDecision::Denied { status, reason });
                }
            }
        }
        Ok(UninstallAuthDecision::Allowed)
    }

    /// Returns `(plugin_id, settings_schema)` pairs for dynamic injection into `vinnetou-config` & `vinnetou-ui`.
    pub fn plugin_schemas(&self) -> Vec<(String, Value)> {
        self.plugins
            .load()
            .iter()
            .filter_map(|p| {
                p.manifest
                    .settings_schema
                    .as_ref()
                    .map(|s| (p.manifest.id.clone(), s.clone()))
            })
            .collect()
    }

    /// Executes all enabled plugins registered for `stage`, returning the first terminal decision if any.
    pub fn execute_stage(
        &self,
        stage: HookStage,
        request: &mut HttpRequestContext,
        response: &mut Option<HttpResponseContext>,
    ) -> Result<Option<HookDecision>> {
        let list = self.plugins.load();
        for plugin in list.iter() {
            if !plugin.enabled {
                continue;
            }
            if !plugin.manifest.hooks.is_empty() && !plugin.manifest.hooks.contains(&stage) {
                continue;
            }
            self.telemetry
                .plugin_invocations
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);

            let decision = match &plugin.backend {
                LoadedPluginBackend::Wasm(wasm) => {
                    wasm.execute_hook(stage, request, response.as_ref())?
                }
                LoadedPluginBackend::Lua(lua) => {
                    lua.execute_hook(stage, request, response.as_ref())?
                }
            };

            match decision {
                HookDecision::Continue => {}
                HookDecision::ModifiedRequest(new_req) => {
                    *request = new_req;
                }
                HookDecision::ModifiedResponse(new_resp) => {
                    *response = Some(new_resp);
                }
                terminal @ (HookDecision::ImmediateResponse(_)
                | HookDecision::Redirect { .. }
                | HookDecision::Deny { .. }) => {
                    return Ok(Some(terminal));
                }
            }
        }
        Ok(None)
    }

    /// Executes a route-level inline Lua script.
    pub fn execute_inline_lua(
        &self,
        script: &str,
        stage: HookStage,
        request: &mut HttpRequestContext,
        response: &mut Option<HttpResponseContext>,
    ) -> Result<Option<HookDecision>> {
        self.telemetry
            .plugin_invocations
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let runner = LuaPluginRunner::from_inline(script);
        match runner.execute_hook(stage, request, response.as_ref())? {
            HookDecision::Continue => Ok(None),
            HookDecision::ModifiedRequest(r) => {
                *request = r;
                Ok(None)
            }
            HookDecision::ModifiedResponse(r) => {
                *response = Some(r);
                Ok(None)
            }
            terminal => Ok(Some(terminal)),
        }
    }

    fn instantiate_unpacked(
        &self,
        manifest: PluginManifest,
        payload_bytes: &[u8],
        enabled: bool,
        source_path: Option<String>,
        signature_verified: bool,
        settings: Value,
    ) -> Result<ActivePlugin> {
        let backend = match manifest.runtime {
            PluginRuntimeKind::Wasm => {
                let inst =
                    WasmPluginInstance::compile(manifest.clone(), payload_bytes, settings.clone())?;
                LoadedPluginBackend::Wasm(inst)
            }
            PluginRuntimeKind::Lua => {
                let runner = LuaPluginRunner::from_plugin(manifest.clone(), payload_bytes)?;
                LoadedPluginBackend::Lua(runner)
            }
            PluginRuntimeKind::Native => {
                return Err(VinnetouError::Plugin(
                    "Native trait plugins are compiled into custom host binaries".into(),
                ));
            }
        };

        Ok(ActivePlugin {
            manifest,
            enabled,
            source_path,
            signature_verified,
            settings,
            backend,
        })
    }

    fn to_summary(p: &ActivePlugin) -> PluginSummary {
        PluginSummary {
            id: p.manifest.id.clone(),
            name: p.manifest.name.clone(),
            version: p.manifest.version.clone(),
            author: p.manifest.author.clone(),
            description: p.manifest.description.clone(),
            license_tier: p.manifest.license_tier,
            runtime: p.manifest.runtime,
            hooks: p.manifest.hooks.clone(),
            enabled: p.enabled,
            signature_verified: p.signature_verified,
            source_path: p.source_path.clone(),
            settings_schema: p.manifest.settings_schema.clone(),
        }
    }
}

/// Scaffolds a ready-to-build community plugin project (`vinnetou plugin create`).
pub fn scaffold_plugin_project(
    target_dir: impl AsRef<Path>,
    name: &str,
    runtime: PluginRuntimeKind,
) -> Result<PathBuf> {
    let dir = target_dir.as_ref().join(name);
    std::fs::create_dir_all(&dir)?;

    let safe_id = name.replace('_', "-");
    match runtime {
        PluginRuntimeKind::Lua => {
            let manifest = format!(
                r#"id = "{safe_id}"
name = "{name}"
version = "0.1.0"
author = "Community Developer"
description = "Vinnetou Lua plugin generated by vinnetou plugin create"
license_tier = "community_free"
abi_version = {WASM_ABI_VERSION}
runtime = "lua"
entry_file = "plugin.lua"
hooks = ["on_request_headers", "on_response_headers"]
"#
            );
            let script = r#"-- Vinnetou Lua Plugin
function on_request(req)
    vinnetou.set_header("X-Vinnetou-Plugin", "active")
    vinnetou.log("Handled request for path: " .. req.path)
end

function on_response(req)
    vinnetou.set_header("X-Powered-By-Plugin", "vinnetou-lua")
end
"#;
            std::fs::write(dir.join("plugin.toml"), manifest)?;
            std::fs::write(dir.join("plugin.lua"), script)?;
        }
        PluginRuntimeKind::Wasm | PluginRuntimeKind::Native => {
            std::fs::create_dir_all(dir.join("src"))?;
            let manifest = format!(
                r#"id = "{safe_id}"
name = "{name}"
version = "0.1.0"
author = "Community Developer"
description = "Vinnetou WebAssembly plugin generated by vinnetou plugin create"
license_tier = "community_free"
abi_version = {WASM_ABI_VERSION}
runtime = "wasm"
entry_file = "target/wasm32-unknown-unknown/release/{}.wasm"
hooks = ["on_request_headers"]
"#,
                name.replace('-', "_")
            );
            let cargo_toml = format!(
                r#"[package]
name = "{safe_id}"
version = "0.1.0"
edition = "2021"
license = "Apache-2.0"

[lib]
crate-type = ["cdylib"]

[dependencies]
serde = {{ version = "1.0", features = ["derive"] }}
serde_json = "1.0"
"#
            );
            let lib_rs = r#"use std::alloc::{alloc, Layout};

#[no_mangle]
pub extern "C" fn vinnetou_alloc(len: i32) -> i32 {
    if len <= 0 {
        return 0;
    }
    let layout = Layout::from_size_align(len as usize, 1).unwrap();
    unsafe { alloc(layout) as i32 }
}

#[no_mangle]
pub extern "C" fn vinnetou_on_hook(ptr: i32, len: i32) -> i64 {
    let input = unsafe { std::slice::from_raw_parts(ptr as *const u8, len as usize) };
    let mut env: serde_json::Value = serde_json::from_slice(input).unwrap_or_default();
    if let Some(headers) = env
        .pointer_mut("/request/headers")
        .and_then(|v| v.as_object_mut())
    {
        headers.insert(
            "x-vinnetou-wasm".to_string(),
            serde_json::Value::String("hello-from-wasm".to_string()),
        );
    }

    let result = serde_json::json!({
        "abi_version": 1,
        "decision": {
            "action": "modified_request",
            "method": env["request"]["method"],
            "uri": env["request"]["uri"],
            "path": env["request"]["path"],
            "host": env["request"]["host"],
            "client_ip": env["request"]["client_ip"],
            "request_id": env["request"]["request_id"],
            "protocol": env["request"]["protocol"],
            "tls": env["request"]["tls"],
            "headers": env["request"]["headers"],
            "body": env["request"]["body"],
        }
    });
    let bytes = serde_json::to_vec(&result).unwrap();
    let out_ptr = vinnetou_alloc(bytes.len() as i32);
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr as *mut u8, bytes.len());
    }
    ((out_ptr as i64) << 32) | (bytes.len() as i64 & 0xFFFF_FFFF)
}
"#;
            std::fs::write(dir.join("plugin.toml"), manifest)?;
            std::fs::write(dir.join("Cargo.toml"), cargo_toml)?;
            std::fs::write(dir.join("src/lib.rs"), lib_rs)?;
        }
    }

    Ok(dir)
}
