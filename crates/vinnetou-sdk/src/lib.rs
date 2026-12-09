#![forbid(unsafe_code)]
//! Public Open-Core Plugin Hook ABI and Manifest SDK for Vinnetou.
//!
//! Community and commercial plugin authors depend on this crate to implement
//! native Rust plugins, `.wasm` sandboxed modules, or `.vpkg` extensions.

use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// Current stable Plugin ABI version enforced by the Vinnetou host runtime.
pub const WASM_ABI_VERSION: u32 = 1;

/// Errors returned by plugin SDK serialization or lifecycle hooks.
#[derive(Debug, Error)]
pub enum SdkError {
    #[error("ABI serialization failed: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Plugin initialization failed: {0}")]
    InitFailed(String),

    #[error("Plugin execution error in stage {stage:?}: {message}")]
    ExecutionFailed { stage: HookStage, message: String },
}

/// Lifecycle stages at which a plugin can intercept or augment traffic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum HookStage {
    OnConnection,
    OnRequestHeaders,
    OnRequestBody,
    OnRouteMatch,
    OnUpstreamSelect,
    OnResponseHeaders,
    OnResponseBody,
    OnAccessLog,
    OnUninstall,
}

/// Licensing tier declared by a plugin package.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum LicenseTier {
    #[default]
    CommunityFree,
    CommercialPro,
}

/// Execution runtime for a plugin module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum PluginRuntimeKind {
    #[default]
    Wasm,
    Lua,
    Native,
}

/// `plugin.toml` manifest inside a `.vpkg` archive or plugin workspace.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PluginManifest {
    pub id: String,
    pub name: String,
    pub version: String,
    pub author: String,
    pub description: String,
    #[serde(default)]
    pub license_tier: LicenseTier,
    #[serde(default = "default_abi_version")]
    pub abi_version: u32,
    #[serde(default)]
    pub runtime: PluginRuntimeKind,
    pub entry_file: String,
    #[serde(default)]
    pub hooks: Vec<HookStage>,
    /// Optional JSON Schema (`schemars` compatible) defining plugin-specific settings
    /// injected dynamically into `vinnetou.toml` and `vinnetou-ui`.
    #[serde(default)]
    pub settings_schema: Option<serde_json::Value>,
    /// Entitlement keys required when `license_tier == CommercialPro`.
    #[serde(default)]
    pub required_entitlements: Vec<String>,
}

fn default_abi_version() -> u32 {
    WASM_ABI_VERSION
}

/// Mutable HTTP request context passed across plugin hook stages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpRequestContext {
    pub request_id: String,
    pub client_ip: String,
    pub host: String,
    pub method: String,
    pub uri: String,
    pub path: String,
    pub query: Option<String>,
    pub protocol: String,
    pub tls: bool,
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
    #[serde(default)]
    pub matched_vhost: Option<String>,
    #[serde(default)]
    pub matched_route: Option<String>,
    #[serde(default)]
    pub selected_upstream: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

impl HttpRequestContext {
    /// Creates a minimal request context for testing or construction.
    pub fn new(method: impl Into<String>, path: impl Into<String>, host: impl Into<String>) -> Self {
        let path_str = path.into();
        Self {
            request_id: String::new(),
            client_ip: "127.0.0.1".to_string(),
            host: host.into(),
            method: method.into(),
            uri: path_str.clone(),
            path: path_str,
            query: None,
            protocol: "HTTP/1.1".to_string(),
            tls: false,
            headers: BTreeMap::new(),
            body: Vec::new(),
            matched_vhost: None,
            matched_route: None,
            selected_upstream: None,
            metadata: BTreeMap::new(),
        }
    }
}

/// Mutable HTTP response context passed to response/logging hook stages or returned early.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HttpResponseContext {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    #[serde(default)]
    pub body: Vec<u8>,
}

impl HttpResponseContext {
    /// Builds a plain text response context.
    pub fn text(status: u16, body: impl Into<String>) -> Self {
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_string(),
            "text/plain; charset=utf-8".to_string(),
        );
        Self {
            status,
            headers,
            body: body.into().into_bytes(),
        }
    }

    /// Builds a JSON response context.
    pub fn json(status: u16, body: &serde_json::Value) -> Result<Self, SdkError> {
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        Ok(Self {
            status,
            headers,
            body: serde_json::to_vec(body)?,
        })
    }
}

/// Combined request/response execution context passed to `VinnetouPlugin::execute_hook`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HookContext {
    pub request: HttpRequestContext,
    pub response: Option<HttpResponseContext>,
    pub settings: serde_json::Value,
}

/// Decision returned by a plugin after inspecting or mutating traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum HookDecision {
    Continue,
    ModifiedRequest(HttpRequestContext),
    ModifiedResponse(HttpResponseContext),
    ImmediateResponse(HttpResponseContext),
    Redirect { location: String, status: u16 },
    Deny { status: u16, reason: String },
}

/// Core trait implemented by native Rust plugins.
pub trait VinnetouPlugin: Send + Sync {
    /// Returns the plugin's static manifest metadata.
    fn metadata(&self) -> &PluginManifest;

    /// Called once after plugin load and license verification.
    fn on_init(&self, _settings: &serde_json::Value) -> Result<(), SdkError> {
        Ok(())
    }

    /// Executes a specific lifecycle hook stage.
    fn execute_hook(&self, stage: HookStage, ctx: &HookContext) -> Result<HookDecision, SdkError>;
}

/// Linear-memory envelope sent from the Vinnetou host into a Wasm guest module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WasmAbiEnvelope {
    pub abi_version: u32,
    pub stage: HookStage,
    pub request: HttpRequestContext,
    pub response: Option<HttpResponseContext>,
    pub plugin_settings: serde_json::Value,
}

/// Linear-memory result envelope returned from a Wasm guest module to the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmAbiResult {
    pub abi_version: u32,
    pub decision: HookDecision,
}

/// Encodes any ABI message to JSON bytes for linear-memory transfer.
pub fn encode_abi_message<T: Serialize>(value: &T) -> Result<Vec<u8>, SdkError> {
    Ok(serde_json::to_vec(value)?)
}

/// Decodes an ABI message from Wasm linear-memory bytes.
pub fn decode_abi_message<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, SdkError> {
    Ok(serde_json::from_slice(bytes)?)
}

/// Packs a `(ptr, len)` pair into a single 64-bit integer for Wasm guest return values.
#[inline]
pub fn pack_ptr_len(ptr: u32, len: u32) -> i64 {
    ((ptr as i64) << 32) | (len as i64 & 0xFFFF_FFFF)
}

/// Unpacks a 64-bit Wasm guest return value into `(ptr, len)`.
#[inline]
pub fn unpack_ptr_len(packed: i64) -> (u32, u32) {
    let ptr = ((packed >> 32) & 0xFFFF_FFFF) as u32;
    let len = (packed & 0xFFFF_FFFF) as u32;
    (ptr, len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_abi_roundtrip_and_ptr_packing() {
        let req = HttpRequestContext::new("GET", "/hello", "example.com");
        let envelope = WasmAbiEnvelope {
            abi_version: WASM_ABI_VERSION,
            stage: HookStage::OnRequestHeaders,
            request: req,
            response: None,
            plugin_settings: serde_json::json!({ "greeting": "hi" }),
        };
        let encoded = encode_abi_message(&envelope).unwrap();
        let decoded: WasmAbiEnvelope = decode_abi_message(&encoded).unwrap();
        assert_eq!(decoded, envelope);

        let packed = pack_ptr_len(1024, 256);
        assert_eq!(unpack_ptr_len(packed), (1024, 256));
    }
}
