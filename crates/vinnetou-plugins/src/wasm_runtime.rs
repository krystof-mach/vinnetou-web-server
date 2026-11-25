#![forbid(unsafe_code)]
//! Sandboxed WebAssembly plugin runtime powered by `wasmi` with fuel metering
//! and linear-memory `WasmAbiEnvelope` / `WasmAbiResult` IPC.

use serde_json::Value;
use vinnetou_core::{Result, VinnetouError};
use vinnetou_sdk::{
    decode_abi_message, encode_abi_message, unpack_ptr_len, HookDecision, HookStage,
    HttpRequestContext, HttpResponseContext, PluginManifest, WasmAbiEnvelope, WasmAbiResult,
    WASM_ABI_VERSION,
};
use wasmi::{Caller, Config, Engine, Func, Linker, Module, Store};

const DEFAULT_WASM_FUEL: u64 = 2_000_000;

struct WasmHostState {
    plugin_id: String,
    logs: Vec<String>,
}

/// Compiled WebAssembly plugin module ready for thread-safe isolated invocations.
#[derive(Clone)]
pub struct WasmPluginInstance {
    pub manifest: PluginManifest,
    engine: Engine,
    module: Module,
    pub settings: Value,
}

impl WasmPluginInstance {
    /// Compiles and validates a `.wasm` binary into a sandboxed `wasmi::Module`.
    pub fn compile(
        manifest: PluginManifest,
        wasm_bytes: &[u8],
        settings: Value,
    ) -> Result<Self> {
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm_bytes).map_err(|e| {
            VinnetouError::Plugin(format!(
                "Failed to compile Wasm plugin '{}': {e}",
                manifest.id
            ))
        })?;

        Ok(Self {
            manifest,
            engine,
            module,
            settings,
        })
    }

    /// Executes a `HookStage` inside an isolated `wasmi::Store` bounded by execution fuel.
    pub fn execute_hook(
        &self,
        stage: HookStage,
        request: &HttpRequestContext,
        response: Option<&HttpResponseContext>,
    ) -> Result<HookDecision> {
        if !self.manifest.hooks.is_empty() && !self.manifest.hooks.contains(&stage) {
            return Ok(HookDecision::Continue);
        }

        let mut store = Store::new(
            &self.engine,
            WasmHostState {
                plugin_id: self.manifest.id.clone(),
                logs: Vec::new(),
            },
        );
        store
            .set_fuel(DEFAULT_WASM_FUEL)
            .map_err(|e| VinnetouError::Plugin(format!("Failed to set Wasm fuel: {e}")))?;

        let mut linker = Linker::<WasmHostState>::new(&self.engine);
        let log_fn = Func::wrap(
            &mut store,
            |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if ptr >= 0 && len > 0 {
                    if let Some(wasmi::Extern::Memory(mem)) = caller.get_export("memory") {
                        let start = ptr as usize;
                        let end = start.saturating_add(len as usize);
                        let data = mem.data(&caller);
                        if end <= data.len() {
                            let msg = String::from_utf8_lossy(&data[start..end]).into_owned();
                            tracing::info!(
                                plugin_id = %caller.data().plugin_id,
                                "Wasm plugin log: {}",
                                msg
                            );
                            caller.data_mut().logs.push(msg);
                        }
                    }
                }
            },
        );
        let _ = linker.define("env", "vinnetou_log", log_fn);

        let instance = linker
            .instantiate(&mut store, &self.module)
            .map_err(|e| VinnetouError::Plugin(format!("Wasm instantiate error: {e}")))?
            .start(&mut store)
            .map_err(|e| VinnetouError::Plugin(format!("Wasm start error: {e}")))?;

        // Check full linear-memory ABI (`vinnetou_alloc` + `vinnetou_on_hook`)
        if let (Ok(alloc_fn), Ok(hook_fn), Some(memory)) = (
            instance.get_typed_func::<i32, i32>(&store, "vinnetou_alloc"),
            instance.get_typed_func::<(i32, i32), i64>(&store, "vinnetou_on_hook"),
            instance.get_memory(&store, "memory"),
        ) {
            let envelope = WasmAbiEnvelope {
                abi_version: WASM_ABI_VERSION,
                stage,
                request: request.clone(),
                response: response.cloned(),
                plugin_settings: self.settings.clone(),
            };
            let payload = encode_abi_message(&envelope)
                .map_err(|e| VinnetouError::Plugin(e.to_string()))?;

            let guest_ptr = alloc_fn
                .call(&mut store, payload.len() as i32)
                .map_err(|e| VinnetouError::Plugin(format!("vinnetou_alloc failed: {e}")))?;
            if guest_ptr < 0 {
                return Err(VinnetouError::Plugin(
                    "Wasm guest allocator returned negative pointer".into(),
                ));
            }
            memory
                .write(&mut store, guest_ptr as usize, &payload)
                .map_err(|e| VinnetouError::Plugin(format!("Wasm memory write failed: {e}")))?;

            let packed = hook_fn
                .call(&mut store, (guest_ptr, payload.len() as i32))
                .map_err(|e| VinnetouError::Plugin(format!("vinnetou_on_hook trapped: {e}")))?;
            let (out_ptr, out_len) = unpack_ptr_len(packed);
            if out_len == 0 {
                return Ok(HookDecision::Continue);
            }

            let mut out_buf = vec![0u8; out_len as usize];
            memory
                .read(&store, out_ptr as usize, &mut out_buf)
                .map_err(|e| VinnetouError::Plugin(format!("Wasm memory read failed: {e}")))?;

            let abi_res: WasmAbiResult = decode_abi_message(&out_buf)
                .map_err(|e| VinnetouError::Plugin(format!("Invalid Wasm ABI result: {e}")))?;
            return Ok(abi_res.decision);
        }

        // Support lightweight status-only Wasm modules exporting `vinnetou_check_request() -> i32`
        if let Ok(check_fn) = instance.get_typed_func::<(), i32>(&store, "vinnetou_check_request")
        {
            let code = check_fn
                .call(&mut store, ())
                .map_err(|e| VinnetouError::Plugin(format!("Wasm hook trapped: {e}")))?;
            if code >= 400 {
                return Ok(HookDecision::Deny {
                    status: code as u16,
                    reason: format!("Denied by Wasm plugin '{}'", self.manifest.id),
                });
            }
        }

        Ok(HookDecision::Continue)
    }
}
