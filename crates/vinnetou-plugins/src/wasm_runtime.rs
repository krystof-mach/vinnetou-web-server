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
use wasmi::{Caller, Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

const DEFAULT_WASM_FUEL: u64 = 2_000_000;
const MAX_WASM_ABI_OUT: usize = 4 * 1024 * 1024;
const MAX_WASM_LINEAR_MEMORY: usize = 16 * 1024 * 1024;

struct WasmHostState {
    plugin_id: String,
    logs: Vec<String>,
    limits: StoreLimits,
}

/// Compiled WebAssembly plugin module ready for thread-safe isolated invocations.
#[derive(Clone)]
pub struct WasmPluginInstance {
    pub manifest: PluginManifest,
    engine: Engine,
    module: Module,
    linker: Linker<WasmHostState>,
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

        let mut linker = Linker::<WasmHostState>::new(&engine);
        let _ = linker.func_wrap(
            "env",
            "vinnetou_log",
            |mut caller: Caller<'_, WasmHostState>, ptr: i32, len: i32| {
                if ptr >= 0 && len > 0 && (len as usize) <= 4096 {
                    if let Some(wasmi::Extern::Memory(mem)) = caller.get_export("memory") {
                        let start = ptr as usize;
                        if let Some(end) = start.checked_add(len as usize) {
                            let data = mem.data(&caller);
                            if end <= data.len() {
                                let msg = String::from_utf8_lossy(&data[start..end]).into_owned();
                                tracing::info!(
                                    plugin_id = %caller.data().plugin_id,
                                    "Wasm plugin log: {}",
                                    msg
                                );
                                let logs = &mut caller.data_mut().logs;
                                if logs.len() < 64 {
                                    logs.push(msg);
                                }
                            }
                        }
                    }
                }
            },
        );

        Ok(Self {
            manifest,
            engine,
            module,
            linker,
            settings,
        })
    }

    /// Executes a `HookStage` inside an isolated `wasmi::Store` bounded by execution fuel and memory limits.
    pub fn execute_hook(
        &self,
        stage: HookStage,
        request: &HttpRequestContext,
        response: Option<&HttpResponseContext>,
    ) -> Result<HookDecision> {
        if !self.manifest.hooks.is_empty() && !self.manifest.hooks.contains(&stage) {
            return Ok(HookDecision::Continue);
        }

        let limits = StoreLimitsBuilder::new()
            .memory_size(MAX_WASM_LINEAR_MEMORY)
            .table_elements(16_384)
            .instances(4)
            .tables(4)
            .memories(2)
            .build();
        let mut store = Store::new(
            &self.engine,
            WasmHostState {
                plugin_id: self.manifest.id.clone(),
                logs: Vec::new(),
                limits,
            },
        );
        store.limiter(|s| &mut s.limits);
        store
            .set_fuel(DEFAULT_WASM_FUEL)
            .map_err(|e| VinnetouError::Plugin(format!("Failed to set Wasm fuel: {e}")))?;

        let instance = self
            .linker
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

            let start = out_ptr as usize;
            let len = out_len as usize;
            let mem_data = memory.data(&store);
            let Some(end) = start.checked_add(len) else {
                return Err(VinnetouError::Plugin("Wasm ABI output pointer overflow".into()));
            };
            if len > MAX_WASM_ABI_OUT || end > mem_data.len() {
                return Err(VinnetouError::Plugin(format!(
                    "Wasm ABI output length {len} exceeds linear memory or 4 MiB cap"
                )));
            }

            let abi_res: WasmAbiResult = decode_abi_message(&mem_data[start..end])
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
