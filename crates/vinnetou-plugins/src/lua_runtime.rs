#![forbid(unsafe_code)]
//! Pure-Rust embedded Lua plugin and inline route scripting runtime powered by `piccolo`.

use parking_lot::Mutex;
use piccolo::{Callback, CallbackReturn, Closure, Executor, Fuel, Function, Lua, StashedExecutor, Table, Value};
use std::sync::Arc;
use vinnetou_core::{Result, VinnetouError};
use vinnetou_sdk::{
    HookDecision, HookStage, HttpRequestContext, HttpResponseContext, PluginManifest,
};

#[derive(Debug)]
struct LuaHookState {
    request: HttpRequestContext,
    response: Option<HttpResponseContext>,
    is_response_stage: bool,
    req_modified: bool,
    resp_modified: bool,
    decision: Option<HookDecision>,
    logs: Vec<String>,
}

/// Compiled Lua plugin or inline route script executed inside `piccolo::Lua`.
#[derive(Clone)]
pub struct LuaPluginRunner {
    pub manifest: Option<PluginManifest>,
    pub script_source: String,
    pub hooks: Vec<HookStage>,
}

impl LuaPluginRunner {
    /// Creates an inline route Lua runner.
    pub fn from_inline(script_source: impl Into<String>) -> Self {
        Self {
            manifest: None,
            script_source: script_source.into(),
            hooks: vec![HookStage::OnRequestHeaders],
        }
    }

    /// Creates a plugin-backed Lua runner from `.vpkg` or `.lua` file contents.
    pub fn from_plugin(manifest: PluginManifest, script_bytes: &[u8]) -> Result<Self> {
        let script_source = String::from_utf8(script_bytes.to_vec()).map_err(|e| {
            VinnetouError::Plugin(format!(
                "Lua script for '{}' is not valid UTF-8: {e}",
                manifest.id
            ))
        })?;
        let hooks = manifest.hooks.clone();
        Ok(Self {
            manifest: Some(manifest),
            script_source,
            hooks,
        })
    }

    /// Executes the Lua script for a given `HookStage`, returning a `HookDecision`.
    pub fn execute_hook(
        &self,
        stage: HookStage,
        request: &HttpRequestContext,
        response: Option<&HttpResponseContext>,
    ) -> Result<HookDecision> {
        if !self.hooks.is_empty() && !self.hooks.contains(&stage) {
            return Ok(HookDecision::Continue);
        }

        let is_response_stage = matches!(
            stage,
            HookStage::OnResponseHeaders | HookStage::OnResponseBody | HookStage::OnAccessLog
        );

        let shared = Arc::new(Mutex::new(LuaHookState {
            request: request.clone(),
            response: response.cloned(),
            is_response_stage,
            req_modified: false,
            resp_modified: false,
            decision: None,
            logs: Vec::new(),
        }));

        let mut lua = Lua::core();
        let script = self.script_source.clone();
        let shared_init = Arc::clone(&shared);

        let top_exec = lua
            .try_enter(|ctx| {
                let api = Table::new(&ctx);

                // vinnetou.get_header(name)
                let st_get = Arc::clone(&shared_init);
                api.set(
                    ctx,
                    "get_header",
                    Callback::from_fn(&ctx, move |ctx, _exec, mut stack| {
                        let name: String = stack.consume(ctx)?;
                        let guard = st_get.lock();
                        let val = if guard.is_response_stage {
                            guard.response.as_ref().and_then(|r| {
                                r.headers
                                    .iter()
                                    .find(|(k, _)| k.eq_ignore_ascii_case(&name))
                                    .map(|(_, v)| v.clone())
                            })
                        } else {
                            guard
                                .request
                                .headers
                                .iter()
                                .find(|(k, _)| k.eq_ignore_ascii_case(&name))
                                .map(|(_, v)| v.clone())
                        };
                        stack.replace(ctx, val);
                        Ok(CallbackReturn::Return)
                    }),
                )?;

                // vinnetou.set_header(name, value)
                let st_set = Arc::clone(&shared_init);
                api.set(
                    ctx,
                    "set_header",
                    Callback::from_fn(&ctx, move |ctx, _exec, mut stack| {
                        let (name, val): (String, String) = stack.consume(ctx)?;
                        let mut guard = st_set.lock();
                        let key = name.to_ascii_lowercase();
                        if guard.is_response_stage {
                            if let Some(ref mut resp) = guard.response {
                                resp.headers.insert(key, val);
                                guard.resp_modified = true;
                            }
                        } else {
                            guard.request.headers.insert(key, val);
                            guard.req_modified = true;
                        }
                        Ok(CallbackReturn::Return)
                    }),
                )?;

                // vinnetou.remove_header(name)
                let st_rm = Arc::clone(&shared_init);
                api.set(
                    ctx,
                    "remove_header",
                    Callback::from_fn(&ctx, move |ctx, _exec, mut stack| {
                        let name: String = stack.consume(ctx)?;
                        let mut guard = st_rm.lock();
                        let target = name.to_ascii_lowercase();
                        if guard.is_response_stage {
                            if let Some(ref mut resp) = guard.response {
                                resp.headers.retain(|k, _| !k.eq_ignore_ascii_case(&target));
                                guard.resp_modified = true;
                            }
                        } else {
                            guard
                                .request
                                .headers
                                .retain(|k, _| !k.eq_ignore_ascii_case(&target));
                            guard.req_modified = true;
                        }
                        Ok(CallbackReturn::Return)
                    }),
                )?;

                // vinnetou.redirect(location, status?)
                let st_redir = Arc::clone(&shared_init);
                api.set(
                    ctx,
                    "redirect",
                    Callback::from_fn(&ctx, move |ctx, _exec, mut stack| {
                        let (location, status): (String, Option<i64>) = stack.consume(ctx)?;
                        let mut guard = st_redir.lock();
                        let code = status
                            .and_then(|s| u16::try_from(s).ok())
                            .filter(|c| (100..=599).contains(c))
                            .unwrap_or(302);
                        guard.decision = Some(HookDecision::Redirect {
                            location,
                            status: code,
                        });
                        Ok(CallbackReturn::Return)
                    }),
                )?;

                // vinnetou.respond(status, body)
                let st_resp = Arc::clone(&shared_init);
                api.set(
                    ctx,
                    "respond",
                    Callback::from_fn(&ctx, move |ctx, _exec, mut stack| {
                        let (status, body): (i64, String) = stack.consume(ctx)?;
                        let mut guard = st_resp.lock();
                        let code = u16::try_from(status)
                            .ok()
                            .filter(|c| (100..=599).contains(c))
                            .unwrap_or(200);
                        guard.decision = Some(HookDecision::ImmediateResponse(
                            HttpResponseContext::text(code, body),
                        ));
                        Ok(CallbackReturn::Return)
                    }),
                )?;

                // vinnetou.deny(status, reason)
                let st_deny = Arc::clone(&shared_init);
                api.set(
                    ctx,
                    "deny",
                    Callback::from_fn(&ctx, move |ctx, _exec, mut stack| {
                        let (status, reason): (i64, Option<String>) = stack.consume(ctx)?;
                        let mut guard = st_deny.lock();
                        let code = u16::try_from(status)
                            .ok()
                            .filter(|c| (100..=599).contains(c))
                            .unwrap_or(403);
                        guard.decision = Some(HookDecision::Deny {
                            status: code,
                            reason: reason.unwrap_or_else(|| "Denied by Lua script".into()),
                        });
                        Ok(CallbackReturn::Return)
                    }),
                )?;

                // vinnetou.log(msg)
                let st_log = Arc::clone(&shared_init);
                api.set(
                    ctx,
                    "log",
                    Callback::from_fn(&ctx, move |ctx, _exec, mut stack| {
                        let msg: String = stack.consume(ctx)?;
                        tracing::info!("Lua plugin log: {}", msg);
                        let mut guard = st_log.lock();
                        if guard.logs.len() < 64 {
                            guard.logs.push(msg);
                        }
                        Ok(CallbackReturn::Return)
                    }),
                )?;

                ctx.set_global("vinnetou", api)?;

                let req_tbl = Table::new(&ctx);
                req_tbl.set(ctx, "method", request.method.clone())?;
                req_tbl.set(ctx, "path", request.path.clone())?;
                req_tbl.set(ctx, "uri", request.uri.clone())?;
                req_tbl.set(ctx, "host", request.host.clone())?;
                req_tbl.set(ctx, "client_ip", request.client_ip.clone())?;
                ctx.set_global("req", req_tbl)?;

                let closure = Closure::load(ctx, Some("vinnetou.lua"), script.as_bytes())?;
                let exec = Executor::start(ctx, closure.into(), ());
                Ok(ctx.stash(exec))
            })
            .map_err(|e| VinnetouError::Plugin(format!("Lua compile/setup error: {e}")))?;

        const DEFAULT_LUA_FUEL: i32 = 200_000;
        execute_lua_bounded(&mut lua, &top_exec, DEFAULT_LUA_FUEL)?;

        // If script defined `on_request` or `on_response` function, invoke it automatically
        let hook_fn_name = if is_response_stage {
            "on_response"
        } else {
            "on_request"
        };
        let maybe_fn_exec = lua
            .try_enter(|ctx| {
                let val = ctx.get_global(hook_fn_name);
                if let Value::Function(func) = val {
                    let req_tbl = ctx.get_global("req");
                    let exec = Executor::start(ctx, func, req_tbl);
                    Ok(Some(ctx.stash(exec)))
                } else {
                    Ok(None)
                }
            })
            .map_err(|e| VinnetouError::Plugin(format!("Lua hook lookup error: {e}")))?;

        if let Some(fn_exec) = maybe_fn_exec {
            execute_lua_bounded(&mut lua, &fn_exec, DEFAULT_LUA_FUEL)?;
        }

        // Also check if `Function::from` or table modifications occurred
        let guard = shared.lock();
        if let Some(ref explicit) = guard.decision {
            return Ok(explicit.clone());
        }
        if guard.is_response_stage && guard.resp_modified {
            if let Some(ref resp) = guard.response {
                return Ok(HookDecision::ModifiedResponse(resp.clone()));
            }
        }
        if !guard.is_response_stage && guard.req_modified {
            return Ok(HookDecision::ModifiedRequest(guard.request.clone()));
        }

        Ok(HookDecision::Continue)
    }
}

fn execute_lua_bounded(
    lua: &mut Lua,
    executor: &StashedExecutor,
    mut remaining_budget: i32,
) -> Result<()> {
    const STEP_FUEL: i32 = 4096;
    loop {
        if remaining_budget <= 0 {
            return Err(VinnetouError::Plugin(
                "Lua plugin exceeded instruction fuel limit".into(),
            ));
        }
        let slice = remaining_budget.min(STEP_FUEL);
        let mut fuel = Fuel::with(slice);
        let finished = lua.enter(|ctx| ctx.fetch(executor).step(ctx, &mut fuel));
        let used = slice.saturating_sub(fuel.remaining().max(0)).max(1);
        remaining_budget -= used;
        if finished {
            break;
        }
    }
    lua.try_enter(|ctx| ctx.fetch(executor).take_result::<()>(ctx)?)
        .map_err(|e| VinnetouError::Plugin(format!("Lua runtime error: {e}")))
}

#[allow(dead_code)]
fn _assert_fn_import(_: Function<'_>) {}
