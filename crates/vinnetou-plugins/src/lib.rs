#![forbid(unsafe_code)]
//! Vinnetou Wasm (`wasmi`) & Lua (`piccolo`) plugin runtime, `.vpkg` package manager,
//! and zero-downtime plugin registry.

pub mod lua_runtime;
pub mod manager;
pub mod vpkg;
pub mod wasm_runtime;

pub use lua_runtime::LuaPluginRunner;
pub use manager::{
    scaffold_plugin_project, ActivePlugin, PluginManager, PluginSummary, UninstallAuthDecision,
};
pub use vinnetou_sdk::HookStage;
pub use vpkg::{
    build_vpkg, compute_vpkg_digest, load_vpkg_file, parse_and_verify_vpkg, write_vpkg_file,
    UnpackedVpkg, VpkgPackage,
};
pub use wasm_runtime::WasmPluginInstance;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use tempfile::tempdir;
    use vinnetou_core::{LicensePayload, LicenseSigner, TelemetryRegistry};
    use vinnetou_sdk::{
        HookDecision, HookStage, HttpRequestContext, LicenseTier, PluginManifest,
        PluginRuntimeKind, WASM_ABI_VERSION,
    };

    /// Minimal valid Wasm module exporting `(func (export "vinnetou_check_request") (result i32) (i32.const 403))`
    const MINIMAL_DENY_WASM: &[u8] = &[
        0x00, 0x61, 0x73, 0x6D, // magic
        0x01, 0x00, 0x00, 0x00, // version 1
        0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7F, // type: () -> i32
        0x03, 0x02, 0x01, 0x00, // func 0 uses type 0
        0x07, 0x1A, 0x01, 0x16, // export section: 1 export of len 22
        b'v', b'i', b'n', b'n', b'e', b't', b'o', b'u', b'_', b'c', b'h', b'e', b'c', b'k', b'_',
        b'r', b'e', b'q', b'u', b'e', b's', b't', 0x00, 0x00, // kind=func, idx=0
        0x0A, 0x07, 0x01, 0x05, 0x00, 0x41, 0x93, 0x03, 0x0B, // code: body len 5, 0 locals, i32.const 403, end
    ];

    #[test]
    fn vpkg_signing_and_commercial_pro_entitlement_check() {
        let signer = LicenseSigner::generate();
        let verifier = signer.verifier();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;

        let pro_manifest = PluginManifest {
            id: "enterprise-waf-pro".into(),
            name: "Enterprise WAF Pro".into(),
            version: "1.0.0".into(),
            author: "Vinnetou Commercial".into(),
            description: "Commercial Pro WAF ruleset".into(),
            license_tier: LicenseTier::CommercialPro,
            abi_version: WASM_ABI_VERSION,
            runtime: PluginRuntimeKind::Lua,
            entry_file: "plugin.lua".into(),
            hooks: vec![HookStage::OnRequestHeaders],
            settings_schema: Some(serde_json::json!({
                "type": "object",
                "properties": { "paranoia_level": { "type": "integer" } }
            })),
            required_entitlements: vec!["enterprise_waf".into()],
        };

        let lua_src = br#"vinnetou.set_header("X-Pro-Waf", "active")"#;
        let pkg = build_vpkg(&pro_manifest, lua_src, Some(&signer)).unwrap();
        let pkg_bytes = serde_json::to_vec(&pkg).unwrap();

        // Missing license must fail for CommercialPro
        assert!(parse_and_verify_vpkg(&pkg_bytes, Some(&verifier), None).is_err());

        // Valid license with matching entitlement succeeds
        let key = signer
            .sign_license(&LicensePayload {
                license_id: "pro-1".into(),
                customer_org: "Acme".into(),
                tier: LicenseTier::CommercialPro,
                entitlements: vec!["enterprise_waf".into()],
                max_instances: 4,
                issued_at: now - 10,
                expires_at: now + 3600,
            })
            .unwrap();
        let lic = verifier.verify_license_key_at(&key, now).unwrap();

        let unpacked =
            parse_and_verify_vpkg(&pkg_bytes, Some(&verifier), Some(&lic)).unwrap();
        assert!(unpacked.signature_verified);
        assert_eq!(unpacked.manifest.id, "enterprise-waf-pro");
    }

    #[test]
    fn wasmi_sandbox_executes_compiled_wasm_module() {
        let manifest = PluginManifest {
            id: "wasm-blocker".into(),
            name: "Wasm Blocker".into(),
            version: "0.1.0".into(),
            author: "Test".into(),
            description: "Blocks with 403".into(),
            license_tier: LicenseTier::CommunityFree,
            abi_version: WASM_ABI_VERSION,
            runtime: PluginRuntimeKind::Wasm,
            entry_file: "mod.wasm".into(),
            hooks: vec![HookStage::OnRequestHeaders],
            settings_schema: None,
            required_entitlements: Vec::new(),
        };

        let inst = WasmPluginInstance::compile(
            manifest,
            MINIMAL_DENY_WASM,
            serde_json::json!({}),
        )
        .unwrap();
        let req = HttpRequestContext::new("GET", "/secret", "localhost");
        let decision = inst
            .execute_hook(HookStage::OnRequestHeaders, &req, None)
            .unwrap();
        assert!(matches!(
            decision,
            HookDecision::Deny { status: 403, .. }
        ));
    }

    #[test]
    fn lua_piccolo_runtime_mutates_headers_and_redirects() {
        let telemetry = Arc::new(TelemetryRegistry::new());
        let mgr = PluginManager::new(telemetry);

        let mut req = HttpRequestContext::new("GET", "/hello", "localhost");
        let mut resp = None;
        let out_hdr = mgr
            .execute_inline_lua(
                r#"
                function on_request(r)
                    vinnetou.set_header("X-Lua-Test", "ok")
                end
                "#,
                HookStage::OnRequestHeaders,
                &mut req,
                &mut resp,
            )
            .unwrap();
        assert!(out_hdr.is_none());
        assert_eq!(req.headers.get("x-lua-test").map(String::as_str), Some("ok"));

        let mut req2 = HttpRequestContext::new("GET", "/legacy", "localhost");
        let out_redir = mgr
            .execute_inline_lua(
                r#"
                function on_request(r)
                    if r.path == "/legacy" then
                        vinnetou.redirect("/new-home", 301)
                    end
                end
                "#,
                HookStage::OnRequestHeaders,
                &mut req2,
                &mut resp,
            )
            .unwrap();
        assert!(matches!(
            out_redir,
            Some(HookDecision::Redirect { location, status: 301 }) if location == "/new-home"
        ));
    }

    #[test]
    fn plugin_manager_hot_install_toggle_and_scaffold() {
        let telemetry = Arc::new(TelemetryRegistry::new());
        let mgr = PluginManager::new(telemetry);

        let manifest = PluginManifest {
            id: "header-tagger".into(),
            name: "Header Tagger".into(),
            version: "0.1.0".into(),
            author: "Community".into(),
            description: "Adds custom header".into(),
            license_tier: LicenseTier::CommunityFree,
            abi_version: WASM_ABI_VERSION,
            runtime: PluginRuntimeKind::Lua,
            entry_file: "plugin.lua".into(),
            hooks: vec![HookStage::OnRequestHeaders],
            settings_schema: Some(serde_json::json!({ "type": "object" })),
            required_entitlements: Vec::new(),
        };
        let pkg = build_vpkg(
            &manifest,
            br#"vinnetou.set_header("X-Community", "yes")"#,
            None,
        )
        .unwrap();
        let raw = serde_json::to_vec(&pkg).unwrap();

        mgr.install_vpkg_bytes(&raw, Some("upload.vpkg".into()), serde_json::json!({}))
            .unwrap();
        assert_eq!(mgr.list_plugins().len(), 1);
        assert_eq!(mgr.plugin_schemas().len(), 1);

        let mut req = HttpRequestContext::new("GET", "/", "localhost");
        let mut resp = None;
        mgr.execute_stage(HookStage::OnRequestHeaders, &mut req, &mut resp)
            .unwrap();
        assert_eq!(
            req.headers.get("x-community").map(String::as_str),
            Some("yes")
        );

        mgr.toggle_plugin("header-tagger", false).unwrap();
        assert!(!mgr.list_plugins()[0].enabled);

        let dir = tempdir().unwrap();
        let proj = scaffold_plugin_project(dir.path(), "my-wasm-plugin", PluginRuntimeKind::Wasm)
            .unwrap();
        assert!(proj.join("plugin.toml").exists());
        assert!(proj.join("src/lib.rs").exists());
    }

    #[test]
    fn regression_lua_infinite_loop_halts_with_fuel_error() {
        let mgr = PluginManager::new(Arc::new(TelemetryRegistry::new()));
        let mut req = HttpRequestContext::new("GET", "/test", "localhost");
        let mut resp = None;
        let res = mgr.execute_inline_lua(
            "while true do end",
            HookStage::OnRequestHeaders,
            &mut req,
            &mut resp,
        );
        assert!(
            res.is_err(),
            "expected Lua infinite loop to fail via fuel exhaustion"
        );
    }

    #[test]
    fn regression_wasm_oob_out_ptr_len_fails_without_oom_panic() {
        fn encode_section(id: u8, payload: &[u8], out: &mut Vec<u8>) {
            out.push(id);
            let mut len = payload.len();
            loop {
                let mut byte = (len & 0x7f) as u8;
                len >>= 7;
                if len != 0 {
                    byte |= 0x80;
                }
                out.push(byte);
                if len == 0 {
                    break;
                }
            }
            out.extend_from_slice(payload);
        }

        let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
        // Type section: (i32)->i32 and (i32, i32)->i64
        encode_section(
            1,
            &[
                0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7e,
            ],
            &mut wasm,
        );
        // Function section: func 0 -> type 0, func 1 -> type 1
        encode_section(3, &[0x02, 0x00, 0x01], &mut wasm);
        // Memory section: 1 memory, min 1 page (64 KiB)
        encode_section(5, &[0x01, 0x00, 0x01], &mut wasm);
        // Export section: memory, vinnetou_alloc, vinnetou_on_hook
        let mut exports = vec![0x03];
        exports.push(6);
        exports.extend_from_slice(b"memory");
        exports.extend_from_slice(&[0x02, 0x00]);
        exports.push(14);
        exports.extend_from_slice(b"vinnetou_alloc");
        exports.extend_from_slice(&[0x00, 0x00]);
        exports.push(16);
        exports.extend_from_slice(b"vinnetou_on_hook");
        exports.extend_from_slice(&[0x00, 0x01]);
        encode_section(7, &exports, &mut wasm);
        // Code section:
        // body 0: vinnetou_alloc returns 0
        // body 1: vinnetou_on_hook returns i64 = (out_ptr=0 << 32) | out_len=u32::MAX (4294967295)
        let code = [
            0x02, // count
            0x04, 0x00, 0x41, 0x00, 0x0b, // body 0
            0x08, 0x00, 0x42, 0xff, 0xff, 0xff, 0xff, 0x0f, 0x0b, // body 1
        ];
        encode_section(10, &code, &mut wasm);

        let manifest = PluginManifest {
            id: "test-oob-wasm".into(),
            name: "test-oob-wasm".into(),
            version: "0.1.0".into(),
            author: "test".into(),
            description: "oob test".into(),
            license_tier: LicenseTier::CommunityFree,
            abi_version: 1,
            runtime: PluginRuntimeKind::Wasm,
            entry_file: "plugin.wasm".into(),
            hooks: vec![HookStage::OnRequestHeaders],
            settings_schema: None,
            required_entitlements: Vec::new(),
        };

        let instance = WasmPluginInstance::compile(manifest, &wasm, serde_json::Value::Null)
            .expect("valid minimal wasm compiles");
        let req = HttpRequestContext::new("GET", "/test", "localhost");
        let res = instance.execute_hook(HookStage::OnRequestHeaders, &req, None);
        assert!(
            res.is_err(),
            "expected out-of-bounds Wasm ABI return pointer/len to return Err safely"
        );
    }
}
