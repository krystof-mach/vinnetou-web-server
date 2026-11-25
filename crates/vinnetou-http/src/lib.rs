#![forbid(unsafe_code)]
//! Vinnetou High-Speed Radix Router, Static File Engine, Compression,
//! Zero-Disk-IO Directory Override Cache, and Multi-Protocol Server.

pub mod compression;
pub mod htaccess_cache;
pub mod router;
pub mod server;
pub mod static_files;

pub use compression::{
    compress_bytes, decompress_zstd, encode_zstd_raw_frame, negotiate_encoding, ContentEncoding,
};
pub use htaccess_cache::{CompiledDirectoryRules, DirectoryOverrideCache};
pub use router::{
    apply_header_rules, apply_rewrites, compile_rewrites, CompiledRewrite, CompiledVhost,
    RouteMatch, RouterTable,
};
pub use server::{loopback_ip, AccessLogEntry, HttpServerResponse, VinnetouRuntimeState, VinnetouServer};
pub use static_files::{safe_resolve_path, serve_static_path, StaticResponse};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tempfile::tempdir;
    use vinnetou_config::{
        CompressionConfig, LocalCaConfig, RewriteRuleConfig, RouteConfig, RouteHandlerConfig,
        TlsMode, VinnetouConfig, VirtualHostConfig,
    };
    use vinnetou_core::TelemetryRegistry;
    use vinnetou_plugins::PluginManager;
    use vinnetou_tls::DynamicSniResolver;

    #[test]
    fn compression_supports_brotli_zstd_gzip_and_deflate() {
        let sample = b"Vinnetou ultra-high-performance web server static asset payload! ".repeat(20);
        for enc in [
            ContentEncoding::Brotli,
            ContentEncoding::Zstd,
            ContentEncoding::Gzip,
            ContentEncoding::Deflate,
        ] {
            let compressed = compress_bytes(&sample, enc, 5).unwrap();
            assert!(!compressed.is_empty());
            if enc == ContentEncoding::Zstd {
                let roundtrip = decompress_zstd(&compressed).unwrap();
                assert_eq!(roundtrip, sample);
            }
        }

        let cfg = CompressionConfig::default();
        assert_eq!(
            negotiate_encoding(Some("gzip, deflate, br, zstd"), &cfg),
            ContentEncoding::Zstd
        );
        assert_eq!(
            negotiate_encoding(Some("gzip, br"), &cfg),
            ContentEncoding::Brotli
        );
    }

    #[test]
    fn static_files_handle_etag_304_range_206_and_precompressed_br() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("app.js");
        let content = b"console.log('hello vinnetou web server static engine!');";
        std::fs::write(&file, content).unwrap();
        std::fs::write(dir.path().join("app.js.br"), b"PRECOMPRESSED_BR").unwrap();

        let autoindex = vinnetou_config::AutoIndexConfig::default();
        let comp = CompressionConfig::default();

        // 1. Initial GET with Accept-Encoding: br picks precompressed sidecar
        let mut req_br = BTreeMap::new();
        req_br.insert("accept-encoding".into(), "br".into());
        let resp_br =
            serve_static_path(dir.path(), "/app.js", "GET", &[], &autoindex, &comp, &req_br)
                .unwrap();
        assert_eq!(resp_br.status, 200);
        assert_eq!(
            resp_br.headers.get("content-encoding").map(String::as_str),
            Some("br")
        );
        assert_eq!(resp_br.body, b"PRECOMPRESSED_BR");

        // 2. Conditional If-None-Match -> 304 Not Modified
        let etag = resp_br.headers.get("etag").unwrap().clone();
        let mut req_304 = BTreeMap::new();
        req_304.insert("if-none-match".into(), etag);
        let resp_304 =
            serve_static_path(dir.path(), "/app.js", "GET", &[], &autoindex, &comp, &req_304)
                .unwrap();
        assert_eq!(resp_304.status, 304);

        // 3. Range request -> 206 Partial Content
        let mut req_range = BTreeMap::new();
        req_range.insert("range".into(), "bytes=0-10".into());
        let resp_206 =
            serve_static_path(dir.path(), "/app.js", "GET", &[], &autoindex, &comp, &req_range)
                .unwrap();
        assert_eq!(resp_206.status, 206);
        assert_eq!(resp_206.body, &content[0..=10]);
    }

    #[tokio::test]
    async fn full_server_pipeline_routes_rewrites_waf_and_htaccess_cache() {
        let dir = tempdir().unwrap();
        let pub_dir = dir.path().join("public");
        std::fs::create_dir_all(&pub_dir).unwrap();
        std::fs::write(pub_dir.join("index.html"), "<h1>Vinnetou Home</h1>").unwrap();
        std::fs::write(
            pub_dir.join(".htaccess"),
            "Header set X-Htaccess-Cached \"ram-only\"\n",
        )
        .unwrap();

        let mut cfg = VinnetouConfig::default();
        cfg.tls.mode = TlsMode::Local;
        cfg.tls.local_ca = LocalCaConfig {
            storage_dir: dir.path().join("ca").to_string_lossy().into_owned(),
            ..LocalCaConfig::default()
        };
        cfg.tls.acme.storage_dir = dir.path().join("acme").to_string_lossy().into_owned();
        cfg.vhosts = vec![VirtualHostConfig {
            id: "main".into(),
            domains: vec!["localhost".into()],
            root_dir: Some(pub_dir.to_string_lossy().into_owned()),
            rewrites: vec![RewriteRuleConfig {
                pattern: "^/old$".into(),
                replacement: "/new".into(),
                redirect_status: Some(301),
                stop: true,
            }],
            routes: vec![RouteConfig {
                path: "/api/ping".into(),
                methods: vec!["GET".into()],
                handler: RouteHandlerConfig::Respond {
                    status: 200,
                    body: "{\"pong\":true}".into(),
                    content_type: Some("application/json".into()),
                },
                rewrites: Vec::new(),
                headers: Vec::new(),
                security: None,
                lua_script: None,
            }],
            ..VirtualHostConfig::default()
        }];

        let telemetry = Arc::new(TelemetryRegistry::new());
        let resolver = Arc::new(DynamicSniResolver::from_config(&cfg).unwrap());
        let plugins = Arc::new(PluginManager::new(Arc::clone(&telemetry)));
        let server = VinnetouServer::new(cfg, resolver, plugins, Arc::clone(&telemetry), None).unwrap();

        // Static + cached .htaccess header
        let res_index = server
            .handle_http_request(
                loopback_ip(),
                true,
                "GET",
                "/",
                "HTTP/2.0",
                BTreeMap::new(),
                Vec::new(),
            )
            .await;
        assert_eq!(res_index.status, 200);
        assert_eq!(
            res_index.headers.get("x-htaccess-cached").map(String::as_str),
            Some("ram-only")
        );

        // Radix route
        let res_api = server
            .handle_http_request(
                loopback_ip(),
                false,
                "GET",
                "/api/ping",
                "HTTP/1.1",
                BTreeMap::new(),
                Vec::new(),
            )
            .await;
        assert_eq!(res_api.status, 200);
        assert_eq!(res_api.body, br#"{"pong":true}"#);

        // Rewrite redirect
        let res_redir = server
            .handle_http_request(
                loopback_ip(),
                false,
                "GET",
                "/old",
                "HTTP/1.1",
                BTreeMap::new(),
                Vec::new(),
            )
            .await;
        assert_eq!(res_redir.status, 301);

        // WAF blocks SQLi
        let res_waf = server
            .handle_http_request(
                loopback_ip(),
                false,
                "GET",
                "/search?q=1+UNION+SELECT+password+FROM+users",
                "HTTP/1.1",
                BTreeMap::new(),
                Vec::new(),
            )
            .await;
        assert_eq!(res_waf.status, 403);
        assert_eq!(telemetry.snapshot().waf_blocks, 1);
    }
}
