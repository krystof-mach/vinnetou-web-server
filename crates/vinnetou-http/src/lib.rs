#![forbid(unsafe_code)]
//! Vinnetou High-Speed Radix Router, Static File Engine, Compression,
//! Zero-Disk-IO Directory Override Cache, and Multi-Protocol Server.

pub mod cache;
pub mod compression;
pub mod htaccess_cache;
pub mod router;
pub mod server;
pub mod static_files;

pub use cache::{CachedDynamicResponse, CachedStaticAsset, EdgeMicroCache, StaticAssetCache};
pub use compression::{
    compress_bytes, decompress_zstd, encode_zstd_raw_frame, negotiate_encoding, ContentEncoding,
};
pub use htaccess_cache::{CompiledDirectoryRules, DirectoryOverrideCache};
pub use router::{
    apply_header_rules, apply_rewrites, compile_rewrites, CompiledRewrite, CompiledVhost,
    RouteMatch, RouterTable,
};
pub use server::{
    loopback_ip, AccessLogEntry, BytesHttpServerResponse, HttpServerResponse, VinnetouRuntimeState,
    VinnetouServer,
};
pub use static_files::{
    safe_resolve_path, serve_static_fast, serve_static_path, FastStaticResponse, StaticResponse,
};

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
                cors: None,
                cache_ttl_secs: None,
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

    fn alloc_free_port() -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    }

    async fn send_http_raw(port: u16, request_bytes: &[u8]) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        stream.write_all(request_bytes).await.unwrap();
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    fn make_base_test_config(dir: &std::path::Path, http_port: u16, https_port: Option<u16>) -> VinnetouConfig {
        let mut cfg = VinnetouConfig::default();
        cfg.server.listen = format!("127.0.0.1:{http_port}");
        cfg.server.https_listen = https_port.map(|p| format!("127.0.0.1:{p}"));
        cfg.tls.mode = if https_port.is_some() {
            TlsMode::Local
        } else {
            TlsMode::Off
        };
        cfg.tls.local_ca = LocalCaConfig {
            storage_dir: dir.join("ca").to_string_lossy().into_owned(),
            ..LocalCaConfig::default()
        };
        cfg.tls.acme.storage_dir = dir.join("acme").to_string_lossy().into_owned();
        cfg.admin_ui.enabled = false;
        cfg
    }

    fn spawn_test_server(
        cfg: VinnetouConfig,
    ) -> (
        Arc<VinnetouServer>,
        Arc<TelemetryRegistry>,
        tokio::sync::watch::Sender<bool>,
        tokio::task::JoinHandle<()>,
    ) {
        let telemetry = Arc::new(TelemetryRegistry::new());
        let resolver = Arc::new(DynamicSniResolver::from_config(&cfg).unwrap());
        let plugins = Arc::new(PluginManager::new(Arc::clone(&telemetry)));
        let server = Arc::new(
            VinnetouServer::new(cfg, resolver, plugins, Arc::clone(&telemetry), None).unwrap(),
        );
        let (tx, rx) = tokio::sync::watch::channel(false);
        let srv = Arc::clone(&server);
        let handle = tokio::spawn(async move {
            let _ = srv.serve_forever(rx).await;
        });
        (server, telemetry, tx, handle)
    }

    async fn wait_for_port(port: u16) {
        for _ in 0..40 {
            if tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .is_ok()
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        panic!("Timed out waiting for listener on port {port}");
    }

    #[tokio::test]
    async fn per_vhost_ports_isolation_shared_port_and_hot_reload() {
        let dir = tempdir().unwrap();
        let p_global = alloc_free_port();
        let p_a = alloc_free_port();
        let p_b = alloc_free_port();
        let p_shared = alloc_free_port();
        let p_c = alloc_free_port();

        let dir_a = dir.path().join("site_a");
        let dir_b = dir.path().join("site_b");
        let dir_s1 = dir.path().join("shared_1");
        let dir_s2 = dir.path().join("shared_2");
        let dir_c = dir.path().join("site_c");
        for (d, label) in [
            (&dir_a, "SITE_A"),
            (&dir_b, "SITE_B"),
            (&dir_s1, "SHARED_1"),
            (&dir_s2, "SHARED_2"),
            (&dir_c, "SITE_C"),
        ] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("index.html"), label).unwrap();
        }

        let mut cfg = make_base_test_config(dir.path(), p_global, None);
        cfg.vhosts = vec![
            VirtualHostConfig {
                id: "site_a".into(),
                domains: vec!["site-a.local".into()],
                ports: vec![p_a],
                root_dir: Some(dir_a.to_string_lossy().into_owned()),
                ..VirtualHostConfig::default()
            },
            VirtualHostConfig {
                id: "site_b".into(),
                domains: vec!["site-b.local".into()],
                ports: vec![p_b],
                root_dir: Some(dir_b.to_string_lossy().into_owned()),
                ..VirtualHostConfig::default()
            },
            VirtualHostConfig {
                id: "shared_1".into(),
                domains: vec!["shared1.local".into()],
                ports: vec![p_shared],
                root_dir: Some(dir_s1.to_string_lossy().into_owned()),
                ..VirtualHostConfig::default()
            },
            VirtualHostConfig {
                id: "shared_2".into(),
                domains: vec!["shared2.local".into()],
                ports: vec![p_shared],
                root_dir: Some(dir_s2.to_string_lossy().into_owned()),
                ..VirtualHostConfig::default()
            },
        ];

        let (server, _telemetry, shutdown_tx, handle) = spawn_test_server(cfg.clone());
        wait_for_port(p_a).await;
        wait_for_port(p_b).await;
        wait_for_port(p_shared).await;

        let r_a = send_http_raw(
            p_a,
            b"GET / HTTP/1.1\r\nHost: site-a.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_a.starts_with("HTTP/1.1 200"));
        assert!(r_a.ends_with("SITE_A"));

        let r_b = send_http_raw(
            p_b,
            b"GET / HTTP/1.1\r\nHost: site-b.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_b.starts_with("HTTP/1.1 200"));
        assert!(r_b.ends_with("SITE_B"));

        // Port isolation: requesting site-a.local on port p_b or p_global must NOT fall back to site_b
        let r_wrong_port = send_http_raw(
            p_b,
            b"GET / HTTP/1.1\r\nHost: site-a.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_wrong_port.starts_with("HTTP/1.1 404"), "{r_wrong_port}");

        let r_wrong_global = send_http_raw(
            p_global,
            b"GET / HTTP/1.1\r\nHost: site-a.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_wrong_global.starts_with("HTTP/1.1 404"), "{r_wrong_global}");

        // Shared port routes by Host header
        let r_s1 = send_http_raw(
            p_shared,
            b"GET / HTTP/1.1\r\nHost: shared1.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_s1.starts_with("HTTP/1.1 200") && r_s1.ends_with("SHARED_1"));

        let r_s2 = send_http_raw(
            p_shared,
            b"GET / HTTP/1.1\r\nHost: shared2.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_s2.starts_with("HTTP/1.1 200") && r_s2.ends_with("SHARED_2"));

        // Hot-reload: remove site_b (p_b), add site_c (p_c)
        let mut reloaded_cfg = cfg.clone();
        reloaded_cfg.vhosts.retain(|v| v.id != "site_b");
        reloaded_cfg.vhosts.push(VirtualHostConfig {
            id: "site_c".into(),
            domains: vec!["site-c.local".into()],
            ports: vec![p_c],
            root_dir: Some(dir_c.to_string_lossy().into_owned()),
            ..VirtualHostConfig::default()
        });
        server.hot_reload(reloaded_cfg, "test_reload").unwrap();
        wait_for_port(p_c).await;

        let r_c = send_http_raw(
            p_c,
            b"GET / HTTP/1.1\r\nHost: site-c.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_c.starts_with("HTTP/1.1 200") && r_c.ends_with("SITE_C"));

        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            tokio::net::TcpStream::connect(("127.0.0.1", p_b))
                .await
                .is_err(),
            "Removed vhost port {p_b} should be closed after hot_reload"
        );

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    #[tokio::test]
    async fn per_vhost_https_port_serves_tls_with_sni() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempdir().unwrap();
        let p_http = alloc_free_port();
        let p_https_global = alloc_free_port();
        let p_vhost_http = alloc_free_port();
        let p_vhost_https = alloc_free_port();

        let site_dir = dir.path().join("tls_site");
        std::fs::create_dir_all(&site_dir).unwrap();
        std::fs::write(site_dir.join("index.html"), "HTTPS_VHOST_OK").unwrap();

        let mut cfg = make_base_test_config(dir.path(), p_http, Some(p_https_global));
        cfg.vhosts = vec![VirtualHostConfig {
            id: "secure".into(),
            domains: vec!["secure-site.local".into()],
            ports: vec![p_vhost_http],
            https_ports: vec![p_vhost_https],
            root_dir: Some(site_dir.to_string_lossy().into_owned()),
            ..VirtualHostConfig::default()
        }];

        let (server, _telemetry, shutdown_tx, handle) = spawn_test_server(cfg);
        wait_for_port(p_vhost_https).await;

        let ca_pem = server.tls_resolver.local_ca().ca_cert_pem();
        let mut cursor = std::io::Cursor::new(ca_pem.as_bytes());
        let certs: Vec<_> = rustls_pemfile::certs(&mut cursor)
            .collect::<std::result::Result<Vec<_>, _>>()
            .unwrap();
        let mut root_store = rustls::RootCertStore::empty();
        for c in certs {
            root_store.add(c).unwrap();
        }
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls_rustcrypto::provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(root_store)
        .with_no_client_auth();

        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", p_vhost_https))
            .await
            .unwrap();
        let sni = rustls::pki_types::ServerName::try_from("secure-site.local").unwrap();
        let mut tls = connector.connect(sni, tcp).await.unwrap();
        tls.write_all(b"GET / HTTP/1.1\r\nHost: secure-site.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut out = Vec::new();
        tls.read_to_end(&mut out).await.unwrap();
        let resp = String::from_utf8_lossy(&out);
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        assert!(resp.to_ascii_lowercase().contains("strict-transport-security"));
        assert!(resp.ends_with("HTTPS_VHOST_OK"));

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    #[tokio::test]
    async fn slowloris_closes_incomplete_headers_within_timeout_and_respects_vhost_override() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let dir = tempdir().unwrap();
        let p_global = alloc_free_port();
        let p_enforced = alloc_free_port();
        let p_exempt = alloc_free_port();

        let pub_dir = dir.path().join("pub");
        std::fs::create_dir_all(&pub_dir).unwrap();
        std::fs::write(pub_dir.join("index.html"), "OK_SLOW").unwrap();

        let mut cfg = make_base_test_config(dir.path(), p_global, None);
        cfg.security.slowloris_protection = vinnetou_config::SlowlorisConfig {
            enabled: true,
            header_read_timeout_secs: 1,
            min_throughput_bps: 100,
        };
        cfg.vhosts = vec![
            VirtualHostConfig {
                id: "enforced".into(),
                domains: vec!["html-site.local".into()],
                ports: vec![p_enforced],
                root_dir: Some(pub_dir.to_string_lossy().into_owned()),
                ..VirtualHostConfig::default()
            },
            VirtualHostConfig {
                id: "exempt".into(),
                domains: vec!["slow-exempt.local".into()],
                ports: vec![p_exempt],
                root_dir: Some(pub_dir.to_string_lossy().into_owned()),
                security: Some(vinnetou_config::SecurityOverrideConfig {
                    slowloris_protection: Some(vinnetou_config::SlowlorisConfig {
                        enabled: false,
                        header_read_timeout_secs: 1,
                        min_throughput_bps: 100,
                    }),
                    ..Default::default()
                }),
                ..VirtualHostConfig::default()
            },
        ];

        let (_server, telemetry, shutdown_tx, handle) = spawn_test_server(cfg);
        wait_for_port(p_enforced).await;
        wait_for_port(p_exempt).await;

        // 1. Incomplete HTTP/1.1 header (missing final \r\n) must receive 408 and close within timeout
        let t0 = std::time::Instant::now();
        let mut sock = tokio::net::TcpStream::connect(("127.0.0.1", p_enforced))
            .await
            .unwrap();
        sock.write_all(b"GET / HTTP/1.1\r\nHost: html-site.local\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(4), sock.read_to_end(&mut buf))
            .await
            .expect("Slowloris connection was not closed in time")
            .unwrap();
        let elapsed = t0.elapsed();
        let resp = String::from_utf8_lossy(&buf);
        assert!(
            resp.starts_with("HTTP/1.1 408"),
            "Expected 408 Request Timeout, got: {resp}"
        );
        assert!(
            elapsed < std::time::Duration::from_secs(3),
            "Expected closure around 1s, took {elapsed:?}"
        );
        assert!(telemetry.snapshot().slowloris_drops >= 1);

        // 2. Per-vhost override with slowloris_protection.enabled = false allows >1s header completion
        let mut sock_ex = tokio::net::TcpStream::connect(("127.0.0.1", p_exempt))
            .await
            .unwrap();
        sock_ex
            .write_all(b"GET / HTTP/1.1\r\nHost: slow-exempt.local\r\n")
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1300)).await;
        sock_ex.write_all(b"Connection: close\r\n\r\n").await.unwrap();
        let mut buf_ex = Vec::new();
        sock_ex.read_to_end(&mut buf_ex).await.unwrap();
        let resp_ex = String::from_utf8_lossy(&buf_ex);
        assert!(resp_ex.starts_with("HTTP/1.1 200"), "{resp_ex}");
        assert!(resp_ex.ends_with("OK_SLOW"));

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    fn decode_fcgi_params_map(raw_params: &[u8]) -> BTreeMap<String, String> {
        fn read_len(buf: &[u8], pos: &mut usize) -> usize {
            let b0 = buf[*pos];
            if (b0 & 0x80) == 0 {
                *pos += 1;
                b0 as usize
            } else {
                let v = u32::from_be_bytes([
                    buf[*pos] & 0x7f,
                    buf[*pos + 1],
                    buf[*pos + 2],
                    buf[*pos + 3],
                ]);
                *pos += 4;
                v as usize
            }
        }
        let mut map = BTreeMap::new();
        let mut pos = 0;
        while pos < raw_params.len() {
            let klen = read_len(raw_params, &mut pos);
            let vlen = read_len(raw_params, &mut pos);
            let k = String::from_utf8_lossy(&raw_params[pos..pos + klen]).into_owned();
            pos += klen;
            let v = String::from_utf8_lossy(&raw_params[pos..pos + vlen]).into_owned();
            pos += vlen;
            map.insert(k, v);
        }
        map
    }

    #[tokio::test]
    async fn fastcgi_php_extension_routing_index_script_and_params_integration() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use vinnetou_config::{
            BackendServerConfig, HealthCheckConfig, UpstreamPoolConfig, UpstreamProtocol,
        };
        use vinnetou_proxy::fastcgi::{
            encode_fastcgi_record, FCGI_END_REQUEST, FCGI_PARAMS, FCGI_STDIN, FCGI_STDOUT,
        };

        let fcgi_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fcgi_addr = fcgi_listener.local_addr().unwrap();

        let mock_fcgi = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = fcgi_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    let mut params_bytes = Vec::new();
                    let mut stdin_bytes = Vec::new();
                    let mut saw_stdin_eof = false;

                    while !saw_stdin_eof {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        let mut pos = 0;
                        while pos + 8 <= buf.len() {
                            let rec_type = buf[pos + 1];
                            let clen = u16::from_be_bytes([buf[pos + 4], buf[pos + 5]]) as usize;
                            let plen = buf[pos + 6] as usize;
                            if pos + 8 + clen + plen > buf.len() {
                                break;
                            }
                            let payload = &buf[pos + 8..pos + 8 + clen];
                            match rec_type {
                                FCGI_PARAMS => params_bytes.extend_from_slice(payload),
                                FCGI_STDIN => {
                                    if clen == 0 {
                                        saw_stdin_eof = true;
                                    } else {
                                        stdin_bytes.extend_from_slice(payload);
                                    }
                                }
                                _ => {}
                            }
                            pos += 8 + clen + plen;
                        }
                        if pos > 0 {
                            buf.drain(..pos);
                        }
                    }

                    let params = decode_fcgi_params_map(&params_bytes);
                    let json_body = serde_json::json!({
                        "params": params,
                        "stdin": String::from_utf8_lossy(&stdin_bytes),
                    })
                    .to_string();

                    let mut stdout_payload =
                        b"Status: 200 OK\r\nContent-Type: application/json\r\n\r\n".to_vec();
                    stdout_payload.extend_from_slice(json_body.as_bytes());

                    let mut wire = encode_fastcgi_record(FCGI_STDOUT, 1, &stdout_payload);
                    wire.extend_from_slice(&encode_fastcgi_record(FCGI_END_REQUEST, 1, &[0; 8]));
                    let _ = sock.write_all(&wire).await;
                });
            }
        });

        let dir = tempdir().unwrap();
        let php_root = dir.path().join("php_site");
        std::fs::create_dir_all(&php_root).unwrap();
        std::fs::write(php_root.join("style.css"), "body { color: #111; }").unwrap();

        let p_global = alloc_free_port();
        let p_php = alloc_free_port();

        let mut cfg = make_base_test_config(dir.path(), p_global, None);
        cfg.upstreams = vec![UpstreamPoolConfig {
            name: "php_fpm".into(),
            protocol: UpstreamProtocol::FastCgi,
            servers: vec![BackendServerConfig {
                address: fcgi_addr.to_string(),
                weight: 1,
                enabled: true,
            }],
            health_check: HealthCheckConfig {
                enabled: true,
                path: "/healthz".into(),
                interval_secs: 10,
                timeout_ms: 500,
                unhealthy_threshold: 1,
                healthy_threshold: 1,
            },
            ..UpstreamPoolConfig::default()
        }];
        cfg.vhosts = vec![VirtualHostConfig {
            id: "php_vhost".into(),
            domains: vec!["php-test.local".into()],
            ports: vec![p_php],
            root_dir: Some(php_root.to_string_lossy().into_owned()),
            routes: vec![RouteConfig {
                path: "*.php".into(),
                methods: Vec::new(),
                handler: RouteHandlerConfig::FastCgi {
                    upstream: "php_fpm".into(),
                    document_root: Some("/srv/php".into()),
                    index_script: Some("index.php".into()),
                },
                rewrites: Vec::new(),
                headers: Vec::new(),
                security: None,
                cors: None,
                cache_ttl_secs: None,
                lua_script: None,
            }],
            ..VirtualHostConfig::default()
        }];

        let (server, _telemetry, shutdown_tx, handle) = spawn_test_server(cfg);
        wait_for_port(p_php).await;

        // 1. Static asset in same vhost works alongside *.php FastCGI route
        let css_resp = send_http_raw(
            p_php,
            b"GET /style.css HTTP/1.1\r\nHost: php-test.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(css_resp.starts_with("HTTP/1.1 200") && css_resp.contains("text/css"));

        // 2. Directory root `/` resolves via index_script = "index.php"
        let idx_resp = send_http_raw(
            p_php,
            b"GET /?foo=bar HTTP/1.1\r\nHost: php-test.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        let idx_body = idx_resp.split("\r\n\r\n").nth(1).unwrap();
        let idx_json: serde_json::Value = serde_json::from_str(idx_body).unwrap();
        assert_eq!(idx_json["params"]["SCRIPT_FILENAME"], "/srv/php/index.php");
        assert_eq!(idx_json["params"]["DOCUMENT_ROOT"], "/srv/php");
        assert_eq!(idx_json["params"]["SCRIPT_NAME"], "/index.php");
        assert_eq!(idx_json["params"]["REQUEST_METHOD"], "GET");
        assert_eq!(idx_json["params"]["QUERY_STRING"], "foo=bar");
        assert_eq!(idx_json["params"]["REQUEST_URI"], "/?foo=bar");
        assert_eq!(idx_json["params"]["SERVER_NAME"], "php-test.local");
        assert_eq!(idx_json["params"]["SERVER_PORT"], p_php.to_string());

        // 3. Explicit POST to *.php route
        let post_req = b"POST /api/submit.php?x=1 HTTP/1.1\r\nHost: php-test.local\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 7\r\nConnection: close\r\n\r\na=1&b=2";
        let post_resp = send_http_raw(p_php, post_req).await;
        let post_body = post_resp.split("\r\n\r\n").nth(1).unwrap();
        let post_json: serde_json::Value = serde_json::from_str(post_body).unwrap();
        assert_eq!(post_json["params"]["SCRIPT_FILENAME"], "/srv/php/api/submit.php");
        assert_eq!(post_json["params"]["REQUEST_METHOD"], "POST");
        assert_eq!(post_json["params"]["QUERY_STRING"], "x=1");
        assert_eq!(
            post_json["params"]["CONTENT_TYPE"],
            "application/x-www-form-urlencoded"
        );
        assert_eq!(post_json["params"]["CONTENT_LENGTH"], "7");
        assert_eq!(post_json["params"]["REQUEST_URI"], "/api/submit.php?x=1");
        assert_eq!(post_json["stdin"], "a=1&b=2");

        // 4. Healthcheck keeps php_fpm healthy
        let pool = server.balancers.get("php_fpm").unwrap();
        pool.run_health_checks_once().await;
        assert!(pool.nodes()[0].is_healthy());

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
        mock_fcgi.abort();
    }

    #[tokio::test]
    async fn security_shields_and_rate_limiting_work_on_per_vhost_ports() {
        let dir = tempdir().unwrap();
        let pub_dir = dir.path().join("sec");
        let wk_dir = pub_dir.join(".well-known");
        std::fs::create_dir_all(&wk_dir).unwrap();
        std::fs::write(pub_dir.join("index.html"), "SEC_OK").unwrap();
        std::fs::write(pub_dir.join(".env"), "SECRET=1").unwrap();
        std::fs::write(wk_dir.join("test.txt"), "WELL_KNOWN_OK").unwrap();

        let p_global = alloc_free_port();
        let p_sec = alloc_free_port();

        let mut cfg = make_base_test_config(dir.path(), p_global, None);
        cfg.security.size_limits.max_uri_bytes = 64;
        cfg.security.size_limits.max_header_bytes = 256;
        cfg.security.size_limits.max_body_bytes = 32;
        cfg.security.rate_limiting = vinnetou_config::RateLimitConfig {
            enabled: true,
            requests_per_second: 1,
            burst: 8,
            max_concurrent_per_ip: 16,
            exempt_cidrs: Vec::new(), // 127.0.0.1/32 removed so rate limiting applies to loopback
        };
        cfg.vhosts = vec![VirtualHostConfig {
            id: "sec_site".into(),
            domains: vec!["sec-site.local".into()],
            ports: vec![p_sec],
            root_dir: Some(pub_dir.to_string_lossy().into_owned()),
            ..VirtualHostConfig::default()
        }];

        let (_server, _telemetry, shutdown_tx, handle) = spawn_test_server(cfg);
        wait_for_port(p_sec).await;

        // 1. Valid request + security headers + server banner masking
        let ok = send_http_raw(
            p_sec,
            b"GET / HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        let ok_l = ok.to_ascii_lowercase();
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        assert!(ok_l.contains("x-content-type-options: nosniff"));
        assert!(ok_l.contains("x-frame-options: sameorigin"));
        assert!(ok_l.contains("server: vinnetou"));

        // 2. WAF SQLi, XSS, bad_bots
        let sqli = send_http_raw(
            p_sec,
            b"GET /?id=1+UNION+SELECT+password+FROM+users HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(sqli.starts_with("HTTP/1.1 403"), "{sqli}");

        let xss = send_http_raw(
            p_sec,
            b"GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(xss.starts_with("HTTP/1.1 403"), "{xss}");

        let bot = send_http_raw(
            p_sec,
            b"GET / HTTP/1.1\r\nHost: sec-site.local\r\nUser-Agent: sqlmap/1.7\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bot.starts_with("HTTP/1.1 403"), "{bot}");

        // 3. Path traversal & dotfile protection (with .well-known exception)
        let trav = send_http_raw(
            p_sec,
            b"GET /%2e%2e/etc/passwd HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(trav.starts_with("HTTP/1.1 403"), "{trav}");

        let env_block = send_http_raw(
            p_sec,
            b"GET /.env HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(env_block.starts_with("HTTP/1.1 403"), "{env_block}");

        let wk_ok = send_http_raw(
            p_sec,
            b"GET /.well-known/test.txt HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(wk_ok.starts_with("HTTP/1.1 200") && wk_ok.ends_with("WELL_KNOWN_OK"));

        // 4. Size limits: 414 URI too long, 431 headers too large, 413 payload too large
        let long_uri = format!(
            "GET /{} HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
            "a".repeat(80)
        );
        let r414 = send_http_raw(p_sec, long_uri.as_bytes()).await;
        assert!(r414.starts_with("HTTP/1.1 414"), "{r414}");

        let long_hdr = format!(
            "GET / HTTP/1.1\r\nHost: sec-site.local\r\nX-Big: {}\r\nConnection: close\r\n\r\n",
            "b".repeat(300)
        );
        let r431 = send_http_raw(p_sec, long_hdr.as_bytes()).await;
        assert!(r431.starts_with("HTTP/1.1 431"), "{r431}");

        let long_body = format!(
            "POST / HTTP/1.1\r\nHost: sec-site.local\r\nContent-Length: 40\r\nConnection: close\r\n\r\n{}",
            "c".repeat(40)
        );
        let r413 = send_http_raw(p_sec, long_body.as_bytes()).await;
        assert!(r413.starts_with("HTTP/1.1 413"), "{r413}");

        // 5. Exhaust burst (8) and verify 429 Too Many Requests when 127.0.0.1/32 is not exempt
        let mut saw_429 = false;
        for _ in 0..10 {
            let r = send_http_raw(
                p_sec,
                b"GET / HTTP/1.1\r\nHost: sec-site.local\r\nConnection: close\r\n\r\n",
            )
            .await;
            if r.starts_with("HTTP/1.1 429") {
                saw_429 = true;
                assert!(r.to_ascii_lowercase().contains("retry-after"));
                break;
            }
        }
        assert!(saw_429, "Expected 429 Too Many Requests when 127.0.0.1/32 is removed from exempt_cidrs");

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
    }

    #[tokio::test]
    async fn pro_hosting_features_try_files_microcache_realip_cors_maintenance_and_cache() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use vinnetou_config::{
            BackendServerConfig, CorsConfig, HealthCheckConfig, MaintenanceConfig,
            UpstreamPoolConfig,
        };

        let dir = tempdir().unwrap();
        let spa_dir = dir.path().join("spa");
        std::fs::create_dir_all(spa_dir.join("assets")).unwrap();
        std::fs::write(spa_dir.join("index.html"), "SPA_SHELL").unwrap();
        std::fs::write(spa_dir.join("assets").join("app.js"), "console.log('v1');").unwrap();
        // Large file (> max_file_bytes) for seek-based Range test
        let big_bytes: Vec<u8> = (0..1024).map(|i| (i % 251) as u8).collect();
        std::fs::write(spa_dir.join("big.bin"), &big_bytes).unwrap();

        // Mock HTTP upstream counting requests for Edge Micro-Cache verification
        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&upstream_hits);
        let mock_up = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = upstream_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let c = hits.fetch_add(1, Ordering::SeqCst) + 1;
                        let req_txt = String::from_utf8_lossy(&buf[..n]);
                        let has_req_id = req_txt.to_ascii_lowercase().contains("x-request-id:");
                        let body = format!("{{\"hit\":{c},\"req_id\":{has_req_id}}}");
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        if sock.write_all(resp.as_bytes()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let p_http = alloc_free_port();
        let mut cfg = make_base_test_config(dir.path(), p_http, None);
        cfg.cache.max_file_bytes = 512; // big.bin (1024 B) bypasses RAM cache and exercises seek Range
        cfg.server.trusted_proxies = vec!["127.0.0.1/32".into()];
        cfg.server.real_ip_header = "x-forwarded-for".into();
        cfg.security.auth.enabled = true;
        cfg.security.auth.ip_denylist = vec!["203.0.113.99/32".into()];
        cfg.upstreams = vec![UpstreamPoolConfig {
            name: "api_pool".into(),
            servers: vec![BackendServerConfig {
                address: upstream_addr.to_string(),
                weight: 1,
                enabled: true,
            }],
            health_check: HealthCheckConfig {
                enabled: false,
                ..HealthCheckConfig::default()
            },
            ..UpstreamPoolConfig::default()
        }];
        cfg.vhosts = vec![
            VirtualHostConfig {
                id: "spa".into(),
                domains: vec!["spa.local".into()],
                ports: vec![p_http],
                root_dir: Some(spa_dir.to_string_lossy().into_owned()),
                try_files: vec!["$uri".into(), "$uri/".into(), "/index.html".into()],
                static_max_age_secs: Some(3600),
                immutable_assets: true,
                cors: Some(CorsConfig {
                    enabled: true,
                    allow_origins: vec!["https://client.example".into()],
                    expose_headers: vec!["X-Request-ID".into()],
                    ..CorsConfig::default()
                }),
                routes: vec![RouteConfig {
                    path: "/api/{*rest}".into(),
                    methods: Vec::new(),
                    handler: RouteHandlerConfig::Proxy {
                        upstream: "api_pool".into(),
                        strip_prefix: None,
                        preserve_host: true,
                        websocket: false,
                    },
                    rewrites: Vec::new(),
                    headers: Vec::new(),
                    security: None,
                    cors: None,
                    cache_ttl_secs: Some(30),
                    lua_script: None,
                }],
                ..VirtualHostConfig::default()
            },
            VirtualHostConfig {
                id: "maint".into(),
                domains: vec!["maint.local".into()],
                ports: vec![p_http],
                root_dir: Some(spa_dir.to_string_lossy().into_owned()),
                maintenance: Some(MaintenanceConfig {
                    enabled: true,
                    status: 503,
                    retry_after_secs: 120,
                    message: Some("Scheduled upgrade".into()),
                    allow_ips: vec!["198.51.100.10/32".into()],
                }),
                ..VirtualHostConfig::default()
            },
        ];

        let (server, _telemetry, shutdown_tx, handle) = spawn_test_server(cfg);
        wait_for_port(p_http).await;

        // 1. try_files: SPA deep route serves /index.html; existing asset serves exact JS + Cache-Control + X-Request-ID
        let r_spa = send_http_raw(
            p_http,
            b"GET /dashboard/users/42 HTTP/1.1\r\nHost: spa.local\r\nOrigin: https://client.example\r\nConnection: close\r\n\r\n",
        )
        .await;
        let r_spa_l = r_spa.to_ascii_lowercase();
        assert!(r_spa.starts_with("HTTP/1.1 200") && r_spa.ends_with("SPA_SHELL"), "{r_spa}");
        assert!(r_spa_l.contains("cache-control: public, max-age=3600, immutable"));
        assert!(r_spa_l.contains("access-control-allow-origin: https://client.example"));
        assert!(r_spa_l.contains("x-request-id: vnt-"));

        let r_js = send_http_raw(
            p_http,
            b"GET /assets/app.js HTTP/1.1\r\nHost: spa.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_js.starts_with("HTTP/1.1 200") && r_js.ends_with("console.log('v1');"));
        assert!(!server.static_cache.is_empty());

        // 2. Large uncached file seek-based 206 Range
        let r_range = send_http_raw(
            p_http,
            b"GET /big.bin HTTP/1.1\r\nHost: spa.local\r\nRange: bytes=10-19\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_range.starts_with("HTTP/1.1 206"), "{r_range}");
        assert!(r_range.to_ascii_lowercase().contains("content-range: bytes 10-19/1024"));

        // 3. CORS preflight OPTIONS
        let r_cors = send_http_raw(
            p_http,
            b"OPTIONS /api/items HTTP/1.1\r\nHost: spa.local\r\nOrigin: https://client.example\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n",
        )
        .await;
        let r_cors_l = r_cors.to_ascii_lowercase();
        assert!(r_cors.starts_with("HTTP/1.1 204"), "{r_cors}");
        assert!(r_cors_l.contains("access-control-allow-origin: https://client.example"));
        assert!(r_cors_l.contains("access-control-allow-methods:"));

        // 4. Edge Micro-Cache: 1st request MISS (upstream hit #1), 2nd request HIT (upstream still 1), Authorization -> BYPASS (hit #2)
        let r_miss = send_http_raw(
            p_http,
            b"GET /api/data HTTP/1.1\r\nHost: spa.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_miss.starts_with("HTTP/1.1 200"), "{r_miss}");
        assert!(r_miss.to_ascii_lowercase().contains("x-cache-status: miss"), "{r_miss}");
        assert!(r_miss.contains("\"hit\":1,\"req_id\":true"), "{r_miss}");

        let r_hit = send_http_raw(
            p_http,
            b"GET /api/data HTTP/1.1\r\nHost: spa.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_hit.starts_with("HTTP/1.1 200"), "{r_hit}");
        assert!(r_hit.to_ascii_lowercase().contains("x-cache-status: hit"), "{r_hit}");
        assert!(r_hit.contains("\"hit\":1"), "{r_hit}");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 1);

        let r_bypass = send_http_raw(
            p_http,
            b"GET /api/data HTTP/1.1\r\nHost: spa.local\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_bypass.to_ascii_lowercase().contains("x-cache-status: bypass"), "{r_bypass}");
        assert_eq!(upstream_hits.load(Ordering::SeqCst), 2);

        // 5. Trusted proxy real-IP extraction triggers ip_denylist for forwarded client IP
        let r_realip_deny = send_http_raw(
            p_http,
            b"GET / HTTP/1.1\r\nHost: spa.local\r\nX-Forwarded-For: 203.0.113.99, 127.0.0.1\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_realip_deny.starts_with("HTTP/1.1 403"), "{r_realip_deny}");

        // 6. Maintenance mode: normal IP -> 503 + Retry-After; allow_ips via trusted XFF -> 200
        let r_maint = send_http_raw(
            p_http,
            b"GET / HTTP/1.1\r\nHost: maint.local\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_maint.starts_with("HTTP/1.1 503"), "{r_maint}");
        assert!(r_maint.to_ascii_lowercase().contains("retry-after: 120"));
        assert!(r_maint.ends_with("Scheduled upgrade"));

        let r_maint_allow = send_http_raw(
            p_http,
            b"GET / HTTP/1.1\r\nHost: maint.local\r\nX-Forwarded-For: 198.51.100.10\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(r_maint_allow.starts_with("HTTP/1.1 200"), "{r_maint_allow}");

        let _ = shutdown_tx.send(true);
        let _ = handle.await;
        mock_up.abort();
    }
}
