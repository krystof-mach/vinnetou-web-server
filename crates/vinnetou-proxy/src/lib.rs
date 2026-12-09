#![forbid(unsafe_code)]
//! Vinnetou Reverse Proxy, Load Balancer, WebSocket tunneling, and FastCGI/SCGI/uWSGI client.

pub mod balancer;
pub mod embedded_php;
pub mod fastcgi;
pub mod http_proxy;
pub mod php_runtime;

pub use balancer::{
    BackendLease, BackendNode, BalancerRegistry, CircuitState, UpstreamPoolRuntime,
};
pub use embedded_php::execute_embedded_php;
pub use fastcgi::{
    build_fastcgi_request_stream, decode_fastcgi_records, encode_fastcgi_name_value,
    encode_fastcgi_record, encode_scgi_request, encode_uwsgi_packet, execute_fastcgi,
    execute_scgi, execute_uwsgi, forward_fastcgi_request, parse_cgi_stdout_to_response,
    FastCgiOutput,
};
pub use http_proxy::{
    connect_websocket_upstream, forward_http_request, is_websocket_upgrade, parse_http1_response,
    tunnel_websocket, ProxiedResponse,
};
pub use php_runtime::{detect_php_runtime, PhpRuntimeManager, PhpRuntimeStatus};

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use vinnetou_config::{
        BackendServerConfig, CircuitBreakerConfig, HealthCheckConfig, LoadBalanceStrategy,
        UpstreamPoolConfig,
    };

    #[test]
    fn load_balancer_strategies_and_circuit_breaker() {
        let pool_cfg = UpstreamPoolConfig {
            name: "api".into(),
            strategy: LoadBalanceStrategy::RoundRobin,
            servers: vec![
                BackendServerConfig {
                    address: "127.0.0.1:3001".into(),
                    weight: 1,
                    enabled: true,
                },
                BackendServerConfig {
                    address: "127.0.0.1:3002".into(),
                    weight: 2,
                    enabled: true,
                },
            ],
            circuit_breaker: CircuitBreakerConfig {
                enabled: true,
                failure_threshold: 2,
                open_duration_secs: 30,
            },
            health_check: HealthCheckConfig::default(),
            ..UpstreamPoolConfig::default()
        };

        let pool = UpstreamPoolRuntime::from_config(pool_cfg);
        let ip = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));

        let l1 = pool.select_backend(ip, &[]).unwrap();
        let addr1 = l1.node.address.clone();
        drop(l1);
        let l2 = pool.select_backend(ip, &[]).unwrap();
        assert_ne!(addr1, l2.node.address);

        // Trip circuit breaker on node 0
        pool.nodes()[0].record_failure(2, true);
        pool.nodes()[0].record_failure(2, true);
        for _ in 0..4 {
            let lease = pool.select_backend(ip, &[]).unwrap();
            assert_eq!(lease.node.address, "127.0.0.1:3002");
        }
    }

    #[test]
    fn fastcgi_record_encode_and_decode_roundtrip() {
        let mut params = BTreeMap::new();
        params.insert("REQUEST_METHOD".into(), "GET".into());
        params.insert("SCRIPT_FILENAME".into(), "/var/www/index.php".into());

        let req_bytes = build_fastcgi_request_stream(1, &params, b"hello=world");
        assert!(req_bytes.len() > 24);
        assert_eq!(req_bytes[0], fastcgi::FCGI_VERSION_1);
        assert_eq!(req_bytes[1], fastcgi::FCGI_BEGIN_REQUEST);

        // Construct mock FastCGI server response records
        let mut resp_wire = Vec::new();
        resp_wire.extend_from_slice(&encode_fastcgi_record(
            fastcgi::FCGI_STDOUT,
            1,
            b"Status: 201 Created\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
        ));
        resp_wire.extend_from_slice(&encode_fastcgi_record(
            fastcgi::FCGI_END_REQUEST,
            1,
            &[0, 0, 0, 0, 0, 0, 0, 0],
        ));

        let decoded = decode_fastcgi_records(&resp_wire).unwrap();
        assert_eq!(decoded.app_status, 0);
        let http_resp = parse_cgi_stdout_to_response(&decoded.stdout);
        assert_eq!(http_resp.status, 201);
        assert_eq!(http_resp.body, br#"{"ok":true}"#);
    }

    #[test]
    fn scgi_and_uwsgi_encoders_produce_valid_frames() {
        let mut vars = BTreeMap::new();
        vars.insert("REQUEST_METHOD".into(), "POST".into());
        let scgi = encode_scgi_request(&vars, b"abc");
        let scgi_str = String::from_utf8_lossy(&scgi);
        assert!(scgi_str.contains("CONTENT_LENGTH\03\0"));
        assert!(scgi_str.ends_with(",abc"));

        let uwsgi = encode_uwsgi_packet(&vars, b"xyz");
        assert_eq!(uwsgi[0], 0);
        assert_eq!(uwsgi[3], 0);
        assert!(uwsgi.ends_with(b"xyz"));
    }

    #[tokio::test]
    async fn fastcgi_healthcheck_does_not_probe_http_and_keeps_backend_healthy() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use vinnetou_config::{RouteConfig, RouteHandlerConfig, UpstreamProtocol, VirtualHostConfig};

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let saw_http_probe = Arc::new(AtomicBool::new(false));
        let saw_http_clone = Arc::clone(&saw_http_probe);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let flag = Arc::clone(&saw_http_clone);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    if let Ok(n) = tokio::time::timeout(
                        std::time::Duration::from_millis(300),
                        sock.read(&mut buf),
                    )
                    .await
                    .unwrap_or(Ok(0))
                    {
                        if n > 0 && buf[..n].starts_with(b"GET ") {
                            flag.store(true, Ordering::SeqCst);
                            return;
                        }
                        if n > 0 && buf[0] == fastcgi::FCGI_VERSION_1 {
                            let mut resp = Vec::new();
                            resp.extend_from_slice(&encode_fastcgi_record(
                                fastcgi::FCGI_STDOUT,
                                1,
                                b"Status: 200 OK\r\nContent-Type: text/plain\r\n\r\nfcgi-ok",
                            ));
                            resp.extend_from_slice(&encode_fastcgi_record(
                                fastcgi::FCGI_END_REQUEST,
                                1,
                                &[0; 8],
                            ));
                            let _ = sock.write_all(&resp).await;
                        }
                    }
                });
            }
        });

        let pool_cfg = UpstreamPoolConfig {
            name: "php_fpm".into(),
            protocol: UpstreamProtocol::FastCgi,
            servers: vec![BackendServerConfig {
                address: addr.to_string(),
                weight: 1,
                enabled: true,
            }],
            health_check: HealthCheckConfig {
                enabled: true,
                path: "/healthz".into(),
                interval_secs: 1,
                timeout_ms: 500,
                unhealthy_threshold: 1,
                healthy_threshold: 1,
            },
            ..UpstreamPoolConfig::default()
        };

        // Also verify BalancerRegistry::new_with_vhosts forces FastCgi protocol when referenced
        // by a FastCgi route even if the user left protocol as default Http1.
        let mut default_proto_cfg = pool_cfg.clone();
        default_proto_cfg.protocol = UpstreamProtocol::Http1;
        let vhosts = vec![VirtualHostConfig {
            id: "php".into(),
            routes: vec![RouteConfig {
                path: "*.php".into(),
                methods: Vec::new(),
                handler: RouteHandlerConfig::FastCgi {
                    upstream: "php_fpm".into(),
                    document_root: None,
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

        let registry = BalancerRegistry::new_with_vhosts(&[default_proto_cfg], &vhosts);
        let pool = registry.get("php_fpm").unwrap();
        for _ in 0..3 {
            pool.run_health_checks_once().await;
            assert!(pool.nodes()[0].is_healthy());
        }
        assert!(!saw_http_probe.load(Ordering::SeqCst));

        let mut params = BTreeMap::new();
        params.insert("REQUEST_METHOD".into(), "GET".into());
        let resp = forward_fastcgi_request(
            &registry,
            "php_fpm",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &params,
            b"",
        )
        .await
        .unwrap();
        assert_eq!(resp.status, 200);
        assert_eq!(resp.body, b"fcgi-ok");

        srv_task.abort();
    }

    #[tokio::test]
    async fn upstream_http1_keepalive_reuses_single_tcp_connection() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_clone = Arc::clone(&accepts);

        let backend = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                accepts_clone.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
                        if sock.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let pool_cfg = UpstreamPoolConfig {
            name: "ka_api".into(),
            keepalive_connections: 8,
            servers: vec![BackendServerConfig {
                address: addr.to_string(),
                weight: 1,
                enabled: true,
            }],
            ..UpstreamPoolConfig::default()
        };
        let registry = BalancerRegistry::new(&[pool_cfg]);
        let hdrs = BTreeMap::new();
        for _ in 0..5 {
            let r = forward_http_request(
                &registry,
                "ka_api",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                false,
                "GET",
                "/ping",
                "app.local",
                true,
                &hdrs,
                b"",
            )
            .await
            .unwrap();
            assert_eq!(r.status, 200);
            assert_eq!(r.body, b"ok");
        }
        assert_eq!(accepts.load(Ordering::SeqCst), 1);

        backend.abort();
    }

    #[test]
    fn embedded_php_executes_templates_superglobals_arrays_functions_and_sandboxing() {
        let dir = tempfile::tempdir().unwrap();
        let www = dir.path().join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(dir.path().join("secret.txt"), "OUTSIDE_ROOT_SECRET").unwrap();
        std::fs::write(
            www.join("helper.php"),
            "<?php function greet($who) { return 'Hello, ' . htmlspecialchars($who); } ?>",
        )
        .unwrap();

        let main_php = www.join("app.php");
        std::fs::write(
            &main_php,
            r#"<?php
require_once 'helper.php';
header('X-Custom: Vinnetou');
http_response_code(201);
$name = $_GET['user'] ?? 'Guest';
$items = ['alpha', 'beta'];
$items[] = $_POST['extra'] ?? 'gamma';
?><div data-msg="<?= greet($name) ?>"><?php
foreach ($items as $k => $v) {
    echo "$k:$v;";
}
echo json_encode(['ver' => phpversion(), 'ok' => true]);
?></div>"#,
        )
        .unwrap();

        let mut params = BTreeMap::new();
        params.insert(
            "SCRIPT_FILENAME".into(),
            main_php.to_string_lossy().into_owned(),
        );
        params.insert("DOCUMENT_ROOT".into(), www.to_string_lossy().into_owned());
        params.insert("QUERY_STRING".into(), "user=<b>Krystof</b>".into());
        params.insert(
            "CONTENT_TYPE".into(),
            "application/x-www-form-urlencoded".into(),
        );

        let resp = execute_embedded_php(&params, b"extra=delta").unwrap();
        assert_eq!(resp.status, 201);
        assert!(resp
            .headers
            .iter()
            .any(|(k, v)| k == "x-custom" && v == "Vinnetou"));
        let body = String::from_utf8_lossy(&resp.body);
        assert!(
            body.contains("<div data-msg=\"Hello, &lt;b&gt;Krystof&lt;/b&gt;\">"),
            "{body}"
        );
        assert!(body.contains("0:alpha;1:beta;2:delta;"), "{body}");
        assert!(body.contains("8.3.0-vinnetou-embedded"), "{body}");

        // Path traversal outside DOCUMENT_ROOT must be rejected
        let trav = www.join("trav.php");
        std::fs::write(&trav, "<?php require '../secret.txt'; ?>").unwrap();
        params.insert(
            "SCRIPT_FILENAME".into(),
            trav.to_string_lossy().into_owned(),
        );
        assert!(execute_embedded_php(&params, b"").is_err());

        // Infinite loop protection stops cleanly at step limit
        let inf = www.join("inf.php");
        std::fs::write(&inf, "<?php while (true) {} ?>").unwrap();
        params.insert(
            "SCRIPT_FILENAME".into(),
            inf.to_string_lossy().into_owned(),
        );
        assert!(execute_embedded_php(&params, b"").is_err());
    }
}
