#![deny(unsafe_code)]
//! Linux-native runtime, FHS configuration resolution, `systemd` integration,
//! `SO_REUSEPORT` per-core scheduler, `mimalloc`/`jemalloc` allocator selection,
//! and optional kernel `io_uring` static fast-path engine for Vinnetou Web Server.

pub mod allocator;
pub mod fhs;
pub mod logging;
pub mod runtime;
pub mod sys;
pub mod systemd;
pub mod uninstall;
pub mod uring_engine;

pub use allocator::active_allocator_name;
pub use fhs::{
    bootstrap_fhs_layout, is_effectively_empty_toml, linux_default_config,
    linux_production_template_toml, resolve_linux_config, user_local_template_toml,
    ResolvedLinuxConfig, DEFAULT_ACCESS_LOG, DEFAULT_ACME_DIR, DEFAULT_ADMIN_SOCK, DEFAULT_CA_DIR,
    DEFAULT_CONFIG_PATH, DEFAULT_CONF_DIR, DEFAULT_ERROR_LOG, DEFAULT_INDEX_HTML, DEFAULT_LOG_DIR,
    DEFAULT_PID_FILE, DEFAULT_RUN_DIR, DEFAULT_SERVER_ROOT, DEFAULT_SITES_DIR, DEFAULT_STATE_DIR,
    DEFAULT_WWW_ROOT,
};
pub use logging::{spawn_linux_access_logger, ReopenSignal, ReopenableLogWriter};
pub use runtime::{resolve_effective_io_engine, run_linux_server, LinuxRuntimeOptions};
pub use sys::{
    bind_reuseport_std_listener, bind_reuseport_tokio_listener, pin_current_thread_to_core,
    tune_rlimit_nofile,
};
pub use systemd::{notify_ready, notify_reloading, notify_stopping, sd_notify, PidFileGuard};
pub use uninstall::{
    build_linux_uninstall_script, run_linux_uninstall_now, spawn_detached_linux_uninstall,
    UninstallPlan,
};
pub use uring_engine::probe_io_uring;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::tempdir;
    use vinnetou_config::{validate_config, VinnetouConfig};

    #[test]
    fn default_config_never_polls_or_pollutes_cwd() {
        let dir = tempdir().unwrap();
        let cfg = linux_default_config();
        assert_eq!(DEFAULT_SERVER_ROOT, "/etc/vinnetou");
        assert_eq!(DEFAULT_WWW_ROOT, "/srv/www/vinnetou");
        assert_eq!(
            cfg.vhosts[0].root_dir.as_deref(),
            Some("/srv/www/vinnetou")
        );
        assert_eq!(cfg.server.pid_file.as_deref(), Some(DEFAULT_PID_FILE));
        assert_eq!(
            cfg.admin_ui.unix_socket.as_deref(),
            Some(DEFAULT_ADMIN_SOCK)
        );
        assert_eq!(cfg.tls.acme.storage_dir, DEFAULT_ACME_DIR);
        assert_eq!(cfg.tls.local_ca.storage_dir, DEFAULT_CA_DIR);
        assert!(validate_config(&cfg).is_valid());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn empty_and_partial_vinnetou_toml_populate_and_use_srv_www_vinnetou() {
        let dir = tempdir().unwrap();

        // 1. Completely empty vinnetou.toml is populated automatically with /srv/www/vinnetou
        let empty_cfg = dir.path().join("empty.toml");
        std::fs::write(&empty_cfg, "  \n# only a comment\n").unwrap();
        let resolved_empty = resolve_linux_config(Some(&empty_cfg)).unwrap();
        assert_eq!(
            resolved_empty.config.vhosts[0].root_dir.as_deref(),
            Some("/srv/www/vinnetou")
        );
        let rewritten = std::fs::read_to_string(&empty_cfg).unwrap();
        assert!(rewritten.contains("/srv/www/vinnetou"), "{rewritten}");
        assert!(!rewritten.contains("./public"));

        // 2. Partial vinnetou.toml inherits Linux FHS defaults (/srv/www/vinnetou, not ./public)
        let partial_cfg = dir.path().join("partial.toml");
        std::fs::write(&partial_cfg, "[server]\nlisten = \"127.0.0.1:8080\"\n").unwrap();
        let resolved_partial = resolve_linux_config(Some(&partial_cfg)).unwrap();
        assert_eq!(resolved_partial.config.server.listen, "127.0.0.1:8080");
        assert_eq!(
            resolved_partial.config.vhosts[0].root_dir.as_deref(),
            Some("/srv/www/vinnetou")
        );
        assert_eq!(
            resolved_partial.config.admin_ui.unix_socket.as_deref(),
            Some(DEFAULT_ADMIN_SOCK)
        );
    }

    #[test]
    fn embedded_production_template_parses_and_validates() {
        let parsed: VinnetouConfig = toml::from_str(linux_production_template_toml()).unwrap();
        let report = validate_config(&parsed);
        assert!(
            report.is_valid(),
            "production FHS template invalid: {}",
            report.format_pretty(false)
        );
        assert_eq!(
            parsed.security.rate_limiting.exempt_cidrs,
            vec!["127.0.0.0/8".to_string(), "::1/128".to_string()]
        );
    }

    #[test]
    fn fhs_dropins_merge_conf_d_and_append_sites_enabled() {
        let dir = tempdir().unwrap();
        let main_toml = dir.path().join("vinnetou.toml");
        let conf_d = dir.path().join("conf.d");
        let sites_d = dir.path().join("sites-enabled");
        std::fs::create_dir_all(&conf_d).unwrap();
        std::fs::create_dir_all(&sites_d).unwrap();

        std::fs::write(
            &main_toml,
            r#"
[server]
listen = "127.0.0.1:8080"
workers = 2
"#,
        )
        .unwrap();

        std::fs::write(
            conf_d.join("10-tuning.toml"),
            r#"
[server]
workers = 6
max_connections = 250000
"#,
        )
        .unwrap();

        std::fs::write(
            sites_d.join("01-api.toml"),
            r#"
[[vhosts]]
id = "api"
domains = ["api.example.local"]
root_dir = "/var/www/api"
"#,
        )
        .unwrap();

        let resolved = resolve_linux_config(Some(&main_toml)).unwrap();
        assert_eq!(resolved.config.server.workers, 6);
        assert_eq!(resolved.config.server.max_connections, 250_000);
        assert!(resolved
            .config
            .vhosts
            .iter()
            .any(|v| v.id == "api" && v.domains.contains(&"api.example.local".to_string())));
    }

    #[test]
    fn log_reopen_signal_rotates_writer_cleanly() {
        let dir = tempdir().unwrap();
        let log_path = dir.path().join("error.log");
        let rotated_path = dir.path().join("error.log.1");
        let sig = ReopenSignal::new();

        let writer = ReopenableLogWriter::open(&log_path, 4096, sig.clone()).unwrap();
        {
            use tracing_subscriber::fmt::MakeWriter;
            let mut g = writer.make_writer();
            writeln!(g, "line-before-rotate").unwrap();
            g.flush().unwrap();
        }
        std::fs::rename(&log_path, &rotated_path).unwrap();
        sig.trigger();
        {
            use tracing_subscriber::fmt::MakeWriter;
            let mut g = writer.make_writer();
            writeln!(g, "line-after-rotate").unwrap();
            g.flush().unwrap();
        }

        assert!(std::fs::read_to_string(&rotated_path)
            .unwrap()
            .contains("line-before-rotate"));
        assert!(std::fs::read_to_string(&log_path)
            .unwrap()
            .contains("line-after-rotate"));
    }

    #[cfg(unix)]
    #[test]
    fn sd_notify_sends_ready_to_unix_datagram_socket() {
        use std::os::unix::net::UnixDatagram;

        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("notify.sock");
        let sock = UnixDatagram::bind(&sock_path).unwrap();
        sock.set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();

        let mut buf = [0u8; 256];
        crate::systemd::send_unix_notify(sock_path.as_os_str(), "READY=1\nSTATUS=ok").unwrap();
        let n = sock.recv(&mut buf).unwrap();
        let received = std::str::from_utf8(&buf[..n]).unwrap();
        assert!(received.contains("READY=1"));
        assert!(received.contains("STATUS=ok"));
    }

    #[cfg(unix)]
    #[test]
    fn reuseport_tokio_server_serves_http_and_shuts_down_via_unix_socket() {
        use std::io::Read;
        use std::net::TcpStream;
        use std::os::unix::net::UnixStream;
        use vinnetou_config::IoEngineMode;

        let dir = tempdir().unwrap();
        let www = dir.path().join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(www.join("index.html"), "<h1>Vinnetou Linux OK</h1>").unwrap();

        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe_listener.local_addr().unwrap().port();
        drop(probe_listener);

        let pid_path = dir.path().join("vinnetou.pid");
        let sock_path = dir.path().join("admin.sock");
        let cfg_path = dir.path().join("vinnetou.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
[server]
listen = "127.0.0.1:{port}"
workers = 2
io_engine = "tokio"
pid_file = "{}"
graceful_shutdown_secs = 2

[tls]
mode = "off"

[admin_ui]
enabled = true
bind_addr = "unix"
unix_socket = "{}"
auth_token = "test-secret"

[observability.access_log]
enabled = false

[[vhosts]]
id = "default"
domains = ["*"]
root_dir = "{}"
"#,
                pid_path.display(),
                sock_path.display(),
                www.display()
            ),
        )
        .unwrap();

        let cfg_clone = cfg_path.clone();
        let handle = std::thread::spawn(move || {
            run_linux_server(
                LinuxRuntimeOptions {
                    config_path: Some(cfg_clone),
                    override_workers: Some(2),
                    override_io_engine: Some(IoEngineMode::Tokio),
                    write_pid_file: true,
                },
                ReopenSignal::new(),
            )
            .unwrap();
        });

        let mut ready = false;
        for _ in 0..80 {
            if sock_path.exists() && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(ready, "server failed to bind TCP + admin Unix socket in time");
        assert!(pid_path.exists(), "PID file must exist while running");

        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        tcp.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK"), "unexpected response: {resp}");
        assert!(resp.contains("Vinnetou Linux OK"));
        assert!(resp.to_ascii_lowercase().contains("x-request-id:"));

        let mut uds = UnixStream::connect(&sock_path).unwrap();
        uds.write_all(
            b"POST /api/v1/shutdown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut admin_resp = String::new();
        uds.read_to_string(&mut admin_resp).unwrap();
        assert!(
            admin_resp.contains("200 OK"),
            "admin unix socket shutdown failed: {admin_resp}"
        );

        handle.join().unwrap();
        assert!(!pid_path.exists(), "PID file should be removed on shutdown");
    }

    #[cfg(all(target_os = "linux", feature = "uring"))]
    #[test]
    fn uring_engine_serves_static_http_when_kernel_allows() {
        use std::io::Read;
        use std::net::TcpStream;
        use std::os::unix::net::UnixStream;
        use vinnetou_config::IoEngineMode;

        if !probe_io_uring() {
            eprintln!("Skipping io_uring live test: kernel/seccomp blocks io_uring");
            return;
        }

        let dir = tempdir().unwrap();
        let www = dir.path().join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(www.join("index.html"), "io_uring live payload").unwrap();

        let probe_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe_listener.local_addr().unwrap().port();
        drop(probe_listener);

        let sock_path = dir.path().join("admin.sock");
        let cfg_path = dir.path().join("vinnetou.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
[server]
listen = "127.0.0.1:{port}"
workers = 2
io_engine = "io_uring"
graceful_shutdown_secs = 2

[tls]
mode = "off"

[admin_ui]
enabled = true
bind_addr = "unix"
unix_socket = "{}"
auth_token = "uring-secret"

[observability.access_log]
enabled = false

[[vhosts]]
id = "default"
domains = ["*"]
root_dir = "{}"
"#,
                sock_path.display(),
                www.display()
            ),
        )
        .unwrap();

        let cfg_clone = cfg_path.clone();
        let handle = std::thread::spawn(move || {
            run_linux_server(
                LinuxRuntimeOptions {
                    config_path: Some(cfg_clone),
                    override_workers: Some(2),
                    override_io_engine: Some(IoEngineMode::IoUring),
                    write_pid_file: false,
                },
                ReopenSignal::new(),
            )
            .unwrap();
        });

        let mut ready = false;
        for _ in 0..80 {
            if sock_path.exists() && TcpStream::connect(("127.0.0.1", port)).is_ok() {
                ready = true;
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(ready, "io_uring server failed to start in time");

        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.write_all(
            b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: keep-alive\r\n\r\nGET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut resp = String::new();
        tcp.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("io_uring live payload"));

        let mut uds = UnixStream::connect(&sock_path).unwrap();
        uds.write_all(
            b"POST /api/v1/shutdown HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer uring-secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        let mut admin_resp = String::new();
        uds.read_to_string(&mut admin_resp).unwrap();
        assert!(admin_resp.contains("200 OK"));

        handle.join().unwrap();
    }
}
