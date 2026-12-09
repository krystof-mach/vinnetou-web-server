#[cfg(target_os = "linux")]
mod linux_cli_tests {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;
    use std::process::Command;
    use tempfile::tempdir;

    fn vinnetou_bin() -> &'static str {
        env!("CARGO_BIN_EXE_vinnetou-linux")
    }

    fn write_test_config(
        dir: &Path,
        port: u16,
        admin_sock: &Path,
        pid_file: &Path,
        www_dir: &Path,
    ) -> std::path::PathBuf {
        let cfg_path = dir.join("vinnetou.toml");
        std::fs::write(
            &cfg_path,
            format!(
                r#"
[server]
listen = "127.0.0.1:{port}"
workers = 2
io_engine = "auto"
pid_file = "{}"
graceful_shutdown_secs = 2

[tls]
mode = "off"

[admin_ui]
enabled = true
bind_addr = "unix"
unix_socket = "{}"
auth_token = "daemon-test-token"

[observability.access_log]
enabled = false

[observability.error_log]
level = "warn"
path = "stderr"

[[vhosts]]
id = "default"
domains = ["*"]
root_dir = "{}"
"#,
                pid_file.display(),
                admin_sock.display(),
                www_dir.display()
            ),
        )
        .unwrap();
        cfg_path
    }

    fn assert_daemon_lifecycle(engine_arg: &str) {
        let dir = tempdir().unwrap();
        let www = dir.path().join("www");
        std::fs::create_dir_all(&www).unwrap();
        std::fs::write(www.join("index.html"), format!("daemon-{engine_arg}-ok")).unwrap();

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let pid_file = dir.path().join("vinnetou.pid");
        let admin_sock = dir.path().join("admin.sock");
        let cfg_path = write_test_config(dir.path(), port, &admin_sock, &pid_file, &www);

        let start_out = Command::new(vinnetou_bin())
            .args([
                "start",
                "-d",
                "-c",
                cfg_path.to_str().unwrap(),
                "--engine",
                engine_arg,
            ])
            .output()
            .unwrap();
        assert!(
            start_out.status.success(),
            "start -d --engine {engine_arg} failed: stdout={} stderr={}",
            String::from_utf8_lossy(&start_out.stdout),
            String::from_utf8_lossy(&start_out.stderr)
        );
        assert!(
            String::from_utf8_lossy(&start_out.stdout).contains("Started vinnetou daemon"),
            "unexpected stdout: {}",
            String::from_utf8_lossy(&start_out.stdout)
        );

        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        tcp.read_to_string(&mut resp).unwrap();
        assert!(
            resp.contains("200 OK") && resp.contains(&format!("daemon-{engine_arg}-ok")),
            "unexpected HTTP response for {engine_arg}: {resp}"
        );

        let reload_out = Command::new(vinnetou_bin())
            .args(["reload", "-c", cfg_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            reload_out.status.success(),
            "reload failed: {}",
            String::from_utf8_lossy(&reload_out.stderr)
        );

        let stop_out = Command::new(vinnetou_bin())
            .args(["stop", "-c", cfg_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            stop_out.status.success(),
            "stop failed: {}",
            String::from_utf8_lossy(&stop_out.stderr)
        );

        for _ in 0..80 {
            if !pid_file.exists() && TcpStream::connect(("127.0.0.1", port)).is_err() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        assert!(
            TcpStream::connect(("127.0.0.1", port)).is_err(),
            "daemon still listening after stop for {engine_arg}"
        );
    }

    #[test]
    fn cli_reports_v1_1_0_and_rejects_oversized_sun_len() {
        let ver = Command::new(vinnetou_bin()).arg("--version").output().unwrap();
        assert!(ver.status.success());
        let ver_str = String::from_utf8_lossy(&ver.stdout);
        assert!(
            ver_str.contains("vinnetou 1.1.0"),
            "expected 'vinnetou 1.1.0', got: {ver_str}"
        );

        let dir = tempdir().unwrap();
        let cfg = dir.path().join("bad-sunlen.toml");
        std::fs::write(
            &cfg,
            format!(
                r#"
[server]
listen = "127.0.0.1:18080"

[admin_ui]
enabled = true
bind_addr = "127.0.0.1:19090"
unix_socket = "/tmp/{}.sock"
"#,
                "x".repeat(120)
            ),
        )
        .unwrap();

        let chk = Command::new(vinnetou_bin())
            .args(["check", "-c", cfg.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(!chk.status.success());
        let out = String::from_utf8_lossy(&chk.stdout);
        assert!(out.contains("E013") && out.contains("SUN_LEN"), "{out}");
    }

    #[test]
    fn cli_start_daemon_and_stop_work_with_tokio_and_io_uring() {
        assert_daemon_lifecycle("tokio");
        assert_daemon_lifecycle("io-uring");
        assert_daemon_lifecycle("io_uring");
    }

    #[test]
    fn cli_init_user_creates_complete_config_serves_http_and_embedded_php() {
        let home_dir = tempdir().unwrap();
        let init_out = Command::new(vinnetou_bin())
            .env("HOME", home_dir.path())
            .args(["init", "--user"])
            .output()
            .unwrap();
        assert!(
            init_out.status.success(),
            "init --user failed: {}",
            String::from_utf8_lossy(&init_out.stderr)
        );

        let cfg_path = home_dir.path().join(".config/vinnetou/vinnetou.toml");
        let web_root = home_dir.path().join(".local/share/vinnetou/www");
        assert!(cfg_path.exists());
        assert!(web_root.join("index.html").exists());

        let probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);
        let admin_probe = TcpListener::bind("127.0.0.1:0").unwrap();
        let admin_port = admin_probe.local_addr().unwrap().port();
        drop(admin_probe);

        let raw_cfg = std::fs::read_to_string(&cfg_path)
            .unwrap()
            .replace("listen = \"127.0.0.1:8080\"", &format!("listen = \"127.0.0.1:{port}\""))
            .replace("bind_addr = \"127.0.0.1:9090\"", &format!("bind_addr = \"127.0.0.1:{admin_port}\""))
            .replace(
                "index_files = [\"index.html\", \"index.htm\"]",
                "index_files = [\"index.php\", \"index.html\"]",
            );
        let php_enabled_cfg = format!(
            "{raw_cfg}\n[vhosts.php]\nenabled = true\nbinary_path = \"embedded\"\n"
        );
        std::fs::write(&cfg_path, php_enabled_cfg).unwrap();
        std::fs::write(
            web_root.join("hello.php"),
            "<?php echo 'USER_PHP_' . phpversion(); ?>",
        )
        .unwrap();

        let start = Command::new(vinnetou_bin())
            .args(["start", "-d", "-c", cfg_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(
            start.status.success(),
            "user start -d failed: {}",
            String::from_utf8_lossy(&start.stderr)
        );

        let mut s1 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s1.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut r1 = String::new();
        s1.read_to_string(&mut r1).unwrap();
        assert!(r1.contains("200 OK") && r1.contains("Vinnetou Web Server"), "{r1}");

        let mut s2 = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s2.write_all(b"GET /hello.php HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut r2 = String::new();
        s2.read_to_string(&mut r2).unwrap();
        assert!(
            r2.contains("200 OK") && r2.contains("USER_PHP_8.3.0-vinnetou-embedded"),
            "{r2}"
        );

        let stop = Command::new(vinnetou_bin())
            .args(["stop", "-c", cfg_path.to_str().unwrap()])
            .output()
            .unwrap();
        assert!(stop.status.success());
    }
}
