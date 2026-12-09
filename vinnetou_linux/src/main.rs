#![deny(unsafe_code)]
//! Linux-native Vinnetou Web Server executable (`vinnetou-linux`).

use clap::{Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tracing_subscriber::{fmt, EnvFilter};
use vinnetou_config::{
    generate_full_json_schema, migrate_apache_config, validate_config, IoEngineMode,
};
use vinnetou_core::{Result, TelemetryRegistry, VinnetouError};
use vinnetou_linux::{
    active_allocator_name, bootstrap_fhs_layout, is_effectively_empty_toml, probe_io_uring,
    resolve_linux_config, run_linux_server, run_linux_uninstall_now, user_local_template_toml,
    LinuxRuntimeOptions, ReopenSignal, ReopenableLogWriter, UninstallPlan, DEFAULT_ACCESS_LOG,
    DEFAULT_ADMIN_SOCK, DEFAULT_CONFIG_PATH, DEFAULT_CONF_DIR, DEFAULT_ERROR_LOG,
    DEFAULT_INDEX_HTML, DEFAULT_LOG_DIR, DEFAULT_PID_FILE, DEFAULT_RUN_DIR, DEFAULT_SERVER_ROOT,
    DEFAULT_SITES_DIR, DEFAULT_WWW_ROOT,
};
use vinnetou_plugins::{PluginManager, UninstallAuthDecision};
use vinnetou_tls::{LocalCaManager, TrustStoreInstaller};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum EngineArg {
    Auto,
    #[value(alias = "io_uring")]
    IoUring,
    Tokio,
}

impl From<EngineArg> for IoEngineMode {
    fn from(value: EngineArg) -> Self {
        match value {
            EngineArg::Auto => IoEngineMode::Auto,
            EngineArg::IoUring => IoEngineMode::IoUring,
            EngineArg::Tokio => IoEngineMode::Tokio,
        }
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "vinnetou",
    version,
    about = "Vinnetou Web Server — Linux Native Runtime (SO_REUSEPORT, io_uring, FHS, systemd)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Run Vinnetou Web Server in the foreground (default; ideal for systemd Type=notify).
    Run {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        workers: Option<usize>,
        #[arg(long, value_enum)]
        engine: Option<EngineArg>,
        #[arg(long)]
        no_pid_file: bool,
    },
    /// Start Vinnetou Web Server (foreground by default, or detached background daemon with -d).
    Start {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(short, long)]
        daemon: bool,
        #[arg(long)]
        workers: Option<usize>,
        #[arg(long, value_enum)]
        engine: Option<EngineArg>,
    },
    /// Stop a running Vinnetou daemon cleanly via Unix admin socket, PID file, or TCP API.
    Stop {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        pid_file: Option<PathBuf>,
    },
    /// Hot-reload configuration without dropping connections (via SIGHUP or Admin API).
    Reload {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        pid_file: Option<PathBuf>,
    },
    /// Reopen access and error log file descriptors (SIGUSR1 for logrotate).
    ReopenLogs {
        #[arg(long)]
        pid_file: Option<PathBuf>,
    },
    /// Validate Linux configuration, FHS drop-ins, and inspect active allocator/io_uring probe.
    Check {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
    /// Initialize server root (/etc/vinnetou), document root (/srv/www/vinnetou), and vinnetou.toml (or --user local layout).
    Init {
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Initialize an unprivileged user-local layout (~/.config/vinnetou & ~/.local/share/vinnetou/www on port 8080)
        #[arg(long)]
        user: bool,
        #[arg(long)]
        force: bool,
    },
    /// Install binary into PATH, initialize FHS layout & config, and register vinnetou.service.
    Install {
        /// Destination binary path in PATH
        #[arg(long, default_value = "/usr/local/bin/vinnetou")]
        bin_path: PathBuf,
        /// Target configuration file path
        #[arg(short, long, default_value = DEFAULT_CONFIG_PATH)]
        config: PathBuf,
        /// Enable and start vinnetou.service immediately without prompting
        #[arg(short = 'y', long)]
        yes: bool,
        /// Install unit files without running systemctl enable --now
        #[arg(long)]
        no_enable: bool,
        /// Overwrite existing config and starter index.html with defaults
        #[arg(long)]
        force: bool,
    },
    /// Completely uninstall Vinnetou (stops service, removes packages, binaries, FHS & user files).
    Uninstall {
        /// Skip interactive UNINSTALL confirmation prompt
        #[arg(short = 'y', long)]
        yes: bool,
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Password passed to any loaded OnUninstall guard module
        #[arg(long)]
        password: Option<String>,
    },
    /// Export the complete JSON Schema covering core config and all modules.
    Schema {
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run a quick HTTP smoke benchmark against a target URL.
    Bench {
        #[arg(short, long, default_value = "http://127.0.0.1:80/")]
        url: String,
        #[arg(short = 'n', long, default_value_t = 5000)]
        requests: usize,
        #[arg(short = 'c', long, default_value_t = 64)]
        concurrency: usize,
    },
    /// Generate and trust Vinnetou Local CA root certificate.
    Trust {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Remove Vinnetou Local CA root certificate from system trust store.
    Untrust {
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Transpile legacy Apache2 configuration into Vinnetou TOML.
    MigrateApache {
        #[arg(short, long)]
        input: PathBuf,
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Manage plugins configured in Vinnetou TOML.
    Plugin {
        #[arg(short, long)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: PluginCommands,
    },
}

#[derive(Subcommand, Debug)]
enum PluginCommands {
    List,
    Install { source: PathBuf },
    Enable { id: String },
    Disable { id: String },
    Remove { id: String },
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let reopen_signal = ReopenSignal::new();

    match cli.command {
        None => {
            let opts = LinuxRuntimeOptions::default();
            init_logging(opts.config_path.as_deref(), &reopen_signal);
            run_linux_server(opts, reopen_signal)?;
        }
        Some(Commands::Run {
            config,
            workers,
            engine,
            no_pid_file,
        }) => {
            let opts = LinuxRuntimeOptions {
                config_path: config,
                override_workers: workers,
                override_io_engine: engine.map(Into::into),
                write_pid_file: !no_pid_file,
            };
            init_logging(opts.config_path.as_deref(), &reopen_signal);
            run_linux_server(opts, reopen_signal)?;
        }
        Some(Commands::Start {
            config,
            daemon,
            workers,
            engine,
        }) => {
            if daemon {
                spawn_detached_daemon(
                    config.as_deref(),
                    workers,
                    engine.map(|e| match e {
                        EngineArg::Auto => "auto",
                        EngineArg::IoUring => "io-uring",
                        EngineArg::Tokio => "tokio",
                    }),
                )?;
                return Ok(());
            }
            let opts = LinuxRuntimeOptions {
                config_path: config,
                override_workers: workers,
                override_io_engine: engine.map(Into::into),
                write_pid_file: true,
            };
            init_logging(opts.config_path.as_deref(), &reopen_signal);
            run_linux_server(opts, reopen_signal)?;
        }
        Some(Commands::Check { config, json }) => {
            let resolved = resolve_linux_config(config.as_deref())?;
            let report = validate_config(&resolved.config);
            if json {
                let out = serde_json::json!({
                    "valid": report.is_valid(),
                    "primary_config": resolved.primary_path.as_ref().map(|p| p.display().to_string()),
                    "dropin_files": resolved.include_files.iter().map(|p| p.display().to_string()).collect::<Vec<_>>(),
                    "allocator": active_allocator_name(),
                    "io_uring_supported": probe_io_uring(),
                    "diagnostics": report.diagnostics,
                });
                println!("{}", serde_json::to_string_pretty(&out)?);
            } else {
                println!(
                    "Primary config : {}",
                    resolved
                        .primary_path
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "<in-memory FHS defaults>".to_string())
                );
                if !resolved.include_files.is_empty() {
                    println!("Drop-in files  : {}", resolved.include_files.len());
                    for f in &resolved.include_files {
                        println!("  - {}", f.display());
                    }
                }
                println!("Allocator      : {}", active_allocator_name());
                println!("io_uring probe : {}", probe_io_uring());
                println!("{}", report.format_pretty(false));
            }
            if !report.is_valid() {
                std::process::exit(1);
            }
        }
        Some(Commands::Init {
            config,
            user,
            force,
        }) => {
            cmd_init(config.as_deref(), user, force, true)?;
        }
        Some(Commands::Install {
            bin_path,
            config,
            yes,
            no_enable,
            force,
        }) => {
            cmd_install(&bin_path, &config, yes, no_enable, force)?;
        }
        Some(Commands::Uninstall {
            yes,
            config,
            password,
        }) => {
            cmd_uninstall(config.as_deref(), yes, password.as_deref())?;
        }
        Some(Commands::Stop { config, pid_file }) => {
            cmd_stop(config.as_deref(), pid_file.as_deref())?;
        }
        Some(Commands::Reload { config, pid_file }) => {
            cmd_reload(config.as_deref(), pid_file.as_deref())?;
        }
        Some(Commands::ReopenLogs { pid_file }) => {
            cmd_reopen_logs(pid_file.as_deref())?;
        }
        Some(Commands::Schema { output }) => {
            let schema = generate_full_json_schema(&[]);
            let pretty = serde_json::to_string_pretty(&schema)?;
            if let Some(out) = output {
                if let Some(parent) = out.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                std::fs::write(&out, pretty)?;
                println!("Wrote JSON schema to {}", out.display());
            } else {
                println!("{pretty}");
            }
        }
        Some(Commands::Bench {
            url,
            requests,
            concurrency,
        }) => {
            cmd_bench(&url, requests, concurrency)?;
        }
        Some(Commands::Trust { config }) => {
            let resolved = resolve_linux_config(config.as_deref())?;
            let ca = LocalCaManager::load_or_init(resolved.config.tls.local_ca)?;
            let outcome = TrustStoreInstaller::install_local_ca(&ca.ca_cert_path())?;
            println!("OS: {} — {}", outcome.os, outcome.message);
        }
        Some(Commands::Untrust { config }) => {
            let resolved = resolve_linux_config(config.as_deref())?;
            let outcome =
                TrustStoreInstaller::uninstall_local_ca(&resolved.config.tls.local_ca.common_name)?;
            println!("OS: {} — {}", outcome.os, outcome.message);
        }
        Some(Commands::MigrateApache { input, output }) => {
            let raw = std::fs::read_to_string(&input)?;
            let migrated = migrate_apache_config(&raw)?;
            for w in &migrated.warnings {
                eprintln!("[apache-migrate warning L{}] {}: {}", w.line, w.directive, w.reason);
            }
            if let Some(out) = output {
                std::fs::write(&out, &migrated.toml_output)?;
                println!("Wrote migrated TOML to {}", out.display());
            } else {
                println!("{}", migrated.toml_output);
            }
        }
        Some(Commands::Plugin { config, action }) => {
            let resolved = resolve_linux_config(config.as_deref())?;
            let telemetry = Arc::new(TelemetryRegistry::new());
            let mgr = PluginManager::new(telemetry);
            mgr.reload_from_config(&resolved.config.plugins)?;
            match action {
                PluginCommands::List => {
                    for p in mgr.list_plugins() {
                        println!("{} v{} [enabled={}]", p.id, p.version, p.enabled);
                    }
                }
                PluginCommands::Install { source } => {
                    let summary = mgr.install_from_path(&source)?;
                    let cfg_target = config
                        .clone()
                        .or_else(|| resolved.primary_path.clone())
                        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
                    let mut updated = resolved.config.clone();
                    updated.plugins.retain(|p| p.id != summary.id);
                    updated.plugins.push(vinnetou_config::PluginEntryConfig {
                        id: summary.id.clone(),
                        enabled: true,
                        path: Some(source.to_string_lossy().into_owned()),
                        lua_inline: None,
                        hooks: summary.hooks.clone(),
                        settings: serde_json::json!({}),
                    });
                    vinnetou_config::save_config_atomically(&cfg_target, &updated)?;
                    println!(
                        "Installed plugin '{}' v{} into {}",
                        summary.id,
                        summary.version,
                        cfg_target.display()
                    );
                }
                PluginCommands::Enable { id } => {
                    mgr.toggle_plugin(&id, true)?;
                    println!("Enabled plugin '{id}'");
                }
                PluginCommands::Disable { id } => {
                    mgr.toggle_plugin(&id, false)?;
                    println!("Disabled plugin '{id}'");
                }
                PluginCommands::Remove { id } => {
                    let removed = mgr.remove_plugin(&id)?;
                    println!("Removed plugin '{id}': {removed}");
                }
            }
        }
    }

    Ok(())
}

fn init_logging(config_path: Option<&Path>, reopen_signal: &ReopenSignal) {
    let resolved = resolve_linux_config(config_path).ok();
    let (level, error_log_path) = resolved
        .as_ref()
        .map(|r| {
            (
                r.config.observability.error_log.level.as_str(),
                r.config.observability.error_log.path.as_str(),
            )
        })
        .unwrap_or(("info", DEFAULT_ERROR_LOG));

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new(format!("vinnetou={level},info")));

    let trimmed = error_log_path.trim();
    let use_file = !trimmed.is_empty()
        && !trimmed.eq_ignore_ascii_case("stderr")
        && !trimmed.eq_ignore_ascii_case("stdout")
        && !trimmed.eq_ignore_ascii_case("off")
        && !trimmed.eq_ignore_ascii_case("none");

    let reopen_writer = if use_file {
        ReopenableLogWriter::open(trimmed, 64 * 1024, reopen_signal.clone()).ok()
    } else {
        None
    };

    match reopen_writer {
        Some(file_w) => {
            let _ = fmt().with_env_filter(filter).with_writer(file_w).try_init();
        }
        None => {
            let _ = fmt().with_env_filter(filter).try_init();
        }
    }
}

fn spawn_detached_daemon(
    config: Option<&Path>,
    workers: Option<usize>,
    engine: Option<&str>,
) -> anyhow::Result<()> {
    let abs_config: Option<PathBuf> = match config {
        Some(p) if p.is_relative() => Some(std::env::current_dir()?.join(p)),
        Some(p) => Some(p.to_path_buf()),
        None => None,
    };

    let mut resolved = resolve_linux_config(abs_config.as_deref())?;
    if let Some(w) = workers {
        resolved.config.server.workers = w;
    }
    if let Some(e) = engine {
        resolved.config.server.io_engine = match e {
            "auto" => IoEngineMode::Auto,
            "io-uring" | "io_uring" => IoEngineMode::IoUring,
            "tokio" => IoEngineMode::Tokio,
            other => anyhow::bail!("Unknown --engine value '{other}'"),
        };
    }
    let report = validate_config(&resolved.config);
    if !report.is_valid() {
        anyhow::bail!(
            "Refusing daemon start; configuration validation failed:\n{}",
            report.format_pretty(false)
        );
    }

    let exe = std::env::current_exe()?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("run");
    if let Some(ref c) = abs_config {
        cmd.arg("-c").arg(c);
    }
    if let Some(w) = workers {
        cmd.arg("--workers").arg(w.to_string());
    }
    if let Some(e) = engine {
        cmd.arg("--engine").arg(e);
    }
    cmd.stdin(std::process::Stdio::null());
    cmd.stdout(std::process::Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        use std::os::unix::net::UnixDatagram;
        use std::os::unix::process::CommandExt;

        let unique_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let wait_dir =
            std::env::temp_dir().join(format!(".vinnetou-start-{}-{unique_ns}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&wait_dir)?;
        let notify_sock_path = wait_dir.join("notify.sock");
        let err_path = wait_dir.join("startup.err");

        let notify_sock = UnixDatagram::bind(&notify_sock_path)?;
        notify_sock.set_read_timeout(Some(std::time::Duration::from_millis(50)))?;
        let err_file = std::fs::File::create(&err_path)?;

        cmd.env("NOTIFY_SOCKET", &notify_sock_path);
        cmd.stderr(std::process::Stdio::from(err_file));
        cmd.process_group(0);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                let _ = std::fs::remove_dir_all(&wait_dir);
                return Err(e.into());
            }
        };

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut buf = [0u8; 1024];
        loop {
            if let Ok(n) = notify_sock.recv(&mut buf) {
                let payload = String::from_utf8_lossy(&buf[..n]);
                if payload.contains("READY=1") {
                    let _ = std::fs::remove_dir_all(&wait_dir);
                    println!("Started vinnetou daemon (PID {})", child.id());
                    return Ok(());
                }
            }
            if let Some(status) = child.try_wait()? {
                let detail = std::fs::read_to_string(&err_path)
                    .unwrap_or_default()
                    .trim()
                    .to_string();
                let _ = std::fs::remove_dir_all(&wait_dir);
                if detail.is_empty() {
                    anyhow::bail!("vinnetou daemon exited prematurely with {status}");
                } else {
                    anyhow::bail!("vinnetou daemon exited prematurely with {status}: {detail}");
                }
            }
            if std::time::Instant::now() >= deadline {
                let _ = std::fs::remove_dir_all(&wait_dir);
                println!("Started vinnetou daemon (PID {})", child.id());
                return Ok(());
            }
        }
    }

    #[cfg(not(unix))]
    {
        cmd.stderr(std::process::Stdio::null());
        let child = cmd.spawn()?;
        println!("Started vinnetou daemon (PID {})", child.id());
        Ok(())
    }
}

fn render_systemd_unit(bin_path: &Path, config_path: &Path) -> String {
    let bin = bin_path.display();
    let cfg = config_path.display();
    format!(
        r#"[Unit]
Description=Vinnetou Web Server (High-Performance Rust Runtime)
Documentation=https://github.com/krystof-mach/vinnetou-web-server
After=network-online.target nss-lookup.target
Wants=network-online.target

[Service]
Type=notify
NotifyAccess=main
RuntimeDirectory=vinnetou
RuntimeDirectoryMode=0755
LimitNOFILE=524288
ExecStart={bin} run -c {cfg}
ExecReload={bin} reload -c {cfg}
Restart=on-failure
RestartSec=2s
TimeoutStartSec=30s
TimeoutStopSec=35s
KillMode=mixed
KillSignal=SIGTERM

[Install]
WantedBy=multi-user.target
"#
    )
}

fn render_logrotate_config(bin_path: &Path) -> String {
    let bin = bin_path.display();
    format!(
        r#"/var/log/vinnetou/*.log {{
    daily
    missingok
    rotate 14
    compress
    delaycompress
    notifempty
    create 0640 root root
    sharedscripts
    postrotate
        if [ -r /run/vinnetou/vinnetou.pid ]; then
            kill -USR1 "$(cat /run/vinnetou/vinnetou.pid)" 2>/dev/null || true
        elif [ -x {bin} ]; then
            {bin} reopen-logs >/dev/null 2>&1 || true
        fi
    endscript
}}
"#
    )
}

fn copy_binary_atomically(src: &Path, dst: &Path) -> anyhow::Result<()> {
    if let (Ok(cs), Ok(cd)) = (src.canonicalize(), dst.canonicalize()) {
        if cs == cd {
            return Ok(());
        }
    }
    if let Some(parent) = dst.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        dst.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("vinnetou"),
        std::process::id()
    );
    let tmp_path = dst.with_file_name(tmp_name);
    std::fs::copy(src, &tmp_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp_path, dst)?;
    Ok(())
}

fn cmd_install(
    bin_path: &Path,
    config_path: &Path,
    yes: bool,
    no_enable: bool,
    force: bool,
) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    if !rustix::process::geteuid().is_root()
        && (bin_path.starts_with("/usr") || config_path.starts_with("/etc"))
    {
        anyhow::bail!(
            "vinnetou install requires root privileges (re-run with: sudo ./vinnetou-linux-x86_64 install)"
        );
    }

    let current_exe = std::env::current_exe()?;
    copy_binary_atomically(&current_exe, bin_path)?;
    println!("Installed binary: {} (0755)", bin_path.display());

    cmd_init(Some(config_path), false, force, false)?;

    let resolved = resolve_linux_config(Some(config_path))?;
    let report = validate_config(&resolved.config);
    if !report.is_valid() {
        anyhow::bail!(
            "Configuration check failed:\n{}",
            report.format_pretty(false)
        );
    }

    let systemd_dir = Path::new("/etc/systemd/system");
    let unit_path = systemd_dir.join("vinnetou.service");
    std::fs::create_dir_all(systemd_dir)?;
    std::fs::write(&unit_path, render_systemd_unit(bin_path, config_path))?;
    println!("Installed systemd unit: {}", unit_path.display());

    let tmpfiles_dir = Path::new("/etc/tmpfiles.d");
    std::fs::create_dir_all(tmpfiles_dir)?;
    let tmpfiles_path = tmpfiles_dir.join("vinnetou.conf");
    std::fs::write(&tmpfiles_path, "d /run/vinnetou 0755 root root -\n")?;
    println!("Installed tmpfiles rule: {}", tmpfiles_path.display());

    let logrotate_dir = Path::new("/etc/logrotate.d");
    std::fs::create_dir_all(logrotate_dir)?;
    let logrotate_path = logrotate_dir.join("vinnetou");
    std::fs::write(&logrotate_path, render_logrotate_config(bin_path))?;

    let has_systemd = Path::new("/run/systemd/system").exists();
    if has_systemd {
        let reload_status = std::process::Command::new("systemctl")
            .arg("daemon-reload")
            .status();
        if let Ok(st) = reload_status {
            if st.success() {
                println!("Reloaded systemd daemon.");
            }
        }
        let should_enable = if no_enable {
            false
        } else if yes {
            true
        } else {
            use std::io::{IsTerminal, Write};
            if std::io::stdin().is_terminal() {
                print!("Enable and start vinnetou.service now? [Y/n]: ");
                let _ = std::io::stdout().flush();
                let mut answer = String::new();
                std::io::stdin().read_line(&mut answer).ok();
                let trimmed = answer.trim();
                trimmed.is_empty() || trimmed.eq_ignore_ascii_case("y") || trimmed.eq_ignore_ascii_case("yes")
            } else {
                false
            }
        };

        if should_enable {
            let status = std::process::Command::new("systemctl")
                .args(["enable", "--now", "vinnetou.service"])
                .status()?;
            if !status.success() {
                anyhow::bail!("systemctl enable --now vinnetou.service failed ({status})");
            }
        } else {
            println!("To enable and start Vinnetou: sudo systemctl enable --now vinnetou.service");
        }
    } else {
        println!(
            "systemd PID 1 not active here; unit files are ready. On a systemd host run:\n  sudo systemctl enable --now vinnetou.service"
        );
    }

    println!(
        "\nVinnetou installation summary:\n  Binary        : {}\n  Server root   : {DEFAULT_SERVER_ROOT}\n  Config        : {}\n  Drop-ins      : {DEFAULT_CONF_DIR}/*.toml, {DEFAULT_SITES_DIR}/*.toml\n  Document root : {DEFAULT_WWW_ROOT}\n  Logs          : {DEFAULT_LOG_DIR}\n  Runtime dir   : {DEFAULT_RUN_DIR}\n  Service       : {}\n\nManage service:\n  sudo systemctl status vinnetou.service\n  sudo systemctl reload vinnetou.service\n  sudo systemctl stop vinnetou.service",
        bin_path.display(),
        config_path.display(),
        unit_path.display()
    );
    Ok(())
}

fn cmd_uninstall(
    config: Option<&Path>,
    yes: bool,
    password: Option<&str>,
) -> anyhow::Result<()> {
    let resolved = resolve_linux_config(config).ok();
    let telemetry = Arc::new(TelemetryRegistry::new());
    let mgr = PluginManager::new(telemetry);
    if let Some(ref res) = resolved {
        if let Err(e) = mgr.reload_from_config(&res.config.plugins) {
            tracing::warn!("Could not load plugins while checking uninstall lock: {e}");
        }
    }

    let lock_mod = mgr.uninstall_lock_module();
    let headers = std::collections::BTreeMap::new();
    match mgr.authorize_uninstall(password, &headers)? {
        UninstallAuthDecision::Allowed => {}
        UninstallAuthDecision::Denied { status, reason } => {
            anyhow::bail!(
                "Uninstall locked by module '{}' (HTTP {status}): {reason}\nPass --password <PASSWORD> if unlocking via CLI.",
                lock_mod.unwrap_or_else(|| "on_uninstall".to_string())
            );
        }
        UninstallAuthDecision::ImmediateResponse { status, body } => {
            let msg = String::from_utf8_lossy(&body);
            anyhow::bail!("Uninstall blocked by module (HTTP {status}): {msg}");
        }
    }

    if !yes {
        use std::io::{IsTerminal, Write};
        if !std::io::stdin().is_terminal() {
            anyhow::bail!(
                "Refusing non-interactive uninstall without '--yes'. Re-run with: vinnetou uninstall --yes"
            );
        }
        eprintln!(
            "WARNING: This permanently removes Vinnetou binaries, services, /etc/vinnetou, /srv/www/vinnetou, /var/lib/vinnetou, /var/log/vinnetou, /run/vinnetou, and user-local vinnetou folders."
        );
        print!("Type UNINSTALL to confirm permanent removal: ");
        std::io::stdout().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if answer.trim() != "UNINSTALL" {
            anyhow::bail!("Uninstall cancelled.");
        }
    }

    let effective_cfg = config.map(PathBuf::from).or_else(|| {
        resolved
            .as_ref()
            .and_then(|r| r.primary_path.clone())
    });
    let pid_file = resolved
        .as_ref()
        .and_then(|r| r.config.server.pid_file.as_ref().map(PathBuf::from));
    let plan = UninstallPlan::for_current_process(effective_cfg, pid_file);
    run_linux_uninstall_now(&plan)?;
    #[cfg(target_os = "linux")]
    if !rustix::process::geteuid().is_root()
        && [
            DEFAULT_SERVER_ROOT,
            "/usr/local/bin/vinnetou",
            "/usr/bin/vinnetou",
        ]
        .iter()
        .any(|p| Path::new(p).exists())
    {
        println!(
            "Note: Ran without root — user-local Vinnetou files were removed. Run 'sudo vinnetou uninstall' to remove system files."
        );
    }
    println!("Vinnetou has been completely uninstalled from this system.");
    println!("Tip: Run 'hash -r' in existing shells to refresh the command PATH cache.");
    Ok(())
}

fn cmd_init(
    config: Option<&Path>,
    user_mode: bool,
    force: bool,
    show_install_hint: bool,
) -> anyhow::Result<()> {
    let custom_non_etc = config.is_some_and(|p| !p.starts_with(DEFAULT_SERVER_ROOT));
    if user_mode || custom_non_etc {
        let (cfg_dir, cfg_path, web_root) = match config {
            Some(p) => {
                let abs = if p.is_relative() {
                    std::env::current_dir()?.join(p)
                } else {
                    p.to_path_buf()
                };
                let base = abs
                    .parent()
                    .filter(|d| !d.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                let www = base.join("www");
                (base, abs, www)
            }
            None => {
                let home = std::env::var_os("HOME")
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                let base = home.join(".config").join("vinnetou");
                let www = home.join(".local").join("share").join("vinnetou").join("www");
                let cfg = base.join("vinnetou.toml");
                (base, cfg, www)
            }
        };

        for d in [
            cfg_dir.clone(),
            cfg_dir.join("conf.d"),
            cfg_dir.join("sites-enabled"),
            cfg_dir.join("data").join("acme"),
            cfg_dir.join("data").join("local-ca"),
            cfg_dir.join("logs"),
            cfg_dir.join("run"),
            web_root.clone(),
        ] {
            std::fs::create_dir_all(&d)?;
            println!("Ensured directory: {}", d.display());
        }

        let needs_cfg = if force || !cfg_path.exists() {
            true
        } else {
            std::fs::read_to_string(&cfg_path)
                .map(|s| is_effectively_empty_toml(&s))
                .unwrap_or(false)
        };
        if needs_cfg {
            std::fs::write(&cfg_path, user_local_template_toml(&cfg_dir, &web_root))?;
            println!("Wrote user-local config: {}", cfg_path.display());
        } else {
            println!(
                "Keeping existing config: {} (pass --force to overwrite)",
                cfg_path.display()
            );
        }

        let index = web_root.join("index.html");
        if force || !index.exists() {
            std::fs::write(&index, DEFAULT_INDEX_HTML)?;
            println!("Wrote default welcome page: {}", index.display());
        }

        println!(
            "User-local initialization complete:\n  Server root   : {}\n  Document root : {}\n  Config        : {}\n\nStart Vinnetou with:\n  vinnetou run -c {}\n  vinnetou start -d -c {}",
            cfg_dir.display(),
            web_root.display(),
            cfg_path.display(),
            cfg_path.display(),
            cfg_path.display()
        );
        return Ok(());
    }

    let config_path = config.unwrap_or_else(|| Path::new(DEFAULT_CONFIG_PATH));
    #[cfg(target_os = "linux")]
    if !rustix::process::geteuid().is_root() {
        anyhow::bail!(
            "Initializing system server root ({DEFAULT_SERVER_ROOT}) and document root ({DEFAULT_WWW_ROOT}) requires root privileges.\n\
             Run as root:\n  sudo ./vinnetou-linux-x86_64 init\n\
             Or initialize an unprivileged user-local setup instead:\n  ./vinnetou-linux-x86_64 init --user"
        );
    }

    let existed_non_empty = config_path.exists()
        && std::fs::read_to_string(config_path)
            .map(|s| !is_effectively_empty_toml(&s))
            .unwrap_or(false);
    bootstrap_fhs_layout(config_path, force)?;
    if force || !existed_non_empty {
        println!("Wrote production config: {}", config_path.display());
    } else {
        println!(
            "Keeping existing config: {} (pass --force to overwrite)",
            config_path.display()
        );
    }
    println!(
        "FHS initialization complete (server_root={DEFAULT_SERVER_ROOT}, document_root={DEFAULT_WWW_ROOT}, access_log={DEFAULT_ACCESS_LOG}, error_log={DEFAULT_ERROR_LOG}, pid={DEFAULT_PID_FILE}, admin_sock={DEFAULT_ADMIN_SOCK})."
    );
    if show_install_hint
        && !Path::new("/etc/systemd/system/vinnetou.service").exists()
        && !Path::new("/usr/lib/systemd/system/vinnetou.service").exists()
    {
        println!(
            "Tip: 'init' only prepares directories and config. Start directly with 'sudo vinnetou run' or register systemd service with:\n  sudo ./install.sh  (or: sudo ./vinnetou-linux-x86_64 install)"
        );
    }
    Ok(())
}

fn read_pid_from_file(pid_path: &Path) -> Option<i32> {
    let txt = std::fs::read_to_string(pid_path).ok()?;
    txt.trim().parse::<i32>().ok().filter(|&p| p > 0)
}

#[cfg(target_os = "linux")]
fn send_linux_signal(pid: i32, sig: rustix::process::Signal) -> Result<()> {
    use rustix::process::{kill_process, Pid};
    let Some(target) = Pid::from_raw(pid) else {
        return Err(VinnetouError::Config(format!("Invalid PID {pid}")));
    };
    kill_process(target, sig).map_err(|e| VinnetouError::Io(e.into()))
}

fn cmd_stop(config: Option<&Path>, pid_override: Option<&Path>) -> anyhow::Result<()> {
    let resolved = resolve_linux_config(config).ok();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;

    let sock_path = resolved
        .as_ref()
        .and_then(|r| r.config.admin_ui.unix_socket.clone())
        .or_else(|| Some(DEFAULT_ADMIN_SOCK.to_string()));
    let token = resolved
        .as_ref()
        .and_then(|r| r.config.admin_ui.auth_token.as_deref())
        .unwrap_or("");

    #[cfg(unix)]
    if let Some(ref s) = sock_path {
        if Path::new(s).exists()
            && rt
                .block_on(send_unix_admin_post(Path::new(s), "/api/v1/shutdown", token))
                .is_ok()
        {
            println!("Sent graceful shutdown via admin socket {s}");
            return Ok(());
        }
    }

    let pid_path = pid_override
        .map(PathBuf::from)
        .or_else(|| {
            resolved
                .as_ref()
                .and_then(|r| r.config.server.pid_file.as_ref().map(PathBuf::from))
        })
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PID_FILE));

    #[cfg(target_os = "linux")]
    if let Some(pid) = read_pid_from_file(&pid_path) {
        send_linux_signal(pid, rustix::process::Signal::TERM)?;
        println!("Sent SIGTERM to Vinnetou PID {pid}");
        return Ok(());
    }

    if let Some(ref r) = resolved {
        let addr = r.config.admin_ui.bind_addr.trim();
        if !addr.is_empty()
            && !addr.eq_ignore_ascii_case("unix")
            && rt
                .block_on(send_tcp_admin_post(addr, "/api/v1/shutdown", token))
                .is_ok()
        {
            println!("Sent graceful shutdown via Admin TCP {addr}");
            return Ok(());
        }
    }

    let _ = (read_pid_from_file(&pid_path), &sock_path);
    anyhow::bail!(
        "No running Vinnetou Linux instance found (checked socket, PID file {}, TCP)",
        pid_path.display()
    );
}

fn cmd_reload(config: Option<&Path>, pid_override: Option<&Path>) -> anyhow::Result<()> {
    let resolved = resolve_linux_config(config)?;
    let report = validate_config(&resolved.config);
    if !report.is_valid() {
        anyhow::bail!(
            "Refusing reload; config has errors:\n{}",
            report.format_pretty(false)
        );
    }

    let pid_path = pid_override
        .map(PathBuf::from)
        .or_else(|| resolved.config.server.pid_file.as_ref().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PID_FILE));

    #[cfg(target_os = "linux")]
    if let Some(pid) = read_pid_from_file(&pid_path) {
        send_linux_signal(pid, rustix::process::Signal::HUP)?;
        println!("Sent SIGHUP reload signal to Vinnetou PID {pid}");
        return Ok(());
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    #[cfg(unix)]
    if let Some(ref s) = resolved.config.admin_ui.unix_socket {
        let token = resolved.config.admin_ui.auth_token.as_deref().unwrap_or("");
        if Path::new(s).exists()
            && rt
                .block_on(send_unix_admin_post(Path::new(s), "/api/v1/reload", token))
                .is_ok()
        {
            println!("Sent hot reload via admin socket {s}");
            return Ok(());
        }
    }

    let _ = (read_pid_from_file(&pid_path), &rt);
    anyhow::bail!(
        "Could not signal running Vinnetou instance (checked PID file {})",
        pid_path.display()
    );
}

fn cmd_reopen_logs(pid_override: Option<&Path>) -> anyhow::Result<()> {
    let pid_path = pid_override
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(DEFAULT_PID_FILE));

    #[cfg(target_os = "linux")]
    if let Some(pid) = read_pid_from_file(&pid_path) {
        send_linux_signal(pid, rustix::process::Signal::USR1)?;
        println!("Sent SIGUSR1 log-reopen signal to Vinnetou PID {pid}");
        return Ok(());
    }

    let _ = read_pid_from_file(&pid_path);
    anyhow::bail!("PID file {} not found or not on Linux", pid_path.display());
}

#[cfg(unix)]
async fn send_unix_admin_post(sock: &Path, path: &str, token: &str) -> Result<()> {
    let mut stream = tokio::net::UnixStream::connect(sock).await?;
    let auth_hdr = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {token}\r\n")
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\n{auth_hdr}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await?;
    if resp.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(VinnetouError::Config(format!("Admin socket returned: {resp}")))
    }
}

async fn send_tcp_admin_post(addr: &str, path: &str, token: &str) -> Result<()> {
    let mut stream = tokio::net::TcpStream::connect(addr).await?;
    let auth_hdr = if token.is_empty() {
        String::new()
    } else {
        format!("Authorization: Bearer {token}\r\n")
    };
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{auth_hdr}Content-Length: 0\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).await?;
    let mut resp = String::new();
    stream.read_to_string(&mut resp).await?;
    if resp.starts_with("HTTP/1.1 200") {
        Ok(())
    } else {
        Err(VinnetouError::Config(format!("Admin endpoint returned: {resp}")))
    }
}

fn cmd_bench(url: &str, requests: usize, concurrency: usize) -> anyhow::Result<()> {
    let stripped = url.strip_prefix("http://").ok_or_else(|| {
        anyhow::anyhow!("Built-in quick bench supports plain http:// URLs (got {url})")
    })?;
    let (host_port, path) = match stripped.split_once('/') {
        Some((hp, p)) => (hp.to_string(), format!("/{p}")),
        None => (stripped.to_string(), "/".to_string()),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let req_bytes: Arc<[u8]> = Arc::from(
        format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: keep-alive\r\n\r\n")
            .into_bytes(),
    );

    let per_worker = (requests / concurrency.max(1)).max(1);
    let started = std::time::Instant::now();
    let ok_count = rt.block_on(async move {
        let mut tasks = Vec::with_capacity(concurrency.max(1));
        for _ in 0..concurrency.max(1) {
            let hp = host_port.clone();
            let raw = Arc::clone(&req_bytes);
            tasks.push(tokio::spawn(async move {
                let mut ok = 0usize;
                let Ok(mut stream) = tokio::net::TcpStream::connect(&hp).await else {
                    return 0;
                };
                let _ = stream.set_nodelay(true);
                let mut buf = vec![0u8; 8192];
                for _ in 0..per_worker {
                    if stream.write_all(&raw).await.is_err() {
                        break;
                    }
                    match stream.read(&mut buf).await {
                        Ok(n) if n > 0 => ok += 1,
                        _ => break,
                    }
                }
                ok
            }));
        }
        let mut sum = 0usize;
        for t in tasks {
            if let Ok(v) = t.await {
                sum += v;
            }
        }
        sum
    });
    let secs = started.elapsed().as_secs_f64().max(0.0001);
    println!(
        "Completed {ok_count} responses in {:.3}s ({:.1} req/s)",
        secs,
        ok_count as f64 / secs
    );
    Ok(())
}
