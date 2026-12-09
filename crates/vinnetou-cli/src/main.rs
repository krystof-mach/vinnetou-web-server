#![forbid(unsafe_code)]
//! Vinnetou CLI Entrypoint (`start`, `check`, `reload`, `plugin`, `trust`, `untrust`, `migrate-apache`, `bench`, `schema`).

mod logger;

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::watch;
use tracing_subscriber::EnvFilter;
use vinnetou_config::{
    generate_full_json_schema, migrate_apache_config, validate_config, VinnetouConfig,
};
use vinnetou_core::{OfflineLicenseVerifier, RuntimeGeneration, TelemetryRegistry};
use vinnetou_http::{loopback_ip, VinnetouServer};
use vinnetou_plugins::{
    build_vpkg, scaffold_plugin_project, write_vpkg_file, PluginManager,
};
use vinnetou_sdk::{PluginManifest, PluginRuntimeKind};
use vinnetou_tls::{DynamicSniResolver, TrustStoreInstaller};
use vinnetou_ui::{serve_admin_ui, AdminUiState, RuntimeControlBridge};

#[derive(Parser)]
#[command(
    name = "vinnetou",
    version,
    about = "Vinnetou — Memory-safe, ultra-high-performance Rust Web Server, Reverse Proxy & Control Plane"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the Vinnetou HTTP/HTTPS/HTTP3 server and local Web GUI (detached background daemon by default)
    Start {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
        #[arg(long)]
        no_ui: bool,
        /// Keep attached to the current terminal instead of detaching into the background
        #[arg(short, long)]
        foreground: bool,
    },
    /// Run Vinnetou attached to the foreground terminal (alias for `start --foreground`)
    Run {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
        #[arg(long)]
        no_ui: bool,
    },
    /// Gracefully stop the running Vinnetou background daemon via the Admin API
    Stop {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin_url: String,
        #[arg(long)]
        token: Option<String>,
    },
    /// Validate vinnetou.toml syntax, upstreams, regexes, and TLS paths
    Check {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
    },
    /// Gracefully hot-reload configuration via the running local Admin API
    Reload {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
        #[arg(long, default_value = "http://127.0.0.1:9090")]
        admin_url: String,
        #[arg(long)]
        token: Option<String>,
    },
    /// Manage Wasm & Lua .vpkg plugins
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },
    /// Install the Vinnetou Local Root CA into the OS trust store (warning-free local HTTPS)
    Trust {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
    },
    /// Remove the Vinnetou Local Root CA from the OS trust store
    Untrust {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
    },
    /// Transpile an Apache2 config (apache2.conf / vhost / .htaccess) to vinnetou.toml
    MigrateApache {
        input: PathBuf,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Run a built-in concurrent latency and throughput benchmark against the Vinnetou pipeline
    Bench {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
        #[arg(short = 'n', long, default_value_t = 5000)]
        requests: usize,
        #[arg(short = 'j', long, default_value_t = 32)]
        concurrency: usize,
        /// Optional HTTP/1.1 target URL (e.g. http://127.0.0.1:18081/) to benchmark any external server with the identical TCP Keep-Alive harness
        #[arg(long)]
        url: Option<String>,
    },
    /// Export the complete JSON Schema (schemars) for VinnetouConfig
    Schema {
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum PluginCommands {
    /// Install a .vpkg, .wasm, or .lua plugin and register it
    Install {
        source: PathBuf,
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
    },
    /// Remove a plugin from active config
    Remove {
        id: String,
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
    },
    /// List configured plugins
    List {
        #[arg(short, long, default_value = "vinnetou.toml")]
        config: PathBuf,
    },
    /// Scaffold a new community Wasm or Lua plugin project
    Create {
        name: String,
        #[arg(long, value_enum, default_value_t = CliPluginRuntime::Wasm)]
        runtime: CliPluginRuntime,
        #[arg(long, default_value = ".")]
        dir: PathBuf,
    },
    /// Pack a plugin directory (with plugin.toml) into a self-contained .vpkg file
    Pack {
        plugin_dir: PathBuf,
        #[arg(short, long)]
        out: PathBuf,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliPluginRuntime {
    Wasm,
    Lua,
}

struct ServerControlBridge {
    server: Arc<VinnetouServer>,
    shutdown_tx: watch::Sender<bool>,
}

impl RuntimeControlBridge for ServerControlBridge {
    fn current_generation(&self) -> RuntimeGeneration {
        self.server.runtime.load().generation.clone()
    }

    fn hot_reload(&self, new_config: VinnetouConfig, reason: &str) -> vinnetou_core::Result<RuntimeGeneration> {
        self.server.hot_reload(new_config, reason)
    }

    fn request_shutdown(&self) {
        let tx = self.shutdown_tx.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                // Allow the HTTP 200 response to flush before closing listeners.
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                let _ = tx.send(true);
            });
        } else {
            let _ = tx.send(true);
        }
    }
}

fn main() -> Result<()> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt().with_env_filter(filter).init();

    let cli = Cli::parse();
    let requested_workers = match &cli.command {
        Some(Commands::Start { config, .. })
        | Some(Commands::Run { config, .. })
        | Some(Commands::Bench { config, .. }) => load_or_default_config(config)
            .map(|c| c.server.workers)
            .unwrap_or(0),
        None => load_or_default_config(&PathBuf::from("vinnetou.toml"))
            .map(|c| c.server.workers)
            .unwrap_or(0),
        _ => 0,
    };

    let mut rt_builder = tokio::runtime::Builder::new_multi_thread();
    rt_builder.enable_all();
    if requested_workers > 0 {
        rt_builder.worker_threads(requested_workers);
    }
    let rt = rt_builder.build().context("Failed to build Tokio runtime")?;
    rt.block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> Result<()> {
    match cli.command {
        None => cmd_start(PathBuf::from("vinnetou.toml"), false, false).await,
        Some(Commands::Start {
            config,
            no_ui,
            foreground,
        }) => cmd_start(config, no_ui, foreground).await,
        Some(Commands::Run { config, no_ui }) => cmd_start(config, no_ui, true).await,
        Some(Commands::Stop {
            config,
            admin_url,
            token,
        }) => cmd_stop(&config, &admin_url, token).await,
        Some(Commands::Check { config }) => cmd_check(&config),
        Some(Commands::Reload {
            config,
            admin_url,
            token,
        }) => cmd_reload(&config, &admin_url, token).await,
        Some(Commands::Plugin { action }) => cmd_plugin(action),
        Some(Commands::Trust { config }) => cmd_trust(&config),
        Some(Commands::Untrust { config }) => cmd_untrust(&config),
        Some(Commands::MigrateApache { input, out }) => cmd_migrate_apache(&input, out.as_deref()),
        Some(Commands::Bench {
            config,
            requests,
            concurrency,
            url,
        }) => cmd_bench(&config, requests, concurrency, url.as_deref()).await,
        Some(Commands::Schema { out }) => cmd_schema(out.as_deref()),
    }
}

fn load_or_default_config(path: &PathBuf) -> Result<VinnetouConfig> {
    if path.exists() {
        VinnetouConfig::load_from_file(path)
            .map_err(|e| anyhow::anyhow!("{e}"))
    } else {
        tracing::warn!(
            "Config file '{}' not found; using secure-by-default configuration",
            path.display()
        );
        Ok(VinnetouConfig::default())
    }
}

fn anchor_working_dir(config_path: &PathBuf) {
    // When launched via double-click or without args, anchor to the executable's directory
    // if the current working directory has no vinnetou.toml.
    if config_path == std::path::Path::new("vinnetou.toml") && !config_path.exists() {
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                if exe_dir.join("vinnetou.toml").exists()
                    || std::env::current_dir()
                        .map(|cwd| cwd.to_string_lossy().to_ascii_lowercase().contains("\\system32"))
                        .unwrap_or(false)
                {
                    let _ = std::env::set_current_dir(exe_dir);
                }
            }
        }
    }
}

fn probe_loopback_addr(cfg: &VinnetouConfig) -> Result<std::net::SocketAddr> {
    let raw = if cfg.admin_ui.enabled {
        cfg.admin_ui.bind_addr.as_str()
    } else {
        cfg.server.listen.as_str()
    };
    let mut addr: std::net::SocketAddr = raw
        .parse()
        .with_context(|| format!("Invalid socket address '{raw}' in configuration"))?;
    match addr.ip() {
        std::net::IpAddr::V4(ip) if ip.is_unspecified() => {
            addr.set_ip(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST));
        }
        std::net::IpAddr::V6(ip) if ip.is_unspecified() => {
            addr.set_ip(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST));
        }
        _ => {}
    }
    Ok(addr)
}

fn spawn_background_daemon(
    config_path: &PathBuf,
    cfg: &VinnetouConfig,
    no_ui: bool,
) -> Result<()> {
    let probe_addr = probe_loopback_addr(cfg)?;
    if std::net::TcpStream::connect_timeout(&probe_addr, std::time::Duration::from_millis(150))
        .is_ok()
    {
        println!("============================================================");
        println!(
            "  Vinnetou Web Server v{} is already running in the background.",
            env!("CARGO_PKG_VERSION")
        );
        println!("  HTTP:          http://{}", cfg.server.listen);
        if let Some(ref https) = cfg.server.https_listen {
            println!("  HTTPS:         https://{https}");
        }
        if cfg.admin_ui.enabled {
            println!("  Control Plane: http://{}", cfg.admin_ui.bind_addr);
        }
        println!("  Stop via Dashboard 'Shutdown' button or: vinnetou stop");
        println!("============================================================");
        return Ok(());
    }

    let log_out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open("vinnetou.log")
        .context("Failed to open vinnetou.log for daemon output")?;
    let log_err = log_out
        .try_clone()
        .context("Failed to clone vinnetou.log file handle")?;

    let exe = std::env::current_exe().context("Failed to resolve current executable path")?;
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("start")
        .arg("--foreground")
        .arg("-c")
        .arg(config_path);
    if no_ui {
        cmd.arg("--no-ui");
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::from(log_out))
        .stderr(std::process::Stdio::from(log_err));

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
    }

    let mut child = cmd
        .spawn()
        .context("Failed to spawn Vinnetou background daemon")?;
    let pid = child.id();
    let _ = std::fs::write("vinnetou.pid", format!("{pid}\n"));

    for _ in 0..25 {
        if let Some(status) = child.try_wait()? {
            let _ = std::fs::remove_file("vinnetou.pid");
            bail!(
                "Background daemon exited early with {status}. Check vinnetou.log for details."
            );
        }
        if std::net::TcpStream::connect_timeout(&probe_addr, std::time::Duration::from_millis(100))
            .is_ok()
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    println!("============================================================");
    println!(
        "  Vinnetou Web Server v{} (Background Daemon Active)",
        env!("CARGO_PKG_VERSION")
    );
    println!("  PID:           {pid} (vinnetou.pid)");
    println!("  HTTP:          http://{}", cfg.server.listen);
    if let Some(ref https) = cfg.server.https_listen {
        println!("  HTTPS:         https://{https}");
    }
    if cfg.admin_ui.enabled {
        println!("  Control Plane: http://{}", cfg.admin_ui.bind_addr);
    }
    println!("  Daemon Log:    vinnetou.log");
    println!("  You can safely close this terminal window.");
    println!("  Stop via Dashboard 'Shutdown' button or: vinnetou stop");
    println!("============================================================");
    Ok(())
}

async fn cmd_start(config_path: PathBuf, no_ui: bool, foreground: bool) -> Result<()> {
    anchor_working_dir(&config_path);

    if !config_path.exists() {
        let mut default_cfg = VinnetouConfig::default();
        if let Some(vh) = default_cfg.vhosts.first_mut() {
            if vh.routes.is_empty() {
                vh.routes.push(vinnetou_config::RouteConfig {
                    path: "/healthz".into(),
                    methods: vec!["GET".into()],
                    handler: vinnetou_config::RouteHandlerConfig::Respond {
                        status: 200,
                        body: "{\"status\":\"ok\",\"server\":\"vinnetou\"}".into(),
                        content_type: Some("application/json".into()),
                    },
                    rewrites: Vec::new(),
                    headers: Vec::new(),
                    security: None,
                    cors: None,
                    cache_ttl_secs: None,
                    lua_script: None,
                });
            }
        }
        vinnetou_config::save_config_atomically(&config_path, &default_cfg)?;
        tracing::info!(
            "Generated default standalone configuration at '{}'",
            config_path.display()
        );
    }

    let mut cfg = load_or_default_config(&config_path)?;
    if no_ui {
        cfg.admin_ui.enabled = false;
    }

    if cfg
        .vhosts
        .iter()
        .any(|v| v.root_dir.as_deref() == Some("./public"))
    {
        let pub_index = std::path::Path::new("./public/index.html");
        if !pub_index.exists() {
            let _ = std::fs::create_dir_all("./public");
            let _ = std::fs::write(
                pub_index,
                concat!(
                    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
                    "<title>Vinnetou Web Server</title><style>",
                    "body{font-family:system-ui,sans-serif;background:#090d16;color:#e2e8f0;display:grid;place-items:center;min-height:100vh;margin:0}",
                    ".box{max-width:640px;padding:2rem;background:#141d2f;border:1px solid #24324a;border-radius:10px}",
                    "h1{margin:0 0 .5rem;color:#f8fafc}code{background:#090d16;padding:.15rem .4rem;border-radius:4px;color:#93c5fd}",
                    "</style></head><body><div class=\"box\"><h1>Vinnetou HTTP &amp; Reverse Proxy Server</h1>",
                    "<p>Standalone instance running. Control Plane GUI: <code>http://127.0.0.1:9090</code></p>",
                    "</div></body></html>"
                ),
            );
            tracing::info!("Created default static landing page at ./public/index.html");
        }
    }

    let report = validate_config(&cfg);
    if !report.is_valid() {
        eprintln!("{}", report.format_pretty(true));
        bail!("Configuration validation failed");
    }
    if report.warning_count() > 0 {
        eprintln!("{}", report.format_pretty(true));
    }

    if !foreground {
        return spawn_background_daemon(&config_path, &cfg, no_ui);
    }

    let _ = std::fs::write("vinnetou.pid", format!("{}\n", std::process::id()));

    println!("============================================================");
    println!("  Vinnetou Web Server v{}", env!("CARGO_PKG_VERSION"));
    println!("  HTTP:          http://{}", cfg.server.listen);
    if let Some(ref https) = cfg.server.https_listen {
        println!("  HTTPS:         https://{https}");
    }
    if cfg.admin_ui.enabled {
        println!("  Control Plane: http://{}", cfg.admin_ui.bind_addr);
    }
    println!("  Press Ctrl+C to stop.");
    println!("============================================================");

    let telemetry = Arc::new(TelemetryRegistry::new());
    let tls_resolver = Arc::new(DynamicSniResolver::from_config(&cfg)?);
    let plugins = Arc::new(PluginManager::new(Arc::clone(&telemetry)));

    if let (Some(ref key), Some(ref pub_b64)) = (&cfg.license.key, &cfg.license.public_key_b64) {
        if let Ok(verifier) = OfflineLicenseVerifier::from_base64(pub_b64) {
            if let Ok(verified) = verifier.verify_license_key(key) {
                tracing::info!(
                    "Verified offline Pro license for '{}' ({:?})",
                    verified.payload.customer_org,
                    verified.payload.tier
                );
                plugins.set_license_verifier(Some(verifier));
                plugins.set_active_license(Some(verified));
            }
        }
    }
    plugins.reload_from_config(&cfg.plugins)?;

    let log_tx = logger::spawn_access_logger(cfg.observability.access_log.clone());
    let server = Arc::new(VinnetouServer::new(
        cfg.clone(),
        Arc::clone(&tls_resolver),
        Arc::clone(&plugins),
        Arc::clone(&telemetry),
        Some(log_tx),
    )?);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    if cfg.admin_ui.enabled {
        let ui_state = Arc::new(AdminUiState {
            config_path: config_path.clone(),
            config: RwLock::new(cfg.clone()),
            telemetry: Arc::clone(&telemetry),
            tls_resolver: Arc::clone(&tls_resolver),
            plugins: Arc::clone(&plugins),
            bridge: Some(Arc::new(ServerControlBridge {
                server: Arc::clone(&server),
                shutdown_tx: shutdown_tx.clone(),
            })),
        });
        let ui_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            if let Err(e) = serve_admin_ui(ui_state, ui_shutdown).await {
                tracing::error!("Admin UI server error: {e}");
            }
        });
    }

    let srv_handle = tokio::spawn({
        let srv = Arc::clone(&server);
        let rx = shutdown_rx.clone();
        async move { srv.serve_forever(rx).await }
    });

    let mut main_shutdown_rx = shutdown_rx.clone();
    #[cfg(unix)]
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("Failed to register SIGTERM handler")?;

    #[cfg(unix)]
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res.context("Failed to listen for Ctrl+C signal")?;
            tracing::info!("Graceful shutdown requested via Ctrl+C...");
        }
        _ = sigterm.recv() => {
            tracing::info!("Graceful shutdown requested via SIGTERM...");
        }
        _ = async {
            while !*main_shutdown_rx.borrow() {
                if main_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {
            tracing::info!("Graceful shutdown requested via Control Plane...");
        }
    }

    #[cfg(not(unix))]
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            res.context("Failed to listen for Ctrl+C signal")?;
            tracing::info!("Graceful shutdown requested via Ctrl+C...");
        }
        _ = async {
            while !*main_shutdown_rx.borrow() {
                if main_shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        } => {
            tracing::info!("Graceful shutdown requested via Control Plane...");
        }
    }
    let _ = shutdown_tx.send(true);
    let _ = srv_handle.await;
    let _ = std::fs::remove_file("vinnetou.pid");
    Ok(())
}

async fn cmd_stop(config_path: &PathBuf, admin_url: &str, token: Option<String>) -> Result<()> {
    anchor_working_dir(config_path);

    let file_cfg = if config_path.exists() {
        VinnetouConfig::load_from_file(config_path).ok()
    } else {
        None
    };

    let effective_admin = if admin_url == "http://127.0.0.1:9090" {
        file_cfg
            .as_ref()
            .map(|c| c.admin_ui.bind_addr.clone())
            .unwrap_or_else(|| "127.0.0.1:9090".into())
    } else {
        admin_url.to_string()
    };
    let effective_token = token.or_else(|| file_cfg.and_then(|c| c.admin_ui.auth_token));

    let host_port_raw = effective_admin
        .strip_prefix("http://")
        .unwrap_or(&effective_admin)
        .trim_end_matches('/');
    let host_port = match host_port_raw.parse::<std::net::SocketAddr>() {
        Ok(mut addr) => {
            if addr.ip().is_unspecified() {
                let loopback = if addr.is_ipv6() {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                } else {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                };
                addr.set_ip(loopback);
            }
            addr.to_string()
        }
        Err(_) => host_port_raw.to_string(),
    };

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(&host_port),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Timed out connecting to Admin UI at {host_port}"))?
    .with_context(|| format!("Could not connect to running Admin UI at {host_port}"))?;
    let mut req = format!(
        "POST /api/v1/shutdown HTTP/1.1\r\nHost: {host_port}\r\nContent-Length: 0\r\nConnection: close\r\n"
    );
    if let Some(tok) = effective_token {
        req.push_str(&format!("X-Vinnetou-Token: {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    let mut resp = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(15), stream.read_to_end(&mut resp))
        .await
        .map_err(|_| anyhow::anyhow!("Timed out waiting for shutdown response from {host_port}"))??;
    let resp_str = String::from_utf8_lossy(&resp);
    if !resp_str.starts_with("HTTP/1.1 200") && !resp_str.starts_with("HTTP/1.0 200") {
        bail!("Shutdown request failed:\n{resp_str}");
    }

    for _ in 0..20 {
        if tokio::net::TcpStream::connect(&host_port).await.is_err() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    let _ = std::fs::remove_file("vinnetou.pid");
    println!("Vinnetou background daemon stopped.");
    Ok(())
}

fn cmd_check(config_path: &PathBuf) -> Result<()> {
    let cfg = VinnetouConfig::load_from_file(config_path)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let report = validate_config(&cfg);
    println!("{}", report.format_pretty(true));
    if !report.is_valid() {
        bail!("Configuration check failed with {} error(s)", report.error_count());
    }
    Ok(())
}

async fn cmd_reload(config_path: &PathBuf, admin_url: &str, token: Option<String>) -> Result<()> {
    anchor_working_dir(config_path);

    let raw_toml = std::fs::read_to_string(config_path)
        .with_context(|| format!("Unable to read '{}'", config_path.display()))?;
    let cfg = VinnetouConfig::load_from_file(config_path)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    let report = validate_config(&cfg);
    if !report.is_valid() {
        eprintln!("{}", report.format_pretty(true));
        bail!("Aborting reload due to invalid config");
    }

    let effective_admin = if admin_url == "http://127.0.0.1:9090" {
        cfg.admin_ui.bind_addr.clone()
    } else {
        admin_url.to_string()
    };
    let effective_token = token.or_else(|| cfg.admin_ui.auth_token.clone());

    let host_port_raw = effective_admin
        .strip_prefix("http://")
        .unwrap_or(&effective_admin)
        .trim_end_matches('/');
    let host_port = match host_port_raw.parse::<std::net::SocketAddr>() {
        Ok(mut addr) => {
            if addr.ip().is_unspecified() {
                let loopback = if addr.is_ipv6() {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                } else {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                };
                addr.set_ip(loopback);
            }
            addr.to_string()
        }
        Err(_) => host_port_raw.to_string(),
    };

    let payload = serde_json::json!({ "raw_toml": raw_toml });
    let body = serde_json::to_vec(&payload)?;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stream = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        tokio::net::TcpStream::connect(&host_port),
    )
    .await
    .map_err(|_| anyhow::anyhow!("Timed out connecting to Admin UI at {host_port}"))?
    .with_context(|| format!("Could not connect to running Admin UI at {host_port}"))?;
    let mut req = format!(
        "PUT /api/v1/config HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    if let Some(tok) = effective_token {
        req.push_str(&format!("X-Vinnetou-Token: {tok}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;
    stream.write_all(&body).await?;

    let mut resp = Vec::new();
    tokio::time::timeout(std::time::Duration::from_secs(15), stream.read_to_end(&mut resp))
        .await
        .map_err(|_| anyhow::anyhow!("Timed out waiting for reload response from {host_port}"))??;
    let resp_str = String::from_utf8_lossy(&resp);
    if !resp_str.starts_with("HTTP/1.1 200") && !resp_str.starts_with("HTTP/1.0 200") {
        bail!("Hot-reload failed:\n{resp_str}");
    }
    println!("{resp_str}");
    Ok(())
}

fn cmd_plugin(action: PluginCommands) -> Result<()> {
    match action {
        PluginCommands::Create { name, runtime, dir } => {
            let kind = match runtime {
                CliPluginRuntime::Wasm => PluginRuntimeKind::Wasm,
                CliPluginRuntime::Lua => PluginRuntimeKind::Lua,
            };
            let created = scaffold_plugin_project(&dir, &name, kind)?;
            println!("Scaffolded Vinnetou plugin project at {}", created.display());
            Ok(())
        }
        PluginCommands::Pack { plugin_dir, out } => {
            let manifest_str = std::fs::read_to_string(plugin_dir.join("plugin.toml"))?;
            let manifest: PluginManifest = toml::from_str(&manifest_str)?;
            let payload_bytes = std::fs::read(plugin_dir.join(&manifest.entry_file))?;
            let pkg = build_vpkg(&manifest, &payload_bytes, None)?;
            write_vpkg_file(&out, &pkg)?;
            println!("Packed {} into {}", manifest.id, out.display());
            Ok(())
        }
        PluginCommands::List { config } => {
            let cfg = load_or_default_config(&config)?;
            if cfg.plugins.is_empty() {
                println!("No plugins configured in {}", config.display());
            } else {
                for p in &cfg.plugins {
                    println!(
                        "- {} (enabled={}, path={:?})",
                        p.id, p.enabled, p.path
                    );
                }
            }
            Ok(())
        }
        PluginCommands::Install { source, config } => {
            let mut cfg = load_or_default_config(&config)?;
            let telemetry = Arc::new(TelemetryRegistry::new());
            let mgr = PluginManager::new(telemetry);
            let summary = mgr.install_from_path(&source)?;
            cfg.plugins.retain(|p| p.id != summary.id);
            cfg.plugins.push(vinnetou_config::PluginEntryConfig {
                id: summary.id.clone(),
                enabled: true,
                path: Some(source.to_string_lossy().into_owned()),
                lua_inline: None,
                hooks: summary.hooks.clone(),
                settings: serde_json::json!({}),
            });
            vinnetou_config::save_config_atomically(&config, &cfg)?;
            println!("Installed and registered plugin '{}'", summary.id);
            Ok(())
        }
        PluginCommands::Remove { id, config } => {
            let mut cfg = load_or_default_config(&config)?;
            let before = cfg.plugins.len();
            cfg.plugins.retain(|p| p.id != id);
            if cfg.plugins.len() == before {
                bail!("Plugin '{id}' not found in {}", config.display());
            }
            vinnetou_config::save_config_atomically(&config, &cfg)?;
            println!("Removed plugin '{id}' from {}", config.display());
            Ok(())
        }
    }
}

fn cmd_trust(config_path: &PathBuf) -> Result<()> {
    let cfg = load_or_default_config(config_path)?;
    let ca = vinnetou_tls::LocalCaManager::load_or_init(cfg.tls.local_ca)?;
    let outcome = TrustStoreInstaller::install_local_ca(&ca.ca_cert_path())?;
    println!("OS: {}", outcome.os);
    println!("Status: {}", outcome.message);
    println!("Command: {}", outcome.command_ran);
    if !outcome.executed {
        println!("\nManual instructions:\n{}", TrustStoreInstaller::manual_instructions(&ca.ca_cert_path()));
    }
    Ok(())
}

fn cmd_untrust(config_path: &PathBuf) -> Result<()> {
    let cfg = load_or_default_config(config_path)?;
    let outcome = TrustStoreInstaller::uninstall_local_ca(&cfg.tls.local_ca.common_name)?;
    println!("OS: {}", outcome.os);
    println!("Status: {}", outcome.message);
    println!("Command: {}", outcome.command_ran);
    Ok(())
}

fn cmd_migrate_apache(input: &PathBuf, out: Option<&std::path::Path>) -> Result<()> {
    let src = std::fs::read_to_string(input)
        .with_context(|| format!("Failed to read Apache config '{}'", input.display()))?;
    let res = migrate_apache_config(&src)?;
    if let Some(out_path) = out {
        std::fs::write(out_path, &res.toml_output)?;
        println!(
            "Migrated {} Apache directives -> {} ({} warning(s))",
            res.converted_directives,
            out_path.display(),
            res.warnings.len()
        );
    } else {
        println!("{}", res.toml_output);
    }
    for w in &res.warnings {
        eprintln!("warning[line {}]: {} ({})", w.line, w.reason, w.directive);
    }
    Ok(())
}

async fn cmd_bench(
    config_path: &PathBuf,
    requests: usize,
    concurrency: usize,
    external_url: Option<&str>,
) -> Result<()> {
    if let Some(raw_url) = external_url {
        let trimmed = raw_url.trim();
        let after_scheme = trimmed
            .strip_prefix("http://")
            .ok_or_else(|| anyhow::anyhow!("--url only supports plain http:// URLs, got '{trimmed}'"))?;
        let (host_port, path_part) = match after_scheme.split_once('/') {
            Some((hp, rest)) => (hp, format!("/{rest}")),
            None => (after_scheme, "/".to_string()),
        };
        let addr = if host_port.contains(':') {
            host_port.to_string()
        } else {
            format!("{host_port}:80")
        };
        println!("=== Vinnetou HTTP/1.1 Keep-Alive External Target Benchmark ===");
        let label = format!("[Live TCP HTTP/1.1 Keep-Alive -> {trimmed}]");
        return run_live_tcp_bench(&label, &addr, host_port, &path_part, requests, concurrency).await;
    }

    anchor_working_dir(config_path);
    let mut cfg = load_or_default_config(config_path)?;
    cfg.observability.access_log.enabled = false;
    let telemetry = Arc::new(TelemetryRegistry::new());
    let resolver = Arc::new(DynamicSniResolver::from_config(&cfg)?);
    let plugins = Arc::new(PluginManager::new(Arc::clone(&telemetry)));

    let per_worker = (requests / concurrency.max(1)).max(1);
    let total = per_worker * concurrency.max(1);

    // Phase 1: In-Memory Engine Pipeline Benchmark
    let server = Arc::new(VinnetouServer::new(
        cfg.clone(),
        Arc::clone(&resolver),
        Arc::clone(&plugins),
        Arc::clone(&telemetry),
        None,
    )?);

    let start = Instant::now();
    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let srv = Arc::clone(&server);
        handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(per_worker);
            for _ in 0..per_worker {
                let t0 = Instant::now();
                let resp = srv
                    .handle_http_request_bytes(
                        loopback_ip(),
                        None,
                        true,
                        "GET",
                        "/",
                        "HTTP/2.0",
                        BTreeMap::new(),
                        Vec::new(),
                    )
                    .await;
                let _ = resp.status;
                lats.push(t0.elapsed().as_micros() as u64);
            }
            lats
        }));
    }

    let mut all_lats = Vec::with_capacity(total);
    for h in handles {
        all_lats.extend(h.await?);
    }
    let elapsed = start.elapsed();
    all_lats.sort_unstable();
    let p50 = all_lats.get(all_lats.len() / 2).copied().unwrap_or(0);
    let p95 = all_lats
        .get((all_lats.len() * 95) / 100)
        .copied()
        .unwrap_or(0);
    let p99 = all_lats
        .get((all_lats.len() * 99) / 100)
        .copied()
        .unwrap_or(0);
    let rps = total as f64 / elapsed.as_secs_f64().max(0.0001);

    println!("=== Vinnetou Self-Diagnostic Benchmark ===");
    println!("[1/2] Engine Pipeline (in-memory zero-copy):");
    println!("  Requests:    {total} (concurrency={concurrency})");
    println!("  Elapsed:     {:.3}s", elapsed.as_secs_f64());
    println!("  Throughput:  {rps:.1} req/s");
    println!("  Latency p50: {p50} us | p95: {p95} us | p99: {p99} us");

    // Phase 2: Live TCP HTTP/1.1 Keep-Alive Socket Benchmark
    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let tcp_port = probe.local_addr()?.port();
    drop(probe);

    let mut tcp_cfg = cfg;
    tcp_cfg.server.listen = format!("127.0.0.1:{tcp_port}");
    tcp_cfg.server.https_listen = None;
    tcp_cfg.tls.mode = vinnetou_config::TlsMode::Off;
    tcp_cfg.vhosts.iter_mut().for_each(|v| {
        v.ports.clear();
        v.https_ports.clear();
    });

    let tcp_telemetry = Arc::new(TelemetryRegistry::new());
    let tcp_resolver = Arc::new(DynamicSniResolver::from_config(&tcp_cfg)?);
    let tcp_plugins = Arc::new(PluginManager::new(Arc::clone(&tcp_telemetry)));
    let tcp_server = Arc::new(VinnetouServer::new(
        tcp_cfg,
        tcp_resolver,
        tcp_plugins,
        tcp_telemetry,
        None,
    )?);

    let (sd_tx, sd_rx) = watch::channel(false);
    let srv_task = tokio::spawn({
        let s = Arc::clone(&tcp_server);
        async move {
            let _ = s.serve_forever(sd_rx).await;
        }
    });

    let bind_addr = format!("127.0.0.1:{tcp_port}");
    for _ in 0..40 {
        if tokio::net::TcpStream::connect(&bind_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
    }

    let host_hdr = format!("localhost:{tcp_port}");
    let res = run_live_tcp_bench(
        "[2/2] Live TCP HTTP/1.1 Keep-Alive:",
        &bind_addr,
        &host_hdr,
        "/",
        requests,
        concurrency,
    )
    .await;

    let _ = sd_tx.send(true);
    srv_task.abort();
    res
}

async fn run_live_tcp_bench(
    label: &str,
    addr: &str,
    host_header: &str,
    path: &str,
    requests: usize,
    concurrency: usize,
) -> Result<()> {
    let conc = concurrency.max(1);
    let per_worker = (requests / conc).max(1);
    let total = per_worker * conc;
    let req_wire = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: keep-alive\r\n\r\n"
    )
    .into_bytes();

    async fn one_http1_req(
        stream: &mut tokio::net::TcpStream,
        addr: &str,
        req_bytes: &[u8],
        buf: &mut [u8; 8192],
        acc: &mut Vec<u8>,
    ) -> Result<bool> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut retried = false;
        loop {
            if stream.write_all(req_bytes).await.is_err() && !retried {
                retried = true;
                *stream = tokio::net::TcpStream::connect(addr).await?;
                let _ = stream.set_nodelay(true);
                stream.write_all(req_bytes).await?;
            }
            acc.clear();
            let mut content_len: Option<usize> = None;
            let mut is_chunked = false;
            let mut header_end: Option<usize> = None;
            let mut closed_empty = false;
            loop {
                let n = match stream.read(buf).await {
                    Ok(n) => n,
                    Err(_) if !retried && acc.is_empty() => {
                        closed_empty = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                };
                if n == 0 {
                    if acc.is_empty() && !retried {
                        closed_empty = true;
                    }
                    break;
                }
                acc.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
                        let hend = pos + 4;
                        header_end = Some(hend);
                        let head_str = String::from_utf8_lossy(&acc[..pos]);
                        for line in head_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                let kt = k.trim();
                                let vt = v.trim();
                                if kt.eq_ignore_ascii_case("content-length") {
                                    content_len = vt.parse::<usize>().ok();
                                } else if kt.eq_ignore_ascii_case("transfer-encoding")
                                    && vt.to_ascii_lowercase().contains("chunked")
                                {
                                    is_chunked = true;
                                }
                            }
                        }
                        if let Some(cl) = content_len {
                            if acc.len() >= hend + cl {
                                break;
                            }
                        } else if is_chunked {
                            if acc[hend..].windows(5).any(|w| w == b"0\r\n\r\n") {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                } else if let Some(hend) = header_end {
                    if let Some(cl) = content_len {
                        if acc.len() >= hend + cl {
                            break;
                        }
                    } else if is_chunked && acc[hend..].windows(5).any(|w| w == b"0\r\n\r\n") {
                        break;
                    }
                }
            }
            if closed_empty && !retried {
                retried = true;
                *stream = tokio::net::TcpStream::connect(addr).await?;
                let _ = stream.set_nodelay(true);
                continue;
            }
            let ok = acc.starts_with(b"HTTP/1.1 200") || acc.starts_with(b"HTTP/1.0 200");
            return Ok(ok);
        }
    }

    // Barrier ensures TCP connect + 8 warmup requests finish BEFORE the steady-state timer starts
    let start_barrier = Arc::new(tokio::sync::Barrier::new(conc + 1));
    let mut tcp_handles = Vec::with_capacity(conc);
    for _ in 0..conc {
        let req_bytes = req_wire.clone();
        let addr_owned = addr.to_string();
        let barrier = Arc::clone(&start_barrier);
        tcp_handles.push(tokio::spawn(async move {
            let mut lats = Vec::with_capacity(per_worker);
            let mut ok_cnt = 0usize;
            let mut stream = tokio::net::TcpStream::connect(&addr_owned).await?;
            let _ = stream.set_nodelay(true);
            let mut buf = [0u8; 8192];
            let mut acc = Vec::with_capacity(1024);
            for _ in 0..8 {
                let _ = one_http1_req(&mut stream, &addr_owned, &req_bytes, &mut buf, &mut acc).await?;
            }
            barrier.wait().await;
            for _ in 0..per_worker {
                let t0 = Instant::now();
                if one_http1_req(&mut stream, &addr_owned, &req_bytes, &mut buf, &mut acc).await? {
                    ok_cnt += 1;
                }
                lats.push(t0.elapsed().as_micros() as u64);
            }
            Ok::<(Vec<u64>, usize), anyhow::Error>((lats, ok_cnt))
        }));
    }

    start_barrier.wait().await;
    let tcp_start = Instant::now();
    let mut tcp_lats = Vec::with_capacity(total);
    let mut ok_count = 0usize;
    for h in tcp_handles {
        let (lats, ok) = h.await??;
        tcp_lats.extend(lats);
        ok_count += ok;
    }
    let tcp_elapsed = tcp_start.elapsed();

    tcp_lats.sort_unstable();
    let tp50 = tcp_lats.get(tcp_lats.len() / 2).copied().unwrap_or(0);
    let tp95 = tcp_lats
        .get((tcp_lats.len() * 95) / 100)
        .copied()
        .unwrap_or(0);
    let tp99 = tcp_lats
        .get((tcp_lats.len() * 99) / 100)
        .copied()
        .unwrap_or(0);
    let trps = total as f64 / tcp_elapsed.as_secs_f64().max(0.0001);

    println!("{label}");
    println!("  Requests:    {total} (concurrency={conc}, 2xx={ok_count})");
    println!("  Elapsed:     {:.3}s", tcp_elapsed.as_secs_f64());
    println!("  Throughput:  {trps:.1} req/s");
    println!("  Latency p50: {tp50} us | p95: {tp95} us | p99: {tp99} us");
    Ok(())
}

fn cmd_schema(out: Option<&std::path::Path>) -> Result<()> {
    let schema = generate_full_json_schema(&[]);
    let json = serde_json::to_string_pretty(&schema)?;
    if let Some(p) = out {
        std::fs::write(p, json)?;
        println!("Wrote schema to {}", p.display());
    } else {
        println!("{json}");
    }
    Ok(())
}
