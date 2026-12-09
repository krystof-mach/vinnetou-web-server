//! Linux-native per-core `SO_REUSEPORT` runtime, signal handling (`SIGHUP`/`SIGUSR1`/`SIGTERM`),
//! live config reload, and `systemd` readiness coordination.

use crate::allocator::active_allocator_name;
#[cfg(target_os = "linux")]
use crate::fhs::{bootstrap_fhs_layout, DEFAULT_SERVER_ROOT};
use crate::fhs::{resolve_linux_config, DEFAULT_CONFIG_PATH, DEFAULT_INDEX_HTML, DEFAULT_WWW_ROOT};
use crate::logging::{spawn_linux_access_logger, ReopenSignal};
use crate::sys::{bind_reuseport_tokio_listener, pin_current_thread_to_core, tune_rlimit_nofile};
use crate::systemd::{notify_ready, notify_stopping, PidFileGuard};
use crate::uninstall::{spawn_detached_linux_uninstall, UninstallPlan};
use parking_lot::RwLock;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::LocalSet;
use vinnetou_config::{validate_config, IoEngineMode, VinnetouConfig};
use vinnetou_core::{Result, RuntimeGeneration, TelemetryRegistry, VinnetouError};
use vinnetou_http::VinnetouServer;
use vinnetou_plugins::PluginManager;
use vinnetou_tls::DynamicSniResolver;
use vinnetou_ui::{serve_admin_ui_with_ready, AdminUiState, RuntimeControlBridge};

const LINUX_LISTEN_BACKLOG: i32 = 16_384;

/// Options controlling `vinnetou-linux` runtime execution.
#[derive(Debug, Clone)]
pub struct LinuxRuntimeOptions {
    pub config_path: Option<PathBuf>,
    pub override_workers: Option<usize>,
    pub override_io_engine: Option<IoEngineMode>,
    pub write_pid_file: bool,
}

impl Default for LinuxRuntimeOptions {
    fn default() -> Self {
        Self {
            config_path: None,
            override_workers: None,
            override_io_engine: None,
            write_pid_file: true,
        }
    }
}

struct LinuxControlBridge {
    server: Arc<VinnetouServer>,
    shutdown_tx: watch::Sender<bool>,
    config_path: Option<PathBuf>,
    pid_file: Option<PathBuf>,
    uninstall_started: AtomicBool,
}

fn uninstall_is_linux_and_root() -> (bool, bool) {
    #[cfg(target_os = "linux")]
    {
        (true, rustix::process::geteuid().is_root())
    }
    #[cfg(not(target_os = "linux"))]
    {
        (false, false)
    }
}

impl RuntimeControlBridge for LinuxControlBridge {
    fn current_generation(&self) -> RuntimeGeneration {
        self.server.runtime.load().generation.clone()
    }

    fn hot_reload(&self, new_config: VinnetouConfig, reason: &str) -> Result<RuntimeGeneration> {
        self.server.hot_reload(new_config, reason)
    }

    fn request_shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }

    fn supports_uninstall(&self) -> bool {
        uninstall_is_linux_and_root().0
    }

    fn uninstall_running_as_root(&self) -> bool {
        uninstall_is_linux_and_root().1
    }

    fn request_uninstall(&self) -> Result<()> {
        if self.uninstall_started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let plan =
            UninstallPlan::for_current_process(self.config_path.clone(), self.pid_file.clone());
        if let Err(e) = spawn_detached_linux_uninstall(&plan) {
            self.uninstall_started.store(false, Ordering::SeqCst);
            return Err(e);
        }
        let tx = self.shutdown_tx.clone();
        std::thread::spawn(move || {
            // Brief grace delay so Hyper flushes HTTP 200 OK back to the browser before shutdown.
            std::thread::sleep(std::time::Duration::from_millis(250));
            let _ = tx.send(true);
        });
        Ok(())
    }
}

/// Resolves which I/O engine (`tokio` `SO_REUSEPORT` vs `io_uring`) will run on this Linux host.
pub fn resolve_effective_io_engine(requested: IoEngineMode) -> IoEngineMode {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = requested;
        IoEngineMode::Tokio
    }
    #[cfg(target_os = "linux")]
    {
        use crate::uring_engine::probe_io_uring;
        match requested {
            IoEngineMode::Tokio => IoEngineMode::Tokio,
            IoEngineMode::IoUring => {
                if probe_io_uring() {
                    IoEngineMode::IoUring
                } else {
                    tracing::warn!(
                        "io_engine = \"io_uring\" requested, but kernel/seccomp probe failed; falling back to per-core Tokio SO_REUSEPORT"
                    );
                    IoEngineMode::Tokio
                }
            }
            IoEngineMode::Auto => {
                // Empirical Linux benchmarks (oha c=100/c=1000) show per-core Tokio SO_REUSEPORT
                // LocalSet matches/exceeds io_uring under warm load, avoids accept starvation under
                // cold c=1000 bursts (265k+ req/s vs 17k req/s, 9ms p99 vs 445ms p99), uses lower
                // per-worker RSS, and requires no seccomp exemptions. Explicit io_engine = "io_uring"
                // remains available when specifically configured.
                IoEngineMode::Tokio
            }
        }
    }
}

/// Runs the Linux server runtime cleanly in the foreground until terminated by `SIGTERM`, `SIGINT`,
/// or the Admin control API (`/api/shutdown`).
pub fn run_linux_server(opts: LinuxRuntimeOptions, reopen_signal: ReopenSignal) -> Result<()> {
    let (nofile_soft, nofile_hard) = tune_rlimit_nofile(524_288).unwrap_or((0, 0));

    let has_env_cfg = std::env::var_os("VINNETOU_CONFIG").is_some_and(|v| !v.is_empty());
    if opts.config_path.is_none() && !has_env_cfg && !std::path::Path::new(DEFAULT_CONFIG_PATH).exists() {
        #[cfg(target_os = "linux")]
        {
            if rustix::process::geteuid().is_root() {
                bootstrap_fhs_layout(std::path::Path::new(DEFAULT_CONFIG_PATH), false)?;
                tracing::info!(
                    "First run detected as root: initialized server root ({DEFAULT_SERVER_ROOT}) and document root ({DEFAULT_WWW_ROOT})"
                );
            } else {
                return Err(VinnetouError::Config(format!(
                    "No configuration found at {DEFAULT_CONFIG_PATH} and process is not running as root.\n\
                     Choose one of these first-run commands:\n\
                       1) System-wide FHS + systemd install (recommended):\n\
                          sudo ./vinnetou-linux-x86_64 install\n\
                       2) System FHS init without systemd registration:\n\
                          sudo ./vinnetou-linux-x86_64 init && sudo ./vinnetou-linux-x86_64 run\n\
                       3) Unprivileged user-local run (port 8080, no root needed):\n\
                          ./vinnetou-linux-x86_64 init --user\n\
                          ./vinnetou-linux-x86_64 run -c \"$HOME/.config/vinnetou/vinnetou.toml\""
                )));
            }
        }
    }

    let mut resolved = resolve_linux_config(opts.config_path.as_deref())?;
    if let Some(w) = opts.override_workers {
        resolved.config.server.workers = w;
    }
    if let Some(eng) = opts.override_io_engine {
        resolved.config.server.io_engine = eng;
    }

    let validation = validate_config(&resolved.config);
    if !validation.is_valid() {
        return Err(VinnetouError::Config(format!(
            "Configuration validation failed:\n{}",
            validation.format_pretty(false)
        )));
    }

    for vh in &resolved.config.vhosts {
        if let Some(ref root) = vh.root_dir {
            let root_path = std::path::Path::new(root);
            if !root_path.exists() {
                match std::fs::create_dir_all(root_path) {
                    Ok(()) => {
                        if root == DEFAULT_WWW_ROOT {
                            let idx = root_path.join("index.html");
                            if !idx.exists() {
                                let _ = std::fs::write(&idx, DEFAULT_INDEX_HTML);
                            }
                        }
                    }
                    Err(e) => {
                        tracing::warn!("Could not create document root '{root}': {e}");
                    }
                }
            }
        }
    }

    if resolved.primary_path.is_none() {
        tracing::warn!(
            "No {DEFAULT_CONFIG_PATH} found and no -c / VINNETOU_CONFIG provided; running with in-memory FHS defaults (root={DEFAULT_WWW_ROOT})"
        );
    }

    let pid_guard = if opts.write_pid_file {
        if let Some(ref pid_path) = resolved.config.server.pid_file {
            if !pid_path.trim().is_empty() {
                match PidFileGuard::create(pid_path) {
                    Ok(g) => g,
                    Err(e) => {
                        tracing::warn!("Could not write PID file '{pid_path}': {e}");
                        PidFileGuard::none()
                    }
                }
            } else {
                PidFileGuard::none()
            }
        } else {
            PidFileGuard::none()
        }
    } else {
        PidFileGuard::none()
    };

    let worker_count = resolved_worker_count(resolved.config.server.workers);
    let effective_engine = resolve_effective_io_engine(resolved.config.server.io_engine);
    let listener_specs = VinnetouServer::desired_listeners_for_config(&resolved.config)?;

    let control_rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(VinnetouError::Io)?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let (reload_tx, reload_rx) = watch::channel(0u64);
    let shutdown_flag = Arc::new(AtomicBool::new(false));

    control_rt.block_on(async move {
        let _pid_guard = pid_guard;
        let initial_cfg = resolved.config.clone();
        let telemetry = Arc::new(TelemetryRegistry::new());
        let tls_resolver = Arc::new(DynamicSniResolver::from_config(&initial_cfg)?);
        let plugins = Arc::new(PluginManager::new(Arc::clone(&telemetry)));
        let _ = plugins.reload_from_config(&initial_cfg.plugins);

        let access_log_tx = if initial_cfg.observability.access_log.enabled {
            spawn_linux_access_logger(
                &initial_cfg.observability.access_log.path,
                initial_cfg.observability.access_log.buffer_capacity,
                reopen_signal.clone(),
                shutdown_rx.clone(),
            )
        } else {
            None
        };

        // Install signal handlers before workers bind and BEFORE sending READY=1 so SIGHUP/SIGTERM/SIGUSR1 never race.
        #[cfg(unix)]
        let unix_signals = {
            use tokio::signal::unix::{signal, SignalKind};
            (
                signal(SignalKind::terminate()).ok(),
                signal(SignalKind::interrupt()).ok(),
                signal(SignalKind::hangup()).ok(),
                signal(SignalKind::user_defined1()).ok(),
            )
        };

        let server = Arc::new(VinnetouServer::new(
            initial_cfg.clone(),
            Arc::clone(&tls_resolver),
            Arc::clone(&plugins),
            Arc::clone(&telemetry),
            access_log_tx,
        )?);
        server.set_external_reload_notifier(reload_tx.clone());
        server.spawn_background_services(shutdown_rx.clone());

        let (ready_tx, mut ready_rx) =
            mpsc::channel::<Result<Vec<(SocketAddr, bool)>>>(worker_count);

        #[cfg(target_os = "linux")]
        let wake_fds: Arc<parking_lot::Mutex<Vec<std::os::fd::OwnedFd>>> =
            Arc::new(parking_lot::Mutex::new(Vec::new()));

        let mut worker_handles = Vec::with_capacity(worker_count);
        for worker_id in 0..worker_count {
            let srv = Arc::clone(&server);
            let s_rx = shutdown_rx.clone();
            let r_rx = reload_rx.clone();
            let flag = Arc::clone(&shutdown_flag);
            let rdy = ready_tx.clone();
            let specs = listener_specs.clone();

            #[cfg(target_os = "linux")]
            let wake_list = Arc::clone(&wake_fds);

            let handle = std::thread::Builder::new()
                .name(format!("vinnetou-w{worker_id}"))
                .spawn(move || {
                    pin_current_thread_to_core(worker_id);

                    #[cfg(all(target_os = "linux", feature = "uring"))]
                    if effective_engine == IoEngineMode::IoUring {
                        run_hybrid_uring_worker(
                            worker_id,
                            srv,
                            specs,
                            LINUX_LISTEN_BACKLOG,
                            s_rx,
                            r_rx,
                            flag,
                            rdy,
                            wake_list,
                        );
                        return;
                    }

                    let _ = flag;
                    #[cfg(target_os = "linux")]
                    let _ = wake_list;
                    run_tokio_reuseport_worker(
                        worker_id,
                        srv,
                        specs,
                        LINUX_LISTEN_BACKLOG,
                        s_rx,
                        r_rx,
                        rdy,
                    );
                })
                .map_err(VinnetouError::Io)?;
            worker_handles.push(handle);
        }
        drop(ready_tx);

        // Wait for all per-core workers to finish binding `SO_REUSEPORT` listeners before `READY=1`.
        let mut bound_addrs: Vec<(SocketAddr, bool)> = Vec::new();
        for _ in 0..worker_count {
            match ready_rx.recv().await {
                Some(Ok(addrs)) => {
                    if bound_addrs.is_empty() {
                        bound_addrs = addrs;
                    }
                }
                Some(Err(e)) => {
                    let _ = shutdown_tx.send(true);
                    shutdown_flag.store(true, Ordering::Release);
                    #[cfg(target_os = "linux")]
                    wake_all_uring_workers(&wake_fds);
                    for h in worker_handles {
                        let _ = h.join();
                    }
                    return Err(e);
                }
                None => {
                    return Err(VinnetouError::Config(
                        "Worker thread terminated unexpectedly during startup".to_string(),
                    ));
                }
            }
        }
        server.set_external_listener_addrs(bound_addrs.clone());

        if initial_cfg.admin_ui.enabled {
            let ui_cfg_path = resolved
                .primary_path
                .clone()
                .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
            let bridge: Arc<dyn RuntimeControlBridge> = Arc::new(LinuxControlBridge {
                server: Arc::clone(&server),
                shutdown_tx: shutdown_tx.clone(),
                config_path: Some(ui_cfg_path.clone()),
                pid_file: initial_cfg.server.pid_file.as_ref().map(PathBuf::from),
                uninstall_started: AtomicBool::new(false),
            });
            let ui_state = Arc::new(AdminUiState {
                config_path: ui_cfg_path,
                config: RwLock::new(initial_cfg.clone()),
                telemetry: Arc::clone(&telemetry),
                tls_resolver: Arc::clone(&tls_resolver),
                plugins: Arc::clone(&plugins),
                bridge: Some(bridge),
            });
            let ui_shutdown = shutdown_rx.clone();
            let (ui_ready_tx, ui_ready_rx) = tokio::sync::oneshot::channel();
            tokio::spawn(async move {
                if let Err(e) =
                    serve_admin_ui_with_ready(ui_state, ui_shutdown, Some(ui_ready_tx)).await
                {
                    tracing::error!("Admin UI listener error: {e}");
                }
            });
            let _ = ui_ready_rx.await;
        }

        let listen_summary: Vec<String> = bound_addrs
            .iter()
            .map(|(a, tls)| if *tls { format!("https://{a}") } else { format!("http://{a}") })
            .collect();
        let ready_status = format!(
            "Vinnetou Linux active (workers={worker_count}, engine={effective_engine:?}, alloc={}, rlimit_nofile={nofile_soft}/{nofile_hard}, listeners={})",
            active_allocator_name(),
            listen_summary.join(", ")
        );
        tracing::info!("{ready_status}");
        notify_ready(&ready_status);

        coordinate_signals_and_shutdown(
            &server,
            opts.config_path.clone(),
            &shutdown_tx,
            shutdown_rx.clone(),
            &reload_tx,
            &reopen_signal,
            &shutdown_flag,
            #[cfg(unix)]
            unix_signals,
            #[cfg(target_os = "linux")]
            &wake_fds,
        )
        .await;

        notify_stopping("Draining active connections");

        let _ = shutdown_tx.send(true);
        shutdown_flag.store(true, Ordering::Release);
        #[cfg(target_os = "linux")]
        wake_all_uring_workers(&wake_fds);

        let drain_timeout = std::time::Duration::from_secs(
            server
                .runtime
                .load()
                .inner
                .config
                .server
                .graceful_shutdown_secs
                .max(1),
        );
        let join_deadline = std::time::Instant::now() + drain_timeout;
        for handle in worker_handles {
            if std::time::Instant::now() > join_deadline {
                break;
            }
            let _ = handle.join();
        }
        Ok(())
    })
}

fn resolved_worker_count(configured_workers: usize) -> usize {
    #[cfg(not(unix))]
    {
        let _ = configured_workers;
        1
    }
    #[cfg(unix)]
    {
        if configured_workers > 0 {
            configured_workers
        } else {
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4)
        }
    }
}

#[cfg(target_os = "linux")]
fn wake_all_uring_workers(wake_fds: &parking_lot::Mutex<Vec<std::os::fd::OwnedFd>>) {
    use std::os::fd::AsFd;
    let guard = wake_fds.lock();
    let payload: [u8; 8] = 1u64.to_ne_bytes();
    for fd in guard.iter() {
        let _ = rustix::io::write(fd.as_fd(), &payload);
    }
}

#[cfg(unix)]
type UnixSignalsTuple = (
    Option<tokio::signal::unix::Signal>,
    Option<tokio::signal::unix::Signal>,
    Option<tokio::signal::unix::Signal>,
    Option<tokio::signal::unix::Signal>,
);

#[allow(clippy::too_many_arguments)]
async fn coordinate_signals_and_shutdown(
    server: &Arc<VinnetouServer>,
    config_path: Option<PathBuf>,
    shutdown_tx: &watch::Sender<bool>,
    mut shutdown_rx: watch::Receiver<bool>,
    reload_tx: &watch::Sender<u64>,
    reopen_signal: &ReopenSignal,
    shutdown_flag: &Arc<AtomicBool>,
    #[cfg(unix)] unix_signals: UnixSignalsTuple,
    #[cfg(target_os = "linux")] wake_fds: &parking_lot::Mutex<Vec<std::os::fd::OwnedFd>>,
) {
    #[cfg(unix)]
    {
        use crate::systemd::notify_reloading;
        let (mut sigterm, mut sigint, mut sighup, mut sigusr1) = unix_signals;

        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = async {
                    if let Some(ref mut s) = sigterm {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("Received SIGTERM; initiating graceful shutdown");
                    let _ = shutdown_tx.send(true);
                    shutdown_flag.store(true, Ordering::Release);
                    break;
                }
                _ = async {
                    if let Some(ref mut s) = sigint {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    tracing::info!("Received SIGINT; initiating graceful shutdown");
                    let _ = shutdown_tx.send(true);
                    shutdown_flag.store(true, Ordering::Release);
                    break;
                }
                _ = async {
                    if let Some(ref mut s) = sighup {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    notify_reloading("Reloading Vinnetou configuration on SIGHUP");
                    match resolve_linux_config(config_path.as_deref()) {
                        Ok(new_res) => {
                            let rep = validate_config(&new_res.config);
                            if rep.is_valid() {
                                match server.hot_reload(new_res.config, "sighup") {
                                    Ok(gen_info) => {
                                        let _ = reload_tx.send(gen_info.generation_id);
                                        #[cfg(target_os = "linux")]
                                        wake_all_uring_workers(wake_fds);
                                        let msg = format!("Reloaded generation {}", gen_info.generation_id);
                                        tracing::info!("{msg}");
                                        notify_ready(&msg);
                                    }
                                    Err(e) => {
                                        tracing::error!("SIGHUP hot_reload failed: {e}");
                                        notify_ready("Reload failed; keeping active generation");
                                    }
                                }
                            } else {
                                tracing::error!("SIGHUP config validation failed:\n{}", rep.format_pretty(false));
                                notify_ready("Reload rejected due to validation error");
                            }
                        }
                        Err(e) => {
                            tracing::error!("SIGHUP config reload error: {e}");
                            notify_ready("Reload failed; keeping active generation");
                        }
                    }
                }
                _ = async {
                    if let Some(ref mut s) = sigusr1 {
                        let _ = s.recv().await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    reopen_signal.trigger();
                    tracing::info!("Received SIGUSR1; reopened log file descriptors");
                }
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = (
            server,
            config_path,
            reload_tx,
            reopen_signal,
            shutdown_flag,
        );
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                let _ = shutdown_tx.send(true);
            }
            _ = shutdown_rx.changed() => {}
        }
    }
}

struct ActiveWorkerListener {
    addr: SocketAddr,
    is_tls: bool,
    stop_tx: watch::Sender<bool>,
}

fn spawn_tokio_listener_task(
    server: Arc<VinnetouServer>,
    listener: TcpListener,
    addr: SocketAddr,
    is_tls: bool,
    mut listener_stop_rx: watch::Receiver<bool>,
    mut global_shutdown_rx: watch::Receiver<bool>,
) {
    tokio::task::spawn_local(async move {
        loop {
            tokio::select! {
                _ = listener_stop_rx.changed() => break,
                _ = global_shutdown_rx.changed() => break,
                accepted = listener.accept() => {
                    let Ok((stream, peer)) = accepted else {
                        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let srv = Arc::clone(&server);
                    let port = addr.port();
                    if is_tls {
                        if let Some(acceptor) = srv.current_tls_acceptor() {
                            tokio::task::spawn_local(async move {
                                srv.serve_tls_stream_local(stream, peer, port, acceptor).await;
                            });
                        }
                    } else {
                        tokio::task::spawn_local(async move {
                            srv.serve_plain_stream_local(stream, peer, port).await;
                        });
                    }
                }
            }
        }
    });
}

fn run_tokio_reuseport_worker(
    worker_id: usize,
    server: Arc<VinnetouServer>,
    initial_specs: Vec<(SocketAddr, bool)>,
    backlog: i32,
    mut shutdown_rx: watch::Receiver<bool>,
    mut reload_rx: watch::Receiver<u64>,
    ready_tx: mpsc::Sender<Result<Vec<(SocketAddr, bool)>>>,
) {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            let _ = ready_tx.blocking_send(Err(VinnetouError::Io(e)));
            return;
        }
    };
    let local = LocalSet::new();
    local.block_on(&rt, async move {
        let mut active: BTreeMap<(SocketAddr, bool), ActiveWorkerListener> = BTreeMap::new();
        let mut bound_summary = Vec::with_capacity(initial_specs.len());

        for (spec_addr, is_tls) in initial_specs {
            match bind_reuseport_tokio_listener(spec_addr, backlog) {
                Ok(listener) => {
                    let bound = listener.local_addr().unwrap_or(spec_addr);
                    bound_summary.push((bound, is_tls));
                    let (stop_tx, stop_rx) = watch::channel(false);
                    spawn_tokio_listener_task(
                        Arc::clone(&server),
                        listener,
                        bound,
                        is_tls,
                        stop_rx,
                        shutdown_rx.clone(),
                    );
                    active.insert(
                        (spec_addr, is_tls),
                        ActiveWorkerListener {
                            addr: bound,
                            is_tls,
                            stop_tx,
                        },
                    );
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(VinnetouError::Io(e))).await;
                    return;
                }
            }
        }
        let _ = ready_tx.send(Ok(bound_summary)).await;

        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                _ = reload_rx.changed() => {
                    let cfg = server.runtime.load().inner.config.clone();
                    if let Ok(desired) = VinnetouServer::desired_listeners_for_config(&cfg) {
                        reconcile_worker_listeners(
                            &server,
                            &mut active,
                            &desired,
                            LINUX_LISTEN_BACKLOG,
                            &shutdown_rx,
                        );
                    }
                }
            }
        }

        for (_, entry) in active {
            let _ = entry.stop_tx.send(true);
            let _ = (entry.addr, entry.is_tls);
        }
        tracing::debug!(worker_id, "Tokio SO_REUSEPORT worker exited cleanly");
    });
}

fn reconcile_worker_listeners(
    server: &Arc<VinnetouServer>,
    active: &mut BTreeMap<(SocketAddr, bool), ActiveWorkerListener>,
    desired: &[(SocketAddr, bool)],
    backlog: i32,
    shutdown_rx: &watch::Receiver<bool>,
) {
    let remove_keys: Vec<(SocketAddr, bool)> = active
        .keys()
        .filter(|k| !desired.contains(k))
        .copied()
        .collect();
    for k in remove_keys {
        if let Some(entry) = active.remove(&k) {
            let _ = entry.stop_tx.send(true);
        }
    }

    for &(spec_addr, is_tls) in desired {
        if active.contains_key(&(spec_addr, is_tls)) {
            continue;
        }
        match bind_reuseport_tokio_listener(spec_addr, backlog) {
            Ok(listener) => {
                let bound = listener.local_addr().unwrap_or(spec_addr);
                let (stop_tx, stop_rx) = watch::channel(false);
                spawn_tokio_listener_task(
                    Arc::clone(server),
                    listener,
                    bound,
                    is_tls,
                    stop_rx,
                    shutdown_rx.clone(),
                );
                active.insert(
                    (spec_addr, is_tls),
                    ActiveWorkerListener {
                        addr: bound,
                        is_tls,
                        stop_tx,
                    },
                );
            }
            Err(e) => {
                tracing::error!("Failed to bind new listener {spec_addr} on hot reload: {e}");
            }
        }
    }
}

#[cfg(all(target_os = "linux", feature = "uring"))]
#[allow(clippy::too_many_arguments)]
fn run_hybrid_uring_worker(
    worker_id: usize,
    server: Arc<VinnetouServer>,
    initial_specs: Vec<(SocketAddr, bool)>,
    backlog: i32,
    mut shutdown_rx: watch::Receiver<bool>,
    mut reload_rx: watch::Receiver<u64>,
    shutdown_flag: Arc<AtomicBool>,
    ready_tx: mpsc::Sender<Result<Vec<(SocketAddr, bool)>>>,
    wake_fds: Arc<parking_lot::Mutex<Vec<std::os::fd::OwnedFd>>>,
) {
    use crate::sys::bind_reuseport_std_listener;
    use crate::uring_engine::{run_uring_worker, UringFallbackConn};
    use rustix::event::{eventfd, EventfdFlags};

    let mut plain_listeners = Vec::new();
    let mut tls_listeners = Vec::new();
    let mut bound_summary = Vec::with_capacity(initial_specs.len());

    for (spec_addr, is_tls) in initial_specs {
        if is_tls {
            match bind_reuseport_std_listener(spec_addr, backlog) {
                Ok(l) => {
                    let bound = l.local_addr().unwrap_or(spec_addr);
                    bound_summary.push((bound, true));
                    tls_listeners.push((l, bound));
                }
                Err(e) => {
                    let _ = ready_tx.blocking_send(Err(VinnetouError::Io(e)));
                    return;
                }
            }
        } else {
            match bind_reuseport_std_listener(spec_addr, backlog) {
                Ok(l) => {
                    let bound = l.local_addr().unwrap_or(spec_addr);
                    bound_summary.push((bound, false));
                    plain_listeners.push((l, bound.port()));
                }
                Err(e) => {
                    let _ = ready_tx.blocking_send(Err(VinnetouError::Io(e)));
                    return;
                }
            }
        }
    }

    let wake_fd_worker = match eventfd(0, EventfdFlags::CLOEXEC | EventfdFlags::NONBLOCK) {
        Ok(fd) => fd,
        Err(e) => {
            let _ = ready_tx.blocking_send(Err(VinnetouError::Io(e.into())));
            return;
        }
    };
    let dup_wake = match wake_fd_worker.try_clone() {
        Ok(fd) => fd,
        Err(_) => {
            let _ = ready_tx.blocking_send(Err(VinnetouError::Io(std::io::Error::other(
                "dup wake eventfd failed",
            ))));
            return;
        }
    };
    wake_fds.lock().push(dup_wake);

    let (fb_tx, mut fb_rx) = mpsc::unbounded_channel::<UringFallbackConn>();

    let fb_server = Arc::clone(&server);
    let fb_handle = std::thread::Builder::new()
        .name(format!("vinnetou-fb{worker_id}"))
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            let local = LocalSet::new();
            local.block_on(&rt, async move {
                let mut active: BTreeMap<(SocketAddr, bool), ActiveWorkerListener> = BTreeMap::new();
                for (std_l, bound) in tls_listeners {
                    if let Ok(tokio_l) = TcpListener::from_std(std_l) {
                        let (stop_tx, stop_rx) = watch::channel(false);
                        spawn_tokio_listener_task(
                            Arc::clone(&fb_server),
                            tokio_l,
                            bound,
                            true,
                            stop_rx,
                            shutdown_rx.clone(),
                        );
                        active.insert(
                            (bound, true),
                            ActiveWorkerListener {
                                addr: bound,
                                is_tls: true,
                                stop_tx,
                            },
                        );
                    }
                }

                loop {
                    tokio::select! {
                        _ = shutdown_rx.changed() => {
                            if *shutdown_rx.borrow() {
                                break;
                            }
                        }
                        _ = reload_rx.changed() => {
                            let cfg = fb_server.runtime.load().inner.config.clone();
                            if let Ok(desired) = VinnetouServer::desired_listeners_for_config(&cfg) {
                                let tls_only: Vec<_> = desired.into_iter().filter(|(_, tls)| *tls).collect();
                                reconcile_worker_listeners(
                                    &fb_server,
                                    &mut active,
                                    &tls_only,
                                    LINUX_LISTEN_BACKLOG,
                                    &shutdown_rx,
                                );
                            }
                        }
                        Some(fb) = fb_rx.recv() => {
                            if let Ok(stream) = tokio::net::TcpStream::from_std(fb.stream) {
                                let srv = Arc::clone(&fb_server);
                                tokio::task::spawn_local(async move {
                                    srv.serve_prefixed_plain_stream_local(
                                        fb.prefix,
                                        stream,
                                        fb.peer,
                                        fb.listener_port,
                                    )
                                    .await;
                                });
                            }
                        }
                    }
                }

                for (_, entry) in active {
                    let _ = entry.stop_tx.send(true);
                }
            });
        })
        .ok();

    let _ = ready_tx.blocking_send(Ok(bound_summary));

    if !plain_listeners.is_empty() {
        if let Err(e) = run_uring_worker(
            worker_id,
            server,
            plain_listeners,
            wake_fd_worker,
            shutdown_flag,
            fb_tx,
        ) {
            tracing::error!(worker_id, "io_uring worker exited with error: {e}");
        }
    } else {
        while !shutdown_flag.load(Ordering::Acquire) {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    if let Some(h) = fb_handle {
        let _ = h.join();
    }
}
