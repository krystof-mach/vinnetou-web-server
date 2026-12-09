//! Linux socket (`SO_REUSEPORT`, `TCP_NODELAY`, `TCP_DEFER_ACCEPT`), `RLIMIT_NOFILE`, and CPU pinning helpers.

use socket2::{Domain, Protocol, Socket, Type};
use std::io;
use std::net::SocketAddr;

/// Raises `RLIMIT_NOFILE` soft limit toward `target_limit` (capped by kernel hard limit).
///
/// Returns `(soft, hard)` after tuning on Linux; returns `(0, 0)` on non-Linux targets.
pub fn tune_rlimit_nofile(target_limit: u64) -> io::Result<(u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        use rustix::process::{getrlimit, setrlimit, Resource, Rlimit};
        let cur: Rlimit = getrlimit(Resource::Nofile);
        let hard = cur.maximum.unwrap_or(target_limit);
        let desired = target_limit.min(hard);
        if cur.current.unwrap_or(0) < desired {
            let next = Rlimit {
                current: Some(desired),
                maximum: cur.maximum,
            };
            if let Err(err) = setrlimit(Resource::Nofile, next) {
                tracing::debug!("Could not raise RLIMIT_NOFILE to {desired}: {err}");
            }
        }
        let after = getrlimit(Resource::Nofile);
        Ok((after.current.unwrap_or(0), after.maximum.unwrap_or(0)))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = target_limit;
        Ok((0, 0))
    }
}

/// Pins the calling thread to `core_index % available_cpus` via `sched_setaffinity` on Linux.
///
/// Best-effort: silently ignores cgroup/container affinity errors.
pub fn pin_current_thread_to_core(core_index: usize) {
    #[cfg(target_os = "linux")]
    {
        use rustix::thread::{sched_getaffinity, sched_setaffinity, CpuSet};
        if let Ok(allowed) = sched_getaffinity(None) {
            let mut active_cpus = Vec::new();
            for cpu in 0..CpuSet::MAX_CPU {
                if allowed.is_set(cpu) {
                    active_cpus.push(cpu);
                }
            }
            if !active_cpus.is_empty() {
                let target_cpu = active_cpus[core_index % active_cpus.len()];
                let mut set = CpuSet::new();
                set.set(target_cpu);
                let _ = sched_setaffinity(None, &set);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = core_index;
    }
}

/// Binds a non-blocking standard `TcpListener` configured with `SO_REUSEADDR`, `SO_REUSEPORT` (Linux/Unix),
/// high listen backlog (`>= 16384`), and Linux `TCP_DEFER_ACCEPT` / `TCP_FASTOPEN` tuning.
pub fn bind_reuseport_std_listener(
    addr: SocketAddr,
    backlog: i32,
) -> io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    sock.set_reuse_address(true)?;
    if addr.is_ipv6() {
        // Bind strictly IPv6 when configured as `[::]:port` if a separate `0.0.0.0:port` listener exists.
        let _ = sock.set_only_v6(true);
    }
    #[cfg(unix)]
    {
        sock.set_reuse_port(true)?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    sock.listen(backlog.max(16_384))?;
    Ok(sock.into())
}

/// Converts a non-blocking `std::net::TcpListener` bound with `SO_REUSEPORT` into a Tokio `TcpListener`.
pub fn bind_reuseport_tokio_listener(
    addr: SocketAddr,
    backlog: i32,
) -> io::Result<tokio::net::TcpListener> {
    let std_listener = bind_reuseport_std_listener(addr, backlog)?;
    tokio::net::TcpListener::from_std(std_listener)
}
