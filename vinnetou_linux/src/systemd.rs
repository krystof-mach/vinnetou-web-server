//! Zero-dependency `systemd` `sd_notify` protocol and PID file helpers.

use std::path::Path;

/// Sends a notification payload to `$NOTIFY_SOCKET` when supervised by `systemd` (`Type=notify`).
///
/// Supports abstract (`@name`) and filesystem Unix datagram sockets on Unix; no-op elsewhere.
pub fn sd_notify(state: &str) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        let Some(socket_addr) = std::env::var_os("NOTIFY_SOCKET") else {
            return Ok(false);
        };
        if socket_addr.is_empty() {
            return Ok(false);
        }
        send_unix_notify(&socket_addr, state)?;
        Ok(true)
    }
    #[cfg(not(unix))]
    {
        let _ = state;
        Ok(false)
    }
}

#[cfg(unix)]
pub(crate) fn send_unix_notify(socket_addr: &std::ffi::OsStr, state: &str) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::net::UnixDatagram;

    let bytes = socket_addr.as_bytes();
    let sock = UnixDatagram::unbound()?;
    if bytes.starts_with(b"@") {
        // Abstract namespace socket (supported by systemd and Linux kernels).
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use std::os::linux::net::SocketAddrExt;
            let mut abstract_name = bytes.to_vec();
            abstract_name[0] = 0;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(&abstract_name[1..])?;
            sock.send_to_addr(state.as_bytes(), &addr)?;
            return Ok(());
        }
    }
    sock.send_to(state.as_bytes(), Path::new(socket_addr))?;
    Ok(())
}

/// Convenience helper for `READY=1` with status line.
pub fn notify_ready(status: &str) {
    let _ = sd_notify(&format!("READY=1\nSTATUS={status}"));
}

/// Convenience helper for `RELOADING=1` with `MONOTONIC_USEC`.
pub fn notify_reloading(status: &str) {
    #[cfg(target_os = "linux")]
    {
        let ts = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        let monotonic_usec =
            (ts.tv_sec.max(0) as u128) * 1_000_000 + (ts.tv_nsec.max(0) as u128) / 1_000;
        let _ = sd_notify(&format!(
            "RELOADING=1\nMONOTONIC_USEC={monotonic_usec}\nSTATUS={status}"
        ));
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sd_notify(&format!("RELOADING=1\nSTATUS={status}"));
    }
}

/// Convenience helper for `STOPPING=1`.
pub fn notify_stopping(status: &str) {
    let _ = sd_notify(&format!("STOPPING=1\nSTATUS={status}"));
}

/// RAII guard for a Linux PID file (`/run/vinnetou/vinnetou.pid`). Removes the file on drop.
pub struct PidFileGuard {
    path: Option<std::path::PathBuf>,
}

impl PidFileGuard {
    /// Creates an inactive guard (used when PID file creation is disabled).
    pub fn none() -> Self {
        Self { path: None }
    }

    /// Writes the current process PID atomically to `path` and removes it on drop.
    pub fn create(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let p = path.as_ref().to_path_buf();
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let pid_str = format!("{}\n", std::process::id());
        let tmp = p.with_extension(format!("pid.tmp.{}", std::process::id()));
        std::fs::write(&tmp, pid_str.as_bytes())?;
        std::fs::rename(&tmp, &p)?;
        Ok(Self { path: Some(p) })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        if let Some(ref p) = self.path {
            let _ = std::fs::remove_file(p);
        }
    }
}
