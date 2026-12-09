//! Complete Linux uninstallation helpers removing every trace of Vinnetou from the system.
//!
//! Invoked both by `vinnetou uninstall` on the CLI and asynchronously from the Control Plane Web GUI
//! (`POST /api/v1/uninstall`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use vinnetou_core::{Result, VinnetouError};

/// Plan describing runtime paths and user homes to purge during complete Linux uninstallation.
#[derive(Debug, Clone)]
pub struct UninstallPlan {
    pub current_exe: Option<PathBuf>,
    pub config_path: Option<PathBuf>,
    pub user_homes: Vec<PathBuf>,
    pub current_pid: u32,
    pub pid_file: Option<PathBuf>,
}

impl UninstallPlan {
    /// Captures the current process executable, configuration path, PID, and user homes.
    pub fn for_current_process(config_path: Option<PathBuf>, pid_file: Option<PathBuf>) -> Self {
        let current_exe = std::env::current_exe().ok();
        let mut homes = BTreeSet::new();
        if let Some(h) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
            homes.insert(PathBuf::from(h));
        }
        if let Ok(sudo_user) = std::env::var("SUDO_USER") {
            let trimmed = sudo_user.trim();
            if !trimmed.is_empty() && trimmed != "root" {
                if let Some(h) = lookup_passwd_home(trimmed) {
                    homes.insert(h);
                } else {
                    homes.insert(PathBuf::from("/home").join(trimmed));
                }
            }
        }
        Self {
            current_exe,
            config_path,
            user_homes: homes.into_iter().collect(),
            current_pid: std::process::id(),
            pid_file,
        }
    }
}

fn lookup_passwd_home(username: &str) -> Option<PathBuf> {
    let raw = std::fs::read_to_string("/etc/passwd").ok()?;
    for line in raw.lines() {
        let mut parts = line.split(':');
        let user = parts.next()?;
        if user != username {
            continue;
        }
        let _pw = parts.next()?;
        let _uid = parts.next()?;
        let _gid = parts.next()?;
        let _gecos = parts.next()?;
        let home = parts.next()?;
        if !home.is_empty() {
            return Some(PathBuf::from(home));
        }
    }
    None
}

fn sh_single_quote(s: &str) -> String {
    let escaped = s.replace('\'', "'\"'\"'");
    format!("'{escaped}'")
}

fn posix_subpath(base: &Path, parts: &[&str]) -> String {
    let mut base_str = base.to_string_lossy().replace('\\', "/");
    while base_str.ends_with('/') && base_str.len() > 1 {
        base_str.pop();
    }
    for part in parts {
        base_str.push('/');
        base_str.push_str(part);
    }
    base_str
}

/// Returns `true` only when `path` points to a Vinnetou executable inside a standard installed
/// binary directory, preserving standalone downloaded binaries (such as `./vinnetou-linux-x86_64`
/// or `~/Downloads/vinnetou-linux-x86_64`).
pub fn is_installed_vinnetou_binary_path(path: &Path) -> bool {
    let valid_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().starts_with("vinnetou"));
    if !valid_name {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    let mut parent_norm = parent.to_string_lossy().replace('\\', "/");
    while parent_norm.ends_with('/') && parent_norm.len() > 1 {
        parent_norm.pop();
    }
    matches!(
        parent_norm.as_str(),
        "/usr/local/bin"
            | "/usr/bin"
            | "/bin"
            | "/usr/sbin"
            | "/sbin"
            | "/opt/vinnetou"
            | "/opt/vinnetou/bin"
    ) || parent_norm.ends_with("/.local/bin")
}

/// Builds arguments for `systemd-run` so Dashboard-triggered uninstall runs inside a transient
/// unit outside `vinnetou.service`'s cgroup (`KillMode=mixed` will not SIGKILL the helper).
pub fn build_systemd_run_args(
    unit_name: &str,
    script_path: &Path,
    user_mode: bool,
    with_collect: bool,
) -> Vec<std::ffi::OsString> {
    let mut args = Vec::with_capacity(8);
    if user_mode {
        args.push("--user".into());
    }
    args.push("--no-block".into());
    if with_collect {
        args.push("--collect".into());
    }
    args.push("--property=KillMode=process".into());
    args.push("--description=Vinnetou Complete Linux Uninstaller".into());
    args.push(format!("--unit={unit_name}").into());
    args.push("/bin/sh".into());
    args.push(script_path.as_os_str().to_os_string());
    args
}

/// Ensures we never remove a top-level system or user directory when cleaning a custom config folder.
pub fn is_safe_custom_config_dir(dir: &Path) -> bool {
    let is_vinnetou_named = dir
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.eq_ignore_ascii_case("vinnetou"));
    if !is_vinnetou_named {
        return false;
    }
    !matches!(
        dir.to_str(),
        Some("/" | "/etc" | "/tmp" | "/home" | "/root" | "/var" | "/usr" | "/opt" | "/srv")
    )
}

/// Renders a standalone POSIX `/bin/sh` script that completely removes Vinnetou from Linux.
///
/// When `delay_before_kill_secs > 0`, the script waits briefly so an active HTTP Admin response
/// (`200 OK`) can flush to the browser before the server exits and its binary is unlinked.
pub fn build_linux_uninstall_script(plan: &UninstallPlan, delay_before_kill_secs: u64) -> String {
    let mut s = String::from(
        "#!/bin/sh\nset -u\n\n# Complete Vinnetou Linux Uninstaller\n",
    );

    if delay_before_kill_secs > 0 {
        s.push_str(&format!("sleep {delay_before_kill_secs}\n"));
        s.push_str(&format!(
            "SELF_SERVER_PID={}\n",
            plan.current_pid
        ));
        s.push_str(
            "if kill -0 \"$SELF_SERVER_PID\" 2>/dev/null; then\n\
             \tkill -TERM \"$SELF_SERVER_PID\" 2>/dev/null || true\n\
             \ti=0\n\
             \twhile [ \"$i\" -lt 30 ] && kill -0 \"$SELF_SERVER_PID\" 2>/dev/null; do\n\
             \t\tsleep 0.1\n\
             \t\ti=$((i + 1))\n\
             \tdone\n\
             \tif kill -0 \"$SELF_SERVER_PID\" 2>/dev/null; then\n\
             \t\tkill -KILL \"$SELF_SERVER_PID\" 2>/dev/null || true\n\
             \tfi\n\
             fi\n\n",
        );
    }

    s.push_str(
        "# 1. Stop and disable systemd service\n\
         if command -v systemctl >/dev/null 2>&1; then\n\
         \tsystemctl stop vinnetou.service 2>/dev/null || true\n\
         \tsystemctl disable vinnetou.service 2>/dev/null || true\n\
         \tsystemctl reset-failed vinnetou.service 2>/dev/null || true\n\
         fi\n\n",
    );

    s.push_str(
        "# 2. Remove OS packages if installed via Arch pacman or Debian dpkg/apt\n\
         if command -v pacman >/dev/null 2>&1 && pacman -Qq vinnetou >/dev/null 2>&1; then\n\
         \tpacman -Rns --noconfirm vinnetou >/dev/null 2>&1 || pacman -Rdd --noconfirm vinnetou >/dev/null 2>&1 || true\n\
         fi\n\
         if command -v dpkg >/dev/null 2>&1 && dpkg -s vinnetou-linux >/dev/null 2>&1; then\n\
         \tdpkg --purge vinnetou-linux >/dev/null 2>&1 || dpkg --remove --force-all vinnetou-linux >/dev/null 2>&1 || true\n\
         fi\n\n",
    );

    s.push_str(
        "# 3. Remove Local Root CA from system trust stores if previously installed\n\
         CA_REMOVED=0\n\
         for ca in \\\n\
         \t'/usr/local/share/ca-certificates/vinnetou-root-ca.crt' \\\n\
         \t'/etc/ca-certificates/trust-source/anchors/vinnetou-root-ca.crt' \\\n\
         \t'/etc/pki/ca-trust/source/anchors/vinnetou-root-ca.crt'\n\
         do\n\
         \tif [ -e \"$ca\" ] || [ -L \"$ca\" ]; then\n\
         \t\trm -f -- \"$ca\" 2>/dev/null || true\n\
         \t\tCA_REMOVED=1\n\
         \tfi\n\
         done\n\
         if [ \"$CA_REMOVED\" -eq 1 ]; then\n\
         \tif command -v update-ca-certificates >/dev/null 2>&1; then\n\
         \t\tupdate-ca-certificates --fresh >/dev/null 2>&1 || update-ca-certificates >/dev/null 2>&1 || true\n\
         \tfi\n\
         \tif command -v update-ca-trust >/dev/null 2>&1; then\n\
         \t\tupdate-ca-trust >/dev/null 2>&1 || true\n\
         \tfi\n\
         \tif command -v trust >/dev/null 2>&1; then\n\
         \t\ttrust extract-compat >/dev/null 2>&1 || true\n\
         \tfi\n\
         fi\n\n",
    );

    s.push_str("# 4. Terminate any lingering Vinnetou processes\n");
    s.push_str("PID_LIST=''\n");
    s.push_str("for pf in '/run/vinnetou/vinnetou.pid'");
    if let Some(ref custom_pid) = plan.pid_file {
        let q = sh_single_quote(&custom_pid.to_string_lossy());
        s.push(' ');
        s.push_str(&q);
    }
    s.push_str(
        "; do\n\
         \tif [ -r \"$pf\" ]; then\n\
         \t\tP=\"$(cat \"$pf\" 2>/dev/null || true)\"\n\
         \t\tcase \"$P\" in\n\
         \t\t\t''|*[!0-9]*) ;;\n\
         \t\t\t*) PID_LIST=\"$PID_LIST $P\" ;;\n\
         \t\tesac\n\
         \tfi\n\
         done\n",
    );
    if delay_before_kill_secs > 0 {
        // When invoked synchronously from CLI (`vinnetou uninstall`), avoid killing current CLI PID before it exits cleanly.
        s.push_str(&format!(
            "SKIP_CLI_PID=0\nMY_PARENT=0\n"
        ));
    } else {
        s.push_str(&format!(
            "SKIP_CLI_PID={}\nMY_PARENT=\"${{PPID:-0}}\"\n",
            plan.current_pid
        ));
    }
    s.push_str(
        "for proc_comm in /proc/[0-9]*/comm; do\n\
         \t[ -r \"$proc_comm\" ] || continue\n\
         \tCOMM=\"$(cat \"$proc_comm\" 2>/dev/null || true)\"\n\
         \tcase \"$COMM\" in\n\
         \t\tvinnetou|vinnetou-linux)\n\
         \t\t\tP=\"${proc_comm#/proc/}\"\n\
         \t\t\tP=\"${P%/comm}\"\n\
         \t\t\tif [ \"$P\" != \"$$\" ] && [ \"$P\" != \"$MY_PARENT\" ] && [ \"$P\" != \"$SKIP_CLI_PID\" ]; then\n\
         \t\t\t\tPID_LIST=\"$PID_LIST $P\"\n\
         \t\t\tfi\n\
         \t\t\t;;\n\
         \tesac\n\
         done\n\
         for P in $PID_LIST; do\n\
         \tif [ \"$P\" != \"$$\" ] && [ \"$P\" != \"$MY_PARENT\" ] && [ \"$P\" != \"$SKIP_CLI_PID\" ]; then\n\
         \t\tkill -TERM \"$P\" 2>/dev/null || true\n\
         \tfi\n\
         done\n\
         sleep 0.2 2>/dev/null || true\n\
         for P in $PID_LIST; do\n\
         \tif [ \"$P\" != \"$$\" ] && [ \"$P\" != \"$MY_PARENT\" ] && [ \"$P\" != \"$SKIP_CLI_PID\" ]; then\n\
         \t\tkill -KILL \"$P\" 2>/dev/null || true\n\
         \tfi\n\
         done\n\n",
    );

    s.push_str(
        "# 5. Remove systemd unit files, tmpfiles rules, and logrotate configuration\n\
         rm -rf -- \\\n\
         \t'/etc/systemd/system/vinnetou.service' \\\n\
         \t'/etc/systemd/system/vinnetou.service.d' \\\n\
         \t'/etc/systemd/system/multi-user.target.wants/vinnetou.service' \\\n\
         \t'/usr/lib/systemd/system/vinnetou.service' \\\n\
         \t'/lib/systemd/system/vinnetou.service' \\\n\
         \t'/etc/tmpfiles.d/vinnetou.conf' \\\n\
         \t'/usr/lib/tmpfiles.d/vinnetou.conf' \\\n\
         \t'/etc/logrotate.d/vinnetou' \\\n\
         \t'/etc/logrotate.d/vinnetou.pacsave' \\\n\
         \t'/etc/logrotate.d/vinnetou.pacnew' 2>/dev/null || true\n\
         if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then\n\
         \tsystemctl daemon-reload 2>/dev/null || true\n\
         \tsystemctl reset-failed 2>/dev/null || true\n\
         fi\n\n",
    );

    s.push_str(
        "# 6. Remove Vinnetou binaries\n\
         rm -f -- \\\n\
         \t'/usr/local/bin/vinnetou' \\\n\
         \t'/usr/local/bin/vinnetou-linux' \\\n\
         \t'/usr/bin/vinnetou' \\\n\
         \t'/usr/bin/vinnetou-linux' 2>/dev/null || true\n",
    );
    if let Some(ref exe) = plan.current_exe {
        if is_installed_vinnetou_binary_path(exe) {
            let exe_posix = exe.to_string_lossy().replace('\\', "/");
            let q = sh_single_quote(&exe_posix);
            s.push_str(&format!("rm -f -- {q} 2>/dev/null || true\n"));
        }
    }
    s.push('\n');

    s.push_str(
        "# 7. Remove all FHS system directories (/etc, /srv/www, /var/lib, /var/log, /run)\n\
         rm -rf -- \\\n\
         \t'/etc/vinnetou' \\\n\
         \t'/srv/www/vinnetou' \\\n\
         \t'/var/lib/vinnetou' \\\n\
         \t'/var/log/vinnetou' \\\n\
         \t'/run/vinnetou' 2>/dev/null || true\n\n",
    );

    s.push_str("# 8. Remove user-local Vinnetou directories (~/.config, ~/.local/share, ~/.local/bin, custom config dir)\n");
    for home in &plan.user_homes {
        let cfg = posix_subpath(home, &[".config", "vinnetou"]);
        let data = posix_subpath(home, &[".local", "share", "vinnetou"]);
        let cache = posix_subpath(home, &[".cache", "vinnetou"]);
        let bin1 = posix_subpath(home, &[".local", "bin", "vinnetou"]);
        let bin2 = posix_subpath(home, &[".local", "bin", "vinnetou-linux"]);
        s.push_str(&format!(
            "rm -rf -- {} {} {} 2>/dev/null || true\nrm -f -- {} {} 2>/dev/null || true\n",
            sh_single_quote(&cfg),
            sh_single_quote(&data),
            sh_single_quote(&cache),
            sh_single_quote(&bin1),
            sh_single_quote(&bin2),
        ));
    }
    if let Some(ref cfg_path) = plan.config_path {
        if let Some(parent) = cfg_path.parent() {
            if is_safe_custom_config_dir(parent) {
                s.push_str(&format!(
                    "rm -rf -- {} 2>/dev/null || true\n",
                    sh_single_quote(&parent.to_string_lossy())
                ));
            }
        }
    }

    s.push_str("\nrm -f -- \"$0\" 2>/dev/null || true\n");
    s
}

#[cfg(unix)]
fn write_temp_uninstall_script(plan: &UninstallPlan, delay_before_kill_secs: u64) -> Result<PathBuf> {
    use std::os::unix::fs::PermissionsExt;

    let script = build_linux_uninstall_script(plan, delay_before_kill_secs);
    let path = std::env::temp_dir().join(format!(".vinnetou-uninstall-{}.sh", plan.current_pid));
    std::fs::write(&path, script)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))?;
    Ok(path)
}

/// Spawns a detached POSIX `/bin/sh` uninstall helper outside `vinnetou.service`'s systemd cgroup
/// (using `systemd-run --no-block` when systemd PID 1 is active, so `KillMode=mixed` does not
/// terminate the cleanup helper when Vinnetou exits) so a running server can deliver its HTTP
/// `200 OK` response before terminating and removing all Vinnetou files.
pub fn spawn_detached_linux_uninstall(plan: &UninstallPlan) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        let script_path = write_temp_uninstall_script(plan, 1)?;

        if Path::new("/run/systemd/system").is_dir() {
            let user_mode = !rustix::process::geteuid().is_root();
            let unit_name = format!("vinnetou-uninstall-{}", plan.current_pid);
            for with_collect in [true, false] {
                let args = build_systemd_run_args(&unit_name, &script_path, user_mode, with_collect);
                match Command::new("systemd-run")
                    .args(&args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                {
                    Ok(st) if st.success() => return Ok(()),
                    Ok(_) | Err(_) => continue,
                }
            }
        }

        let mut cmd = Command::new("/bin/sh");
        cmd.arg(&script_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        cmd.spawn()?;
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = plan;
        Err(VinnetouError::Config(
            "Complete Linux uninstall is only supported on Linux".to_string(),
        ))
    }
}

/// Synchronously executes complete Linux uninstallation for CLI `vinnetou uninstall`.
pub fn run_linux_uninstall_now(plan: &UninstallPlan) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let script_path = write_temp_uninstall_script(plan, 0)?;
        let status = std::process::Command::new("/bin/sh")
            .arg(&script_path)
            .status()?;
        let _ = std::fs::remove_file(&script_path);
        if !status.success() {
            return Err(VinnetouError::Config(format!(
                "Complete uninstall helper exited with status {status}"
            )));
        }
        Ok(())
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = plan;
        Err(VinnetouError::Config(
            "Complete Linux uninstall is only supported on Linux".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uninstall_script_covers_all_fhs_systemd_packages_and_user_paths() {
        let plan = UninstallPlan {
            current_exe: Some(PathBuf::from("/opt/vinnetou/vinnetou")),
            config_path: Some(PathBuf::from("/home/alice/.config/vinnetou/vinnetou.toml")),
            user_homes: vec![PathBuf::from("/home/alice")],
            current_pid: 4242,
            pid_file: Some(PathBuf::from("/run/vinnetou/vinnetou.pid")),
        };

        let script = build_linux_uninstall_script(&plan, 1);
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(!script.contains('\r'));
        assert!(script.contains("systemctl stop vinnetou.service"));
        assert!(script.contains("systemctl disable vinnetou.service"));
        assert!(script.contains("pacman -Rns --noconfirm vinnetou"));
        assert!(script.contains("dpkg --purge vinnetou-linux"));
        assert!(script.contains("/usr/local/bin/vinnetou"));
        assert!(script.contains("/usr/bin/vinnetou"));
        assert!(script.contains("/usr/bin/vinnetou-linux"));
        assert!(script.contains("/etc/vinnetou"));
        assert!(script.contains("/srv/www/vinnetou"));
        assert!(script.contains("/var/lib/vinnetou"));
        assert!(script.contains("/var/log/vinnetou"));
        assert!(script.contains("/run/vinnetou"));
        assert!(script.contains("/etc/systemd/system/vinnetou.service"));
        assert!(script.contains("/usr/lib/systemd/system/vinnetou.service"));
        assert!(script.contains("/etc/tmpfiles.d/vinnetou.conf"));
        assert!(script.contains("/etc/logrotate.d/vinnetou"));
        assert!(script.contains("/home/alice/.config/vinnetou"));
        assert!(script.contains("/home/alice/.local/share/vinnetou"));
        assert!(script.contains("/home/alice/.local/bin/vinnetou"));
        assert!(script.contains("/opt/vinnetou/vinnetou"));

        let plan_downloaded = UninstallPlan {
            current_exe: Some(PathBuf::from("/home/alice/Downloads/vinnetou-linux-x86_64")),
            config_path: None,
            user_homes: vec![PathBuf::from("/home/alice")],
            current_pid: 99,
            pid_file: None,
        };
        let dl_script = build_linux_uninstall_script(&plan_downloaded, 0);
        assert!(!dl_script.contains("/home/alice/Downloads/vinnetou-linux-x86_64"));
    }

    #[test]
    fn safety_guards_preserve_downloaded_binaries_and_reject_system_dirs() {
        assert!(!is_installed_vinnetou_binary_path(Path::new("/usr/bin/cargo")));
        assert!(!is_installed_vinnetou_binary_path(Path::new(
            "/tmp/linux_integration-abcdef"
        )));
        assert!(!is_installed_vinnetou_binary_path(Path::new(
            "/home/alice/Downloads/vinnetou-linux-x86_64"
        )));
        assert!(!is_installed_vinnetou_binary_path(Path::new(
            "./vinnetou-linux-x86_64"
        )));
        assert!(is_installed_vinnetou_binary_path(Path::new(
            "/usr/local/bin/vinnetou"
        )));
        assert!(is_installed_vinnetou_binary_path(Path::new(
            "/usr/bin/vinnetou-linux"
        )));
        assert!(is_installed_vinnetou_binary_path(Path::new(
            "/home/alice/.local/bin/vinnetou"
        )));

        assert!(!is_safe_custom_config_dir(Path::new("/etc")));
        assert!(!is_safe_custom_config_dir(Path::new("/home/alice")));
        assert!(is_safe_custom_config_dir(Path::new(
            "/home/alice/.config/vinnetou"
        )));
    }

    #[test]
    fn systemd_run_args_isolate_transient_unit_for_root_and_user() {
        let root_args: Vec<String> = build_systemd_run_args(
            "vinnetou-uninstall-4242",
            Path::new("/tmp/.vinnetou-uninstall-4242.sh"),
            false,
            true,
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert!(!root_args.contains(&"--user".to_string()));
        assert!(root_args.contains(&"--no-block".to_string()));
        assert!(root_args.contains(&"--collect".to_string()));
        assert!(root_args.contains(&"--property=KillMode=process".to_string()));
        assert!(root_args.contains(&"--unit=vinnetou-uninstall-4242".to_string()));
        assert_eq!(root_args[root_args.len() - 2], "/bin/sh");

        let user_args: Vec<String> = build_systemd_run_args(
            "vinnetou-uninstall-4242",
            Path::new("/tmp/.vinnetou-uninstall-4242.sh"),
            true,
            false,
        )
        .into_iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
        assert_eq!(user_args[0], "--user");
        assert!(!user_args.contains(&"--collect".to_string()));
    }
}
