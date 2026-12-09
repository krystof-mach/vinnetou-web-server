//! High-throughput buffered access logging and `SIGUSR1` logrotate reopenable writers.

use parking_lot::Mutex;
use std::fs::{File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{mpsc, watch};
use tracing_subscriber::fmt::MakeWriter;
use vinnetou_http::AccessLogEntry;

/// Shared reopen generation counter bumped on `SIGUSR1` (used by `logrotate`).
#[derive(Clone, Default)]
pub struct ReopenSignal {
    epoch: Arc<AtomicU64>,
}

impl ReopenSignal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trigger(&self) {
        self.epoch.fetch_add(1, Ordering::Release);
    }

    pub fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }
}

struct ReopenableState {
    path: PathBuf,
    writer: Option<BufWriter<File>>,
    observed_epoch: u64,
    buffer_capacity: usize,
}

/// Thread-safe reopenable file writer supporting `SIGUSR1` rotation without dropping events.
#[derive(Clone)]
pub struct ReopenableLogWriter {
    state: Arc<Mutex<ReopenableState>>,
    signal: ReopenSignal,
}

impl ReopenableLogWriter {
    pub fn open(
        path: impl AsRef<Path>,
        buffer_capacity: usize,
        signal: ReopenSignal,
    ) -> io::Result<Self> {
        let p = path.as_ref().to_path_buf();
        let file = open_append(&p)?;
        let cap = buffer_capacity.max(4096);
        Ok(Self {
            state: Arc::new(Mutex::new(ReopenableState {
                path: p,
                writer: Some(BufWriter::with_capacity(cap, file)),
                observed_epoch: signal.epoch(),
                buffer_capacity: cap,
            })),
            signal,
        })
    }

    /// Reopens the underlying file descriptor if `SIGUSR1` has incremented the epoch.
    pub fn reopen_if_needed(&self) {
        let current = self.signal.epoch();
        let mut guard = self.state.lock();
        if guard.observed_epoch != current {
            if let Some(ref mut w) = guard.writer {
                let _ = w.flush();
            }
            if let Ok(new_file) = open_append(&guard.path) {
                let cap = guard.buffer_capacity;
                guard.writer = Some(BufWriter::with_capacity(cap, new_file));
            }
            guard.observed_epoch = current;
        }
    }

    pub fn flush(&self) {
        let mut guard = self.state.lock();
        if let Some(ref mut w) = guard.writer {
            let _ = w.flush();
        }
    }
}

pub struct ReopenableWriterGuard<'a> {
    writer: &'a ReopenableLogWriter,
}

impl<'a> Write for ReopenableWriterGuard<'a> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.writer.reopen_if_needed();
        let mut guard = self.writer.state.lock();
        if let Some(ref mut w) = guard.writer {
            w.write(buf)
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        let mut guard = self.writer.state.lock();
        if let Some(ref mut w) = guard.writer {
            w.flush()
        } else {
            Ok(())
        }
    }
}

impl<'a> MakeWriter<'a> for ReopenableLogWriter {
    type Writer = ReopenableWriterGuard<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        ReopenableWriterGuard { writer: self }
    }
}

fn open_append(path: &Path) -> io::Result<File> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    OpenOptions::new().create(true).append(true).open(path)
}

/// Spawns a 256 KiB buffered, non-blocking access log writer supporting `SIGUSR1` logrotate reopen.
///
/// Only starts when `log_path` is a real path (non-empty and not `"off"` / `"none"`).
pub fn spawn_linux_access_logger(
    log_path: &str,
    buffer_capacity: usize,
    reopen: ReopenSignal,
    mut shutdown: watch::Receiver<bool>,
) -> Option<mpsc::Sender<AccessLogEntry>> {
    let trimmed = log_path.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("off")
        || trimmed.eq_ignore_ascii_case("none")
    {
        return None;
    }

    let (tx, mut rx) = mpsc::channel::<AccessLogEntry>(buffer_capacity.max(32_768));
    let is_stdout = trimmed.eq_ignore_ascii_case("stdout");
    let path = PathBuf::from(trimmed);
    let shutdown_thread = shutdown.clone();

    std::thread::Builder::new()
        .name("vinnetou-access-log".into())
        .spawn(move || {
            let mut stdout_writer = if is_stdout {
                Some(BufWriter::with_capacity(64 * 1024, io::stdout()))
            } else {
                None
            };
            let mut file_writer = if !is_stdout {
                match open_append(&path) {
                    Ok(f) => Some(BufWriter::with_capacity(256 * 1024, f)),
                    Err(e) => {
                        tracing::warn!(
                            "Failed to open access log path '{}': {e}; access logging disabled",
                            path.display()
                        );
                        None
                    }
                }
            } else {
                None
            };

            let mut observed_epoch = reopen.epoch();
            let mut batch_count = 0usize;

            let mut handle_entry = |entry: &AccessLogEntry,
                                    file_w: &mut Option<BufWriter<File>>,
                                    stdout_w: &mut Option<BufWriter<io::Stdout>>,
                                    batch: &mut usize| {
                if !is_stdout {
                    let current_epoch = reopen.epoch();
                    if current_epoch != observed_epoch {
                        if let Some(ref mut w) = file_w {
                            let _ = w.flush();
                        }
                        if let Ok(new_f) = open_append(&path) {
                            *file_w = Some(BufWriter::with_capacity(256 * 1024, new_f));
                        }
                        observed_epoch = current_epoch;
                    }
                }
                write_entry_line(file_w, stdout_w, entry);
                *batch += 1;
            };

            loop {
                match rx.try_recv() {
                    Ok(entry) => {
                        handle_entry(&entry, &mut file_writer, &mut stdout_writer, &mut batch_count);
                        if batch_count >= 512 {
                            flush_writers(&mut file_writer, &mut stdout_writer);
                            batch_count = 0;
                        }
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {
                        if batch_count > 0 {
                            flush_writers(&mut file_writer, &mut stdout_writer);
                            batch_count = 0;
                        }
                        if *shutdown_thread.borrow() {
                            break;
                        }
                        match rx.blocking_recv() {
                            Some(entry) => {
                                handle_entry(
                                    &entry,
                                    &mut file_writer,
                                    &mut stdout_writer,
                                    &mut batch_count,
                                );
                            }
                            None => break,
                        }
                    }
                    Err(mpsc::error::TryRecvError::Disconnected) => break,
                }
            }
            flush_writers(&mut file_writer, &mut stdout_writer);
        })
        .ok()?;

    let wake_tx = tx.clone();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            let _ = shutdown.changed().await;
            drop(wake_tx);
        });
    }

    Some(tx)
}

fn write_entry_line(
    file_writer: &mut Option<BufWriter<File>>,
    stdout_writer: &mut Option<BufWriter<io::Stdout>>,
    entry: &AccessLogEntry,
) {
    let target: &mut dyn Write = if let Some(ref mut w) = file_writer {
        w
    } else if let Some(ref mut w) = stdout_writer {
        w
    } else {
        return;
    };
    let _ = writeln!(
        target,
        "{{\"ts\":{},\"method\":\"{}\",\"uri\":\"{}\",\"status\":{},\"bytes\":{},\"lat_us\":{},\"ip\":\"{}\",\"proto\":\"{}\",\"host\":\"{}\"}}",
        entry.timestamp.timestamp_millis(),
        escape_json(&entry.method),
        escape_json(&entry.uri),
        entry.status,
        entry.bytes_sent,
        entry.latency_us,
        escape_json(&entry.client_ip),
        escape_json(&entry.protocol),
        escape_json(&entry.host),
    );
}

fn flush_writers(
    file_writer: &mut Option<BufWriter<File>>,
    stdout_writer: &mut Option<BufWriter<io::Stdout>>,
) {
    if let Some(ref mut w) = file_writer {
        let _ = w.flush();
    }
    if let Some(ref mut w) = stdout_writer {
        let _ = w.flush();
    }
}

fn escape_json(s: &str) -> String {
    if !s.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}
