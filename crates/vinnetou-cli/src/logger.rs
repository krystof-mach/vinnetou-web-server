#![forbid(unsafe_code)]
//! Non-blocking asynchronous buffered access logger supporting JSON, Apache Combined,
//! and Apache Common formats.

use std::io::{BufWriter, Write};
use tokio::sync::mpsc;
use vinnetou_config::{AccessLogConfig, AccessLogFormat};
use vinnetou_http::AccessLogEntry;

/// Spawns a background non-blocking buffered access logger on a dedicated OS thread
/// with a bounded queue and persistent `BufWriter` file handle.
pub fn spawn_access_logger(cfg: AccessLogConfig) -> mpsc::Sender<AccessLogEntry> {
    let cap = cfg.buffer_capacity.clamp(256, 65_536);
    let (tx, mut rx) = mpsc::channel::<AccessLogEntry>(cap);
    if !cfg.enabled {
        tokio::spawn(async move {
            while rx.recv().await.is_some() {}
        });
        return tx;
    }

    let _ = std::thread::Builder::new()
        .name("vinnetou-access-log".into())
        .spawn(move || {
            let mut file_writer: Option<BufWriter<std::fs::File>> = match cfg.path.as_str() {
                "stdout" | "stderr" => None,
                file_path => std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(file_path)
                    .ok()
                    .map(|f| BufWriter::with_capacity(64 * 1024, f)),
            };
            let mut batch = Vec::with_capacity(256);

            while let Some(first) = rx.blocking_recv() {
                batch.push(first);
                while batch.len() < 256 {
                    match rx.try_recv() {
                        Ok(entry) => batch.push(entry),
                        Err(_) => break,
                    }
                }
                flush_batch(&cfg, &mut file_writer, &mut batch);
            }
        });

    tx
}

fn escape_apache_field(s: &str) -> std::borrow::Cow<'_, str> {
    if !s
        .bytes()
        .any(|b| b == b'"' || b == b'\\' || b == b'\r' || b == b'\n' || b < 0x20)
    {
        return std::borrow::Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 4);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            c if c.is_control() => out.push(' '),
            c => out.push(c),
        }
    }
    std::borrow::Cow::Owned(out)
}

fn flush_batch(
    cfg: &AccessLogConfig,
    file_writer: &mut Option<BufWriter<std::fs::File>>,
    batch: &mut Vec<AccessLogEntry>,
) {
    if batch.is_empty() {
        return;
    }

    let mut formatted = String::with_capacity(batch.len() * 128);
    for e in batch.drain(..) {
        match cfg.format {
            AccessLogFormat::Json => {
                if let Ok(line) = serde_json::to_string(&e) {
                    formatted.push_str(&line);
                    formatted.push('\n');
                }
            }
            AccessLogFormat::ApacheCommon => {
                let ts = e.timestamp.format("%d/%b/%Y:%H:%M:%S %z");
                let uri = escape_apache_field(&e.uri);
                formatted.push_str(&format!(
                    "{} - - [{}] \"{} {} {}\" {} {}\n",
                    e.client_ip, ts, e.method, uri, e.protocol, e.status, e.bytes_sent
                ));
            }
            AccessLogFormat::ApacheCombined => {
                let ts = e.timestamp.format("%d/%b/%Y:%H:%M:%S %z");
                let uri = escape_apache_field(&e.uri);
                let referer = escape_apache_field(&e.referer);
                let ua = escape_apache_field(&e.user_agent);
                formatted.push_str(&format!(
                    "{} - - [{}] \"{} {} {}\" {} {} \"{}\" \"{}\"\n",
                    e.client_ip,
                    ts,
                    e.method,
                    uri,
                    e.protocol,
                    e.status,
                    e.bytes_sent,
                    referer,
                    ua
                ));
            }
        }
    }

    match cfg.path.as_str() {
        "stdout" => {
            let mut out = std::io::stdout().lock();
            let _ = out.write_all(formatted.as_bytes());
        }
        "stderr" => {
            let mut err = std::io::stderr().lock();
            let _ = err.write_all(formatted.as_bytes());
        }
        file_path => {
            if file_writer.is_none() {
                *file_writer = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(file_path)
                    .ok()
                    .map(|f| BufWriter::with_capacity(64 * 1024, f));
            }
            if let Some(ref mut w) = file_writer {
                let _ = w.write_all(formatted.as_bytes());
                let _ = w.flush();
            }
        }
    }
}
