#![forbid(unsafe_code)]
//! Non-blocking asynchronous buffered access logger supporting JSON, Apache Combined,
//! and Apache Common formats.

use std::io::Write;
use tokio::sync::mpsc;
use vinnetou_config::{AccessLogConfig, AccessLogFormat};
use vinnetou_http::AccessLogEntry;

/// Spawns a background non-blocking buffered access logger task.
pub fn spawn_access_logger(cfg: AccessLogConfig) -> mpsc::UnboundedSender<AccessLogEntry> {
    let (tx, mut rx) = mpsc::unbounded_channel::<AccessLogEntry>();
    if !cfg.enabled {
        tokio::spawn(async move {
            while rx.recv().await.is_some() {}
        });
        return tx;
    }

    tokio::spawn(async move {
        let mut batch = Vec::with_capacity(64);
        let mut flush_tick = tokio::time::interval(std::time::Duration::from_millis(250));

        loop {
            tokio::select! {
                maybe = rx.recv() => {
                    match maybe {
                        Some(entry) => {
                            batch.push(entry);
                            if batch.len() >= 64 || batch.len() >= cfg.buffer_capacity {
                                flush_batch(&cfg, &mut batch);
                            }
                        }
                        None => {
                            flush_batch(&cfg, &mut batch);
                            break;
                        }
                    }
                }
                _ = flush_tick.tick() => {
                    if !batch.is_empty() {
                        flush_batch(&cfg, &mut batch);
                    }
                }
            }
        }
    });

    tx
}

fn flush_batch(cfg: &AccessLogConfig, batch: &mut Vec<AccessLogEntry>) {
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
                formatted.push_str(&format!(
                    "{} - - [{}] \"{} {} {}\" {} {}\n",
                    e.client_ip, ts, e.method, e.uri, e.protocol, e.status, e.bytes_sent
                ));
            }
            AccessLogFormat::ApacheCombined => {
                let ts = e.timestamp.format("%d/%b/%Y:%H:%M:%S %z");
                formatted.push_str(&format!(
                    "{} - - [{}] \"{} {} {}\" {} {} \"{}\" \"{}\"\n",
                    e.client_ip,
                    ts,
                    e.method,
                    e.uri,
                    e.protocol,
                    e.status,
                    e.bytes_sent,
                    e.referer,
                    e.user_agent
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
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(file_path)
            {
                let _ = f.write_all(formatted.as_bytes());
            }
        }
    }
}
