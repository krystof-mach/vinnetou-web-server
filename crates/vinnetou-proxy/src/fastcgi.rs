#![forbid(unsafe_code)]
//! Native FastCGI 1.0, SCGI, and uWSGI client protocol encoders, decoders, and async transport.

use crate::balancer::{BalancerRegistry, UpstreamPoolRuntime};
use crate::http_proxy::ProxiedResponse;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vinnetou_core::{Result, VinnetouError};

pub const FCGI_VERSION_1: u8 = 1;
pub const FCGI_BEGIN_REQUEST: u8 = 1;
pub const FCGI_END_REQUEST: u8 = 3;
pub const FCGI_PARAMS: u8 = 4;
pub const FCGI_STDIN: u8 = 5;
pub const FCGI_STDOUT: u8 = 6;
pub const FCGI_STDERR: u8 = 7;
pub const FCGI_RESPONDER: u16 = 1;
pub const FCGI_KEEP_CONN: u8 = 1;

/// Encodes a single FastCGI 1.0 protocol record with 8-byte alignment padding.
pub fn encode_fastcgi_record(record_type: u8, request_id: u16, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    loop {
        let chunk_len = content.len().saturating_sub(offset).min(65535);
        let pad_len = (8 - (chunk_len % 8)) % 8;
        out.push(FCGI_VERSION_1);
        out.push(record_type);
        out.extend_from_slice(&request_id.to_be_bytes());
        out.extend_from_slice(&(chunk_len as u16).to_be_bytes());
        out.push(pad_len as u8);
        out.push(0); // reserved
        out.extend_from_slice(&content[offset..offset + chunk_len]);
        out.extend(std::iter::repeat(0u8).take(pad_len));

        offset += chunk_len;
        if offset >= content.len() {
            break;
        }
    }
    out
}

/// Encodes one FastCGI key-value pair using 1-byte or 4-byte length prefixing per RFC/spec.
pub fn encode_fastcgi_name_value(name: &str, value: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(name.len() + value.len() + 8);
    push_fcgi_len(&mut out, name.len());
    push_fcgi_len(&mut out, value.len());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(value.as_bytes());
    out
}

fn push_fcgi_len(buf: &mut Vec<u8>, len: usize) {
    if len <= 127 {
        buf.push(len as u8);
    } else {
        let val = (len as u32) | 0x8000_0000;
        buf.extend_from_slice(&val.to_be_bytes());
    }
}

/// Builds a complete FastCGI `BEGIN_REQUEST + PARAMS + STDIN` binary stream.
pub fn build_fastcgi_request_stream(
    request_id: u16,
    params: &BTreeMap<String, String>,
    stdin_body: &[u8],
) -> Vec<u8> {
    build_fastcgi_request_stream_opts(request_id, params, stdin_body, false)
}

/// Builds a FastCGI binary stream with configurable `FCGI_KEEP_CONN` flag for connection pooling.
pub fn build_fastcgi_request_stream_opts(
    request_id: u16,
    params: &BTreeMap<String, String>,
    stdin_body: &[u8],
    keep_conn: bool,
) -> Vec<u8> {
    let mut stream = Vec::with_capacity(128 + stdin_body.len() + params.len() * 48);

    // FCGI_BeginRequestBody: role (u16 BE), flags (u8), reserved[5]
    let mut begin_body = [0u8; 8];
    begin_body[0..2].copy_from_slice(&FCGI_RESPONDER.to_be_bytes());
    begin_body[2] = if keep_conn { FCGI_KEEP_CONN } else { 0 };
    stream.extend_from_slice(&encode_fastcgi_record(
        FCGI_BEGIN_REQUEST,
        request_id,
        &begin_body,
    ));

    let mut params_bytes = Vec::with_capacity(params.len() * 40);
    for (k, v) in params {
        params_bytes.extend_from_slice(&encode_fastcgi_name_value(k, v));
    }
    if !params_bytes.is_empty() {
        stream.extend_from_slice(&encode_fastcgi_record(
            FCGI_PARAMS,
            request_id,
            &params_bytes,
        ));
    }
    // Empty FCGI_PARAMS marks end of parameters
    stream.extend_from_slice(&encode_fastcgi_record(FCGI_PARAMS, request_id, &[]));

    if !stdin_body.is_empty() {
        stream.extend_from_slice(&encode_fastcgi_record(FCGI_STDIN, request_id, stdin_body));
    }
    // Empty FCGI_STDIN marks EOF on request body
    stream.extend_from_slice(&encode_fastcgi_record(FCGI_STDIN, request_id, &[]));

    stream
}

/// Decoded FastCGI wire response.
#[derive(Debug, Clone)]
pub struct FastCgiOutput {
    pub app_status: u32,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

/// Decodes raw FastCGI binary records into stdout/stderr streams and exit status.
pub fn decode_fastcgi_records(raw: &[u8]) -> Result<FastCgiOutput> {
    let mut pos = 0usize;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut app_status = 0u32;

    while pos + 8 <= raw.len() {
        let _ver = raw[pos];
        let rec_type = raw[pos + 1];
        let _req_id = u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]);
        let content_len = u16::from_be_bytes([raw[pos + 4], raw[pos + 5]]) as usize;
        let padding_len = raw[pos + 6] as usize;
        pos += 8;

        if pos + content_len > raw.len() {
            return Err(VinnetouError::Proxy(
                "Truncated FastCGI record payload".into(),
            ));
        }
        let payload = &raw[pos..pos + content_len];
        match rec_type {
            FCGI_STDOUT => stdout.extend_from_slice(payload),
            FCGI_STDERR => stderr.extend_from_slice(payload),
            FCGI_END_REQUEST => {
                if payload.len() >= 4 {
                    app_status =
                        u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                }
            }
            _ => {}
        }
        pos += content_len + padding_len;
    }

    Ok(FastCgiOutput {
        app_status,
        stdout,
        stderr,
    })
}

/// Parses CGI headers + body emitted on `FCGI_STDOUT` into a `ProxiedResponse`.
pub fn parse_cgi_stdout_to_response(stdout: &[u8]) -> ProxiedResponse {
    let split = stdout
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, 4))
        .or_else(|| stdout.windows(2).position(|w| w == b"\n\n").map(|p| (p, 2)));

    let (header_bytes, body) = match split {
        Some((idx, sep_len)) => (&stdout[..idx], stdout[idx + sep_len..].to_vec()),
        None => (&[][..], stdout.to_vec()),
    };

    let mut status = 200u16;
    let mut headers = BTreeMap::new();
    let mut set_cookies = Vec::new();
    let header_str = String::from_utf8_lossy(header_bytes);
    for line in header_str.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "status" {
                if let Some(code) = val.split_whitespace().next().and_then(|s| s.parse().ok()) {
                    status = code;
                }
            } else {
                crate::http_proxy::insert_proxied_header(&mut headers, &mut set_cookies, key, val);
            }
        }
    }

    ProxiedResponse {
        status,
        headers,
        set_cookies,
        body,
    }
}

/// Executes a FastCGI request over TCP (e.g. `127.0.0.1:9000` for PHP-FPM).
pub async fn execute_fastcgi(
    addr: &str,
    params: &BTreeMap<String, String>,
    body: &[u8],
    timeout: Duration,
) -> Result<ProxiedResponse> {
    let clean_addr = addr.strip_prefix("fcgi://").unwrap_or(addr);
    let payload = build_fastcgi_request_stream(1, params, body);
    let raw = send_and_read_all(clean_addr, &payload, timeout).await?;
    let decoded = decode_fastcgi_records(&raw)?;
    Ok(parse_cgi_stdout_to_response(&decoded.stdout))
}

/// Forwards a FastCGI request through a load-balanced upstream pool (with retries and circuit breaking)
/// or directly to a `host:port` target.
pub async fn forward_fastcgi_request(
    registry: &BalancerRegistry,
    upstream_or_addr: &str,
    client_ip: IpAddr,
    params: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ProxiedResponse> {
    if let Some(pool) = registry.get(upstream_or_addr) {
        return forward_fastcgi_via_pool(&pool, client_ip, params, body).await;
    }
    execute_fastcgi(
        upstream_or_addr,
        params,
        body,
        Duration::from_secs(15),
    )
    .await
}

async fn send_and_read_fastcgi_on_stream(
    stream: &mut TcpStream,
    clean_addr: &str,
    payload: &[u8],
) -> Result<(FastCgiOutput, bool)> {
    stream
        .write_all(payload)
        .await
        .map_err(|e| VinnetouError::Proxy(format!("FastCGI write error to {clean_addr}: {e}")))?;

    let mut raw = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];
    let mut pos = 0usize;
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut app_status = 0u32;
    let mut ended = false;

    loop {
        while pos + 8 <= raw.len() {
            let rec_type = raw[pos + 1];
            let content_len = u16::from_be_bytes([raw[pos + 4], raw[pos + 5]]) as usize;
            let padding_len = raw[pos + 6] as usize;
            let total_len = 8 + content_len + padding_len;
            if pos + total_len > raw.len() {
                break;
            }
            let payload_slice = &raw[pos + 8..pos + 8 + content_len];
            match rec_type {
                FCGI_STDOUT => stdout.extend_from_slice(payload_slice),
                FCGI_STDERR => stderr.extend_from_slice(payload_slice),
                FCGI_END_REQUEST => {
                    if payload_slice.len() >= 4 {
                        app_status = u32::from_be_bytes([
                            payload_slice[0],
                            payload_slice[1],
                            payload_slice[2],
                            payload_slice[3],
                        ]);
                    }
                    ended = true;
                }
                _ => {}
            }
            pos += total_len;
            if ended {
                return Ok((
                    FastCgiOutput {
                        app_status,
                        stdout,
                        stderr,
                    },
                    true,
                ));
            }
        }

        let n = stream.read(&mut tmp).await.map_err(|e| {
            VinnetouError::Proxy(format!("FastCGI read error from {clean_addr}: {e}"))
        })?;
        if n == 0 {
            if raw.is_empty() && !ended {
                return Err(VinnetouError::Proxy(format!(
                    "FastCGI backend {clean_addr} closed connection before sending response"
                )));
            }
            if pos < raw.len() && pos + 8 > raw.len() {
                return Err(VinnetouError::Proxy("Truncated FastCGI record payload".into()));
            }
            return Ok((
                FastCgiOutput {
                    app_status,
                    stdout,
                    stderr,
                },
                false,
            ));
        }
        raw.extend_from_slice(&tmp[..n]);
    }
}

async fn forward_fastcgi_via_pool(
    pool: &UpstreamPoolRuntime,
    client_ip: IpAddr,
    params: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ProxiedResponse> {
    let max_attempts = (pool.config.retries as usize) + 1;
    let connect_timeout = Duration::from_millis(pool.config.connect_timeout_ms.max(100));
    let req_timeout = Duration::from_millis(pool.config.request_timeout_ms.max(500));
    let keepalive_cap = pool.config.keepalive_connections;
    let use_keepalive = keepalive_cap > 0;
    let mut excluded = Vec::new();
    let mut last_err = VinnetouError::Proxy(format!(
        "No healthy FastCGI backends available in pool '{}'",
        pool.config.name
    ));

    for _attempt in 0..max_attempts {
        let Some(lease) = pool.select_backend(client_ip, &excluded) else {
            break;
        };
        excluded.push(lease.index);

        let clean_addr = lease
            .node
            .address
            .strip_prefix("fcgi://")
            .unwrap_or(&lease.node.address);
        let payload = build_fastcgi_request_stream_opts(1, params, body, use_keepalive);

        let res = async {
            if use_keepalive {
                if let Some(mut idle) = lease.node.take_idle_stream() {
                    match tokio::time::timeout(
                        req_timeout,
                        send_and_read_fastcgi_on_stream(&mut idle, clean_addr, &payload),
                    )
                    .await
                    {
                        Ok(Ok((decoded, can_reuse))) => {
                            if can_reuse {
                                lease.node.put_idle_stream(idle, keepalive_cap);
                            }
                            return Ok::<ProxiedResponse, VinnetouError>(
                                parse_cgi_stdout_to_response(&decoded.stdout),
                            );
                        }
                        _ => {
                            // Stale idle FastCGI socket; open a fresh socket transparently
                        }
                    }
                }
            }

            let mut stream = tokio::time::timeout(connect_timeout, TcpStream::connect(clean_addr))
                .await
                .map_err(|_| VinnetouError::Proxy(format!("FastCGI connect timeout to {clean_addr}")))?
                .map_err(|e| VinnetouError::Proxy(format!("FastCGI connect to {clean_addr} failed: {e}")))?;
            let _ = stream.set_nodelay(true);

            let (decoded, can_reuse) = tokio::time::timeout(
                req_timeout,
                send_and_read_fastcgi_on_stream(&mut stream, clean_addr, &payload),
            )
            .await
            .map_err(|_| VinnetouError::Proxy(format!("FastCGI request to {clean_addr} timed out")))??;

            if use_keepalive && can_reuse {
                lease.node.put_idle_stream(stream, keepalive_cap);
            }
            Ok::<ProxiedResponse, VinnetouError>(parse_cgi_stdout_to_response(&decoded.stdout))
        }
        .await;

        match res {
            Ok(resp) => {
                if resp.status >= 500 {
                    lease.node.record_failure(
                        pool.config.circuit_breaker.failure_threshold,
                        pool.config.circuit_breaker.enabled,
                    );
                } else {
                    lease
                        .node
                        .record_success(pool.config.health_check.healthy_threshold);
                }
                return Ok(resp);
            }
            Err(err) => {
                lease.node.record_failure(
                    pool.config.circuit_breaker.failure_threshold,
                    pool.config.circuit_breaker.enabled,
                );
                last_err = err;
            }
        }
    }

    Err(last_err)
}

/// Encodes an SCGI netstring request (`<len>:<k>\0<v>\0...,<body>`).
pub fn encode_scgi_request(headers: &BTreeMap<String, String>, body: &[u8]) -> Vec<u8> {
    let mut kv = Vec::new();
    kv.extend_from_slice(b"CONTENT_LENGTH\0");
    kv.extend_from_slice(body.len().to_string().as_bytes());
    kv.push(0);
    kv.extend_from_slice(b"SCGI\0");
    kv.extend_from_slice(b"1\0");

    for (k, v) in headers {
        if k == "CONTENT_LENGTH" || k == "SCGI" {
            continue;
        }
        kv.extend_from_slice(k.as_bytes());
        kv.push(0);
        kv.extend_from_slice(v.as_bytes());
        kv.push(0);
    }

    let mut out = format!("{}:", kv.len()).into_bytes();
    out.extend_from_slice(&kv);
    out.push(b',');
    out.extend_from_slice(body);
    out
}

/// Executes an SCGI request over TCP and parses the CGI response.
pub async fn execute_scgi(
    addr: &str,
    params: &BTreeMap<String, String>,
    body: &[u8],
    timeout: Duration,
) -> Result<ProxiedResponse> {
    let payload = encode_scgi_request(params, body);
    let raw = send_and_read_all(addr, &payload, timeout).await?;
    Ok(parse_cgi_stdout_to_response(&raw))
}

/// Encodes a uWSGI binary packet (`[modifier1=0, datasize u16 LE, modifier2=0]` + u16 LE key/val vars).
pub fn encode_uwsgi_packet(vars: &BTreeMap<String, String>, body: &[u8]) -> Vec<u8> {
    let mut dict = Vec::new();
    for (k, v) in vars {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        dict.extend_from_slice(&(kb.len() as u16).to_le_bytes());
        dict.extend_from_slice(kb);
        dict.extend_from_slice(&(vb.len() as u16).to_le_bytes());
        dict.extend_from_slice(vb);
    }
    let mut packet = Vec::with_capacity(4 + dict.len() + body.len());
    packet.push(0); // modifier1 = WSGI
    packet.extend_from_slice(&(dict.len() as u16).to_le_bytes());
    packet.push(0); // modifier2
    packet.extend_from_slice(&dict);
    packet.extend_from_slice(body);
    packet
}

/// Executes a uWSGI request over TCP.
pub async fn execute_uwsgi(
    addr: &str,
    vars: &BTreeMap<String, String>,
    body: &[u8],
    timeout: Duration,
) -> Result<ProxiedResponse> {
    let payload = encode_uwsgi_packet(vars, body);
    let raw = send_and_read_all(addr, &payload, timeout).await?;
    crate::http_proxy::parse_http1_response(&raw)
}

async fn send_and_read_all(addr: &str, payload: &[u8], timeout: Duration) -> Result<Vec<u8>> {
    tokio::time::timeout(timeout, async {
        let mut stream = TcpStream::connect(addr)
            .await
            .map_err(|e| VinnetouError::Proxy(format!("Backend connect to {addr} failed: {e}")))?;
        stream.write_all(payload).await?;
        let mut out = Vec::with_capacity(4096);
        stream.read_to_end(&mut out).await?;
        Ok::<Vec<u8>, VinnetouError>(out)
    })
    .await
    .map_err(|_| VinnetouError::Proxy(format!("Backend request to {addr} timed out")))?
}
