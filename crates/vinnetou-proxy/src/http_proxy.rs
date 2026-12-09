#![forbid(unsafe_code)]
//! HTTP/1.1 & WebSocket reverse proxy forwarding client with retries, circuit breaking,
//! hop-by-hop header filtering, and chunked response decoding.

use crate::balancer::{BalancerRegistry, UpstreamPoolRuntime};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vinnetou_core::{Result, VinnetouError};

/// Response received from an upstream HTTP backend.
#[derive(Debug, Clone)]
pub struct ProxiedResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub set_cookies: Vec<String>,
    pub body: Vec<u8>,
}

#[inline]
pub(crate) fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

pub(crate) fn insert_proxied_header(
    headers: &mut BTreeMap<String, String>,
    set_cookies: &mut Vec<String>,
    name: String,
    val: String,
) {
    if has_crlf_or_nul(&name) || has_crlf_or_nul(&val) {
        return;
    }
    if name == "set-cookie" {
        set_cookies.push(val.clone());
        headers.insert(name, val);
    } else if matches!(
        name.as_str(),
        "content-length"
            | "content-type"
            | "location"
            | "etag"
            | "last-modified"
            | "server"
            | "date"
            | "status"
    ) {
        headers.insert(name, val);
    } else {
        headers
            .entry(name)
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }
}

/// Returns true if the request carries standard WebSocket `Upgrade: websocket` headers.
pub fn is_websocket_upgrade(headers: &BTreeMap<String, String>) -> bool {
    let has_upgrade = headers
        .iter()
        .any(|(k, v)| k.eq_ignore_ascii_case("upgrade") && v.eq_ignore_ascii_case("websocket"));
    let has_conn = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("connection") && v.to_ascii_lowercase().contains("upgrade")
    });
    has_upgrade && has_conn
}

/// Forwards an HTTP request to either a named upstream pool or direct `host:port` target.
#[allow(clippy::too_many_arguments)]
pub async fn forward_http_request(
    registry: &BalancerRegistry,
    upstream_or_addr: &str,
    client_ip: IpAddr,
    is_tls: bool,
    method: &str,
    uri: &str,
    orig_host: &str,
    preserve_host: bool,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ProxiedResponse> {
    if let Some(pool) = registry.get(upstream_or_addr) {
        return forward_via_pool(&pool, client_ip, is_tls, method, uri, orig_host, preserve_host, headers, body).await;
    }

    // Direct host:port fallback
    let addr = upstream_or_addr
        .strip_prefix("http://")
        .or_else(|| upstream_or_addr.strip_prefix("https://"))
        .unwrap_or(upstream_or_addr);
    let req_buf = build_http1_request(
        addr,
        client_ip,
        is_tls,
        method,
        uri,
        orig_host,
        preserve_host,
        headers,
        body,
        false,
    );
    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| VinnetouError::Proxy(format!("Upstream connect timeout to {addr}")))?
        .map_err(|e| VinnetouError::Proxy(format!("Upstream connect failed to {addr}: {e}")))?;
    let (resp, _) = tokio::time::timeout(
        Duration::from_secs(30),
        send_and_read_on_stream(&mut stream, addr, method, &req_buf),
    )
    .await
    .map_err(|_| VinnetouError::Proxy(format!("Upstream read timeout from {addr}")))??;
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn forward_via_pool(
    pool: &UpstreamPoolRuntime,
    client_ip: IpAddr,
    is_tls: bool,
    method: &str,
    uri: &str,
    orig_host: &str,
    preserve_host: bool,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ProxiedResponse> {
    let max_attempts = (pool.config.retries as usize) + 1;
    let connect_timeout = Duration::from_millis(pool.config.connect_timeout_ms.max(100));
    let req_timeout = Duration::from_millis(pool.config.request_timeout_ms.max(500));
    let keepalive_cap = pool.config.keepalive_connections;
    let use_keepalive = keepalive_cap > 0;
    let mut excluded = Vec::new();
    let mut last_err = VinnetouError::Proxy(format!(
        "No healthy backends available in pool '{}'",
        pool.config.name
    ));

    for _attempt in 0..max_attempts {
        let Some(lease) = pool.select_backend(client_ip, &excluded) else {
            break;
        };
        excluded.push(lease.index);

        let addr = &lease.node.address;
        let req_buf = build_http1_request(
            addr,
            client_ip,
            is_tls,
            method,
            uri,
            orig_host,
            preserve_host,
            headers,
            body,
            use_keepalive,
        );

        let result = async {
            let mut stream = if use_keepalive {
                if let Some(mut idle) = lease.node.take_idle_stream() {
                    match tokio::time::timeout(
                        req_timeout,
                        send_and_read_on_stream(&mut idle, addr, method, &req_buf),
                    )
                    .await
                    {
                        Ok(Ok((resp, can_reuse))) => {
                            if can_reuse {
                                lease.node.put_idle_stream(idle, keepalive_cap);
                            }
                            return Ok::<ProxiedResponse, VinnetouError>(resp);
                        }
                        _ => {
                            // Reused idle connection went stale; transparently open a fresh socket once.
                            tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
                                .await
                                .map_err(|_| {
                                    VinnetouError::Proxy(format!(
                                        "Upstream connect timeout to {addr}"
                                    ))
                                })?
                                .map_err(|e| {
                                    VinnetouError::Proxy(format!(
                                        "Upstream connect failed to {addr}: {e}"
                                    ))
                                })?
                        }
                    }
                } else {
                    tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
                        .await
                        .map_err(|_| {
                            VinnetouError::Proxy(format!("Upstream connect timeout to {addr}"))
                        })?
                        .map_err(|e| {
                            VinnetouError::Proxy(format!("Upstream connect failed to {addr}: {e}"))
                        })?
                }
            } else {
                tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
                    .await
                    .map_err(|_| VinnetouError::Proxy(format!("Upstream connect timeout to {addr}")))?
                    .map_err(|e| {
                        VinnetouError::Proxy(format!("Upstream connect failed to {addr}: {e}"))
                    })?
            };

            let (resp, can_reuse) = tokio::time::timeout(
                req_timeout,
                send_and_read_on_stream(&mut stream, addr, method, &req_buf),
            )
            .await
            .map_err(|_| VinnetouError::Proxy(format!("Upstream read timeout from {addr}")))??;

            if use_keepalive && can_reuse {
                lease.node.put_idle_stream(stream, keepalive_cap);
            }
            Ok(resp)
        }
        .await;

        match result {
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

#[allow(clippy::too_many_arguments)]
fn build_http1_request(
    addr: &str,
    client_ip: IpAddr,
    is_tls: bool,
    method: &str,
    uri: &str,
    orig_host: &str,
    preserve_host: bool,
    headers: &BTreeMap<String, String>,
    body: &[u8],
    keepalive: bool,
) -> Vec<u8> {
    use std::io::Write;
    let safe_method = if has_crlf_or_nul(method) { "GET" } else { method };
    let safe_uri = if has_crlf_or_nul(uri) { "/" } else { uri };
    let host_candidate = if preserve_host && !orig_host.is_empty() {
        orig_host
    } else {
        addr
    };
    let host_val = if has_crlf_or_nul(host_candidate) {
        addr
    } else {
        host_candidate
    };

    let conn_nominated: Vec<&str> = headers
        .iter()
        .filter(|(k, _)| k.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();

    let mut req_buf = Vec::with_capacity(512 + body.len());
    req_buf.extend_from_slice(safe_method.as_bytes());
    req_buf.push(b' ');
    req_buf.extend_from_slice(safe_uri.as_bytes());
    req_buf.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    req_buf.extend_from_slice(host_val.as_bytes());
    req_buf.extend_from_slice(b"\r\n");

    for (k, v) in headers {
        if has_crlf_or_nul(k) || has_crlf_or_nul(v) {
            continue;
        }
        if is_hop_by_hop_header(k)
            || conn_nominated.iter().any(|h| k.eq_ignore_ascii_case(h))
            || k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        req_buf.extend_from_slice(k.as_bytes());
        req_buf.extend_from_slice(b": ");
        req_buf.extend_from_slice(v.as_bytes());
        req_buf.extend_from_slice(b"\r\n");
    }

    req_buf.extend_from_slice(b"X-Forwarded-For: ");
    if let Some(prev) = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v.as_str())
        .filter(|v| !has_crlf_or_nul(v))
    {
        let _ = write!(req_buf, "{prev}, {client_ip}\r\n");
    } else {
        let _ = write!(req_buf, "{client_ip}\r\n");
    }
    req_buf.extend_from_slice(if is_tls {
        b"X-Forwarded-Proto: https\r\n"
    } else {
        b"X-Forwarded-Proto: http\r\n"
    });
    if !orig_host.is_empty() && !has_crlf_or_nul(orig_host) {
        req_buf.extend_from_slice(b"X-Forwarded-Host: ");
        req_buf.extend_from_slice(orig_host.as_bytes());
        req_buf.extend_from_slice(b"\r\n");
    }
    if !body.is_empty() || matches!(safe_method, "POST" | "PUT" | "PATCH") {
        let _ = write!(req_buf, "Content-Length: {}\r\n", body.len());
    }
    if keepalive {
        req_buf.extend_from_slice(b"Connection: keep-alive\r\n\r\n");
    } else {
        req_buf.extend_from_slice(b"Connection: close\r\n\r\n");
    }
    req_buf.extend_from_slice(body);
    req_buf
}

async fn send_and_read_on_stream(
    stream: &mut TcpStream,
    addr: &str,
    method: &str,
    req_buf: &[u8],
) -> Result<(ProxiedResponse, bool)> {
    stream
        .write_all(req_buf)
        .await
        .map_err(|e| VinnetouError::Proxy(format!("Upstream write error to {addr}: {e}")))?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 8192];

    let (body_offset, status, headers, set_cookies, is_chunked, content_length, mut can_reuse) =
        loop {
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| VinnetouError::Proxy(format!("Upstream read error from {addr}: {e}")))?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(VinnetouError::Proxy(format!(
                        "Upstream {addr} closed connection before sending response"
                    )));
                }
                break parse_head_only(&buf)?;
            }
            buf.extend_from_slice(&tmp[..n]);
            let mut headers_buf = [httparse::EMPTY_HEADER; 64];
            let mut parsed = httparse::Response::new(&mut headers_buf);
            match parsed.parse(&buf) {
                Ok(httparse::Status::Complete(offset)) => {
                    let status = parsed.code.unwrap_or(502);
                    let is_http10 = parsed.version == Some(0);
                    let mut headers = BTreeMap::new();
                    let mut set_cookies = Vec::new();
                    let mut is_chunked = false;
                    let mut content_length = None;
                    let mut conn_close = false;
                    let mut conn_keepalive = false;

                    for h in parsed.headers.iter() {
                        let name = h.name.to_ascii_lowercase();
                        let val = String::from_utf8_lossy(h.value).to_string();
                        if name == "connection" {
                            let lower_v = val.to_ascii_lowercase();
                            if lower_v.contains("close") {
                                conn_close = true;
                            }
                            if lower_v.contains("keep-alive") {
                                conn_keepalive = true;
                            }
                        }
                        if name == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                            is_chunked = true;
                            continue;
                        }
                        if name == "content-length" {
                            if let Ok(len) = val.trim().parse::<usize>() {
                                content_length = Some(len);
                            }
                        }
                        if is_hop_by_hop_header(&name) {
                            continue;
                        }
                        insert_proxied_header(&mut headers, &mut set_cookies, name, val);
                    }

                    let mut can_reuse = !conn_close && (!is_http10 || conn_keepalive);
                    if is_chunked && content_length.is_some() {
                        headers.remove("content-length");
                        content_length = None;
                        can_reuse = false;
                    }
                    break (
                        offset,
                        status,
                        headers,
                        set_cookies,
                        is_chunked,
                        content_length,
                        can_reuse,
                    );
                }
                Ok(httparse::Status::Partial) => continue,
                Err(e) => {
                    return Err(VinnetouError::Proxy(format!(
                        "Malformed upstream HTTP response: {e}"
                    )));
                }
            }
        };

    let no_body = method.eq_ignore_ascii_case("HEAD")
        || (100..200).contains(&status)
        || status == 204
        || status == 304;

    let body = if no_body {
        if buf.len() > body_offset {
            can_reuse = false;
        }
        Vec::new()
    } else if is_chunked {
        loop {
            if let Some((decoded, consumed)) = try_decode_chunked_complete(&buf[body_offset..])? {
                if buf.len() > body_offset + consumed {
                    can_reuse = false;
                }
                break decoded;
            }
            let n = stream.read(&mut tmp).await.map_err(|e| {
                VinnetouError::Proxy(format!("Upstream chunked read error from {addr}: {e}"))
            })?;
            if n == 0 {
                can_reuse = false;
                break decode_chunked_body(&buf[body_offset..])?;
            }
            buf.extend_from_slice(&tmp[..n]);
        }
    } else if let Some(len) = content_length {
        let target_end = body_offset.saturating_add(len);
        while buf.len() < target_end {
            let n = stream.read(&mut tmp).await.map_err(|e| {
                VinnetouError::Proxy(format!("Upstream body read error from {addr}: {e}"))
            })?;
            if n == 0 {
                return Err(VinnetouError::Proxy(format!(
                    "Upstream {addr} closed connection mid-body"
                )));
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if buf.len() > target_end {
            can_reuse = false;
        }
        buf[body_offset..target_end].to_vec()
    } else {
        can_reuse = false;
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| VinnetouError::Proxy(format!("Upstream read error from {addr}: {e}")))?;
        buf[body_offset..].to_vec()
    };

    Ok((
        ProxiedResponse {
            status,
            headers,
            set_cookies,
            body,
        },
        can_reuse,
    ))
}

#[allow(clippy::type_complexity)]
fn parse_head_only(
    buf: &[u8],
) -> Result<(
    usize,
    u16,
    BTreeMap<String, String>,
    Vec<String>,
    bool,
    Option<usize>,
    bool,
)> {
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers_buf);
    match parsed.parse(buf) {
        Ok(httparse::Status::Complete(offset)) => {
            let status = parsed.code.unwrap_or(502);
            let mut headers = BTreeMap::new();
            let mut set_cookies = Vec::new();
            let mut is_chunked = false;
            let mut content_length = None;
            for h in parsed.headers.iter() {
                let name = h.name.to_ascii_lowercase();
                let val = String::from_utf8_lossy(h.value).to_string();
                if name == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                    is_chunked = true;
                    continue;
                }
                if name == "content-length" {
                    content_length = val.trim().parse::<usize>().ok();
                }
                if is_hop_by_hop_header(&name) {
                    continue;
                }
                insert_proxied_header(&mut headers, &mut set_cookies, name, val);
            }
            if is_chunked && content_length.is_some() {
                headers.remove("content-length");
                content_length = None;
            }
            Ok((
                offset,
                status,
                headers,
                set_cookies,
                is_chunked,
                content_length,
                false,
            ))
        }
        Ok(httparse::Status::Partial) => Err(VinnetouError::Proxy(
            "Incomplete HTTP response from upstream".into(),
        )),
        Err(e) => Err(VinnetouError::Proxy(format!(
            "Malformed upstream HTTP response: {e}"
        ))),
    }
}

fn try_decode_chunked_complete(raw: &[u8]) -> Result<Option<(Vec<u8>, usize)>> {
    let mut out = Vec::new();
    let mut pos = 0;
    loop {
        let Some(crlf) = find_crlf(&raw[pos..]) else {
            return Ok(None);
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| VinnetouError::Proxy("Invalid chunked encoding size".into()))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            if raw.len() < pos + 2 {
                return Ok(None);
            }
            if &raw[pos..pos + 2] == b"\r\n" {
                return Ok(Some((out, pos + 2)));
            }
            if let Some(rel_end) = raw[pos..].windows(4).position(|w| w == b"\r\n\r\n") {
                return Ok(Some((out, pos + rel_end + 4)));
            }
            return Ok(None);
        }
        if pos.saturating_add(chunk_len).saturating_add(2) > raw.len() {
            return Ok(None);
        }
        if &raw[pos + chunk_len..pos + chunk_len + 2] != b"\r\n" {
            return Err(VinnetouError::Proxy("Malformed chunked CRLF terminator".into()));
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len + 2;
    }
}

/// Connects to an upstream server and performs an HTTP/1.1 WebSocket upgrade handshake,
/// returning `(stream, status, headers, set_cookies, leftover_bytes)`.
#[allow(clippy::too_many_arguments)]
pub async fn connect_websocket_upstream(
    registry: &BalancerRegistry,
    upstream_or_addr: &str,
    client_ip: IpAddr,
    is_tls: bool,
    uri: &str,
    orig_host: &str,
    preserve_host: bool,
    headers: &BTreeMap<String, String>,
) -> Result<(TcpStream, u16, BTreeMap<String, String>, Vec<String>, Vec<u8>)> {
    let (addr, connect_timeout, req_timeout) = if let Some(pool) = registry.get(upstream_or_addr) {
        let lease = pool
            .select_backend(client_ip, &[])
            .ok_or_else(|| {
                VinnetouError::Proxy(format!(
                    "No healthy WebSocket backends available in pool '{}'",
                    pool.config.name
                ))
            })?;
        (
            lease.node.address.clone(),
            Duration::from_millis(pool.config.connect_timeout_ms.max(100)),
            Duration::from_millis(pool.config.request_timeout_ms.max(500)),
        )
    } else {
        let clean = upstream_or_addr
            .strip_prefix("http://")
            .or_else(|| upstream_or_addr.strip_prefix("https://"))
            .or_else(|| upstream_or_addr.strip_prefix("ws://"))
            .or_else(|| upstream_or_addr.strip_prefix("wss://"))
            .unwrap_or(upstream_or_addr)
            .to_string();
        (clean, Duration::from_secs(3), Duration::from_secs(15))
    };

    let mut stream = tokio::time::timeout(connect_timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| VinnetouError::Proxy(format!("WebSocket connect timeout to {addr}")))?
        .map_err(|e| VinnetouError::Proxy(format!("WebSocket connect failed to {addr}: {e}")))?;
    let _ = stream.set_nodelay(true);

    let safe_uri = if has_crlf_or_nul(uri) { "/" } else { uri };
    let host_candidate = if preserve_host && !orig_host.is_empty() {
        orig_host
    } else {
        &addr
    };
    let host_val = if has_crlf_or_nul(host_candidate) {
        &addr
    } else {
        host_candidate
    };

    let mut req = format!("GET {safe_uri} HTTP/1.1\r\nHost: {host_val}\r\n");
    for (k, v) in headers {
        if has_crlf_or_nul(k) || has_crlf_or_nul(v) {
            continue;
        }
        if k.eq_ignore_ascii_case("host")
            || k.eq_ignore_ascii_case("connection")
            || k.eq_ignore_ascii_case("upgrade")
            || k.eq_ignore_ascii_case("content-length")
        {
            continue;
        }
        req.push_str(k);
        req.push_str(": ");
        req.push_str(v);
        req.push_str("\r\n");
    }
    req.push_str(&format!("X-Forwarded-For: {client_ip}\r\n"));
    req.push_str(if is_tls {
        "X-Forwarded-Proto: https\r\n"
    } else {
        "X-Forwarded-Proto: http\r\n"
    });
    if !orig_host.is_empty() && !has_crlf_or_nul(orig_host) {
        req.push_str(&format!("X-Forwarded-Host: {orig_host}\r\n"));
    }
    req.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");

    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| VinnetouError::Proxy(format!("WebSocket handshake write error: {e}")))?;

    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 4096];
    let handshake_res = tokio::time::timeout(req_timeout, async {
        loop {
            let n = stream.read(&mut tmp).await.map_err(|e| {
                VinnetouError::Proxy(format!("WebSocket handshake read error: {e}"))
            })?;
            if n == 0 {
                return Err(VinnetouError::Proxy(
                    "Upstream closed connection during WebSocket handshake".into(),
                ));
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.len() > 16_384 {
                return Err(VinnetouError::Proxy(
                    "WebSocket upstream handshake headers exceeded 16 KiB".into(),
                ));
            }
            let mut headers_buf = [httparse::EMPTY_HEADER; 64];
            let mut parsed = httparse::Response::new(&mut headers_buf);
            match parsed.parse(&buf) {
                Ok(httparse::Status::Complete(offset)) => {
                    let status = parsed.code.unwrap_or(502);
                    let mut resp_headers = BTreeMap::new();
                    let mut set_cookies = Vec::new();
                    for h in parsed.headers.iter() {
                        let name = h.name.to_ascii_lowercase();
                        let val = String::from_utf8_lossy(h.value).to_string();
                        insert_proxied_header(&mut resp_headers, &mut set_cookies, name, val);
                    }
                    let leftover = buf[offset..].to_vec();
                    return Ok((status, resp_headers, set_cookies, leftover));
                }
                Ok(httparse::Status::Partial) => continue,
                Err(e) => {
                    return Err(VinnetouError::Proxy(format!(
                        "Malformed WebSocket upstream response: {e}"
                    )));
                }
            }
        }
    })
    .await
    .map_err(|_| VinnetouError::Proxy("WebSocket upstream handshake timed out".into()))??;

    Ok((
        stream,
        handshake_res.0,
        handshake_res.1,
        handshake_res.2,
        handshake_res.3,
    ))
}

/// Bidirectional WebSocket tunnel after upgrading an incoming client stream to an upstream server.
pub async fn tunnel_websocket<S>(
    mut client_stream: S,
    upstream_addr: &str,
    initial_http_upgrade_bytes: &[u8],
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut upstream = TcpStream::connect(upstream_addr)
        .await
        .map_err(|e| VinnetouError::Proxy(format!("WebSocket upstream connect failed: {e}")))?;
    upstream.write_all(initial_http_upgrade_bytes).await?;
    tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await?;
    Ok(())
}

/// Parses an HTTP/1.x wire response (handling both Content-Length and chunked transfer encoding).
pub fn parse_http1_response(raw: &[u8]) -> Result<ProxiedResponse> {
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Response::new(&mut headers_buf);
    let body_offset = match parsed.parse(raw) {
        Ok(httparse::Status::Complete(offset)) => offset,
        Ok(httparse::Status::Partial) => {
            return Err(VinnetouError::Proxy("Incomplete HTTP response from upstream".into()));
        }
        Err(e) => {
            return Err(VinnetouError::Proxy(format!("Malformed upstream HTTP response: {e}")));
        }
    };

    let status = parsed.code.unwrap_or(502);
    let mut headers = BTreeMap::new();
    let mut set_cookies = Vec::new();
    let mut is_chunked = false;
    for h in parsed.headers.iter() {
        let name = h.name.to_ascii_lowercase();
        let val = String::from_utf8_lossy(h.value).to_string();
        if name == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
            continue;
        }
        if is_hop_by_hop_header(&name) {
            continue;
        }
        insert_proxied_header(&mut headers, &mut set_cookies, name, val);
    }
    if is_chunked {
        headers.remove("content-length");
    }

    let raw_body = &raw[body_offset..];
    let body = if is_chunked {
        decode_chunked_body(raw_body)?
    } else {
        raw_body.to_vec()
    };

    Ok(ProxiedResponse {
        status,
        headers,
        set_cookies,
        body,
    })
}

fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let Some(crlf) = find_crlf(&raw[pos..]) else {
            break;
        };
        let size_line = String::from_utf8_lossy(&raw[pos..pos + crlf]);
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)
            .map_err(|_| VinnetouError::Proxy("Invalid chunked encoding size".into()))?;
        pos += crlf + 2;
        if chunk_len == 0 {
            break;
        }
        let end = (pos + chunk_len).min(raw.len());
        out.extend_from_slice(&raw[pos..end]);
        pos = (end + 2).min(raw.len());
    }
    Ok(out)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

fn is_hop_by_hop_header(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}
