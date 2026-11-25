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
    pub body: Vec<u8>,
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
    send_once(
        addr,
        Duration::from_secs(3),
        Duration::from_secs(30),
        client_ip,
        is_tls,
        method,
        uri,
        orig_host,
        preserve_host,
        headers,
        body,
    )
    .await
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

        match send_once(
            &lease.node.address,
            connect_timeout,
            req_timeout,
            client_ip,
            is_tls,
            method,
            uri,
            orig_host,
            preserve_host,
            headers,
            body,
        )
        .await
        {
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
async fn send_once(
    addr: &str,
    connect_timeout: Duration,
    request_timeout: Duration,
    client_ip: IpAddr,
    is_tls: bool,
    method: &str,
    uri: &str,
    orig_host: &str,
    preserve_host: bool,
    headers: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ProxiedResponse> {
    let mut stream = tokio::time::timeout(connect_timeout, TcpStream::connect(addr))
        .await
        .map_err(|_| VinnetouError::Proxy(format!("Upstream connect timeout to {addr}")))?
        .map_err(|e| VinnetouError::Proxy(format!("Upstream connect failed to {addr}: {e}")))?;

    let mut req_buf = Vec::with_capacity(512 + body.len());
    req_buf.extend_from_slice(format!("{method} {uri} HTTP/1.1\r\n").as_bytes());
    let host_val = if preserve_host && !orig_host.is_empty() {
        orig_host
    } else {
        addr
    };
    req_buf.extend_from_slice(format!("Host: {host_val}\r\n").as_bytes());

    for (k, v) in headers {
        if is_hop_by_hop_header(k) || k.eq_ignore_ascii_case("host") || k.eq_ignore_ascii_case("content-length") {
            continue;
        }
        req_buf.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
    }

    let xff = match headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("x-forwarded-for"))
        .map(|(_, v)| v.as_str())
    {
        Some(prev) => format!("{prev}, {client_ip}"),
        None => client_ip.to_string(),
    };
    req_buf.extend_from_slice(format!("X-Forwarded-For: {xff}\r\n").as_bytes());
    req_buf.extend_from_slice(
        format!(
            "X-Forwarded-Proto: {}\r\n",
            if is_tls { "https" } else { "http" }
        )
        .as_bytes(),
    );
    if !orig_host.is_empty() {
        req_buf.extend_from_slice(format!("X-Forwarded-Host: {orig_host}\r\n").as_bytes());
    }
    if !body.is_empty() || matches!(method, "POST" | "PUT" | "PATCH") {
        req_buf.extend_from_slice(format!("Content-Length: {}\r\n", body.len()).as_bytes());
    }
    req_buf.extend_from_slice(b"Connection: close\r\n\r\n");
    req_buf.extend_from_slice(body);

    let raw_resp = tokio::time::timeout(request_timeout, async {
        stream.write_all(&req_buf).await?;
        let mut resp = Vec::with_capacity(4096);
        stream.read_to_end(&mut resp).await?;
        Ok::<Vec<u8>, std::io::Error>(resp)
    })
    .await
    .map_err(|_| VinnetouError::Proxy(format!("Upstream read timeout from {addr}")))?
    .map_err(|e| VinnetouError::Proxy(format!("Upstream I/O error with {addr}: {e}")))?;

    parse_http1_response(&raw_resp)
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
        headers.insert(name, val);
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
