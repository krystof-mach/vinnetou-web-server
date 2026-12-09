#![forbid(unsafe_code)]
//! CIDR IP allow/deny, Basic Auth, HMAC-SHA256 JWT validation, and Forward-Auth subrequests.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vinnetou_config::{AuthConfig, ForwardAuthConfig, JwtAuthConfig};

type HmacSha256 = Hmac<Sha256>;

/// Parsed IPv4 or IPv6 CIDR block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpCidr {
    V4 { network: u32, mask: u32 },
    V6 { network: u128, mask: u128 },
}

impl IpCidr {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if let Some((ip_s, prefix_s)) = trimmed.split_once('/') {
            let ip: IpAddr = ip_s.parse().map_err(|_| format!("Invalid IP '{ip_s}'"))?;
            let prefix: u32 = prefix_s
                .parse()
                .map_err(|_| format!("Invalid CIDR prefix '{prefix_s}'"))?;
            match ip {
                IpAddr::V4(v4) => {
                    if prefix > 32 {
                        return Err(format!("IPv4 prefix /{prefix} > 32"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u32 << (32 - prefix)
                    };
                    Ok(Self::V4 {
                        network: u32::from(v4) & mask,
                        mask,
                    })
                }
                IpAddr::V6(v6) => {
                    if prefix > 128 {
                        return Err(format!("IPv6 prefix /{prefix} > 128"));
                    }
                    let mask = if prefix == 0 {
                        0
                    } else {
                        !0u128 << (128 - prefix)
                    };
                    Ok(Self::V6 {
                        network: u128::from(v6) & mask,
                        mask,
                    })
                }
            }
        } else {
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| format!("Invalid IP address '{trimmed}'"))?;
            match ip {
                IpAddr::V4(v4) => Ok(Self::V4 {
                    network: u32::from(v4),
                    mask: !0u32,
                }),
                IpAddr::V6(v6) => Ok(Self::V6 {
                    network: u128::from(v6),
                    mask: !0u128,
                }),
            }
        }
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { network, mask }, IpAddr::V4(v4)) => (u32::from(v4) & *mask) == *network,
            (Self::V6 { network, mask }, IpAddr::V6(v6)) => (u128::from(v6) & *mask) == *network,
            (Self::V4 { .. }, IpAddr::V6(v6)) => {
                if let Some(mapped) = v6.to_ipv4_mapped() {
                    return self.contains(IpAddr::V4(mapped));
                }
                false
            }
            (Self::V6 { .. }, IpAddr::V4(v4)) => {
                let mapped: Ipv6Addr = v4.to_ipv6_mapped();
                self.contains(IpAddr::V6(mapped))
            }
        }
    }
}

/// Outcome of authorization checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    Allow {
        injected_headers: BTreeMap<String, String>,
    },
    Deny {
        status: u16,
        www_authenticate: Option<String>,
        reason: String,
    },
}

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
}

#[derive(Debug, Deserialize)]
struct JwtClaims {
    exp: Option<i64>,
    nbf: Option<i64>,
    iss: Option<String>,
    aud: Option<String>,
    sub: Option<String>,
}

/// Evaluates IP CIDR lists, Basic Auth, and JWT Bearer auth synchronously.
pub fn evaluate_sync_auth(
    cfg: &AuthConfig,
    client_ip: IpAddr,
    headers: &BTreeMap<String, String>,
    now_unix: i64,
) -> AuthDecision {
    if !cfg.enabled {
        return AuthDecision::Allow {
            injected_headers: BTreeMap::new(),
        };
    }
    let allow: Vec<IpCidr> = cfg
        .ip_allowlist
        .iter()
        .filter_map(|s| IpCidr::parse(s).ok())
        .collect();
    let deny: Vec<IpCidr> = cfg
        .ip_denylist
        .iter()
        .filter_map(|s| IpCidr::parse(s).ok())
        .collect();
    evaluate_sync_auth_compiled(cfg, &allow, &deny, client_ip, headers, now_unix)
}

/// Pre-compiled variant of `evaluate_sync_auth` avoiding repeated CIDR parsing on the hot path.
pub fn evaluate_sync_auth_compiled(
    cfg: &AuthConfig,
    allow_cidrs: &[IpCidr],
    deny_cidrs: &[IpCidr],
    client_ip: IpAddr,
    headers: &BTreeMap<String, String>,
    now_unix: i64,
) -> AuthDecision {
    if !cfg.enabled {
        return AuthDecision::Allow {
            injected_headers: BTreeMap::new(),
        };
    }

    // 1. Explicit IP denylist always wins
    if let Some(matched) = deny_cidrs.iter().find(|c| c.contains(client_ip)) {
        let _ = matched;
        return AuthDecision::Deny {
            status: 403,
            www_authenticate: None,
            reason: format!("Client IP {client_ip} matched ip_denylist"),
        };
    }

    // 2. Non-empty IP allowlist restricts to listed CIDRs
    if !allow_cidrs.is_empty() && !allow_cidrs.iter().any(|cidr| cidr.contains(client_ip)) {
        return AuthDecision::Deny {
            status: 403,
            www_authenticate: None,
            reason: format!("Client IP {client_ip} is not in ip_allowlist"),
        };
    }

    let auth_header = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
        .map(|(_, v)| v.as_str());

    // 3. Basic Auth if users configured
    if !cfg.basic_users.is_empty() {
        let realm = cfg
            .basic_realm
            .as_deref()
            .unwrap_or("Vinnetou Protected Area");
        let Some(hdr) = auth_header else {
            return AuthDecision::Deny {
                status: 401,
                www_authenticate: Some(format!("Basic realm=\"{realm}\"")),
                reason: "Missing Basic authorization credentials".into(),
            };
        };
        if !verify_basic_credentials(cfg, hdr) {
            return AuthDecision::Deny {
                status: 401,
                www_authenticate: Some(format!("Basic realm=\"{realm}\"")),
                reason: "Invalid Basic authorization credentials".into(),
            };
        }
    }

    // 4. Bearer / JWT HS256 validation
    if let Some(ref jwt_cfg) = cfg.jwt {
        let Some(hdr) = auth_header else {
            return AuthDecision::Deny {
                status: 401,
                www_authenticate: Some("Bearer".into()),
                reason: "Missing Bearer JWT token".into(),
            };
        };
        match verify_jwt_hs256(jwt_cfg, hdr, now_unix) {
            Ok(sub) => {
                let mut injected = BTreeMap::new();
                if let Some(s) = sub {
                    injected.insert("x-authenticated-user".to_string(), s);
                }
                return AuthDecision::Allow {
                    injected_headers: injected,
                };
            }
            Err(reason) => {
                return AuthDecision::Deny {
                    status: 401,
                    www_authenticate: Some("Bearer error=\"invalid_token\"".into()),
                    reason,
                };
            }
        }
    }

    AuthDecision::Allow {
        injected_headers: BTreeMap::new(),
    }
}

/// Evaluates an external HTTP Forward-Auth subrequest (if configured).
pub async fn evaluate_forward_auth(
    cfg: &ForwardAuthConfig,
    client_ip: IpAddr,
    method: &str,
    uri: &str,
    headers: &BTreeMap<String, String>,
) -> AuthDecision {
    if cfg.url.trim_start().starts_with("https://") {
        return AuthDecision::Deny {
            status: 502,
            www_authenticate: None,
            reason: "Forward-Auth URL must use plain http:// transport".into(),
        };
    }
    let trimmed = cfg.url.strip_prefix("http://").unwrap_or(&cfg.url);
    let (host_port, path) = trimmed
        .split_once('/')
        .map(|(hp, p)| (hp, format!("/{p}")))
        .unwrap_or((trimmed, "/".to_string()));
    if has_crlf_or_nul(host_port)
        || has_crlf_or_nul(&path)
        || has_crlf_or_nul(method)
        || has_crlf_or_nul(uri)
    {
        return AuthDecision::Deny {
            status: 400,
            www_authenticate: None,
            reason: "Invalid control characters in Forward-Auth request".into(),
        };
    }
    let addr = if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:80")
    };

    let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
    let fut = async {
        let mut stream = TcpStream::connect(&addr)
            .await
            .map_err(|e| format!("Forward-Auth connect error: {e}"))?;

        let mut req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nX-Forwarded-Method: {method}\r\nX-Forwarded-Uri: {uri}\r\nX-Forwarded-For: {client_ip}\r\nConnection: close\r\n"
        );
        for (k, v) in headers {
            if (k.eq_ignore_ascii_case("authorization") || k.eq_ignore_ascii_case("cookie"))
                && !has_crlf_or_nul(k)
                && !has_crlf_or_nul(v)
            {
                req.push_str(&format!("{k}: {v}\r\n"));
            }
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Forward-Auth write error: {e}"))?;

        let mut buf = Vec::with_capacity(4096);
        stream
            .read_to_end(&mut buf)
            .await
            .map_err(|e| format!("Forward-Auth read error: {e}"))?;

        let resp_str = String::from_utf8_lossy(&buf);
        let status_line = resp_str.lines().next().unwrap_or("");
        let status = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(502);

        if (200..300).contains(&status) {
            let mut copied = BTreeMap::new();
            for line in resp_str.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                if let Some((k, v)) = line.split_once(':') {
                    let key_lower = k.trim().to_ascii_lowercase();
                    if cfg
                        .copy_headers
                        .iter()
                        .any(|h| h.eq_ignore_ascii_case(&key_lower))
                    {
                        copied.insert(key_lower, v.trim().to_string());
                    }
                }
            }
            Ok(AuthDecision::Allow {
                injected_headers: copied,
            })
        } else {
            Ok(AuthDecision::Deny {
                status,
                www_authenticate: None,
                reason: format!("Forward-Auth subrequest rejected with HTTP {status}"),
            })
        }
    };

    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(decision)) => decision,
        Ok(Err(err)) => AuthDecision::Deny {
            status: 502,
            www_authenticate: None,
            reason: err,
        },
        Err(_) => AuthDecision::Deny {
            status: 504,
            www_authenticate: None,
            reason: "Forward-Auth subrequest timed out".into(),
        },
    }
}

fn verify_basic_credentials(cfg: &AuthConfig, header_val: &str) -> bool {
    let Some(b64) = header_val.strip_prefix("Basic ").or_else(|| header_val.strip_prefix("basic ")) else {
        return false;
    };
    let Ok(decoded) = STANDARD.decode(b64.trim()) else {
        return false;
    };
    let Ok(pair) = String::from_utf8(decoded) else {
        return false;
    };
    let Some((user, pass)) = pair.split_once(':') else {
        return false;
    };

    cfg.basic_users.iter().any(|u| {
        if u.username != user {
            return false;
        }
        if let Some(expected_hex) = u.password.strip_prefix("sha256:") {
            let Some(expected_bytes) = decode_sha256_hex(expected_hex.trim()) else {
                return false;
            };
            let mut hasher = Sha256::new();
            hasher.update(pass.as_bytes());
            let digest = hasher.finalize();
            constant_time_eq(digest.as_slice(), &expected_bytes)
        } else {
            constant_time_eq(pass.as_bytes(), u.password.as_bytes())
        }
    })
}

fn decode_sha256_hex(hex_str: &str) -> Option<[u8; 32]> {
    let bytes = hex_str.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (idx, chunk) in bytes.chunks_exact(2).enumerate() {
        let hi = hex_nibble(chunk[0])?;
        let lo = hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Validates an HS256 JWT token using `hmac` + `sha2`.
pub fn verify_jwt_hs256(
    cfg: &JwtAuthConfig,
    header_val: &str,
    now_unix: i64,
) -> Result<Option<String>, String> {
    let token = header_val
        .strip_prefix("Bearer ")
        .or_else(|| header_val.strip_prefix("bearer "))
        .ok_or_else(|| "Expected 'Bearer <token>' header".to_string())?
        .trim();

    let mut parts = token.split('.');
    let h_b64 = parts.next().ok_or("Malformed JWT header")?;
    let p_b64 = parts.next().ok_or("Malformed JWT payload")?;
    let s_b64 = parts.next().ok_or("Malformed JWT signature")?;
    if parts.next().is_some() {
        return Err("JWT must have exactly 3 segments".into());
    }

    let header_bytes = URL_SAFE_NO_PAD
        .decode(h_b64)
        .map_err(|_| "Invalid JWT header encoding".to_string())?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| "Invalid JWT header JSON".to_string())?;
    if header.alg != "HS256" {
        return Err(format!("Unsupported JWT algorithm '{}'", header.alg));
    }

    let signing_input = format!("{h_b64}.{p_b64}");
    let mut mac = HmacSha256::new_from_slice(cfg.hs256_secret.as_bytes())
        .map_err(|_| "Invalid HMAC key".to_string())?;
    mac.update(signing_input.as_bytes());
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(s_b64)
        .map_err(|_| "Invalid JWT signature encoding".to_string())?;
    mac.verify_slice(&sig_bytes)
        .map_err(|_| "JWT HMAC signature verification failed".to_string())?;

    let payload_bytes = URL_SAFE_NO_PAD
        .decode(p_b64)
        .map_err(|_| "Invalid JWT payload encoding".to_string())?;
    let claims: JwtClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|_| "Invalid JWT claims JSON".to_string())?;

    if let Some(exp) = claims.exp {
        if now_unix >= exp {
            return Err("JWT token has expired".into());
        }
    }
    if let Some(nbf) = claims.nbf {
        if now_unix < nbf {
            return Err("JWT token is not valid yet".into());
        }
    }
    if let Some(ref expected_iss) = cfg.issuer {
        if claims.iss.as_deref() != Some(expected_iss.as_str()) {
            return Err("JWT issuer mismatch".into());
        }
    }
    if let Some(ref expected_aud) = cfg.audience {
        if claims.aud.as_deref() != Some(expected_aud.as_str()) {
            return Err("JWT audience mismatch".into());
        }
    }

    Ok(claims.sub)
}

#[inline]
fn has_crlf_or_nul(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

/// Constant-time byte slice comparison preventing timing side-channels on token/hash checks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Helper to create a signed HS256 JWT token for tests and administrative token minting.
pub fn mint_jwt_hs256(secret: &str, claims_json: &serde_json::Value) -> String {
    let header_b64 = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims_json).unwrap());
    let signing_input = format!("{header_b64}.{payload_b64}");
    let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).expect("valid HMAC key");
    mac.update(signing_input.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes());
    format!("{signing_input}.{sig_b64}")
}

/// Parses an IP string gracefully, defaulting to loopback if unparseable.
pub fn parse_client_ip(raw: &str) -> IpAddr {
    raw.parse::<IpAddr>()
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST))
}

/// Resolves the true client IP behind trusted reverse proxies / CDNs (Cloudflare, Traefik, Nginx).
/// Only trusts `real_ip_header` when `peer_ip` matches `trusted_proxies`.
pub fn resolve_real_client_ip(
    peer_ip: IpAddr,
    trusted_proxies: &[IpCidr],
    real_ip_header: &str,
    headers: &BTreeMap<String, String>,
) -> IpAddr {
    if trusted_proxies.is_empty() || !trusted_proxies.iter().any(|c| c.contains(peer_ip)) {
        return peer_ip;
    }

    let hdr_val = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(real_ip_header))
        .map(|(_, v)| v.as_str());
    let Some(raw) = hdr_val else {
        return peer_ip;
    };

    if real_ip_header.eq_ignore_ascii_case("x-forwarded-for") {
        let mut last_valid = None;
        for part in raw.split(',').rev() {
            if let Ok(ip) = part.trim().parse::<IpAddr>() {
                last_valid = Some(ip);
                if !trusted_proxies.iter().any(|c| c.contains(ip)) {
                    return ip;
                }
            }
        }
        last_valid.unwrap_or(peer_ip)
    } else {
        raw.trim().parse::<IpAddr>().unwrap_or(peer_ip)
    }
}
