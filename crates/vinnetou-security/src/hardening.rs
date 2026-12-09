#![forbid(unsafe_code)]
//! Individually toggleable default hardening controls:
//! Slowloris protection, URI/header/body size limits, path traversal canonicalization,
//! dotfile protection, and security header injection / server banner masking.

use glob::Pattern;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Duration;
use vinnetou_config::{
    DotfileConfig, PathTraversalConfig, SecurityHeadersConfig, SizeLimitsConfig, SlowlorisConfig,
};

/// Result of evaluating a request against a hardening control.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HardeningDecision {
    Allow,
    Block {
        status: u16,
        rule: String,
        reason: String,
    },
}

/// Checks URI length, total header bytes, and request body bytes when `size_limits.enabled`.
pub fn evaluate_size_limits(
    cfg: &SizeLimitsConfig,
    uri_len: usize,
    header_bytes: usize,
    body_len: usize,
) -> HardeningDecision {
    if !cfg.enabled {
        return HardeningDecision::Allow;
    }
    if uri_len > cfg.max_uri_bytes {
        return HardeningDecision::Block {
            status: 414,
            rule: "size_limits.max_uri_bytes".into(),
            reason: format!(
                "URI length {uri_len} exceeds limit of {} bytes",
                cfg.max_uri_bytes
            ),
        };
    }
    if header_bytes > cfg.max_header_bytes {
        return HardeningDecision::Block {
            status: 431,
            rule: "size_limits.max_header_bytes".into(),
            reason: format!(
                "Header block size {header_bytes} exceeds limit of {} bytes",
                cfg.max_header_bytes
            ),
        };
    }
    if body_len > cfg.max_body_bytes {
        return HardeningDecision::Block {
            status: 413,
            rule: "size_limits.max_body_bytes".into(),
            reason: format!(
                "Body size {body_len} exceeds limit of {} bytes",
                cfg.max_body_bytes
            ),
        };
    }
    HardeningDecision::Allow
}

/// Evaluates header read duration and byte throughput against Slowloris thresholds.
pub fn evaluate_slowloris(
    cfg: &SlowlorisConfig,
    bytes_read: usize,
    elapsed: Duration,
) -> HardeningDecision {
    if !cfg.enabled {
        return HardeningDecision::Allow;
    }
    if elapsed >= Duration::from_secs(cfg.header_read_timeout_secs) {
        return HardeningDecision::Block {
            status: 408,
            rule: "slowloris_protection.header_read_timeout".into(),
            reason: format!(
                "Header read took {:?}, exceeding {}s timeout",
                elapsed, cfg.header_read_timeout_secs
            ),
        };
    }
    let elapsed_secs = elapsed.as_secs_f64();
    if elapsed_secs >= 1.0 {
        let bps = bytes_read as f64 / elapsed_secs;
        if bps < cfg.min_throughput_bps as f64 {
            return HardeningDecision::Block {
                status: 408,
                rule: "slowloris_protection.min_throughput".into(),
                reason: format!(
                    "Client throughput {bps:.1} B/s below minimum {} B/s",
                    cfg.min_throughput_bps
                ),
            };
        }
    }
    HardeningDecision::Allow
}

/// Checks raw and decoded URI path for null bytes, backslashes, and `../` traversal escapes.
pub fn evaluate_path_traversal(cfg: &PathTraversalConfig, raw_path: &str) -> HardeningDecision {
    if !cfg.enabled {
        return HardeningDecision::Allow;
    }

    if cfg.block_null_bytes
        && (raw_path.contains('\0')
            || (raw_path.as_bytes().contains(&b'%')
                && raw_path.as_bytes().windows(3).any(|w| w == b"%00")))
    {
        return HardeningDecision::Block {
            status: 400,
            rule: "path_traversal.null_byte".into(),
            reason: "Null byte sequence detected in request path".into(),
        };
    }

    let path_only = raw_path.split('?').next().unwrap_or(raw_path);
    if path_only.contains("::$") {
        return HardeningDecision::Block {
            status: 403,
            rule: "path_traversal.ntfs_ads".into(),
            reason: "NTFS alternate data stream syntax blocked".into(),
        };
    }
    if has_traversal_segment(path_only) {
        return HardeningDecision::Block {
            status: 403,
            rule: "path_traversal.escape_sequence".into(),
            reason: "Path traversal sequence ('../') blocked".into(),
        };
    }

    if cfg.block_encoded_traversal && path_only.as_bytes().contains(&b'%') {
        let decoded_once = percent_decode_cow(path_only);
        let decoded_twice = percent_decode_cow(&decoded_once);
        if decoded_once.contains("::$") || decoded_twice.contains("::$") {
            return HardeningDecision::Block {
                status: 403,
                rule: "path_traversal.ntfs_ads".into(),
                reason: "NTFS alternate data stream syntax blocked".into(),
            };
        }
        if has_traversal_segment(&decoded_once) || has_traversal_segment(&decoded_twice) {
            return HardeningDecision::Block {
                status: 403,
                rule: "path_traversal.encoded_escape".into(),
                reason: "Encoded path traversal sequence blocked".into(),
            };
        }
    }

    HardeningDecision::Allow
}

#[inline]
fn has_traversal_segment(path: &str) -> bool {
    if !path.contains("..") {
        return false;
    }
    if path.contains('\\') {
        let normalized = path.replace('\\', "/");
        normalized.split('/').any(|seg| seg == "..")
    } else {
        path.split('/').any(|seg| seg == "..")
    }
}

/// Percent-decodes ASCII `%XX` sequences, borrowing `input` with zero allocation when no `%` is present.
#[inline]
pub fn percent_decode_cow(input: &str) -> Cow<'_, str> {
    let bytes = input.as_bytes();
    let Some(first_pct) = bytes.iter().position(|&b| b == b'%') else {
        return Cow::Borrowed(input);
    };
    let mut out = Vec::with_capacity(bytes.len());
    out.extend_from_slice(&bytes[..first_pct]);
    let mut i = first_pct;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

/// Percent-decodes ASCII `%XX` sequences for security inspection and path canonicalization.
pub fn percent_decode_lossy(input: &str) -> String {
    percent_decode_cow(input).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Pre-compiled glob matchers for dotfile protection (zero `Pattern::new` per request).
#[derive(Debug, Clone)]
pub struct CompiledDotfileRules {
    pub enabled: bool,
    pub allow: Vec<Pattern>,
    pub blocked: Vec<(String, Pattern)>,
}

impl CompiledDotfileRules {
    pub fn compile(cfg: &DotfileConfig) -> Self {
        let allow = cfg
            .allow_patterns
            .iter()
            .filter_map(|p| Pattern::new(p).ok())
            .collect();
        let blocked = cfg
            .blocked_patterns
            .iter()
            .filter_map(|p| {
                Pattern::new(&p.to_ascii_lowercase())
                    .ok()
                    .map(|pat| (p.clone(), pat))
            })
            .collect();
        Self {
            enabled: cfg.enabled,
            allow,
            blocked,
        }
    }
}

/// Evaluates pre-compiled dotfile rules with zero allocations on normal paths.
#[inline]
pub fn evaluate_dotfile_compiled(rules: &CompiledDotfileRules, path: &str) -> HardeningDecision {
    if !rules.enabled || path.is_empty() || path == "/" {
        return HardeningDecision::Allow;
    }

    let path_only = path.split('?').next().unwrap_or(path);
    let trimmed_raw = path_only.trim_start_matches('/');
    if trimmed_raw.is_empty() {
        return HardeningDecision::Allow;
    }

    // Fast path: if no percent-encoding, no wildcard/brace-free blocklist pattern matches dotless paths
    let has_pct = trimmed_raw.as_bytes().contains(&b'%');
    if !has_pct
        && !trimmed_raw.as_bytes().contains(&b'.')
        && rules
            .blocked
            .iter()
            .all(|(p, _)| p.contains('.'))
    {
        return HardeningDecision::Allow;
    }

    let decoded: Cow<'_, str> = if has_pct {
        let once = percent_decode_cow(trimmed_raw);
        if once.as_bytes().contains(&b'%') {
            Cow::Owned(percent_decode_cow(&once).into_owned())
        } else {
            once
        }
    } else {
        Cow::Borrowed(trimmed_raw)
    };
    let trimmed = decoded.trim_start_matches('/');

    let lower: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        Cow::Borrowed(trimmed)
    };

    // Specific blocked patterns always take precedence over broad allow patterns (e.g. `.well-known/.env`)
    for (pat_str, pat) in &rules.blocked {
        if pat_str == ".*" || pat_str == ".*/*" {
            continue;
        }
        if pat.matches(&lower) {
            return HardeningDecision::Block {
                status: 403,
                rule: format!("dotfile_protection:{pat_str}"),
                reason: format!("Access to protected file matching '{pat_str}' is forbidden"),
            };
        }
        for seg in lower.split('/').filter(|s| !s.is_empty()) {
            if pat.matches(seg) {
                return HardeningDecision::Block {
                    status: 403,
                    rule: format!("dotfile_protection:{pat_str}"),
                    reason: format!("Access to protected segment '{seg}' is forbidden"),
                };
            }
        }
    }

    if !lower.split('/').skip(1).any(|seg| seg.starts_with('.')) {
        for pat in &rules.allow {
            if pat.matches(trimmed) || pat.matches(&lower) {
                return HardeningDecision::Allow;
            }
        }
    }

    for (pat_str, pat) in &rules.blocked {
        if pat_str != ".*" && pat_str != ".*/*" {
            continue;
        }
        if pat.matches(&lower) {
            return HardeningDecision::Block {
                status: 403,
                rule: format!("dotfile_protection:{pat_str}"),
                reason: format!("Access to protected file matching '{pat_str}' is forbidden"),
            };
        }
        for seg in lower.split('/').filter(|s| !s.is_empty()) {
            if pat.matches(seg) {
                return HardeningDecision::Block {
                    status: 403,
                    rule: format!("dotfile_protection:{pat_str}"),
                    reason: format!("Access to protected segment '{seg}' is forbidden"),
                };
            }
        }
    }

    HardeningDecision::Allow
}

/// Blocks hidden/sensitive dotfiles (`.git`, `.env`, `.htaccess`, `.vinnetou.toml`, `.bak`, `.swp`)
/// while respecting explicit `allow_patterns` such as `.well-known/*`.
pub fn evaluate_dotfile_protection(cfg: &DotfileConfig, path: &str) -> HardeningDecision {
    if !cfg.enabled {
        return HardeningDecision::Allow;
    }
    let compiled = CompiledDotfileRules::compile(cfg);
    evaluate_dotfile_compiled(&compiled, path)
}

/// Applies individually toggleable security headers and masks the `Server` banner.
pub fn apply_security_headers(
    cfg: &SecurityHeadersConfig,
    is_tls: bool,
    headers: &mut BTreeMap<String, String>,
) {
    if !cfg.enabled {
        return;
    }

    if cfg.x_content_type_options {
        headers
            .entry("x-content-type-options".to_string())
            .or_insert_with(|| "nosniff".to_string());
    }

    if let Some(ref frame_opt) = cfg.x_frame_options {
        headers
            .entry("x-frame-options".to_string())
            .or_insert_with(|| frame_opt.clone());
    }

    if let Some(ref ref_pol) = cfg.referrer_policy {
        headers
            .entry("referrer-policy".to_string())
            .or_insert_with(|| ref_pol.clone());
    }

    if cfg.strict_transport_security && is_tls {
        headers
            .entry("strict-transport-security".to_string())
            .or_insert_with(|| "max-age=31536000; includeSubDomains".to_string());
    }

    if let Some(ref csp) = cfg.content_security_policy {
        if !csp.trim().is_empty() {
            headers
                .entry("content-security-policy".to_string())
                .or_insert_with(|| csp.clone());
        }
    }

    if let Some(ref pp) = cfg.permissions_policy {
        if !pp.trim().is_empty() {
            headers
                .entry("permissions-policy".to_string())
                .or_insert_with(|| pp.clone());
        }
    }

    if cfg.server_banner_masking {
        let banner = cfg
            .custom_server_banner
            .clone()
            .unwrap_or_else(|| "Vinnetou".to_string());
        headers.insert("server".to_string(), banner);
    }
}
