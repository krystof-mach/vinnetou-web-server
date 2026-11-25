#![forbid(unsafe_code)]
//! High-speed Aho-Corasick + compiled Regex Web Application Firewall (`waf.mode = "off"|"detect"|"standard"|"strict"`).

use crate::hardening::percent_decode_lossy;
use aho_corasick::AhoCorasick;
use regex::RegexSet;
use std::collections::BTreeMap;
use vinnetou_config::{WafConfig, WafMode};

/// Result of inspecting a request with `WafEngine`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WafVerdict {
    Clean,
    Detected {
        category: String,
        rule: String,
        matched_sample: String,
    },
    Blocked {
        category: String,
        rule: String,
        matched_sample: String,
    },
}

struct CategoryRules {
    name: &'static str,
    fast_literals: AhoCorasick,
    regexes: RegexSet,
    rule_ids: Vec<&'static str>,
}

/// Pre-compiled OWASP Top 10 inspection engine using Aho-Corasick pre-filtering and regex confirmation.
pub struct WafEngine {
    sqli: CategoryRules,
    xss: CategoryRules,
    rce: CategoryRules,
    path_injection: CategoryRules,
    bad_bots: CategoryRules,
}

impl Default for WafEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl WafEngine {
    /// Compiles built-in OWASP SQLi, XSS, RCE, path injection, and scanner/bad-bot rule sets.
    pub fn new() -> Self {
        Self {
            sqli: build_category(
                "sqli",
                &[
                    "union select",
                    "union all select",
                    "information_schema",
                    "waitfor delay",
                    "sleep(",
                    "benchmark(",
                    "pg_sleep(",
                    "' or '1'='1",
                    "\" or \"1\"=\"1",
                    "or 1=1",
                    "--;",
                ],
                &[
                    ("sqli_union_select", r"(?i)\bunion\s+(all\s+)?select\b"),
                    ("sqli_boolean_tautology", r#"(?i)('|%27|")\s*or\s+('?1'?='?1|true)"#),
                    ("sqli_time_blind", r"(?i)\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\("),
                    ("sqli_schema_probe", r"(?i)\binformation_schema\b|\bsysobjects\b|\bsys\.tables\b"),
                    ("sqli_stacked_query", r"(?i);\s*(drop|truncate|alter|delete|insert)\s+"),
                ],
            ),
            xss: build_category(
                "xss",
                &[
                    "<script",
                    "</script>",
                    "javascript:",
                    "onerror=",
                    "onload=",
                    "onmouseover=",
                    "onfocus=",
                    "document.cookie",
                    "<iframe",
                    "<svg",
                ],
                &[
                    ("xss_script_tag", r"(?i)<\s*/?\s*script\b"),
                    ("xss_event_handler", r"(?i)\bon(error|load|click|mouseover|focus|submit)\s*="),
                    ("xss_js_uri", r"(?i)javascript\s*:"),
                    ("xss_dom_sink", r"(?i)(document\.cookie|window\.location|eval\s*\()"),
                    ("xss_embed_tag", r"(?i)<\s*(iframe|svg|object|embed)\b[^>]*>"),
                ],
            ),
            rce: build_category(
                "rce",
                &[
                    "${jndi:",
                    "$(",
                    "`",
                    "/bin/sh",
                    "/bin/bash",
                    "cmd.exe",
                    "powershell",
                    "wget ",
                    "curl ",
                    ";cat ",
                    "|cat ",
                ],
                &[
                    ("rce_log4j_jndi", r"(?i)\$\{jndi:(ldap|ldaps|rmi|dns|iiop)://"),
                    ("rce_shell_binary", r"(?i)(/bin/(ba)?sh|cmd\.exe|powershell(\.exe)?)"),
                    ("rce_command_chain", r"(;|&&|\|\|)\s*(cat|ls|id|whoami|uname|wget|curl|nc|python|perl)\b"),
                    ("rce_subshell", r"\$\([^)]{1,128}\)"),
                ],
            ),
            path_injection: build_category(
                "path_injection",
                &[
                    "/etc/passwd",
                    "/etc/shadow",
                    "win.ini",
                    "boot.ini",
                    "php://filter",
                    "php://input",
                    "file://",
                    "expect://",
                ],
                &[
                    ("lfi_sensitive_file", r"(?i)(/etc/(passwd|shadow|hosts)|win\.ini|boot\.ini)"),
                    ("rfi_stream_wrapper", r"(?i)(php|file|expect|zip|phar)://"),
                ],
            ),
            bad_bots: build_category(
                "bad_bots",
                &[
                    "sqlmap",
                    "nikto",
                    "acunetix",
                    "nessus",
                    "masscan",
                    "dirbuster",
                    "gobuster",
                    "wpscan",
                    "zgrab",
                    "nuclei",
                ],
                &[
                    ("scanner_ua", r"(?i)\b(sqlmap|nikto|acunetix|nessus|masscan|dirbuster|gobuster|wpscan|zgrab|nuclei)\b"),
                ],
            ),
        }
    }

    /// Inspects URI, headers, and optional request body according to `WafConfig` toggles.
    pub fn inspect(
        &self,
        cfg: &WafConfig,
        uri: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> WafVerdict {
        if cfg.mode == WafMode::Off {
            return WafVerdict::Clean;
        }

        let decoded_uri = percent_decode_lossy(uri);
        let decoded_uri_plus = decoded_uri.replace('+', " ");
        let inspect_len = body.len().min(cfg.inspect_body_bytes);
        let body_str = percent_decode_lossy(&String::from_utf8_lossy(&body[..inspect_len]));

        let mut header_blob = String::new();
        for (k, v) in headers {
            header_blob.push_str(k);
            header_blob.push(':');
            header_blob.push_str(v);
            header_blob.push('\n');
        }

        let haystack = format!("{uri}\n{decoded_uri}\n{decoded_uri_plus}\n{header_blob}\n{body_str}");

        let checks: Vec<(bool, &CategoryRules)> = vec![
            (cfg.sqli, &self.sqli),
            (cfg.xss, &self.xss),
            (cfg.rce, &self.rce),
            (cfg.path_injection, &self.path_injection),
            (cfg.bad_bots, &self.bad_bots),
        ];

        for (enabled, cat) in checks {
            if !enabled {
                continue;
            }
            if let Some((rule_id, sample)) = cat.check(&haystack, cfg.mode) {
                return Self::format_verdict(cfg.mode, cat.name, rule_id, sample);
            }
        }

        if !cfg.custom_patterns.is_empty() {
            if let Ok(custom_set) = RegexSet::new(&cfg.custom_patterns) {
                if let Some(idx) = custom_set.matches(&haystack).iter().next() {
                    return Self::format_verdict(
                        cfg.mode,
                        "custom",
                        &format!("custom_pattern_{idx}"),
                        cfg.custom_patterns[idx].clone(),
                    );
                }
            }
        }

        WafVerdict::Clean
    }

    fn format_verdict(
        mode: WafMode,
        category: &str,
        rule: &str,
        sample: String,
    ) -> WafVerdict {
        match mode {
            WafMode::Detect => WafVerdict::Detected {
                category: category.to_string(),
                rule: rule.to_string(),
                matched_sample: sample,
            },
            WafMode::Standard | WafMode::Strict => WafVerdict::Blocked {
                category: category.to_string(),
                rule: rule.to_string(),
                matched_sample: sample,
            },
            WafMode::Off => WafVerdict::Clean,
        }
    }
}

impl CategoryRules {
    fn check(&self, haystack: &str, mode: WafMode) -> Option<(&'static str, String)> {
        // Fast Aho-Corasick pre-filter avoids regex execution on clean traffic
        let ac_hit = self.fast_literals.find(haystack);
        if ac_hit.is_none() && mode != WafMode::Strict {
            return None;
        }
        let matches = self.regexes.matches(haystack);
        if let Some(idx) = matches.iter().next() {
            let sample = ac_hit
                .map(|m| haystack[m.start()..m.end()].to_string())
                .unwrap_or_else(|| self.rule_ids[idx].to_string());
            return Some((self.rule_ids[idx], sample));
        }
        None
    }
}

fn build_category(
    name: &'static str,
    literals: &[&str],
    rules: &[(&'static str, &str)],
) -> CategoryRules {
    let fast_literals = AhoCorasick::builder()
        .ascii_case_insensitive(true)
        .build(literals)
        .expect("valid WAF Aho-Corasick literals");
    let patterns: Vec<&str> = rules.iter().map(|(_, p)| *p).collect();
    let rule_ids: Vec<&'static str> = rules.iter().map(|(id, _)| *id).collect();
    let regexes = RegexSet::new(patterns).expect("valid WAF regexes");
    CategoryRules {
        name,
        fast_literals,
        regexes,
        rule_ids,
    }
}
