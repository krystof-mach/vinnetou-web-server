#![forbid(unsafe_code)]
//! High-speed Aho-Corasick + compiled Regex Web Application Firewall (`waf.mode = "off"|"detect"|"standard"|"strict"`).

use crate::hardening::percent_decode_cow;
use aho_corasick::AhoCorasick;
use regex::RegexSet;
use std::borrow::Cow;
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
    fast_any: AhoCorasick,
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
        let sqli_lits: &[&str] = &[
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
        ];
        let xss_lits: &[&str] = &[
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
        ];
        let rce_lits: &[&str] = &[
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
        ];
        let path_lits: &[&str] = &[
            "/etc/passwd",
            "/etc/shadow",
            "win.ini",
            "boot.ini",
            "php://filter",
            "php://input",
            "file://",
            "expect://",
        ];
        let bot_lits: &[&str] = &[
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
        ];

        let mut all_lits = Vec::with_capacity(
            sqli_lits.len() + xss_lits.len() + rce_lits.len() + path_lits.len() + bot_lits.len(),
        );
        all_lits.extend_from_slice(sqli_lits);
        all_lits.extend_from_slice(xss_lits);
        all_lits.extend_from_slice(rce_lits);
        all_lits.extend_from_slice(path_lits);
        all_lits.extend_from_slice(bot_lits);

        let fast_any = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&all_lits)
            .expect("valid unified WAF Aho-Corasick literals");

        Self {
            fast_any,
            sqli: build_category(
                "sqli",
                sqli_lits,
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
                xss_lits,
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
                rce_lits,
                &[
                    ("rce_log4j_jndi", r"(?i)\$\{jndi:(ldap|ldaps|rmi|dns|iiop)://"),
                    ("rce_shell_binary", r"(?i)(/bin/(ba)?sh|cmd\.exe|powershell(\.exe)?)"),
                    ("rce_command_chain", r"(;|&&|\|\|)\s*(cat|ls|id|whoami|uname|wget|curl|nc|python|perl)\b"),
                    ("rce_subshell", r"\$\([^)]{1,128}\)"),
                ],
            ),
            path_injection: build_category(
                "path_injection",
                path_lits,
                &[
                    ("lfi_sensitive_file", r"(?i)(/etc/(passwd|shadow|hosts)|win\.ini|boot\.ini)"),
                    ("rfi_stream_wrapper", r"(?i)(php|file|expect|zip|phar)://"),
                ],
            ),
            bad_bots: build_category(
                "bad_bots",
                bot_lits,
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
        let custom_set = if cfg.custom_patterns.is_empty() {
            None
        } else {
            RegexSet::new(&cfg.custom_patterns).ok()
        };
        self.inspect_compiled(cfg, custom_set.as_ref(), uri, headers, body)
    }

    /// High-speed compiled WAF inspection avoiding per-request regex compilation
    /// and using a single unified Aho-Corasick scan on clean traffic.
    pub fn inspect_compiled(
        &self,
        cfg: &WafConfig,
        custom_set: Option<&RegexSet>,
        uri: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> WafVerdict {
        if cfg.mode == WafMode::Off {
            return WafVerdict::Clean;
        }

        let decoded_uri = percent_decode_cow(uri);
        let has_plus = decoded_uri.as_bytes().contains(&b'+');
        let inspect_len = body.len().min(cfg.inspect_body_bytes);

        let hdr_est: usize = headers.iter().map(|(k, v)| k.len() + v.len() + 2).sum();
        let mut cap = uri.len() + hdr_est + inspect_len + 8;
        if decoded_uri.as_ref() != uri {
            cap += decoded_uri.len() + 1;
        }
        if has_plus {
            cap += decoded_uri.len() + 1;
        }

        let mut haystack = String::with_capacity(cap);
        haystack.push_str(uri);
        if decoded_uri.as_ref() != uri {
            haystack.push('\n');
            haystack.push_str(&decoded_uri);
        }
        if has_plus {
            haystack.push('\n');
            for ch in decoded_uri.chars() {
                haystack.push(if ch == '+' { ' ' } else { ch });
            }
        }
        for (k, v) in headers {
            haystack.push('\n');
            haystack.push_str(k);
            haystack.push(':');
            haystack.push_str(v);
        }
        if inspect_len > 0 {
            haystack.push('\n');
            let body_lossy: Cow<'_, str> = String::from_utf8_lossy(&body[..inspect_len]);
            let body_decoded = percent_decode_cow(&body_lossy);
            haystack.push_str(&body_decoded);
        }

        // Single-pass SIMD/DFA fast path: clean requests with no custom patterns return immediately.
        if cfg.mode == WafMode::Standard && custom_set.is_none() && !self.fast_any.is_match(&haystack)
        {
            return WafVerdict::Clean;
        }

        let checks: [(bool, &CategoryRules); 5] = [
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

        if let Some(set) = custom_set {
            if let Some(idx) = set.matches(&haystack).iter().next() {
                let pat = cfg
                    .custom_patterns
                    .get(idx)
                    .cloned()
                    .unwrap_or_else(|| format!("custom_{idx}"));
                return Self::format_verdict(
                    cfg.mode,
                    "custom",
                    &format!("custom_pattern_{idx}"),
                    pat,
                );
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
