//! Built-in Pure-Rust Embedded PHP 8.x-compatible interpreter (`embedded_php`).
//!
//! Executes `.php` templates, superglobals (`$_SERVER`, `$_GET`, `$_POST`, `$_REQUEST`,
//! `$_COOKIE`, `$_ENV`), control flow, user functions, arrays, HTTP headers/status codes,
//! JSON, hashing, date/time, and sandboxed includes directly in-process with zero external
//! binaries and strict step/memory/path-traversal bounds.

use crate::http_proxy::ProxiedResponse;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chrono::{DateTime, TimeZone, Utc};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use vinnetou_core::{Result, VinnetouError};

const MAX_EXEC_STEPS: usize = 200_000;
const MAX_INCLUDE_DEPTH: usize = 16;
const MAX_OUTPUT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhpKey {
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone)]
pub enum PhpVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<(PhpKey, PhpVal)>),
}

impl PhpVal {
    fn is_truthy(&self) -> bool {
        match self {
            PhpVal::Null => false,
            PhpVal::Bool(b) => *b,
            PhpVal::Int(n) => *n != 0,
            PhpVal::Float(f) => *f != 0.0 && !f.is_nan(),
            PhpVal::Str(s) => !s.is_empty() && s != "0",
            PhpVal::Array(items) => !items.is_empty(),
        }
    }

    fn as_i64(&self) -> i64 {
        match self {
            PhpVal::Null => 0,
            PhpVal::Bool(b) => i64::from(*b),
            PhpVal::Int(n) => *n,
            PhpVal::Float(f) => *f as i64,
            PhpVal::Str(s) => s.trim().parse::<i64>().unwrap_or_else(|_| {
                s.trim().parse::<f64>().map(|v| v as i64).unwrap_or(0)
            }),
            PhpVal::Array(items) => i64::from(!items.is_empty()),
        }
    }

    fn as_f64(&self) -> f64 {
        match self {
            PhpVal::Null => 0.0,
            PhpVal::Bool(b) => if *b { 1.0 } else { 0.0 },
            PhpVal::Int(n) => *n as f64,
            PhpVal::Float(f) => *f,
            PhpVal::Str(s) => s.trim().parse::<f64>().unwrap_or(0.0),
            PhpVal::Array(items) => if items.is_empty() { 0.0 } else { 1.0 },
        }
    }

    fn is_float(&self) -> bool {
        matches!(self, PhpVal::Float(_))
    }

    fn is_numeric_str(&self) -> bool {
        match self {
            PhpVal::Int(_) | PhpVal::Float(_) => true,
            PhpVal::Str(s) => {
                let t = s.trim();
                !t.is_empty() && (t.parse::<i64>().is_ok() || t.parse::<f64>().is_ok())
            }
            _ => false,
        }
    }

    fn to_php_string(&self) -> String {
        match self {
            PhpVal::Null => String::new(),
            PhpVal::Bool(true) => "1".to_string(),
            PhpVal::Bool(false) => String::new(),
            PhpVal::Int(n) => n.to_string(),
            PhpVal::Float(f) => {
                if f.fract() == 0.0 && f.abs() < 1e15 {
                    format!("{}", *f as i64)
                } else {
                    format!("{f}")
                }
            }
            PhpVal::Str(s) => s.clone(),
            PhpVal::Array(_) => "Array".to_string(),
        }
    }

    fn to_key(&self) -> PhpKey {
        match self {
            PhpVal::Int(n) => PhpKey::Int(*n),
            PhpVal::Bool(b) => PhpKey::Int(i64::from(*b)),
            PhpVal::Float(f) => PhpKey::Int(*f as i64),
            PhpVal::Null => PhpKey::Str(String::new()),
            PhpVal::Str(s) => {
                if let Ok(n) = s.parse::<i64>() {
                    PhpKey::Int(n)
                } else {
                    PhpKey::Str(s.clone())
                }
            }
            PhpVal::Array(_) => PhpKey::Str("Array".to_string()),
        }
    }

    fn array_get(&self, key: &PhpKey) -> Option<&PhpVal> {
        let PhpVal::Array(items) = self else {
            return None;
        };
        items.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    fn array_set(&mut self, key: Option<PhpKey>, val: PhpVal) {
        if !matches!(self, PhpVal::Array(_)) {
            *self = PhpVal::Array(Vec::new());
        }
        let PhpVal::Array(items) = self else {
            return;
        };
        match key {
            Some(k) => {
                if let Some((_, existing)) = items.iter_mut().find(|(ek, _)| ek == &k) {
                    *existing = val;
                } else {
                    items.push((k, val));
                }
            }
            None => {
                let next_idx = items
                    .iter()
                    .filter_map(|(k, _)| match k {
                        PhpKey::Int(i) if *i >= 0 => Some(*i + 1),
                        _ => None,
                    })
                    .max()
                    .unwrap_or(0);
                items.push((PhpKey::Int(next_idx), val));
            }
        }
    }

    fn to_json_value(&self) -> serde_json::Value {
        match self {
            PhpVal::Null => serde_json::Value::Null,
            PhpVal::Bool(b) => serde_json::Value::Bool(*b),
            PhpVal::Int(n) => serde_json::Value::Number((*n).into()),
            PhpVal::Float(f) => serde_json::Number::from_f64(*f)
                .map(serde_json::Value::Number)
                .unwrap_or(serde_json::Value::Null),
            PhpVal::Str(s) => serde_json::Value::String(s.clone()),
            PhpVal::Array(items) => {
                let is_list = items
                    .iter()
                    .enumerate()
                    .all(|(i, (k, _))| matches!(k, PhpKey::Int(n) if *n == i as i64));
                if is_list {
                    serde_json::Value::Array(
                        items.iter().map(|(_, v)| v.to_json_value()).collect(),
                    )
                } else {
                    let mut map = serde_json::Map::new();
                    for (k, v) in items {
                        let ks = match k {
                            PhpKey::Int(n) => n.to_string(),
                            PhpKey::Str(s) => s.clone(),
                        };
                        map.insert(ks, v.to_json_value());
                    }
                    serde_json::Value::Object(map)
                }
            }
        }
    }

    fn from_json_value(v: &serde_json::Value) -> PhpVal {
        match v {
            serde_json::Value::Null => PhpVal::Null,
            serde_json::Value::Bool(b) => PhpVal::Bool(*b),
            serde_json::Value::Number(n) => {
                if let Some(i) = n.as_i64() {
                    PhpVal::Int(i)
                } else if let Some(f) = n.as_f64() {
                    PhpVal::Float(f)
                } else {
                    PhpVal::Null
                }
            }
            serde_json::Value::String(s) => PhpVal::Str(s.clone()),
            serde_json::Value::Array(arr) => PhpVal::Array(
                arr.iter()
                    .enumerate()
                    .map(|(i, item)| (PhpKey::Int(i as i64), Self::from_json_value(item)))
                    .collect(),
            ),
            serde_json::Value::Object(map) => PhpVal::Array(
                map.iter()
                    .map(|(k, val)| (PhpKey::Str(k.clone()), Self::from_json_value(val)))
                    .collect(),
            ),
        }
    }
}

fn loose_eq(a: &PhpVal, b: &PhpVal) -> bool {
    match (a, b) {
        (PhpVal::Null, PhpVal::Null) => true,
        (PhpVal::Null, other) | (other, PhpVal::Null) => !other.is_truthy(),
        (PhpVal::Bool(x), other) | (other, PhpVal::Bool(x)) => *x == other.is_truthy(),
        (PhpVal::Int(x), PhpVal::Int(y)) => x == y,
        (PhpVal::Float(x), PhpVal::Float(y)) => x == y,
        (PhpVal::Int(x), PhpVal::Float(y)) | (PhpVal::Float(y), PhpVal::Int(x)) => {
            (*x as f64) == *y
        }
        (PhpVal::Str(x), PhpVal::Str(y)) => x == y,
        (PhpVal::Array(x), PhpVal::Array(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|((kx, vx), (ky, vy))| kx == ky && loose_eq(vx, vy))
        }
        _ if a.is_numeric_str() && b.is_numeric_str() => {
            if a.is_float() || b.is_float() {
                a.as_f64() == b.as_f64()
            } else {
                a.as_i64() == b.as_i64()
            }
        }
        _ => false,
    }
}

fn strict_eq(a: &PhpVal, b: &PhpVal) -> bool {
    match (a, b) {
        (PhpVal::Null, PhpVal::Null) => true,
        (PhpVal::Bool(x), PhpVal::Bool(y)) => x == y,
        (PhpVal::Int(x), PhpVal::Int(y)) => x == y,
        (PhpVal::Float(x), PhpVal::Float(y)) => x == y,
        (PhpVal::Str(x), PhpVal::Str(y)) => x == y,
        (PhpVal::Array(x), PhpVal::Array(y)) => {
            x.len() == y.len()
                && x.iter()
                    .zip(y.iter())
                    .all(|((kx, vx), (ky, vy))| kx == ky && strict_eq(vx, vy))
        }
        _ => false,
    }
}

fn cmp_php(a: &PhpVal, b: &PhpVal) -> std::cmp::Ordering {
    if a.is_numeric_str() && b.is_numeric_str() {
        if a.is_float() || b.is_float() {
            a.as_f64()
                .partial_cmp(&b.as_f64())
                .unwrap_or(std::cmp::Ordering::Equal)
        } else {
            a.as_i64().cmp(&b.as_i64())
        }
    } else {
        a.to_php_string().cmp(&b.to_php_string())
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    RawHtml(String),
    Echo,
    Print,
    If,
    ElseIf,
    Else,
    EndIf,
    While,
    EndWhile,
    For,
    EndFor,
    Foreach,
    EndForeach,
    As,
    Switch,
    Case,
    Default,
    EndSwitch,
    Break,
    Continue,
    Return,
    Function,
    Include(bool, bool), // (is_require, is_once)
    ArrayKw,
    True,
    False,
    Null,
    Global,
    Unset,
    Isset,
    Empty,
    Var(String),
    Ident(String),
    Int(i64),
    Float(f64),
    PlainStr(String),
    InterpStr(String),
    Eq,
    DotEq,
    PlusEq,
    MinusEq,
    MulEq,
    DivEq,
    ModEq,
    CoalesceEq,
    DoubleArrow,
    Coalesce,
    Or,
    And,
    StrictEq,
    StrictNe,
    LooseEq,
    LooseNe,
    Le,
    Ge,
    Lt,
    Gt,
    Plus,
    Minus,
    Mul,
    Div,
    Mod,
    Dot,
    Bang,
    Inc,
    Dec,
    Question,
    Colon,
    Semi,
    Comma,
    LParen,
    RParen,
    LBrace,
    RBrace,
    LBracket,
    RBracket,
    Amp,
}

fn tokenize_php_source(src: &str) -> Result<Vec<Tok>> {
    let bytes = src.as_bytes();
    let mut i = 0usize;
    let mut in_php = false;
    let mut was_echo_tag = false;
    let mut tokens = Vec::new();

    while i < bytes.len() {
        if !in_php {
            let start = i;
            while i < bytes.len() {
                if bytes[i] == b'<' && i + 2 < bytes.len() && bytes[i + 1] == b'?' {
                    if bytes[i + 2] == b'=' {
                        if i > start {
                            tokens.push(Tok::RawHtml(src[start..i].to_string()));
                        }
                        i += 3;
                        in_php = true;
                        was_echo_tag = true;
                        tokens.push(Tok::Echo);
                        break;
                    } else if i + 5 <= bytes.len()
                        && src[i..i + 5].eq_ignore_ascii_case("<?php")
                        && (i + 5 == bytes.len()
                            || bytes[i + 5].is_ascii_whitespace()
                            || bytes[i + 5] == b'?')
                    {
                        if i > start {
                            tokens.push(Tok::RawHtml(src[start..i].to_string()));
                        }
                        i += 5;
                        in_php = true;
                        was_echo_tag = false;
                        break;
                    }
                }
                i += 1;
            }
            if !in_php && i > start {
                tokens.push(Tok::RawHtml(src[start..i].to_string()));
            }
            continue;
        }

        // Skip whitespace
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }

        // End of PHP block `?>`
        if bytes[i] == b'?' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
            i += 2;
            in_php = false;
            // In PHP, `?>` terminates an open statement (or single `<?= expr ?>`)
            if !matches!(tokens.last(), Some(Tok::Semi | Tok::LBrace | Tok::Colon)) {
                tokens.push(Tok::Semi);
            }
            // PHP strips a single trailing newline right after `?>`
            if !was_echo_tag && i < bytes.len() {
                if bytes[i] == b'\r' && i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else if bytes[i] == b'\n' {
                    i += 1;
                }
            }
            was_echo_tag = false;
            continue;
        }

        // Line comments: // or #
        if (bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/') || bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                if bytes[i] == b'?' && i + 1 < bytes.len() && bytes[i + 1] == b'>' {
                    break;
                }
                i += 1;
            }
            continue;
        }

        // Block comment: /* ... */
        if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }

        // Single-quoted string
        if bytes[i] == b'\'' {
            i += 1;
            let mut out = String::new();
            while i < bytes.len() && bytes[i] != b'\'' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() && (bytes[i + 1] == b'\'' || bytes[i + 1] == b'\\') {
                    out.push(bytes[i + 1] as char);
                    i += 2;
                } else {
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            if i < bytes.len() {
                i += 1;
            }
            tokens.push(Tok::PlainStr(out));
            continue;
        }

        // Double-quoted string
        if bytes[i] == b'"' {
            i += 1;
            let mut out = String::new();
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    match next {
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'\\' => out.push('\\'),
                        b'"' => out.push('"'),
                        b'$' => {
                            // Keep escaped marker so interpolation doesn't expand `\$`
                            out.push('\x00');
                            out.push('$');
                        }
                        _ => {
                            out.push('\\');
                            out.push(next as char);
                        }
                    }
                    i += 2;
                } else {
                    let ch = src[i..].chars().next().unwrap_or('\0');
                    out.push(ch);
                    i += ch.len_utf8();
                }
            }
            if i < bytes.len() {
                i += 1;
            }
            tokens.push(Tok::InterpStr(out));
            continue;
        }

        // Variables `$ident`
        if bytes[i] == b'$' {
            i += 1;
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            if i == start {
                return Err(VinnetouError::Proxy("Embedded PHP syntax error: expected variable name after '$'".into()));
            }
            tokens.push(Tok::Var(src[start..i].to_string()));
            continue;
        }

        // Numbers
        if bytes[i].is_ascii_digit() {
            let start = i;
            let mut is_float = false;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i + 1 < bytes.len() && bytes[i] == b'.' && bytes[i + 1].is_ascii_digit() {
                is_float = true;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let raw = &src[start..i];
            if is_float {
                tokens.push(Tok::Float(raw.parse::<f64>().unwrap_or(0.0)));
            } else {
                tokens.push(Tok::Int(raw.parse::<i64>().unwrap_or(0)));
            }
            continue;
        }

        // Identifiers / Keywords
        if bytes[i].is_ascii_alphabetic() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let word = &src[start..i];
            let tok = match word.to_ascii_lowercase().as_str() {
                "echo" => Tok::Echo,
                "print" => Tok::Print,
                "if" => Tok::If,
                "elseif" => Tok::ElseIf,
                "else" => Tok::Else,
                "endif" => Tok::EndIf,
                "while" => Tok::While,
                "endwhile" => Tok::EndWhile,
                "for" => Tok::For,
                "endfor" => Tok::EndFor,
                "foreach" => Tok::Foreach,
                "endforeach" => Tok::EndForeach,
                "as" => Tok::As,
                "switch" => Tok::Switch,
                "case" => Tok::Case,
                "default" => Tok::Default,
                "endswitch" => Tok::EndSwitch,
                "break" => Tok::Break,
                "continue" => Tok::Continue,
                "return" => Tok::Return,
                "function" => Tok::Function,
                "include" => Tok::Include(false, false),
                "include_once" => Tok::Include(false, true),
                "require" => Tok::Include(true, false),
                "require_once" => Tok::Include(true, true),
                "array" => Tok::ArrayKw,
                "true" => Tok::True,
                "false" => Tok::False,
                "null" => Tok::Null,
                "global" => Tok::Global,
                "unset" => Tok::Unset,
                "isset" => Tok::Isset,
                "empty" => Tok::Empty,
                "or" => Tok::Or,
                "and" => Tok::And,
                _ => Tok::Ident(word.to_string()),
            };
            tokens.push(tok);
            continue;
        }

        // Multi-char operators
        let rest = &src[i..];
        let matched = if rest.starts_with("===") {
            i += 3;
            Some(Tok::StrictEq)
        } else if rest.starts_with("!==") {
            i += 3;
            Some(Tok::StrictNe)
        } else if rest.starts_with("??=") {
            i += 3;
            Some(Tok::CoalesceEq)
        } else if rest.starts_with("==") {
            i += 2;
            Some(Tok::LooseEq)
        } else if rest.starts_with("!=") || rest.starts_with("<>") {
            i += 2;
            Some(Tok::LooseNe)
        } else if rest.starts_with("<=") {
            i += 2;
            Some(Tok::Le)
        } else if rest.starts_with(">=") {
            i += 2;
            Some(Tok::Ge)
        } else if rest.starts_with("=>") {
            i += 2;
            Some(Tok::DoubleArrow)
        } else if rest.starts_with("??") {
            i += 2;
            Some(Tok::Coalesce)
        } else if rest.starts_with("||") {
            i += 2;
            Some(Tok::Or)
        } else if rest.starts_with("&&") {
            i += 2;
            Some(Tok::And)
        } else if rest.starts_with(".=") {
            i += 2;
            Some(Tok::DotEq)
        } else if rest.starts_with("+=") {
            i += 2;
            Some(Tok::PlusEq)
        } else if rest.starts_with("-=") {
            i += 2;
            Some(Tok::MinusEq)
        } else if rest.starts_with("*=") {
            i += 2;
            Some(Tok::MulEq)
        } else if rest.starts_with("/=") {
            i += 2;
            Some(Tok::DivEq)
        } else if rest.starts_with("%=") {
            i += 2;
            Some(Tok::ModEq)
        } else if rest.starts_with("++") {
            i += 2;
            Some(Tok::Inc)
        } else if rest.starts_with("--") {
            i += 2;
            Some(Tok::Dec)
        } else {
            None
        };
        if let Some(tok) = matched {
            tokens.push(tok);
            continue;
        }

        // Single-char punctuation
        let c = bytes[i];
        i += 1;
        let tok = match c {
            b'=' => Tok::Eq,
            b'<' => Tok::Lt,
            b'>' => Tok::Gt,
            b'+' => Tok::Plus,
            b'-' => Tok::Minus,
            b'*' => Tok::Mul,
            b'/' => Tok::Div,
            b'%' => Tok::Mod,
            b'.' => Tok::Dot,
            b'!' => Tok::Bang,
            b'?' => Tok::Question,
            b':' => Tok::Colon,
            b';' => Tok::Semi,
            b',' => Tok::Comma,
            b'(' => Tok::LParen,
            b')' => Tok::RParen,
            b'{' => Tok::LBrace,
            b'}' => Tok::RBrace,
            b'[' => Tok::LBracket,
            b']' => Tok::RBracket,
            b'&' => Tok::Amp,
            b'@' => continue, // error suppression operator ignored cleanly
            other => {
                return Err(VinnetouError::Proxy(format!(
                    "Embedded PHP syntax error: unexpected character '{}'",
                    other as char
                )));
            }
        };
        tokens.push(tok);
    }

    Ok(tokens)
}

#[derive(Debug, Clone)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Concat,
    LooseEq,
    LooseNe,
    StrictEq,
    StrictNe,
    Lt,
    Le,
    Gt,
    Ge,
    And,
    Or,
    Coalesce,
}

#[derive(Debug, Clone)]
enum UnaryOp {
    Neg,
    Not,
}

#[derive(Debug, Clone)]
struct LValue {
    var: String,
    indices: Vec<Option<Expr>>,
}

#[derive(Debug, Clone)]
enum AssignKind {
    Set,
    Concat,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
    Coalesce,
}

#[derive(Debug, Clone)]
enum Expr {
    Lit(PhpVal),
    Interp(String),
    Ident(String),
    Var(String),
    ArrayLit(Vec<(Option<Expr>, Expr)>),
    Index(Box<Expr>, Box<Expr>),
    Unary(UnaryOp, Box<Expr>),
    Binary(Box<Expr>, BinOp, Box<Expr>),
    Ternary(Box<Expr>, Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    Isset(Vec<Expr>),
    Empty(Box<Expr>),
    Assign(LValue, AssignKind, Box<Expr>),
    IncDec(LValue, bool /* inc */, bool /* prefix */),
    Include {
        path: Box<Expr>,
        is_require: bool,
        is_once: bool,
    },
    Print(Box<Expr>),
}

#[derive(Debug, Clone)]
enum Stmt {
    RawHtml(String),
    Echo(Vec<Expr>),
    Expr(Expr),
    Block(Vec<Stmt>),
    If {
        branches: Vec<(Expr, Vec<Stmt>)>,
        else_branch: Option<Vec<Stmt>>,
    },
    While(Expr, Vec<Stmt>),
    For {
        init: Option<Expr>,
        cond: Option<Expr>,
        step: Option<Expr>,
        body: Vec<Stmt>,
    },
    Foreach {
        iterable: Expr,
        key_var: Option<String>,
        val_var: String,
        body: Vec<Stmt>,
    },
    Switch {
        expr: Expr,
        cases: Vec<(Option<Expr>, Vec<Stmt>)>,
    },
    Break,
    Continue,
    Return(Option<Expr>),
    Global(Vec<String>),
    Unset(Vec<LValue>),
    Function {
        name: String,
        params: Vec<(String, Option<Expr>)>,
        body: Vec<Stmt>,
    },
}

struct Parser {
    toks: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn new(toks: Vec<Tok>) -> Self {
        Self { toks, pos: 0 }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<Tok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn consume_semi(&mut self) {
        while matches!(self.peek(), Some(Tok::Semi)) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, expected: &Tok, ctx: &str) -> Result<()> {
        match self.next() {
            Some(ref got) if got == expected => Ok(()),
            got => Err(VinnetouError::Proxy(format!(
                "Embedded PHP parse error ({ctx}): expected {expected:?}, got {got:?}"
            ))),
        }
    }

    fn parse_program(&mut self) -> Result<Vec<Stmt>> {
        let mut out = Vec::new();
        while self.peek().is_some() {
            if matches!(self.peek(), Some(Tok::Semi)) {
                self.pos += 1;
                continue;
            }
            out.push(self.parse_stmt()?);
        }
        Ok(out)
    }

    fn parse_body_or_colon(
        &mut self,
        stop_tokens: &[fn(&Tok) -> bool],
    ) -> Result<Vec<Stmt>> {
        if matches!(self.peek(), Some(Tok::LBrace)) {
            self.pos += 1;
            let mut stmts = Vec::new();
            while let Some(t) = self.peek() {
                if matches!(t, Tok::RBrace) {
                    self.pos += 1;
                    return Ok(stmts);
                }
                if matches!(t, Tok::Semi) {
                    self.pos += 1;
                    continue;
                }
                stmts.push(self.parse_stmt()?);
            }
            Err(VinnetouError::Proxy("Embedded PHP parse error: unclosed '{'".into()))
        } else if matches!(self.peek(), Some(Tok::Colon)) {
            self.pos += 1;
            let mut stmts = Vec::new();
            while let Some(t) = self.peek() {
                if stop_tokens.iter().any(|pred| pred(t)) {
                    return Ok(stmts);
                }
                if matches!(t, Tok::Semi) {
                    self.pos += 1;
                    continue;
                }
                stmts.push(self.parse_stmt()?);
            }
            Err(VinnetouError::Proxy("Embedded PHP parse error: unclosed alternative block".into()))
        } else {
            Ok(vec![self.parse_stmt()?])
        }
    }

    fn parse_stmt(&mut self) -> Result<Stmt> {
        let Some(tok) = self.peek().cloned() else {
            return Err(VinnetouError::Proxy("Unexpected EOF".into()));
        };
        match tok {
            Tok::RawHtml(s) => {
                self.pos += 1;
                Ok(Stmt::RawHtml(s))
            }
            Tok::LBrace => {
                self.pos += 1;
                let mut stmts = Vec::new();
                while let Some(t) = self.peek() {
                    if matches!(t, Tok::RBrace) {
                        self.pos += 1;
                        return Ok(Stmt::Block(stmts));
                    }
                    if matches!(t, Tok::Semi) {
                        self.pos += 1;
                        continue;
                    }
                    stmts.push(self.parse_stmt()?);
                }
                Err(VinnetouError::Proxy("Unclosed block '{'".into()))
            }
            Tok::Echo => {
                self.pos += 1;
                let mut exprs = Vec::new();
                loop {
                    exprs.push(self.parse_expr()?);
                    if matches!(self.peek(), Some(Tok::Comma)) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.consume_semi();
                Ok(Stmt::Echo(exprs))
            }
            Tok::If => self.parse_if(),
            Tok::While => {
                self.pos += 1;
                self.expect(&Tok::LParen, "while")?;
                let cond = self.parse_expr()?;
                self.expect(&Tok::RParen, "while")?;
                let alt = matches!(self.peek(), Some(Tok::Colon));
                let body = self.parse_body_or_colon(&[|t| matches!(t, Tok::EndWhile)])?;
                if alt {
                    self.expect(&Tok::EndWhile, "endwhile")?;
                    self.consume_semi();
                }
                Ok(Stmt::While(cond, body))
            }
            Tok::For => {
                self.pos += 1;
                self.expect(&Tok::LParen, "for")?;
                let init = if matches!(self.peek(), Some(Tok::Semi)) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&Tok::Semi, "for init")?;
                let cond = if matches!(self.peek(), Some(Tok::Semi)) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&Tok::Semi, "for cond")?;
                let step = if matches!(self.peek(), Some(Tok::RParen)) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.expect(&Tok::RParen, "for")?;
                let alt = matches!(self.peek(), Some(Tok::Colon));
                let body = self.parse_body_or_colon(&[|t| matches!(t, Tok::EndFor)])?;
                if alt {
                    self.expect(&Tok::EndFor, "endfor")?;
                    self.consume_semi();
                }
                Ok(Stmt::For {
                    init,
                    cond,
                    step,
                    body,
                })
            }
            Tok::Foreach => {
                self.pos += 1;
                self.expect(&Tok::LParen, "foreach")?;
                let iterable = self.parse_expr()?;
                self.expect(&Tok::As, "foreach as")?;
                if matches!(self.peek(), Some(Tok::Amp)) {
                    self.pos += 1;
                }
                let first_var = match self.next() {
                    Some(Tok::Var(v)) => v,
                    other => {
                        return Err(VinnetouError::Proxy(format!(
                            "foreach expects variable, got {other:?}"
                        )));
                    }
                };
                let (key_var, val_var) = if matches!(self.peek(), Some(Tok::DoubleArrow)) {
                    self.pos += 1;
                    if matches!(self.peek(), Some(Tok::Amp)) {
                        self.pos += 1;
                    }
                    let v = match self.next() {
                        Some(Tok::Var(v)) => v,
                        other => {
                            return Err(VinnetouError::Proxy(format!(
                                "foreach value expects variable, got {other:?}"
                            )));
                        }
                    };
                    (Some(first_var), v)
                } else {
                    (None, first_var)
                };
                self.expect(&Tok::RParen, "foreach")?;
                let alt = matches!(self.peek(), Some(Tok::Colon));
                let body = self.parse_body_or_colon(&[|t| matches!(t, Tok::EndForeach)])?;
                if alt {
                    self.expect(&Tok::EndForeach, "endforeach")?;
                    self.consume_semi();
                }
                Ok(Stmt::Foreach {
                    iterable,
                    key_var,
                    val_var,
                    body,
                })
            }
            Tok::Switch => self.parse_switch(),
            Tok::Break => {
                self.pos += 1;
                if matches!(self.peek(), Some(Tok::Int(_))) {
                    self.pos += 1;
                }
                self.consume_semi();
                Ok(Stmt::Break)
            }
            Tok::Continue => {
                self.pos += 1;
                if matches!(self.peek(), Some(Tok::Int(_))) {
                    self.pos += 1;
                }
                self.consume_semi();
                Ok(Stmt::Continue)
            }
            Tok::Return => {
                self.pos += 1;
                let expr = if matches!(self.peek(), Some(Tok::Semi)) {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                self.consume_semi();
                Ok(Stmt::Return(expr))
            }
            Tok::Global => {
                self.pos += 1;
                let mut vars = Vec::new();
                while let Some(Tok::Var(v)) = self.peek().cloned() {
                    self.pos += 1;
                    vars.push(v);
                    if matches!(self.peek(), Some(Tok::Comma)) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.consume_semi();
                Ok(Stmt::Global(vars))
            }
            Tok::Unset => {
                self.pos += 1;
                self.expect(&Tok::LParen, "unset")?;
                let mut targets = Vec::new();
                while !matches!(self.peek(), Some(Tok::RParen) | None) {
                    let e = self.parse_expr()?;
                    if let Some(lv) = expr_to_lvalue(e) {
                        targets.push(lv);
                    }
                    if matches!(self.peek(), Some(Tok::Comma)) {
                        self.pos += 1;
                    } else {
                        break;
                    }
                }
                self.expect(&Tok::RParen, "unset")?;
                self.consume_semi();
                Ok(Stmt::Unset(targets))
            }
            Tok::Function => self.parse_function(),
            _ => {
                let expr = self.parse_expr()?;
                self.consume_semi();
                Ok(Stmt::Expr(expr))
            }
        }
    }

    fn parse_if(&mut self) -> Result<Stmt> {
        self.pos += 1; // if
        self.expect(&Tok::LParen, "if")?;
        let cond = self.parse_expr()?;
        self.expect(&Tok::RParen, "if")?;
        let alt = matches!(self.peek(), Some(Tok::Colon));
        let stop_fn: fn(&Tok) -> bool = |t| matches!(t, Tok::ElseIf | Tok::Else | Tok::EndIf);
        let first_body = self.parse_body_or_colon(&[stop_fn])?;
        let mut branches = vec![(cond, first_body)];
        let mut else_branch = None;

        loop {
            if matches!(self.peek(), Some(Tok::ElseIf)) {
                self.pos += 1;
                self.expect(&Tok::LParen, "elseif")?;
                let c = self.parse_expr()?;
                self.expect(&Tok::RParen, "elseif")?;
                let b = self.parse_body_or_colon(&[stop_fn])?;
                branches.push((c, b));
            } else if matches!(self.peek(), Some(Tok::Else)) {
                self.pos += 1;
                if matches!(self.peek(), Some(Tok::If)) {
                    // `else if (...)`
                    self.pos += 1;
                    self.expect(&Tok::LParen, "else if")?;
                    let c = self.parse_expr()?;
                    self.expect(&Tok::RParen, "else if")?;
                    let b = self.parse_body_or_colon(&[stop_fn])?;
                    branches.push((c, b));
                } else {
                    else_branch = Some(self.parse_body_or_colon(&[|t| matches!(t, Tok::EndIf)])?);
                    break;
                }
            } else {
                break;
            }
        }

        if alt {
            self.expect(&Tok::EndIf, "endif")?;
            self.consume_semi();
        }
        Ok(Stmt::If {
            branches,
            else_branch,
        })
    }

    fn parse_switch(&mut self) -> Result<Stmt> {
        self.pos += 1;
        self.expect(&Tok::LParen, "switch")?;
        let expr = self.parse_expr()?;
        self.expect(&Tok::RParen, "switch")?;
        let alt = matches!(self.peek(), Some(Tok::Colon));
        if alt {
            self.pos += 1;
        } else {
            self.expect(&Tok::LBrace, "switch")?;
        }

        let mut cases = Vec::new();
        while let Some(t) = self.peek().cloned() {
            if (!alt && matches!(t, Tok::RBrace)) || (alt && matches!(t, Tok::EndSwitch)) {
                self.pos += 1;
                if alt {
                    self.consume_semi();
                }
                break;
            }
            if matches!(t, Tok::Case | Tok::Default) {
                let is_default = matches!(t, Tok::Default);
                self.pos += 1;
                let case_expr = if is_default {
                    None
                } else {
                    Some(self.parse_expr()?)
                };
                if matches!(self.peek(), Some(Tok::Colon | Tok::Semi)) {
                    self.pos += 1;
                }
                let mut stmts = Vec::new();
                while let Some(nt) = self.peek() {
                    if matches!(nt, Tok::Case | Tok::Default | Tok::RBrace | Tok::EndSwitch) {
                        break;
                    }
                    if matches!(nt, Tok::Semi) {
                        self.pos += 1;
                        continue;
                    }
                    stmts.push(self.parse_stmt()?);
                }
                cases.push((case_expr, stmts));
            } else {
                self.pos += 1;
            }
        }

        Ok(Stmt::Switch { expr, cases })
    }

    fn parse_function(&mut self) -> Result<Stmt> {
        self.pos += 1; // function
        let name = match self.next() {
            Some(Tok::Ident(n)) => n,
            other => {
                return Err(VinnetouError::Proxy(format!(
                    "Expected function name, got {other:?}"
                )));
            }
        };
        self.expect(&Tok::LParen, "function params")?;
        let mut params = Vec::new();
        while !matches!(self.peek(), Some(Tok::RParen) | None) {
            if matches!(self.peek(), Some(Tok::Ident(_))) {
                // Optional PHP type hint before `$param`
                if matches!(self.toks.get(self.pos + 1), Some(Tok::Var(_)) | Some(Tok::Amp)) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(Tok::Amp)) {
                self.pos += 1;
            }
            let pname = match self.next() {
                Some(Tok::Var(v)) => v,
                other => {
                    return Err(VinnetouError::Proxy(format!(
                        "Expected '$param' in function '{name}', got {other:?}"
                    )));
                }
            };
            let default_expr = if matches!(self.peek(), Some(Tok::Eq)) {
                self.pos += 1;
                Some(self.parse_expr()?)
            } else {
                None
            };
            params.push((pname, default_expr));
            if matches!(self.peek(), Some(Tok::Comma)) {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.expect(&Tok::RParen, "function params")?;
        if matches!(self.peek(), Some(Tok::Colon)) {
            // Skip optional `: ReturnType`
            self.pos += 1;
            if matches!(self.peek(), Some(Tok::Question)) {
                self.pos += 1;
            }
            if matches!(self.peek(), Some(Tok::Ident(_)) | Some(Tok::ArrayKw) | Some(Tok::Null)) {
                self.pos += 1;
            }
        }
        self.expect(&Tok::LBrace, "function body")?;
        let mut body = Vec::new();
        while let Some(t) = self.peek() {
            if matches!(t, Tok::RBrace) {
                self.pos += 1;
                break;
            }
            if matches!(t, Tok::Semi) {
                self.pos += 1;
                continue;
            }
            body.push(self.parse_stmt()?);
        }
        Ok(Stmt::Function { name, params, body })
    }

    fn parse_expr(&mut self) -> Result<Expr> {
        self.parse_assign()
    }

    fn parse_assign(&mut self) -> Result<Expr> {
        let lhs = self.parse_ternary()?;
        let kind = match self.peek() {
            Some(Tok::Eq) => Some(AssignKind::Set),
            Some(Tok::DotEq) => Some(AssignKind::Concat),
            Some(Tok::PlusEq) => Some(AssignKind::Add),
            Some(Tok::MinusEq) => Some(AssignKind::Sub),
            Some(Tok::MulEq) => Some(AssignKind::Mul),
            Some(Tok::DivEq) => Some(AssignKind::Div),
            Some(Tok::ModEq) => Some(AssignKind::Mod),
            Some(Tok::CoalesceEq) => Some(AssignKind::Coalesce),
            _ => None,
        };
        if let Some(k) = kind {
            self.pos += 1;
            let rhs = self.parse_assign()?;
            if let Some(lv) = expr_to_lvalue(lhs) {
                return Ok(Expr::Assign(lv, k, Box::new(rhs)));
            }
            return Err(VinnetouError::Proxy(
                "Invalid assignment target in embedded PHP".into(),
            ));
        }
        Ok(lhs)
    }

    fn parse_ternary(&mut self) -> Result<Expr> {
        let mut expr = self.parse_or()?;
        if matches!(self.peek(), Some(Tok::Question)) {
            self.pos += 1;
            let then_e = if matches!(self.peek(), Some(Tok::Colon)) {
                expr.clone()
            } else {
                self.parse_expr()?
            };
            self.expect(&Tok::Colon, "ternary")?;
            let else_e = self.parse_ternary()?;
            expr = Expr::Ternary(Box::new(expr), Box::new(then_e), Box::new(else_e));
        }
        Ok(expr)
    }

    fn parse_or(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_and()?;
        while matches!(self.peek(), Some(Tok::Or)) {
            self.pos += 1;
            let rhs = self.parse_and()?;
            lhs = Expr::Binary(Box::new(lhs), BinOp::Or, Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_and(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_coalesce()?;
        while matches!(self.peek(), Some(Tok::And)) {
            self.pos += 1;
            let rhs = self.parse_coalesce()?;
            lhs = Expr::Binary(Box::new(lhs), BinOp::And, Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_coalesce(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_equality()?;
        while matches!(self.peek(), Some(Tok::Coalesce)) {
            self.pos += 1;
            let rhs = self.parse_equality()?;
            lhs = Expr::Binary(Box::new(lhs), BinOp::Coalesce, Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_equality(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_cmp()?;
        loop {
            let op = match self.peek() {
                Some(Tok::LooseEq) => BinOp::LooseEq,
                Some(Tok::LooseNe) => BinOp::LooseNe,
                Some(Tok::StrictEq) => BinOp::StrictEq,
                Some(Tok::StrictNe) => BinOp::StrictNe,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_cmp()?;
            lhs = Expr::Binary(Box::new(lhs), op, Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cmp(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_add_concat()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Lt) => BinOp::Lt,
                Some(Tok::Le) => BinOp::Le,
                Some(Tok::Gt) => BinOp::Gt,
                Some(Tok::Ge) => BinOp::Ge,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_add_concat()?;
            lhs = Expr::Binary(Box::new(lhs), op, Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_add_concat(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_mul()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Plus) => BinOp::Add,
                Some(Tok::Minus) => BinOp::Sub,
                Some(Tok::Dot) => BinOp::Concat,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_mul()?;
            lhs = Expr::Binary(Box::new(lhs), op, Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul(&mut self) -> Result<Expr> {
        let mut lhs = self.parse_unary()?;
        loop {
            let op = match self.peek() {
                Some(Tok::Mul) => BinOp::Mul,
                Some(Tok::Div) => BinOp::Div,
                Some(Tok::Mod) => BinOp::Mod,
                _ => break,
            };
            self.pos += 1;
            let rhs = self.parse_unary()?;
            lhs = Expr::Binary(Box::new(lhs), op, Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_unary(&mut self) -> Result<Expr> {
        match self.peek().cloned() {
            Some(Tok::Bang) => {
                self.pos += 1;
                Ok(Expr::Unary(UnaryOp::Not, Box::new(self.parse_unary()?)))
            }
            Some(Tok::Minus) => {
                self.pos += 1;
                Ok(Expr::Unary(UnaryOp::Neg, Box::new(self.parse_unary()?)))
            }
            Some(Tok::Plus) => {
                self.pos += 1;
                self.parse_unary()
            }
            Some(Tok::Inc) => {
                self.pos += 1;
                let inner = self.parse_postfix()?;
                let lv = expr_to_lvalue(inner).ok_or_else(|| {
                    VinnetouError::Proxy("Invalid increment target".into())
                })?;
                Ok(Expr::IncDec(lv, true, true))
            }
            Some(Tok::Dec) => {
                self.pos += 1;
                let inner = self.parse_postfix()?;
                let lv = expr_to_lvalue(inner).ok_or_else(|| {
                    VinnetouError::Proxy("Invalid decrement target".into())
                })?;
                Ok(Expr::IncDec(lv, false, true))
            }
            Some(Tok::Include(is_req, is_once)) => {
                self.pos += 1;
                let path = self.parse_expr()?;
                Ok(Expr::Include {
                    path: Box::new(path),
                    is_require: is_req,
                    is_once,
                })
            }
            Some(Tok::Print) => {
                self.pos += 1;
                Ok(Expr::Print(Box::new(self.parse_expr()?)))
            }
            _ => self.parse_postfix(),
        }
    }

    fn parse_postfix(&mut self) -> Result<Expr> {
        let mut expr = self.parse_primary()?;
        loop {
            match self.peek() {
                Some(Tok::LBracket) => {
                    self.pos += 1;
                    let idx = if matches!(self.peek(), Some(Tok::RBracket)) {
                        Expr::Lit(PhpVal::Null)
                    } else {
                        self.parse_expr()?
                    };
                    self.expect(&Tok::RBracket, "index")?;
                    expr = Expr::Index(Box::new(expr), Box::new(idx));
                }
                Some(Tok::Inc) => {
                    self.pos += 1;
                    let lv = expr_to_lvalue(expr).ok_or_else(|| {
                        VinnetouError::Proxy("Invalid postfix increment target".into())
                    })?;
                    expr = Expr::IncDec(lv, true, false);
                }
                Some(Tok::Dec) => {
                    self.pos += 1;
                    let lv = expr_to_lvalue(expr).ok_or_else(|| {
                        VinnetouError::Proxy("Invalid postfix decrement target".into())
                    })?;
                    expr = Expr::IncDec(lv, false, false);
                }
                _ => break,
            }
        }
        Ok(expr)
    }

    fn parse_primary(&mut self) -> Result<Expr> {
        let Some(tok) = self.next() else {
            return Err(VinnetouError::Proxy("Unexpected end of PHP expression".into()));
        };
        match tok {
            Tok::Int(n) => Ok(Expr::Lit(PhpVal::Int(n))),
            Tok::Float(f) => Ok(Expr::Lit(PhpVal::Float(f))),
            Tok::PlainStr(s) => Ok(Expr::Lit(PhpVal::Str(s))),
            Tok::InterpStr(s) => Ok(Expr::Interp(s)),
            Tok::True => Ok(Expr::Lit(PhpVal::Bool(true))),
            Tok::False => Ok(Expr::Lit(PhpVal::Bool(false))),
            Tok::Null => Ok(Expr::Lit(PhpVal::Null)),
            Tok::Var(v) => Ok(Expr::Var(v)),
            Tok::LParen => {
                // Handle simple type casts `(int)`, `(string)`, `(bool)`, `(float)`, `(array)`
                if let Some(Tok::Ident(ref cast)) = self.peek().cloned() {
                    if matches!(self.toks.get(self.pos + 1), Some(Tok::RParen)) {
                        let c_low = cast.to_ascii_lowercase();
                        if matches!(
                            c_low.as_str(),
                            "int" | "integer" | "float" | "double" | "string" | "bool" | "boolean"
                        ) {
                            self.pos += 2;
                            let inner = self.parse_unary()?;
                            let fn_name = match c_low.as_str() {
                                "int" | "integer" => "intval",
                                "float" | "double" => "floatval",
                                "string" => "strval",
                                _ => "boolval",
                            };
                            return Ok(Expr::Call(fn_name.to_string(), vec![inner]));
                        }
                    }
                }
                let inner = self.parse_expr()?;
                self.expect(&Tok::RParen, "parenthesized expression")?;
                Ok(inner)
            }
            Tok::LBracket => {
                let items = self.parse_array_items(&Tok::RBracket)?;
                Ok(Expr::ArrayLit(items))
            }
            Tok::ArrayKw => {
                self.expect(&Tok::LParen, "array(")?;
                let items = self.parse_array_items(&Tok::RParen)?;
                Ok(Expr::ArrayLit(items))
            }
            Tok::Isset => {
                self.expect(&Tok::LParen, "isset(")?;
                let args = self.parse_arg_list()?;
                Ok(Expr::Isset(args))
            }
            Tok::Empty => {
                self.expect(&Tok::LParen, "empty(")?;
                let arg = self.parse_expr()?;
                self.expect(&Tok::RParen, "empty)")?;
                Ok(Expr::Empty(Box::new(arg)))
            }
            Tok::Ident(name) => {
                if matches!(self.peek(), Some(Tok::LParen)) {
                    self.pos += 1;
                    let args = self.parse_arg_list()?;
                    Ok(Expr::Call(name, args))
                } else if name.eq_ignore_ascii_case("exit") || name.eq_ignore_ascii_case("die") {
                    Ok(Expr::Call(name, Vec::new()))
                } else {
                    Ok(Expr::Ident(name))
                }
            }
            other => Err(VinnetouError::Proxy(format!(
                "Embedded PHP parse error: unexpected token {other:?}"
            ))),
        }
    }

    fn parse_arg_list(&mut self) -> Result<Vec<Expr>> {
        let mut args = Vec::new();
        while !matches!(self.peek(), Some(Tok::RParen) | None) {
            args.push(self.parse_expr()?);
            if matches!(self.peek(), Some(Tok::Comma)) {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.expect(&Tok::RParen, "argument list")?;
        Ok(args)
    }

    fn parse_array_items(&mut self, close: &Tok) -> Result<Vec<(Option<Expr>, Expr)>> {
        let mut items = Vec::new();
        while let Some(t) = self.peek() {
            if t == close {
                self.pos += 1;
                return Ok(items);
            }
            let first = self.parse_expr()?;
            if matches!(self.peek(), Some(Tok::DoubleArrow)) {
                self.pos += 1;
                let val = self.parse_expr()?;
                items.push((Some(first), val));
            } else {
                items.push((None, first));
            }
            if matches!(self.peek(), Some(Tok::Comma)) {
                self.pos += 1;
            } else if self.peek() == Some(close) {
                continue;
            } else {
                break;
            }
        }
        self.expect(close, "array literal")?;
        Ok(items)
    }
}

fn expr_to_lvalue(expr: Expr) -> Option<LValue> {
    let mut rev_indices = Vec::new();
    let mut cur = expr;
    while let Expr::Index(base, idx) = cur {
        let opt_idx = match *idx {
            Expr::Lit(PhpVal::Null) => None,
            other => Some(other),
        };
        rev_indices.push(opt_idx);
        cur = *base;
    }
    if let Expr::Var(var) = cur {
        rev_indices.reverse();
        Some(LValue {
            var,
            indices: rev_indices,
        })
    } else {
        None
    }
}

#[derive(Clone)]
struct UserFn {
    params: Vec<(String, Option<Expr>)>,
    body: Vec<Stmt>,
}

enum ControlFlow {
    None,
    Break,
    Continue,
    Return(PhpVal),
    Exit,
}

struct Scope {
    vars: HashMap<String, PhpVal>,
    globals_bound: HashSet<String>,
}

struct PhpVm {
    doc_root: PathBuf,
    globals: HashMap<String, PhpVal>,
    constants: HashMap<String, PhpVal>,
    functions: HashMap<String, UserFn>,
    included_files: HashSet<PathBuf>,
    scopes: Vec<Scope>,
    output_stack: Vec<String>,
    headers: Vec<(String, String)>,
    status: u16,
    steps: usize,
    include_depth: usize,
    exited: bool,
}

impl PhpVm {
    fn new(params: &BTreeMap<String, String>, body: &[u8], doc_root: PathBuf) -> Self {
        let mut globals = HashMap::new();

        // $_SERVER and $_ENV
        let mut server_arr = Vec::new();
        for (k, v) in params {
            server_arr.push((PhpKey::Str(k.clone()), PhpVal::Str(v.clone())));
        }
        globals.insert("_SERVER".into(), PhpVal::Array(server_arr.clone()));
        globals.insert("_ENV".into(), PhpVal::Array(server_arr));

        // $_GET from QUERY_STRING
        let query = params.get("QUERY_STRING").map(String::as_str).unwrap_or("");
        let get_pairs = parse_urlencoded(query);
        let mut request_map = PhpVal::Array(get_pairs.clone());
        globals.insert("_GET".into(), PhpVal::Array(get_pairs));

        // $_POST from application/x-www-form-urlencoded body
        let ct = params
            .get("CONTENT_TYPE")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        let post_pairs = if ct.starts_with("application/x-www-form-urlencoded") && !body.is_empty()
        {
            parse_urlencoded(&String::from_utf8_lossy(body))
        } else {
            Vec::new()
        };
        for (k, v) in &post_pairs {
            request_map.array_set(Some(k.clone()), v.clone());
        }
        globals.insert("_POST".into(), PhpVal::Array(post_pairs));
        globals.insert("_REQUEST".into(), request_map);

        // $_COOKIE from HTTP_COOKIE
        let cookie_hdr = params.get("HTTP_COOKIE").map(String::as_str).unwrap_or("");
        let mut cookie_pairs = Vec::new();
        for part in cookie_hdr.split(';') {
            if let Some((k, v)) = part.split_once('=') {
                cookie_pairs.push((
                    PhpKey::Str(url_decode(k.trim())),
                    PhpVal::Str(url_decode(v.trim())),
                ));
            }
        }
        globals.insert("_COOKIE".into(), PhpVal::Array(cookie_pairs));

        let mut constants = HashMap::new();
        constants.insert("PHP_VERSION".into(), PhpVal::Str("8.3.0-vinnetou-embedded".into()));
        constants.insert("PHP_SAPI".into(), PhpVal::Str("vinnetou-embedded".into()));
        constants.insert("PHP_OS".into(), PhpVal::Str(std::env::consts::OS.into()));
        constants.insert("PHP_EOL".into(), PhpVal::Str("\n".into()));
        constants.insert("DIRECTORY_SEPARATOR".into(), PhpVal::Str(std::path::MAIN_SEPARATOR.to_string()));

        Self {
            doc_root,
            globals,
            constants,
            functions: HashMap::new(),
            included_files: HashSet::new(),
            scopes: Vec::new(),
            output_stack: vec![String::new()],
            headers: Vec::new(),
            status: 200,
            steps: 0,
            include_depth: 0,
            exited: false,
        }
    }

    fn tick(&mut self) -> Result<()> {
        self.steps += 1;
        if self.steps > MAX_EXEC_STEPS {
            return Err(VinnetouError::Proxy(format!(
                "Embedded PHP execution step limit ({MAX_EXEC_STEPS}) exceeded"
            )));
        }
        Ok(())
    }

    fn write_out(&mut self, text: &str) -> Result<()> {
        if let Some(buf) = self.output_stack.last_mut() {
            if buf.len() + text.len() > MAX_OUTPUT_BYTES {
                return Err(VinnetouError::Proxy(
                    "Embedded PHP output exceeded 8 MiB limit".into(),
                ));
            }
            buf.push_str(text);
        }
        Ok(())
    }

    fn is_superglobal(name: &str) -> bool {
        matches!(
            name,
            "_SERVER" | "_GET" | "_POST" | "_REQUEST" | "_COOKIE" | "_ENV" | "GLOBALS"
        )
    }

    fn get_var(&self, name: &str) -> Option<&PhpVal> {
        if Self::is_superglobal(name) {
            return self.globals.get(name);
        }
        if let Some(scope) = self.scopes.last() {
            if scope.globals_bound.contains(name) {
                return self.globals.get(name);
            }
            return scope.vars.get(name);
        }
        self.globals.get(name)
    }

    fn set_var(&mut self, name: &str, val: PhpVal) {
        if Self::is_superglobal(name) {
            self.globals.insert(name.to_string(), val);
            return;
        }
        if let Some(scope) = self.scopes.last_mut() {
            if scope.globals_bound.contains(name) {
                self.globals.insert(name.to_string(), val);
            } else {
                scope.vars.insert(name.to_string(), val);
            }
        } else {
            self.globals.insert(name.to_string(), val);
        }
    }

    fn unset_var(&mut self, name: &str) {
        if Self::is_superglobal(name) {
            self.globals.remove(name);
            return;
        }
        if let Some(scope) = self.scopes.last_mut() {
            if scope.globals_bound.contains(name) {
                self.globals.remove(name);
            } else {
                scope.vars.remove(name);
            }
        } else {
            self.globals.remove(name);
        }
    }

    fn current_dir(&self) -> PathBuf {
        self.globals
            .get("_SERVER")
            .and_then(|v| v.array_get(&PhpKey::Str("SCRIPT_FILENAME".into())))
            .map(PhpVal::to_php_string)
            .and_then(|s| Path::new(&s).parent().map(Path::to_path_buf))
            .unwrap_or_else(|| self.doc_root.clone())
    }

    fn resolve_sandboxed_path(&self, raw: &str) -> Result<PathBuf> {
        let candidate = Path::new(raw);
        let joined = if candidate.is_absolute() {
            candidate.to_path_buf()
        } else {
            let rel = self.current_dir().join(candidate);
            if rel.exists() {
                rel
            } else {
                self.doc_root.join(candidate)
            }
        };
        let canon = joined.canonicalize().map_err(|e| {
            VinnetouError::Proxy(format!("Embedded PHP file '{raw}' not accessible: {e}"))
        })?;
        if !canon.starts_with(&self.doc_root) {
            return Err(VinnetouError::Security {
                rule: "embedded_php.sandbox_path".into(),
                reason: format!("Blocked path traversal outside document root: '{raw}'"),
            });
        }
        Ok(canon)
    }

    fn exec_file(&mut self, file_path: &Path) -> Result<ControlFlow> {
        self.include_depth += 1;
        if self.include_depth > MAX_INCLUDE_DEPTH {
            self.include_depth -= 1;
            return Err(VinnetouError::Proxy(
                "Embedded PHP include depth limit exceeded".into(),
            ));
        }
        let res = (|| {
            let source = std::fs::read_to_string(file_path).map_err(|e| {
                VinnetouError::Proxy(format!(
                    "Failed to read PHP script '{}': {e}",
                    file_path.display()
                ))
            })?;
            let toks = tokenize_php_source(&source)?;
            let mut parser = Parser::new(toks);
            let stmts = parser.parse_program()?;
            self.exec_stmts(&stmts)
        })();
        self.include_depth -= 1;
        res
    }

    fn exec_stmts(&mut self, stmts: &[Stmt]) -> Result<ControlFlow> {
        // Hoist top-level function definitions in this statement block (PHP allows calling functions declared below)
        for s in stmts {
            if let Stmt::Function { name, params, body } = s {
                self.functions.insert(
                    name.to_ascii_lowercase(),
                    UserFn {
                        params: params.clone(),
                        body: body.clone(),
                    },
                );
            }
        }

        for s in stmts {
            if self.exited {
                return Ok(ControlFlow::Exit);
            }
            match self.exec_stmt(s)? {
                ControlFlow::None => {}
                cf => return Ok(cf),
            }
            if self.exited {
                return Ok(ControlFlow::Exit);
            }
        }
        Ok(ControlFlow::None)
    }

    fn exec_stmt(&mut self, stmt: &Stmt) -> Result<ControlFlow> {
        self.tick()?;
        match stmt {
            Stmt::RawHtml(html) => {
                self.write_out(html)?;
                Ok(ControlFlow::None)
            }
            Stmt::Echo(exprs) => {
                for e in exprs {
                    let v = self.eval_expr(e)?;
                    self.write_out(&v.to_php_string())?;
                }
                Ok(ControlFlow::None)
            }
            Stmt::Expr(e) => {
                let _ = self.eval_expr(e)?;
                Ok(ControlFlow::None)
            }
            Stmt::Block(stmts) => self.exec_stmts(stmts),
            Stmt::If {
                branches,
                else_branch,
            } => {
                for (cond, body) in branches {
                    if self.eval_expr(cond)?.is_truthy() {
                        return self.exec_stmts(body);
                    }
                }
                if let Some(body) = else_branch {
                    return self.exec_stmts(body);
                }
                Ok(ControlFlow::None)
            }
            Stmt::While(cond, body) => {
                while self.eval_expr(cond)?.is_truthy() {
                    self.tick()?;
                    match self.exec_stmts(body)? {
                        ControlFlow::None | ControlFlow::Continue => {}
                        ControlFlow::Break => break,
                        ControlFlow::Return(v) => return Ok(ControlFlow::Return(v)),
                        ControlFlow::Exit => return Ok(ControlFlow::Exit),
                    }
                }
                Ok(ControlFlow::None)
            }
            Stmt::For {
                init,
                cond,
                step,
                body,
            } => {
                if let Some(i_expr) = init {
                    let _ = self.eval_expr(i_expr)?;
                }
                loop {
                    self.tick()?;
                    if let Some(c_expr) = cond {
                        if !self.eval_expr(c_expr)?.is_truthy() {
                            break;
                        }
                    }
                    match self.exec_stmts(body)? {
                        ControlFlow::None | ControlFlow::Continue => {}
                        ControlFlow::Break => break,
                        ControlFlow::Return(v) => return Ok(ControlFlow::Return(v)),
                        ControlFlow::Exit => return Ok(ControlFlow::Exit),
                    }
                    if let Some(s_expr) = step {
                        let _ = self.eval_expr(s_expr)?;
                    }
                }
                Ok(ControlFlow::None)
            }
            Stmt::Foreach {
                iterable,
                key_var,
                val_var,
                body,
            } => {
                let val = self.eval_expr(iterable)?;
                let PhpVal::Array(entries) = val else {
                    return Ok(ControlFlow::None);
                };
                for (k, v) in entries {
                    self.tick()?;
                    if let Some(kv) = key_var {
                        let kval = match k {
                            PhpKey::Int(n) => PhpVal::Int(n),
                            PhpKey::Str(s) => PhpVal::Str(s),
                        };
                        self.set_var(kv, kval);
                    }
                    self.set_var(val_var, v);
                    match self.exec_stmts(body)? {
                        ControlFlow::None | ControlFlow::Continue => {}
                        ControlFlow::Break => break,
                        ControlFlow::Return(rv) => return Ok(ControlFlow::Return(rv)),
                        ControlFlow::Exit => return Ok(ControlFlow::Exit),
                    }
                }
                Ok(ControlFlow::None)
            }
            Stmt::Switch { expr, cases } => {
                let target = self.eval_expr(expr)?;
                let mut matched = false;
                let mut default_idx = None;
                for (idx, (case_expr, stmts)) in cases.iter().enumerate() {
                    if case_expr.is_none() {
                        default_idx = Some(idx);
                        continue;
                    }
                    if !matched {
                        if let Some(ce) = case_expr {
                            let cv = self.eval_expr(ce)?;
                            if loose_eq(&target, &cv) {
                                matched = true;
                            }
                        }
                    }
                    if matched {
                        match self.exec_stmts(stmts)? {
                            ControlFlow::None | ControlFlow::Continue => {}
                            ControlFlow::Break => return Ok(ControlFlow::None),
                            other => return Ok(other),
                        }
                    }
                }
                if !matched {
                    if let Some(d_idx) = default_idx {
                        for (_, stmts) in &cases[d_idx..] {
                            match self.exec_stmts(stmts)? {
                                ControlFlow::None | ControlFlow::Continue => {}
                                ControlFlow::Break => break,
                                other => return Ok(other),
                            }
                        }
                    }
                }
                Ok(ControlFlow::None)
            }
            Stmt::Break => Ok(ControlFlow::Break),
            Stmt::Continue => Ok(ControlFlow::Continue),
            Stmt::Return(expr) => {
                let val = match expr {
                    Some(e) => self.eval_expr(e)?,
                    None => PhpVal::Null,
                };
                Ok(ControlFlow::Return(val))
            }
            Stmt::Global(vars) => {
                if let Some(scope) = self.scopes.last_mut() {
                    for v in vars {
                        scope.globals_bound.insert(v.clone());
                    }
                }
                Ok(ControlFlow::None)
            }
            Stmt::Unset(targets) => {
                for lv in targets {
                    self.unset_lvalue(lv)?;
                }
                Ok(ControlFlow::None)
            }
            Stmt::Function { .. } => Ok(ControlFlow::None),
        }
    }

    fn eval_lvalue_keys(&mut self, indices: &[Option<Expr>]) -> Result<Vec<Option<PhpKey>>> {
        let mut keys = Vec::with_capacity(indices.len());
        for opt in indices {
            if let Some(e) = opt {
                keys.push(Some(self.eval_expr(e)?.to_key()));
            } else {
                keys.push(None);
            }
        }
        Ok(keys)
    }

    fn read_lvalue(&mut self, lv: &LValue) -> Result<PhpVal> {
        let keys = self.eval_lvalue_keys(&lv.indices)?;
        let mut cur = self.get_var(&lv.var).cloned().unwrap_or(PhpVal::Null);
        for k in keys {
            cur = match k {
                Some(key) => cur.array_get(&key).cloned().unwrap_or(PhpVal::Null),
                None => PhpVal::Null,
            };
        }
        Ok(cur)
    }

    fn write_lvalue(&mut self, lv: &LValue, val: PhpVal) -> Result<()> {
        if lv.indices.is_empty() {
            self.set_var(&lv.var, val);
            return Ok(());
        }
        let keys = self.eval_lvalue_keys(&lv.indices)?;
        let mut root = self
            .get_var(&lv.var)
            .cloned()
            .unwrap_or_else(|| PhpVal::Array(Vec::new()));
        set_nested(&mut root, &keys, val);
        self.set_var(&lv.var, root);
        Ok(())
    }

    fn unset_lvalue(&mut self, lv: &LValue) -> Result<()> {
        if lv.indices.is_empty() {
            self.unset_var(&lv.var);
            return Ok(());
        }
        let keys = self.eval_lvalue_keys(&lv.indices)?;
        let Some(mut root) = self.get_var(&lv.var).cloned() else {
            return Ok(());
        };
        unset_nested(&mut root, &keys);
        self.set_var(&lv.var, root);
        Ok(())
    }

    fn eval_expr(&mut self, expr: &Expr) -> Result<PhpVal> {
        self.tick()?;
        match expr {
            Expr::Lit(v) => Ok(v.clone()),
            Expr::Interp(tpl) => self.eval_interp_string(tpl),
            Expr::Ident(name) => Ok(self
                .constants
                .get(name)
                .cloned()
                .unwrap_or_else(|| PhpVal::Str(name.clone()))),
            Expr::Var(name) => Ok(self.get_var(name).cloned().unwrap_or(PhpVal::Null)),
            Expr::ArrayLit(items) => {
                let mut arr = PhpVal::Array(Vec::new());
                for (k_opt, v_expr) in items {
                    let k = match k_opt {
                        Some(ke) => Some(self.eval_expr(ke)?.to_key()),
                        None => None,
                    };
                    let v = self.eval_expr(v_expr)?;
                    arr.array_set(k, v);
                }
                Ok(arr)
            }
            Expr::Index(base, idx) => {
                let container = self.eval_expr(base)?;
                let key = self.eval_expr(idx)?;
                match container {
                    PhpVal::Array(_) => Ok(container
                        .array_get(&key.to_key())
                        .cloned()
                        .unwrap_or(PhpVal::Null)),
                    PhpVal::Str(s) => {
                        let i = key.as_i64();
                        if i >= 0 {
                            Ok(s.chars()
                                .nth(i as usize)
                                .map(|c| PhpVal::Str(c.to_string()))
                                .unwrap_or_else(|| PhpVal::Str(String::new())))
                        } else {
                            Ok(PhpVal::Str(String::new()))
                        }
                    }
                    _ => Ok(PhpVal::Null),
                }
            }
            Expr::Unary(op, inner) => {
                let v = self.eval_expr(inner)?;
                match op {
                    UnaryOp::Not => Ok(PhpVal::Bool(!v.is_truthy())),
                    UnaryOp::Neg => {
                        if v.is_float() {
                            Ok(PhpVal::Float(-v.as_f64()))
                        } else {
                            Ok(PhpVal::Int(-v.as_i64()))
                        }
                    }
                }
            }
            Expr::Binary(lhs, op, rhs) => {
                // Short-circuit logical and null-coalescing operators
                match op {
                    BinOp::And => {
                        let l = self.eval_expr(lhs)?;
                        if !l.is_truthy() {
                            return Ok(PhpVal::Bool(false));
                        }
                        return Ok(PhpVal::Bool(self.eval_expr(rhs)?.is_truthy()));
                    }
                    BinOp::Or => {
                        let l = self.eval_expr(lhs)?;
                        if l.is_truthy() {
                            return Ok(PhpVal::Bool(true));
                        }
                        return Ok(PhpVal::Bool(self.eval_expr(rhs)?.is_truthy()));
                    }
                    BinOp::Coalesce => {
                        let l = self.eval_expr(lhs)?;
                        if !matches!(l, PhpVal::Null) {
                            return Ok(l);
                        }
                        return self.eval_expr(rhs);
                    }
                    _ => {}
                }
                let l = self.eval_expr(lhs)?;
                let r = self.eval_expr(rhs)?;
                match op {
                    BinOp::Add => {
                        if l.is_float() || r.is_float() {
                            Ok(PhpVal::Float(l.as_f64() + r.as_f64()))
                        } else {
                            Ok(PhpVal::Int(l.as_i64().saturating_add(r.as_i64())))
                        }
                    }
                    BinOp::Sub => {
                        if l.is_float() || r.is_float() {
                            Ok(PhpVal::Float(l.as_f64() - r.as_f64()))
                        } else {
                            Ok(PhpVal::Int(l.as_i64().saturating_sub(r.as_i64())))
                        }
                    }
                    BinOp::Mul => {
                        if l.is_float() || r.is_float() {
                            Ok(PhpVal::Float(l.as_f64() * r.as_f64()))
                        } else {
                            Ok(PhpVal::Int(l.as_i64().saturating_mul(r.as_i64())))
                        }
                    }
                    BinOp::Div => {
                        let rf = r.as_f64();
                        if rf == 0.0 {
                            return Err(VinnetouError::Proxy("Embedded PHP division by zero".into()));
                        }
                        let lf = l.as_f64();
                        if !l.is_float() && !r.is_float() && r.as_i64() != 0 && l.as_i64() % r.as_i64() == 0 {
                            Ok(PhpVal::Int(l.as_i64() / r.as_i64()))
                        } else {
                            Ok(PhpVal::Float(lf / rf))
                        }
                    }
                    BinOp::Mod => {
                        let ri = r.as_i64();
                        if ri == 0 {
                            return Err(VinnetouError::Proxy("Embedded PHP modulo by zero".into()));
                        }
                        Ok(PhpVal::Int(l.as_i64() % ri))
                    }
                    BinOp::Concat => Ok(PhpVal::Str(format!(
                        "{}{}",
                        l.to_php_string(),
                        r.to_php_string()
                    ))),
                    BinOp::LooseEq => Ok(PhpVal::Bool(loose_eq(&l, &r))),
                    BinOp::LooseNe => Ok(PhpVal::Bool(!loose_eq(&l, &r))),
                    BinOp::StrictEq => Ok(PhpVal::Bool(strict_eq(&l, &r))),
                    BinOp::StrictNe => Ok(PhpVal::Bool(!strict_eq(&l, &r))),
                    BinOp::Lt => Ok(PhpVal::Bool(cmp_php(&l, &r).is_lt())),
                    BinOp::Le => Ok(PhpVal::Bool(!cmp_php(&l, &r).is_gt())),
                    BinOp::Gt => Ok(PhpVal::Bool(cmp_php(&l, &r).is_gt())),
                    BinOp::Ge => Ok(PhpVal::Bool(!cmp_php(&l, &r).is_lt())),
                    BinOp::And | BinOp::Or | BinOp::Coalesce => unreachable!(),
                }
            }
            Expr::Ternary(cond, then_e, else_e) => {
                if self.eval_expr(cond)?.is_truthy() {
                    self.eval_expr(then_e)
                } else {
                    self.eval_expr(else_e)
                }
            }
            Expr::Isset(args) => {
                for a in args {
                    if matches!(self.eval_expr(a)?, PhpVal::Null) {
                        return Ok(PhpVal::Bool(false));
                    }
                }
                Ok(PhpVal::Bool(true))
            }
            Expr::Empty(arg) => Ok(PhpVal::Bool(!self.eval_expr(arg)?.is_truthy())),
            Expr::Assign(lv, kind, rhs_e) => {
                let new_val = match kind {
                    AssignKind::Set => self.eval_expr(rhs_e)?,
                    AssignKind::Concat => {
                        let cur = self.read_lvalue(lv)?;
                        let rhs = self.eval_expr(rhs_e)?;
                        PhpVal::Str(format!("{}{}", cur.to_php_string(), rhs.to_php_string()))
                    }
                    AssignKind::Add => {
                        let cur = self.read_lvalue(lv)?;
                        let rhs = self.eval_expr(rhs_e)?;
                        if cur.is_float() || rhs.is_float() {
                            PhpVal::Float(cur.as_f64() + rhs.as_f64())
                        } else {
                            PhpVal::Int(cur.as_i64().saturating_add(rhs.as_i64()))
                        }
                    }
                    AssignKind::Sub => {
                        let cur = self.read_lvalue(lv)?;
                        let rhs = self.eval_expr(rhs_e)?;
                        if cur.is_float() || rhs.is_float() {
                            PhpVal::Float(cur.as_f64() - rhs.as_f64())
                        } else {
                            PhpVal::Int(cur.as_i64().saturating_sub(rhs.as_i64()))
                        }
                    }
                    AssignKind::Mul => {
                        let cur = self.read_lvalue(lv)?;
                        let rhs = self.eval_expr(rhs_e)?;
                        if cur.is_float() || rhs.is_float() {
                            PhpVal::Float(cur.as_f64() * rhs.as_f64())
                        } else {
                            PhpVal::Int(cur.as_i64().saturating_mul(rhs.as_i64()))
                        }
                    }
                    AssignKind::Div => {
                        let cur = self.read_lvalue(lv)?;
                        let rhs = self.eval_expr(rhs_e)?;
                        let r = rhs.as_f64();
                        if r == 0.0 {
                            return Err(VinnetouError::Proxy("Embedded PHP division by zero".into()));
                        }
                        PhpVal::Float(cur.as_f64() / r)
                    }
                    AssignKind::Mod => {
                        let cur = self.read_lvalue(lv)?;
                        let rhs = self.eval_expr(rhs_e)?.as_i64();
                        if rhs == 0 {
                            return Err(VinnetouError::Proxy("Embedded PHP modulo by zero".into()));
                        }
                        PhpVal::Int(cur.as_i64() % rhs)
                    }
                    AssignKind::Coalesce => {
                        let cur = self.read_lvalue(lv)?;
                        if !matches!(cur, PhpVal::Null) {
                            cur
                        } else {
                            self.eval_expr(rhs_e)?
                        }
                    }
                };
                self.write_lvalue(lv, new_val.clone())?;
                Ok(new_val)
            }
            Expr::IncDec(lv, inc, prefix) => {
                let cur = self.read_lvalue(lv)?;
                let old_num = cur.as_i64();
                let next = PhpVal::Int(if *inc { old_num + 1 } else { old_num - 1 });
                self.write_lvalue(lv, next.clone())?;
                Ok(if *prefix { next } else { cur })
            }
            Expr::Include {
                path,
                is_require,
                is_once,
            } => {
                let p_str = self.eval_expr(path)?.to_php_string();
                match self.resolve_sandboxed_path(&p_str) {
                    Ok(canon) => {
                        if *is_once && !self.included_files.insert(canon.clone()) {
                            return Ok(PhpVal::Bool(true));
                        }
                        self.included_files.insert(canon.clone());
                        match self.exec_file(&canon)? {
                            ControlFlow::Return(v) => Ok(v),
                            _ => Ok(PhpVal::Bool(true)),
                        }
                    }
                    Err(e) => {
                        if *is_require {
                            Err(e)
                        } else {
                            Ok(PhpVal::Bool(false))
                        }
                    }
                }
            }
            Expr::Print(inner) => {
                let v = self.eval_expr(inner)?;
                self.write_out(&v.to_php_string())?;
                Ok(PhpVal::Int(1))
            }
            Expr::Call(name, args) => self.call_function(name, args),
        }
    }

    fn eval_interp_string(&mut self, raw: &str) -> Result<PhpVal> {
        let mut out = String::with_capacity(raw.len());
        let bytes = raw.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\x00' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                out.push('$');
                i += 2;
                continue;
            }
            if bytes[i] == b'{' && i + 1 < bytes.len() && bytes[i + 1] == b'$' {
                if let Some(rel_end) = raw[i + 1..].find('}') {
                    let expr_src = &raw[i + 1..i + 1 + rel_end];
                    let wrapped = format!("<?php {expr_src};");
                    if let Ok(toks) = tokenize_php_source(&wrapped) {
                        let mut p = Parser::new(toks);
                        if let Ok(expr) = p.parse_expr() {
                            let val = self.eval_expr(&expr)?;
                            out.push_str(&val.to_php_string());
                            i += 2 + rel_end;
                            continue;
                        }
                    }
                }
            }
            if bytes[i] == b'$' && i + 1 < bytes.len() && (bytes[i + 1].is_ascii_alphabetic() || bytes[i + 1] == b'_') {
                let start = i + 1;
                let mut end = start;
                while end < bytes.len() && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_') {
                    end += 1;
                }
                let vname = &raw[start..end];
                let val = self.get_var(vname).cloned().unwrap_or(PhpVal::Null);
                out.push_str(&val.to_php_string());
                i = end;
                continue;
            }
            let ch = raw[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        Ok(PhpVal::Str(out))
    }

    fn call_function(&mut self, name: &str, arg_exprs: &[Expr]) -> Result<PhpVal> {
        let low = name.to_ascii_lowercase();
        let mut args = Vec::with_capacity(arg_exprs.len());
        for a in arg_exprs {
            args.push(self.eval_expr(a)?);
        }

        if let Some(user_fn) = self.functions.get(&low).cloned() {
            let mut vars = HashMap::new();
            for (idx, (pname, def_expr)) in user_fn.params.iter().enumerate() {
                let pval = if let Some(val) = args.get(idx) {
                    val.clone()
                } else if let Some(de) = def_expr {
                    self.eval_expr(de)?
                } else {
                    PhpVal::Null
                };
                vars.insert(pname.clone(), pval);
            }
            self.scopes.push(Scope {
                vars,
                globals_bound: HashSet::new(),
            });
            let res = self.exec_stmts(&user_fn.body);
            self.scopes.pop();
            return match res? {
                ControlFlow::Return(v) => Ok(v),
                _ => Ok(PhpVal::Null),
            };
        }

        match low.as_str() {
            "exit" | "die" => {
                if let Some(first) = args.first() {
                    if matches!(first, PhpVal::Str(_)) {
                        self.write_out(&first.to_php_string())?;
                    }
                }
                self.exited = true;
                Ok(PhpVal::Null)
            }
            "phpversion" => Ok(PhpVal::Str("8.3.0-vinnetou-embedded".into())),
            "php_sapi_name" => Ok(PhpVal::Str("vinnetou-embedded".into())),
            "phpinfo" => {
                let html = format!(
                    "<!doctype html><html><head><meta charset=\"utf-8\"><title>Vinnetou Embedded PHP 8.3</title></head>\
                     <body><h1>Vinnetou Embedded PHP Engine (Pure Rust)</h1>\
                     <p>SAPI: <code>vinnetou-embedded</code> | Version: <code>8.3.0-vinnetou-embedded</code> | OS: <code>{}</code></p>\
                     </body></html>",
                    std::env::consts::OS
                );
                self.write_out(&html)?;
                Ok(PhpVal::Bool(true))
            }
            "header" => {
                if let Some(h) = args.first().map(PhpVal::to_php_string) {
                    if let Some((hk, hv)) = h.split_once(':') {
                        let key = hk.trim().to_ascii_lowercase();
                        let replace = args.get(1).is_none_or(PhpVal::is_truthy);
                        if replace {
                            self.headers.retain(|(ek, _)| ek != &key);
                        }
                        self.headers.push((key, hv.trim().to_string()));
                    } else if h.to_ascii_lowercase().starts_with("http/") {
                        if let Some(code) = h
                            .split_whitespace()
                            .nth(1)
                            .and_then(|s| s.parse::<u16>().ok())
                        {
                            self.status = code;
                        }
                    }
                    if let Some(code_val) = args.get(2).map(PhpVal::as_i64) {
                        if (100..=599).contains(&code_val) {
                            self.status = code_val as u16;
                        }
                    }
                }
                Ok(PhpVal::Null)
            }
            "http_response_code" => {
                let prev = self.status as i64;
                if let Some(v) = args.first() {
                    let code = v.as_i64();
                    if (100..=599).contains(&code) {
                        self.status = code as u16;
                    }
                }
                Ok(PhpVal::Int(prev))
            }
            "headers_list" => {
                let items = self
                    .headers
                    .iter()
                    .enumerate()
                    .map(|(i, (k, v))| (PhpKey::Int(i as i64), PhpVal::Str(format!("{k}: {v}"))))
                    .collect();
                Ok(PhpVal::Array(items))
            }
            "ob_start" => {
                self.output_stack.push(String::new());
                Ok(PhpVal::Bool(true))
            }
            "ob_get_clean" => {
                if self.output_stack.len() > 1 {
                    Ok(PhpVal::Str(self.output_stack.pop().unwrap_or_default()))
                } else {
                    let s = self
                        .output_stack
                        .first_mut()
                        .map(std::mem::take)
                        .unwrap_or_default();
                    Ok(PhpVal::Str(s))
                }
            }
            "define" => {
                if args.len() >= 2 {
                    self.constants
                        .insert(args[0].to_php_string(), args[1].clone());
                    Ok(PhpVal::Bool(true))
                } else {
                    Ok(PhpVal::Bool(false))
                }
            }
            "defined" => Ok(PhpVal::Bool(
                args.first()
                    .is_some_and(|a| self.constants.contains_key(&a.to_php_string())),
            )),
            "getenv" => {
                let key = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let val = self
                    .globals
                    .get("_SERVER")
                    .and_then(|s| s.array_get(&PhpKey::Str(key)))
                    .cloned()
                    .unwrap_or(PhpVal::Bool(false));
                Ok(val)
            }
            "intval" => Ok(PhpVal::Int(args.first().map(PhpVal::as_i64).unwrap_or(0))),
            "floatval" => Ok(PhpVal::Float(args.first().map(PhpVal::as_f64).unwrap_or(0.0))),
            "strval" => Ok(PhpVal::Str(
                args.first().map(PhpVal::to_php_string).unwrap_or_default(),
            )),
            "boolval" => Ok(PhpVal::Bool(args.first().is_some_and(PhpVal::is_truthy))),
            "is_null" => Ok(PhpVal::Bool(matches!(args.first(), Some(PhpVal::Null) | None))),
            "is_bool" => Ok(PhpVal::Bool(matches!(args.first(), Some(PhpVal::Bool(_))))),
            "is_int" | "is_integer" => Ok(PhpVal::Bool(matches!(args.first(), Some(PhpVal::Int(_))))),
            "is_float" => Ok(PhpVal::Bool(matches!(args.first(), Some(PhpVal::Float(_))))),
            "is_numeric" => Ok(PhpVal::Bool(args.first().is_some_and(PhpVal::is_numeric_str))),
            "is_string" => Ok(PhpVal::Bool(matches!(args.first(), Some(PhpVal::Str(_))))),
            "is_array" => Ok(PhpVal::Bool(matches!(args.first(), Some(PhpVal::Array(_))))),
            "gettype" => {
                let t = match args.first() {
                    None | Some(PhpVal::Null) => "NULL",
                    Some(PhpVal::Bool(_)) => "boolean",
                    Some(PhpVal::Int(_)) => "integer",
                    Some(PhpVal::Float(_)) => "double",
                    Some(PhpVal::Str(_)) => "string",
                    Some(PhpVal::Array(_)) => "array",
                };
                Ok(PhpVal::Str(t.to_string()))
            }
            "count" | "sizeof" => {
                let n = match args.first() {
                    Some(PhpVal::Array(items)) => items.len() as i64,
                    Some(PhpVal::Null) | None => 0,
                    Some(_) => 1,
                };
                Ok(PhpVal::Int(n))
            }
            "strlen" => Ok(PhpVal::Int(
                args.first()
                    .map(|v| v.to_php_string().len() as i64)
                    .unwrap_or(0),
            )),
            "trim" | "ltrim" | "rtrim" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let res = match low.as_str() {
                    "ltrim" => s.trim_start().to_string(),
                    "rtrim" => s.trim_end().to_string(),
                    _ => s.trim().to_string(),
                };
                Ok(PhpVal::Str(res))
            }
            "strtolower" => Ok(PhpVal::Str(
                args.first()
                    .map(|v| v.to_php_string().to_lowercase())
                    .unwrap_or_default(),
            )),
            "strtoupper" => Ok(PhpVal::Str(
                args.first()
                    .map(|v| v.to_php_string().to_uppercase())
                    .unwrap_or_default(),
            )),
            "ucfirst" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let mut chars = s.chars();
                let res = match chars.next() {
                    Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                    None => String::new(),
                };
                Ok(PhpVal::Str(res))
            }
            "substr" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let chars: Vec<char> = s.chars().collect();
                let len = chars.len() as i64;
                let mut start = args.get(1).map(PhpVal::as_i64).unwrap_or(0);
                if start < 0 {
                    start = (len + start).max(0);
                }
                let start_u = (start as usize).min(chars.len());
                let take_u = match args.get(2).map(PhpVal::as_i64) {
                    Some(n) if n >= 0 => n as usize,
                    Some(n) => (chars.len().saturating_sub(start_u)).saturating_sub((-n) as usize),
                    None => chars.len().saturating_sub(start_u),
                };
                let slice: String = chars.iter().skip(start_u).take(take_u).collect();
                Ok(PhpVal::Str(slice))
            }
            "strpos" | "stripos" => {
                let hay = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let ndl = args.get(1).map(PhpVal::to_php_string).unwrap_or_default();
                let found = if low == "stripos" {
                    hay.to_lowercase().find(&ndl.to_lowercase())
                } else {
                    hay.find(&ndl)
                };
                Ok(match found {
                    Some(idx) => PhpVal::Int(idx as i64),
                    None => PhpVal::Bool(false),
                })
            }
            "str_contains" => {
                let hay = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let ndl = args.get(1).map(PhpVal::to_php_string).unwrap_or_default();
                Ok(PhpVal::Bool(hay.contains(&ndl)))
            }
            "str_starts_with" => {
                let hay = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let ndl = args.get(1).map(PhpVal::to_php_string).unwrap_or_default();
                Ok(PhpVal::Bool(hay.starts_with(&ndl)))
            }
            "str_ends_with" => {
                let hay = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let ndl = args.get(1).map(PhpVal::to_php_string).unwrap_or_default();
                Ok(PhpVal::Bool(hay.ends_with(&ndl)))
            }
            "str_replace" => {
                let search = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let replace = args.get(1).map(PhpVal::to_php_string).unwrap_or_default();
                let subject = args.get(2).map(PhpVal::to_php_string).unwrap_or_default();
                Ok(PhpVal::Str(subject.replace(&search, &replace)))
            }
            "str_repeat" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let n = args.get(1).map(PhpVal::as_i64).unwrap_or(0).clamp(0, 65536) as usize;
                Ok(PhpVal::Str(s.repeat(n)))
            }
            "explode" => {
                let delim = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let subject = args.get(1).map(PhpVal::to_php_string).unwrap_or_default();
                let items = subject
                    .split(&delim)
                    .enumerate()
                    .map(|(i, p)| (PhpKey::Int(i as i64), PhpVal::Str(p.to_string())))
                    .collect();
                Ok(PhpVal::Array(items))
            }
            "implode" | "join" => {
                let (sep, arr) = if args.len() >= 2 {
                    (args[0].to_php_string(), &args[1])
                } else {
                    (String::new(), args.first().unwrap_or(&PhpVal::Null))
                };
                if let PhpVal::Array(items) = arr {
                    let parts: Vec<String> = items.iter().map(|(_, v)| v.to_php_string()).collect();
                    Ok(PhpVal::Str(parts.join(&sep)))
                } else {
                    Ok(PhpVal::Str(String::new()))
                }
            }
            "sprintf" | "printf" => {
                let fmt = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let rendered = format_php_sprintf(&fmt, &args[1..]);
                if low == "printf" {
                    self.write_out(&rendered)?;
                    Ok(PhpVal::Int(rendered.len() as i64))
                } else {
                    Ok(PhpVal::Str(rendered))
                }
            }
            "htmlspecialchars" | "htmlentities" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let escaped = s
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
                    .replace('"', "&quot;")
                    .replace('\'', "&#039;");
                Ok(PhpVal::Str(escaped))
            }
            "nl2br" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                Ok(PhpVal::Str(s.replace('\n', "<br />\n")))
            }
            "urlencode" | "rawurlencode" => Ok(PhpVal::Str(url_encode(
                &args.first().map(PhpVal::to_php_string).unwrap_or_default(),
            ))),
            "urldecode" | "rawurldecode" => Ok(PhpVal::Str(url_decode(
                &args.first().map(PhpVal::to_php_string).unwrap_or_default(),
            ))),
            "base64_encode" => Ok(PhpVal::Str(B64.encode(
                args.first()
                    .map(PhpVal::to_php_string)
                    .unwrap_or_default()
                    .as_bytes(),
            ))),
            "base64_decode" => {
                let raw = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                match B64.decode(raw.trim()) {
                    Ok(bytes) => Ok(PhpVal::Str(String::from_utf8_lossy(&bytes).into_owned())),
                    Err(_) => Ok(PhpVal::Bool(false)),
                }
            }
            "hash" => {
                let algo = args
                    .first()
                    .map(PhpVal::to_php_string)
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let data = args.get(1).map(PhpVal::to_php_string).unwrap_or_default();
                if algo == "sha256" {
                    Ok(PhpVal::Str(hex::encode(Sha256::digest(data.as_bytes()))))
                } else {
                    Err(VinnetouError::Proxy(format!(
                        "Embedded PHP hash() supports 'sha256' (got '{algo}')"
                    )))
                }
            }
            "json_encode" => {
                let val = args.first().map(PhpVal::to_json_value).unwrap_or(serde_json::Value::Null);
                let out = serde_json::to_string(&val).map_err(|e| {
                    VinnetouError::Proxy(format!("json_encode error: {e}"))
                })?;
                Ok(PhpVal::Str(out))
            }
            "json_decode" => {
                let raw = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                match serde_json::from_str::<serde_json::Value>(&raw) {
                    Ok(v) => Ok(PhpVal::from_json_value(&v)),
                    Err(_) => Ok(PhpVal::Null),
                }
            }
            "time" => Ok(PhpVal::Int(Utc::now().timestamp())),
            "microtime" => {
                let as_float = args.first().is_some_and(PhpVal::is_truthy);
                let now = Utc::now();
                let secs = now.timestamp() as f64 + (now.timestamp_subsec_nanos() as f64 / 1e9);
                if as_float {
                    Ok(PhpVal::Float(secs))
                } else {
                    Ok(PhpVal::Str(format!(
                        "{:.8} {}",
                        now.timestamp_subsec_nanos() as f64 / 1e9,
                        now.timestamp()
                    )))
                }
            }
            "date" => {
                let fmt = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let ts = args
                    .get(1)
                    .map(PhpVal::as_i64)
                    .unwrap_or_else(|| Utc::now().timestamp());
                let dt: DateTime<Utc> = Utc
                    .timestamp_opt(ts, 0)
                    .single()
                    .unwrap_or_else(Utc::now);
                Ok(PhpVal::Str(format_php_date(&fmt, &dt)))
            }
            "array_keys" => {
                let Some(PhpVal::Array(items)) = args.first() else {
                    return Ok(PhpVal::Array(Vec::new()));
                };
                let keys = items
                    .iter()
                    .enumerate()
                    .map(|(i, (k, _))| {
                        let kv = match k {
                            PhpKey::Int(n) => PhpVal::Int(*n),
                            PhpKey::Str(s) => PhpVal::Str(s.clone()),
                        };
                        (PhpKey::Int(i as i64), kv)
                    })
                    .collect();
                Ok(PhpVal::Array(keys))
            }
            "array_values" => {
                let Some(PhpVal::Array(items)) = args.first() else {
                    return Ok(PhpVal::Array(Vec::new()));
                };
                let vals = items
                    .iter()
                    .enumerate()
                    .map(|(i, (_, v))| (PhpKey::Int(i as i64), v.clone()))
                    .collect();
                Ok(PhpVal::Array(vals))
            }
            "array_merge" => {
                let mut out = PhpVal::Array(Vec::new());
                for a in args {
                    if let PhpVal::Array(items) = a {
                        for (k, v) in items {
                            match k {
                                PhpKey::Int(_) => out.array_set(None, v),
                                PhpKey::Str(_) => out.array_set(Some(k), v),
                            }
                        }
                    }
                }
                Ok(out)
            }
            "in_array" => {
                let needle = args.first().cloned().unwrap_or(PhpVal::Null);
                let strict = args.get(2).is_some_and(PhpVal::is_truthy);
                if let Some(PhpVal::Array(items)) = args.get(1) {
                    let hit = items.iter().any(|(_, v)| {
                        if strict {
                            strict_eq(&needle, v)
                        } else {
                            loose_eq(&needle, v)
                        }
                    });
                    Ok(PhpVal::Bool(hit))
                } else {
                    Ok(PhpVal::Bool(false))
                }
            }
            "array_key_exists" => {
                let key = args.first().map(PhpVal::to_key);
                if let (Some(k), Some(arr)) = (key, args.get(1)) {
                    Ok(PhpVal::Bool(arr.array_get(&k).is_some()))
                } else {
                    Ok(PhpVal::Bool(false))
                }
            }
            "range" => {
                let start = args.first().map(PhpVal::as_i64).unwrap_or(0);
                let end = args.get(1).map(PhpVal::as_i64).unwrap_or(0);
                let step = args.get(2).map(PhpVal::as_i64).unwrap_or(1).abs().max(1);
                let mut out = Vec::new();
                let mut cur = start;
                while out.len() < 10_000 {
                    if (start <= end && cur > end) || (start > end && cur < end) {
                        break;
                    }
                    out.push((PhpKey::Int(out.len() as i64), PhpVal::Int(cur)));
                    cur = if start <= end { cur + step } else { cur - step };
                }
                Ok(PhpVal::Array(out))
            }
            "print_r" | "var_dump" => {
                let formatted = format_php_debug(args.first().unwrap_or(&PhpVal::Null), 0);
                if low == "print_r" && args.get(1).is_some_and(PhpVal::is_truthy) {
                    Ok(PhpVal::Str(formatted))
                } else {
                    self.write_out(&formatted)?;
                    Ok(PhpVal::Bool(low == "print_r"))
                }
            }
            "abs" => {
                let v = args.first().cloned().unwrap_or(PhpVal::Int(0));
                if v.is_float() {
                    Ok(PhpVal::Float(v.as_f64().abs()))
                } else {
                    Ok(PhpVal::Int(v.as_i64().abs()))
                }
            }
            "min" | "max" => {
                let list = match args.first() {
                    Some(PhpVal::Array(items)) => {
                        items.iter().map(|(_, v)| v.clone()).collect::<Vec<_>>()
                    }
                    _ => args,
                };
                let mut best = list.first().cloned().unwrap_or(PhpVal::Null);
                for item in list.into_iter().skip(1) {
                    let ord = cmp_php(&item, &best);
                    if (low == "min" && ord.is_lt()) || (low == "max" && ord.is_gt()) {
                        best = item;
                    }
                }
                Ok(best)
            }
            "round" | "floor" | "ceil" => {
                let f = args.first().map(PhpVal::as_f64).unwrap_or(0.0);
                let r = match low.as_str() {
                    "floor" => f.floor(),
                    "ceil" => f.ceil(),
                    _ => f.round(),
                };
                Ok(PhpVal::Float(r))
            }
            "dirname" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let d = Path::new(&s)
                    .parent()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_else(|| ".".into());
                Ok(PhpVal::Str(d))
            }
            "basename" => {
                let s = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let b = Path::new(&s)
                    .file_name()
                    .map(|p| p.to_string_lossy().into_owned())
                    .unwrap_or_default();
                Ok(PhpVal::Str(b))
            }
            "file_exists" | "is_file" | "is_dir" => {
                let raw = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let ok = self.resolve_sandboxed_path(&raw).is_ok_and(|p| match low.as_str() {
                    "is_file" => p.is_file(),
                    "is_dir" => p.is_dir(),
                    _ => p.exists(),
                });
                Ok(PhpVal::Bool(ok))
            }
            "file_get_contents" => {
                let raw = args.first().map(PhpVal::to_php_string).unwrap_or_default();
                let canon = self.resolve_sandboxed_path(&raw)?;
                match std::fs::read_to_string(&canon) {
                    Ok(txt) => Ok(PhpVal::Str(txt)),
                    Err(_) => Ok(PhpVal::Bool(false)),
                }
            }
            _ => Err(VinnetouError::Proxy(format!(
                "Embedded PHP: undefined function '{name}()'"
            ))),
        }
    }
}

fn set_nested(cur: &mut PhpVal, keys: &[Option<PhpKey>], val: PhpVal) {
    let Some((first, rest)) = keys.split_first() else {
        *cur = val;
        return;
    };
    if rest.is_empty() {
        cur.array_set(first.clone(), val);
        return;
    }
    let key = first.clone().unwrap_or_else(|| PhpKey::Int(0));
    let mut child = cur
        .array_get(&key)
        .cloned()
        .unwrap_or_else(|| PhpVal::Array(Vec::new()));
    set_nested(&mut child, rest, val);
    cur.array_set(Some(key), child);
}

fn unset_nested(cur: &mut PhpVal, keys: &[Option<PhpKey>]) {
    let Some((first, rest)) = keys.split_first() else {
        return;
    };
    let Some(key) = first else {
        return;
    };
    let PhpVal::Array(items) = cur else {
        return;
    };
    if rest.is_empty() {
        items.retain(|(k, _)| k != key);
    } else if let Some((_, child)) = items.iter_mut().find(|(k, _)| k == key) {
        unset_nested(child, rest);
    }
}

fn parse_urlencoded(raw: &str) -> Vec<(PhpKey, PhpVal)> {
    let mut out = Vec::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.push((PhpKey::Str(url_decode(k)), PhpVal::Str(url_decode(v))));
    }
    out
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (
                (bytes[i + 1] as char).to_digit(16),
                (bytes[i + 2] as char).to_digit(16),
            ) {
                out.push(((h << 4) | l) as u8);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.') {
            out.push(*b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn format_php_sprintf(fmt: &str, args: &[PhpVal]) -> String {
    let mut out = String::with_capacity(fmt.len());
    let chars: Vec<char> = fmt.chars().collect();
    let mut i = 0;
    let mut arg_idx = 0usize;
    while i < chars.len() {
        if chars[i] == '%' && i + 1 < chars.len() {
            i += 1;
            if chars[i] == '%' {
                out.push('%');
                i += 1;
                continue;
            }
            let val = args.get(arg_idx).unwrap_or(&PhpVal::Null);
            arg_idx += 1;
            match chars[i] {
                's' => out.push_str(&val.to_php_string()),
                'd' | 'i' => out.push_str(&val.as_i64().to_string()),
                'f' => out.push_str(&format!("{:.6}", val.as_f64())),
                'x' => out.push_str(&format!("{:x}", val.as_i64())),
                'X' => out.push_str(&format!("{:X}", val.as_i64())),
                other => {
                    out.push('%');
                    out.push(other);
                }
            }
            i += 1;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn format_php_date(fmt: &str, dt: &DateTime<Utc>) -> String {
    let mut out = String::new();
    for ch in fmt.chars() {
        match ch {
            'Y' => out.push_str(&dt.format("%Y").to_string()),
            'y' => out.push_str(&dt.format("%y").to_string()),
            'm' => out.push_str(&dt.format("%m").to_string()),
            'd' => out.push_str(&dt.format("%d").to_string()),
            'H' => out.push_str(&dt.format("%H").to_string()),
            'i' => out.push_str(&dt.format("%M").to_string()),
            's' => out.push_str(&dt.format("%S").to_string()),
            'c' => out.push_str(&dt.to_rfc3339()),
            other => out.push(other),
        }
    }
    out
}

fn format_php_debug(val: &PhpVal, indent: usize) -> String {
    let pad = "  ".repeat(indent);
    match val {
        PhpVal::Null => "NULL\n".to_string(),
        PhpVal::Bool(b) => format!("bool({b})\n"),
        PhpVal::Int(n) => format!("int({n})\n"),
        PhpVal::Float(f) => format!("float({f})\n"),
        PhpVal::Str(s) => format!("{s}\n"),
        PhpVal::Array(items) => {
            let mut s = format!("Array (\n");
            for (k, v) in items {
                let ks = match k {
                    PhpKey::Int(n) => n.to_string(),
                    PhpKey::Str(st) => st.clone(),
                };
                s.push_str(&format!("{pad}  [{ks}] => {}", format_php_debug(v, indent + 1)));
            }
            s.push_str(&format!("{pad})\n"));
            s
        }
    }
}

/// Executes a PHP script directly via Vinnetou's built-in Pure-Rust PHP engine.
pub fn execute_embedded_php(
    params: &BTreeMap<String, String>,
    body: &[u8],
) -> Result<ProxiedResponse> {
    let script_raw = params
        .get("SCRIPT_FILENAME")
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| VinnetouError::Proxy("Missing SCRIPT_FILENAME for embedded PHP".into()))?;
    let script_path = PathBuf::from(script_raw)
        .canonicalize()
        .map_err(|e| VinnetouError::Proxy(format!("PHP script '{script_raw}' not found: {e}")))?;

    let doc_root = params
        .get("DOCUMENT_ROOT")
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| Path::new(s).canonicalize().ok())
        .or_else(|| script_path.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."));

    let mut vm = PhpVm::new(params, body, doc_root);
    let _ = vm.exec_file(&script_path)?;

    let out_str = vm.output_stack.into_iter().collect::<Vec<_>>().join("");
    let mut headers = BTreeMap::new();
    let mut set_cookies = Vec::new();
    for (k, v) in vm.headers {
        if k == "set-cookie" {
            set_cookies.push(v);
        } else {
            headers.insert(k, v);
        }
    }
    headers
        .entry("content-type".into())
        .or_insert_with(|| "text/html; charset=utf-8".into());
    headers.insert("x-vinnetou-php-engine".into(), "embedded-rust".into());

    Ok(ProxiedResponse {
        status: vm.status,
        headers,
        set_cookies,
        body: out_str.into_bytes(),
    })
}
