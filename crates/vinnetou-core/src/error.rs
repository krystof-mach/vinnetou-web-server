#![forbid(unsafe_code)]
//! Unified error types for the Vinnetou server core and subsystems.

use thiserror::Error;

/// Core result alias used across Vinnetou crates.
pub type Result<T> = std::result::Result<T, VinnetouError>;

/// Top-level error variants emitted across configuration, TLS, security, proxy, and plugin systems.
#[derive(Debug, Error)]
pub enum VinnetouError {
    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Validation failed with {0} error(s)")]
    Validation(usize),

    #[error("TLS / PKI error: {0}")]
    Tls(String),

    #[error("Security policy violation ({rule}): {reason}")]
    Security { rule: String, reason: String },

    #[error("License verification error: {0}")]
    License(String),

    #[error("Plugin error: {0}")]
    Plugin(String),

    #[error("Upstream / proxy error: {0}")]
    Proxy(String),

    #[error("Hot-reload error: {0}")]
    HotReload(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Serialization error: {0}")]
    Serialization(String),
}
