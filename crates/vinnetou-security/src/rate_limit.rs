#![forbid(unsafe_code)]
//! Lock-free GCRA (Generic Cell Rate Algorithm) rate limiter and per-IP connection throttler.

use crate::auth::IpCidr;
use dashmap::DashMap;
use parking_lot::Mutex;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vinnetou_config::RateLimitConfig;

/// Result of a GCRA rate-limit evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed {
        limit: u32,
        remaining: u32,
        reset_secs: u64,
    },
    Rejected {
        retry_after_secs: u64,
        reason: String,
    },
}

/// Lock-free per-IP GCRA rate limiter and concurrent connection capper.
pub struct GcraRateLimiter {
    started_at: Instant,
    buckets: DashMap<IpAddr, Mutex<u64>>,
    active_conns: DashMap<IpAddr, Arc<AtomicU32>>,
}

impl Default for GcraRateLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl GcraRateLimiter {
    pub fn new() -> Self {
        Self {
            started_at: Instant::now(),
            buckets: DashMap::new(),
            active_conns: DashMap::new(),
        }
    }

    /// Evaluates one incoming request against GCRA `(requests_per_second, burst)` at the current time.
    pub fn check_request(&self, ip: IpAddr, cfg: &RateLimitConfig) -> RateLimitDecision {
        let now_ns = self.started_at.elapsed().as_nanos() as u64;
        self.check_request_at(ip, cfg, now_ns)
    }

    /// Pre-compiled variant avoiding repeated CIDR parsing per request.
    pub fn check_request_compiled(
        &self,
        ip: IpAddr,
        cfg: &RateLimitConfig,
        exempt_cidrs: &[IpCidr],
    ) -> RateLimitDecision {
        let now_ns = self.started_at.elapsed().as_nanos() as u64;
        self.check_request_at_compiled(ip, cfg, exempt_cidrs, now_ns)
    }

    /// Deterministic timestamp variant of GCRA evaluation (expressed in nanoseconds since boot).
    pub fn check_request_at(
        &self,
        ip: IpAddr,
        cfg: &RateLimitConfig,
        now_ns: u64,
    ) -> RateLimitDecision {
        if !cfg.enabled || cfg.requests_per_second == 0 {
            return RateLimitDecision::Allowed {
                limit: cfg.burst,
                remaining: cfg.burst,
                reset_secs: 0,
            };
        }
        if is_exempt_ip(ip, &cfg.exempt_cidrs) {
            return RateLimitDecision::Allowed {
                limit: cfg.burst,
                remaining: cfg.burst,
                reset_secs: 0,
            };
        }
        self.check_request_at_inner(ip, cfg, now_ns)
    }

    fn check_request_at_compiled(
        &self,
        ip: IpAddr,
        cfg: &RateLimitConfig,
        exempt_cidrs: &[IpCidr],
        now_ns: u64,
    ) -> RateLimitDecision {
        if !cfg.enabled || cfg.requests_per_second == 0 {
            return RateLimitDecision::Allowed {
                limit: cfg.burst,
                remaining: cfg.burst,
                reset_secs: 0,
            };
        }
        if exempt_cidrs.iter().any(|c| c.contains(ip)) {
            return RateLimitDecision::Allowed {
                limit: cfg.burst,
                remaining: cfg.burst,
                reset_secs: 0,
            };
        }
        self.check_request_at_inner(ip, cfg, now_ns)
    }

    fn check_request_at_inner(
        &self,
        ip: IpAddr,
        cfg: &RateLimitConfig,
        now_ns: u64,
    ) -> RateLimitDecision {
        let rps = u64::from(cfg.requests_per_second.max(1));
        let burst = u64::from(cfg.burst.max(1));
        let emission_interval_ns = 1_000_000_000u64 / rps;
        let delay_tolerance_ns = emission_interval_ns.saturating_mul(burst);

        let entry = self
            .buckets
            .entry(ip)
            .or_insert_with(|| Mutex::new(now_ns));
        let mut tat = entry.lock();

        let next_tat = (*tat).max(now_ns).saturating_add(emission_interval_ns);
        let projected_debt = next_tat.saturating_sub(now_ns);
        if projected_debt > delay_tolerance_ns {
            let wait_ns = projected_debt.saturating_sub(delay_tolerance_ns);
            let retry_after_secs = ((wait_ns + 999_999_999) / 1_000_000_000).max(1);
            return RateLimitDecision::Rejected {
                retry_after_secs,
                reason: format!(
                    "Rate limit exceeded ({} req/s, burst {})",
                    cfg.requests_per_second, cfg.burst
                ),
            };
        }

        *tat = next_tat;

        let remaining = delay_tolerance_ns
            .saturating_sub(projected_debt)
            .checked_div(emission_interval_ns)
            .unwrap_or(0) as u32;
        let reset_secs = Duration::from_nanos(projected_debt).as_secs();

        RateLimitDecision::Allowed {
            limit: cfg.burst,
            remaining,
            reset_secs,
        }
    }

    /// Acquires a per-IP concurrent connection slot, returning an RAII guard that releases on drop.
    pub fn acquire_connection(
        &self,
        ip: IpAddr,
        cfg: &RateLimitConfig,
    ) -> std::result::Result<ConnectionPermit, String> {
        if !cfg.enabled || cfg.max_concurrent_per_ip == 0 || is_exempt_ip(ip, &cfg.exempt_cidrs) {
            return Ok(ConnectionPermit { counter: None });
        }
        self.acquire_connection_inner(ip, cfg)
    }

    /// Pre-compiled variant of `acquire_connection` avoiding CIDR parsing.
    pub fn acquire_connection_compiled(
        &self,
        ip: IpAddr,
        cfg: &RateLimitConfig,
        exempt_cidrs: &[IpCidr],
    ) -> std::result::Result<ConnectionPermit, String> {
        if !cfg.enabled
            || cfg.max_concurrent_per_ip == 0
            || exempt_cidrs.iter().any(|c| c.contains(ip))
        {
            return Ok(ConnectionPermit { counter: None });
        }
        self.acquire_connection_inner(ip, cfg)
    }

    fn acquire_connection_inner(
        &self,
        ip: IpAddr,
        cfg: &RateLimitConfig,
    ) -> std::result::Result<ConnectionPermit, String> {

        let counter = self
            .active_conns
            .entry(ip)
            .or_insert_with(|| Arc::new(AtomicU32::new(0)))
            .clone();

        let prev = counter.fetch_add(1, Ordering::AcqRel);
        if prev >= cfg.max_concurrent_per_ip {
            counter.fetch_sub(1, Ordering::AcqRel);
            return Err(format!(
                "Concurrent connection cap ({}) exceeded for {ip}",
                cfg.max_concurrent_per_ip
            ));
        }

        Ok(ConnectionPermit {
            counter: Some(counter),
        })
    }
}

/// RAII guard decrementing per-IP concurrent connections when dropped.
pub struct ConnectionPermit {
    counter: Option<Arc<AtomicU32>>,
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        if let Some(ref counter) = self.counter {
            counter.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

fn is_exempt_ip(ip: IpAddr, exempt_cidrs: &[String]) -> bool {
    exempt_cidrs
        .iter()
        .filter_map(|s| IpCidr::parse(s).ok())
        .any(|c| c.contains(ip))
}
