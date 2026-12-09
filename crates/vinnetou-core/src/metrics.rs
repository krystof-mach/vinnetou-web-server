#![forbid(unsafe_code)]
//! Lock-free striped telemetry counters, latency histograms, and security block log ring buffer.

use chrono::{DateTime, Utc};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::collections::VecDeque;
use std::ops::Deref;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

const STRIPES: usize = 64;
const MAX_SECURITY_EVENTS: usize = 200;

static NEXT_STRIPE: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static THREAD_STRIPE: Cell<usize> = Cell::new(NEXT_STRIPE.fetch_add(1, Ordering::Relaxed) & (STRIPES - 1));
}

#[inline]
fn current_stripe_idx() -> usize {
    THREAD_STRIPE.with(|s| s.get())
}

/// Safe 64-byte cache-line padding wrapper preventing false sharing across worker cores.
#[repr(align(64))]
#[derive(Debug, Default)]
pub struct CachePadded<T>(pub T);

impl<T> Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Recorded security block or rate-limit event displayed in the Web GUI and audit stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityBlockEvent {
    pub timestamp: DateTime<Utc>,
    pub client_ip: String,
    pub host: String,
    pub path: String,
    pub rule: String,
    pub category: String,
    pub status: u16,
    pub action: String,
}

/// Fixed microsecond latency histogram buckets (`<=100us`, `<=500us`, `<=1ms`, `<=5ms`, `<=25ms`, `>25ms`).
#[derive(Debug, Default)]
pub struct LatencyBuckets {
    pub le_100us: AtomicU64,
    pub le_500us: AtomicU64,
    pub le_1ms: AtomicU64,
    pub le_5ms: AtomicU64,
    pub le_25ms: AtomicU64,
    pub gt_25ms: AtomicU64,
    pub total_us: AtomicU64,
    pub count: AtomicU64,
}

impl LatencyBuckets {
    /// Records one request duration in microseconds.
    #[inline]
    pub fn record_us(&self, us: u64) {
        self.total_us.fetch_add(us, Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
        if us <= 100 {
            self.le_100us.fetch_add(1, Ordering::Relaxed);
        } else if us <= 500 {
            self.le_500us.fetch_add(1, Ordering::Relaxed);
        } else if us <= 1_000 {
            self.le_1ms.fetch_add(1, Ordering::Relaxed);
        } else if us <= 5_000 {
            self.le_5ms.fetch_add(1, Ordering::Relaxed);
        } else if us <= 25_000 {
            self.le_25ms.fetch_add(1, Ordering::Relaxed);
        } else {
            self.gt_25ms.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Cache-line aligned per-thread metrics shard eliminating cross-core atomic contention.
#[repr(align(64))]
#[derive(Debug, Default)]
struct MetricsStripe {
    total_requests: AtomicU64,
    active_connections: AtomicI64,
    bytes_received: AtomicU64,
    bytes_sent: AtomicU64,
    status_2xx: AtomicU64,
    status_3xx: AtomicU64,
    status_4xx: AtomicU64,
    status_5xx: AtomicU64,
    latency: LatencyBuckets,
}

/// Serializable point-in-time snapshot of all telemetry metrics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetrySnapshot {
    pub uptime_secs: u64,
    pub total_requests: u64,
    pub active_connections: i64,
    pub bytes_received: u64,
    pub bytes_sent: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub waf_blocks: u64,
    pub rate_limit_drops: u64,
    pub slowloris_drops: u64,
    pub tls_handshakes: u64,
    pub plugin_invocations: u64,
    pub avg_latency_us: f64,
    pub latency_buckets: LatencyBucketCounts,
    pub recent_security_events: Vec<SecurityBlockEvent>,
}

/// Serializable counts for Prometheus/GUI latency histograms.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LatencyBucketCounts {
    pub le_100us: u64,
    pub le_500us: u64,
    pub le_1ms: u64,
    pub le_5ms: u64,
    pub le_25ms: u64,
    pub gt_25ms: u64,
}

/// Lock-free server telemetry registry shared across worker tasks and `vinnetou-ui`.
#[derive(Debug)]
pub struct TelemetryRegistry {
    started_at: Instant,
    stripes: Box<[MetricsStripe]>,
    pub waf_blocks: AtomicU64,
    pub rate_limit_drops: AtomicU64,
    pub slowloris_drops: AtomicU64,
    pub tls_handshakes: CachePadded<AtomicU64>,
    pub plugin_invocations: AtomicU64,
    security_events: RwLock<VecDeque<SecurityBlockEvent>>,
}

impl Default for TelemetryRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl TelemetryRegistry {
    /// Creates a zeroed telemetry registry anchored to the current instant.
    pub fn new() -> Self {
        let mut stripes = Vec::with_capacity(STRIPES);
        for _ in 0..STRIPES {
            stripes.push(MetricsStripe::default());
        }
        Self {
            started_at: Instant::now(),
            stripes: stripes.into_boxed_slice(),
            waf_blocks: AtomicU64::new(0),
            rate_limit_drops: AtomicU64::new(0),
            slowloris_drops: AtomicU64::new(0),
            tls_handshakes: CachePadded(AtomicU64::new(0)),
            plugin_invocations: AtomicU64::new(0),
            security_events: RwLock::new(VecDeque::with_capacity(MAX_SECURITY_EVENTS)),
        }
    }

    #[inline]
    pub fn inc_connections(&self) {
        self.stripes[current_stripe_idx()]
            .active_connections
            .fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn dec_connections(&self) {
        self.stripes[current_stripe_idx()]
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
    }

    /// Returns summed active connections across all worker stripes.
    #[inline]
    pub fn active_connections_approx(&self) -> i64 {
        let mut total = 0i64;
        for s in self.stripes.iter() {
            total += s.active_connections.load(Ordering::Relaxed);
        }
        total.max(0)
    }

    /// Records completed HTTP request metrics into the thread-local stripe.
    #[inline]
    pub fn record_request(&self, status: u16, bytes_in: u64, bytes_out: u64, latency_us: u64) {
        let s = &self.stripes[current_stripe_idx()];
        s.total_requests.fetch_add(1, Ordering::Relaxed);
        if bytes_in > 0 {
            s.bytes_received.fetch_add(bytes_in, Ordering::Relaxed);
        }
        if bytes_out > 0 {
            s.bytes_sent.fetch_add(bytes_out, Ordering::Relaxed);
        }
        s.latency.record_us(latency_us);
        match status {
            200..=299 => {
                s.status_2xx.fetch_add(1, Ordering::Relaxed);
            }
            300..=399 => {
                s.status_3xx.fetch_add(1, Ordering::Relaxed);
            }
            400..=499 => {
                s.status_4xx.fetch_add(1, Ordering::Relaxed);
            }
            500..=599 => {
                s.status_5xx.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    /// Records a security shield / WAF / rate-limit block event into the bounded ring buffer.
    pub fn record_security_event(&self, event: SecurityBlockEvent) {
        match event.category.as_str() {
            "waf" => {
                self.waf_blocks.fetch_add(1, Ordering::Relaxed);
            }
            "rate_limit" => {
                self.rate_limit_drops.fetch_add(1, Ordering::Relaxed);
            }
            "slowloris" => {
                self.slowloris_drops.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        let mut guard = self.security_events.write();
        if guard.len() >= MAX_SECURITY_EVENTS {
            guard.pop_front();
        }
        guard.push_back(event);
    }

    /// Returns a consistent snapshot of counters and recent security events.
    pub fn snapshot(&self) -> TelemetrySnapshot {
        let mut total_requests = 0u64;
        let mut active_connections = 0i64;
        let mut bytes_received = 0u64;
        let mut bytes_sent = 0u64;
        let mut status_2xx = 0u64;
        let mut status_3xx = 0u64;
        let mut status_4xx = 0u64;
        let mut status_5xx = 0u64;
        let mut le_100us = 0u64;
        let mut le_500us = 0u64;
        let mut le_1ms = 0u64;
        let mut le_5ms = 0u64;
        let mut le_25ms = 0u64;
        let mut gt_25ms = 0u64;
        let mut total_us = 0u64;
        let mut count = 0u64;

        for s in self.stripes.iter() {
            total_requests += s.total_requests.load(Ordering::Relaxed);
            active_connections += s.active_connections.load(Ordering::Relaxed);
            bytes_received += s.bytes_received.load(Ordering::Relaxed);
            bytes_sent += s.bytes_sent.load(Ordering::Relaxed);
            status_2xx += s.status_2xx.load(Ordering::Relaxed);
            status_3xx += s.status_3xx.load(Ordering::Relaxed);
            status_4xx += s.status_4xx.load(Ordering::Relaxed);
            status_5xx += s.status_5xx.load(Ordering::Relaxed);
            le_100us += s.latency.le_100us.load(Ordering::Relaxed);
            le_500us += s.latency.le_500us.load(Ordering::Relaxed);
            le_1ms += s.latency.le_1ms.load(Ordering::Relaxed);
            le_5ms += s.latency.le_5ms.load(Ordering::Relaxed);
            le_25ms += s.latency.le_25ms.load(Ordering::Relaxed);
            gt_25ms += s.latency.gt_25ms.load(Ordering::Relaxed);
            total_us += s.latency.total_us.load(Ordering::Relaxed);
            count += s.latency.count.load(Ordering::Relaxed);
        }

        let avg_latency_us = if count == 0 {
            0.0
        } else {
            total_us as f64 / count as f64
        };

        TelemetrySnapshot {
            uptime_secs: self.started_at.elapsed().as_secs(),
            total_requests,
            active_connections: active_connections.max(0),
            bytes_received,
            bytes_sent,
            status_2xx,
            status_3xx,
            status_4xx,
            status_5xx,
            waf_blocks: self.waf_blocks.load(Ordering::Relaxed),
            rate_limit_drops: self.rate_limit_drops.load(Ordering::Relaxed),
            slowloris_drops: self.slowloris_drops.load(Ordering::Relaxed),
            tls_handshakes: self.tls_handshakes.load(Ordering::Relaxed),
            plugin_invocations: self.plugin_invocations.load(Ordering::Relaxed),
            avg_latency_us,
            latency_buckets: LatencyBucketCounts {
                le_100us,
                le_500us,
                le_1ms,
                le_5ms,
                le_25ms,
                gt_25ms,
            },
            recent_security_events: self.security_events.read().iter().cloned().collect(),
        }
    }

    /// Formats metrics in Prometheus text exposition format (0.0.4).
    pub fn to_prometheus(&self) -> String {
        let s = self.snapshot();
        let b1 = s.latency_buckets.le_100us;
        let b2 = b1 + s.latency_buckets.le_500us;
        let b3 = b2 + s.latency_buckets.le_1ms;
        let b4 = b3 + s.latency_buckets.le_5ms;
        let b5 = b4 + s.latency_buckets.le_25ms;
        let b_inf = b5 + s.latency_buckets.gt_25ms;

        format!(
            concat!(
                "# HELP vinnetou_requests_total Total HTTP requests processed.\n",
                "# TYPE vinnetou_requests_total counter\n",
                "vinnetou_requests_total {total_requests}\n",
                "# HELP vinnetou_active_connections Currently open client connections.\n",
                "# TYPE vinnetou_active_connections gauge\n",
                "vinnetou_active_connections {active_connections}\n",
                "# HELP vinnetou_bytes_received_total Total bytes received from clients.\n",
                "# TYPE vinnetou_bytes_received_total counter\n",
                "vinnetou_bytes_received_total {bytes_received}\n",
                "# HELP vinnetou_bytes_sent_total Total bytes sent to clients.\n",
                "# TYPE vinnetou_bytes_sent_total counter\n",
                "vinnetou_bytes_sent_total {bytes_sent}\n",
                "# HELP vinnetou_http_responses_total HTTP responses by status class.\n",
                "# TYPE vinnetou_http_responses_total counter\n",
                "vinnetou_http_responses_total{{class=\"2xx\"}} {s2xx}\n",
                "vinnetou_http_responses_total{{class=\"3xx\"}} {s3xx}\n",
                "vinnetou_http_responses_total{{class=\"4xx\"}} {s4xx}\n",
                "vinnetou_http_responses_total{{class=\"5xx\"}} {s5xx}\n",
                "# HELP vinnetou_security_blocks_total Security shield and WAF blocks.\n",
                "# TYPE vinnetou_security_blocks_total counter\n",
                "vinnetou_security_blocks_total{{kind=\"waf\"}} {waf}\n",
                "vinnetou_security_blocks_total{{kind=\"rate_limit\"}} {rate}\n",
                "vinnetou_security_blocks_total{{kind=\"slowloris\"}} {slow}\n",
                "# HELP vinnetou_tls_handshakes_total Completed TLS handshakes.\n",
                "# TYPE vinnetou_tls_handshakes_total counter\n",
                "vinnetou_tls_handshakes_total {tls}\n",
                "# HELP vinnetou_plugin_invocations_total Plugin hook executions.\n",
                "# TYPE vinnetou_plugin_invocations_total counter\n",
                "vinnetou_plugin_invocations_total {plugins}\n",
                "# HELP vinnetou_request_duration_microseconds Request latency histogram.\n",
                "# TYPE vinnetou_request_duration_microseconds histogram\n",
                "vinnetou_request_duration_microseconds_bucket{{le=\"100\"}} {b1}\n",
                "vinnetou_request_duration_microseconds_bucket{{le=\"500\"}} {b2}\n",
                "vinnetou_request_duration_microseconds_bucket{{le=\"1000\"}} {b3}\n",
                "vinnetou_request_duration_microseconds_bucket{{le=\"5000\"}} {b4}\n",
                "vinnetou_request_duration_microseconds_bucket{{le=\"25000\"}} {b5}\n",
                "vinnetou_request_duration_microseconds_bucket{{le=\"+Inf\"}} {b_inf}\n",
                "vinnetou_request_duration_microseconds_count {b_inf}\n",
            ),
            total_requests = s.total_requests,
            active_connections = s.active_connections,
            bytes_received = s.bytes_received,
            bytes_sent = s.bytes_sent,
            s2xx = s.status_2xx,
            s3xx = s.status_3xx,
            s4xx = s.status_4xx,
            s5xx = s.status_5xx,
            waf = s.waf_blocks,
            rate = s.rate_limit_drops,
            slow = s.slowloris_drops,
            tls = s.tls_handshakes,
            plugins = s.plugin_invocations,
            b1 = b1,
            b2 = b2,
            b3 = b3,
            b4 = b4,
            b5 = b5,
            b_inf = b_inf,
        )
    }
}
