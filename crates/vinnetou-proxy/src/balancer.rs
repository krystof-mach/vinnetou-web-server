#![forbid(unsafe_code)]
//! Load Balancer (`RoundRobin`, `LeastConnections`, `IpHash`, `Weighted`),
//! passive circuit breakers, and active health checks.

use arc_swap::ArcSwap;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use vinnetou_config::{
    LoadBalanceStrategy, RouteHandlerConfig, UpstreamPoolConfig, UpstreamProtocol,
    VirtualHostConfig,
};

/// Circuit breaker state for an upstream backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CircuitState {
    Closed,
    Open(Instant),
    HalfOpen,
}

/// Live health, weight, idle keep-alive socket pool, and circuit state of a single upstream backend server.
pub struct BackendNode {
    pub address: String,
    pub weight: u32,
    pub enabled: bool,
    healthy: AtomicBool,
    active_conns: AtomicUsize,
    failures: AtomicU32,
    successes: AtomicU32,
    circuit: Mutex<CircuitState>,
    half_open_probe: AtomicBool,
    idle_streams: Mutex<Vec<TcpStream>>,
}

impl BackendNode {
    pub fn new(address: String, weight: u32, enabled: bool) -> Self {
        Self {
            address,
            weight: weight.max(1),
            enabled,
            healthy: AtomicBool::new(enabled),
            active_conns: AtomicUsize::new(0),
            failures: AtomicU32::new(0),
            successes: AtomicU32::new(0),
            circuit: Mutex::new(CircuitState::Closed),
            half_open_probe: AtomicBool::new(false),
            idle_streams: Mutex::new(Vec::new()),
        }
    }

    /// Pops a healthy idle keep-alive `TcpStream` if available, discarding closed/stale sockets.
    pub fn take_idle_stream(&self) -> Option<TcpStream> {
        loop {
            let stream = self.idle_streams.lock().pop()?;
            let mut probe = [0u8; 1];
            match stream.try_read(&mut probe) {
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => return Some(stream),
                _ => continue,
            }
        }
    }

    /// Returns a reusable keep-alive `TcpStream` to the idle pool up to `max_idle`.
    pub fn put_idle_stream(&self, stream: TcpStream, max_idle: usize) {
        if max_idle == 0 {
            return;
        }
        let mut guard = self.idle_streams.lock();
        if guard.len() < max_idle {
            guard.push(stream);
        }
    }

    pub fn is_available(&self, open_duration: Duration) -> bool {
        if !self.enabled || !self.healthy.load(Ordering::Relaxed) {
            return false;
        }
        let guard = self.circuit.lock();
        match *guard {
            CircuitState::Closed => true,
            CircuitState::HalfOpen => !self.half_open_probe.load(Ordering::Relaxed),
            CircuitState::Open(opened_at) => opened_at.elapsed() >= open_duration,
        }
    }

    pub(crate) fn acquire_availability(&self, open_duration: Duration) -> Option<bool> {
        if !self.enabled || !self.healthy.load(Ordering::Relaxed) {
            return None;
        }
        let mut guard = self.circuit.lock();
        match *guard {
            CircuitState::Closed => Some(false),
            CircuitState::HalfOpen => {
                if self
                    .half_open_probe
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    Some(true)
                } else {
                    None
                }
            }
            CircuitState::Open(opened_at) => {
                if opened_at.elapsed() >= open_duration {
                    *guard = CircuitState::HalfOpen;
                    if self
                        .half_open_probe
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                    {
                        Some(true)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        }
    }

    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Relaxed)
    }

    pub fn record_success(&self, healthy_threshold: u32) {
        self.failures.store(0, Ordering::Relaxed);
        let succ = self.successes.fetch_add(1, Ordering::Relaxed) + 1;
        if succ >= healthy_threshold.max(1) {
            self.healthy.store(true, Ordering::Relaxed);
            *self.circuit.lock() = CircuitState::Closed;
            self.half_open_probe.store(false, Ordering::Release);
        }
    }

    pub fn record_failure(&self, failure_threshold: u32, circuit_enabled: bool) {
        self.successes.store(0, Ordering::Relaxed);
        let fails = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= failure_threshold.max(1) {
            if circuit_enabled {
                *self.circuit.lock() = CircuitState::Open(Instant::now());
                self.half_open_probe.store(false, Ordering::Release);
            } else {
                self.healthy.store(false, Ordering::Relaxed);
            }
        }
    }

    pub fn mark_health(&self, ok: bool, healthy_threshold: u32, unhealthy_threshold: u32) {
        if ok {
            let succ = self.successes.fetch_add(1, Ordering::Relaxed) + 1;
            self.failures.store(0, Ordering::Relaxed);
            if succ >= healthy_threshold.max(1) {
                self.healthy.store(true, Ordering::Relaxed);
                *self.circuit.lock() = CircuitState::Closed;
                self.half_open_probe.store(false, Ordering::Release);
            }
        } else {
            let fails = self.failures.fetch_add(1, Ordering::Relaxed) + 1;
            self.successes.store(0, Ordering::Relaxed);
            if fails >= unhealthy_threshold.max(1) {
                self.healthy.store(false, Ordering::Relaxed);
            }
        }
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }
}

/// RAII lease tracking an in-flight connection to a selected backend.
pub struct BackendLease {
    pub index: usize,
    pub node: Arc<BackendNode>,
    pub is_probe: bool,
}

impl Drop for BackendLease {
    fn drop(&mut self) {
        self.node.active_conns.fetch_sub(1, Ordering::AcqRel);
        if self.is_probe {
            self.node.half_open_probe.store(false, Ordering::Release);
        }
    }
}

/// Runtime load-balancing pool wrapping `UpstreamPoolConfig`.
pub struct UpstreamPoolRuntime {
    pub config: UpstreamPoolConfig,
    nodes: Vec<Arc<BackendNode>>,
    rr_cursor: AtomicUsize,
    weighted_ring: Vec<usize>,
}

impl UpstreamPoolRuntime {
    pub fn from_config(config: UpstreamPoolConfig) -> Self {
        let nodes: Vec<Arc<BackendNode>> = config
            .servers
            .iter()
            .map(|s| Arc::new(BackendNode::new(s.address.clone(), s.weight, s.enabled)))
            .collect();

        let mut weighted_ring = Vec::new();
        for (idx, n) in nodes.iter().enumerate() {
            let w = n.weight.clamp(1, 32) as usize;
            for _ in 0..w {
                weighted_ring.push(idx);
            }
        }

        Self {
            config,
            nodes,
            rr_cursor: AtomicUsize::new(0),
            weighted_ring,
        }
    }

    pub fn nodes(&self) -> &[Arc<BackendNode>] {
        &self.nodes
    }

    /// Selects a healthy backend according to the pool's `LoadBalanceStrategy`.
    pub fn select_backend(
        &self,
        client_ip: IpAddr,
        excluded: &[usize],
    ) -> Option<BackendLease> {
        let open_dur = Duration::from_secs(self.config.circuit_breaker.open_duration_secs.max(1));
        let candidates: Vec<(usize, bool)> = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| {
                if excluded.contains(&i) {
                    return None;
                }
                n.acquire_availability(open_dur).map(|probe| (i, probe))
            })
            .collect();

        if candidates.is_empty() {
            return None;
        }

        let (chosen_idx, is_probe) = match self.config.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let tick = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
                candidates[tick % candidates.len()]
            }
            LoadBalanceStrategy::LeastConnections => *candidates
                .iter()
                .min_by_key(|&&(i, _)| self.nodes[i].active_connections())
                .unwrap(),
            LoadBalanceStrategy::IpHash => {
                let mut hasher = std::collections::hash_map::DefaultHasher::new();
                client_ip.hash(&mut hasher);
                let h = hasher.finish() as usize;
                candidates[h % candidates.len()]
            }
            LoadBalanceStrategy::Weighted => {
                let ring_len = self.weighted_ring.len().max(1);
                let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed);
                let mut picked = candidates[0];
                for offset in 0..ring_len {
                    let idx = self.weighted_ring[(start + offset) % ring_len];
                    if let Some(&cand) = candidates.iter().find(|&&(ci, _)| ci == idx) {
                        picked = cand;
                        break;
                    }
                }
                picked
            }
        };

        for &(ci, probe) in &candidates {
            if ci != chosen_idx && probe {
                self.nodes[ci].half_open_probe.store(false, Ordering::Release);
            }
        }

        let node = self.nodes[chosen_idx].clone();
        node.active_conns.fetch_add(1, Ordering::AcqRel);
        Some(BackendLease {
            index: chosen_idx,
            node,
            is_probe,
        })
    }

    /// Performs one round of active health checks against all configured backend servers.
    pub async fn run_health_checks_once(&self) {
        if !self.config.health_check.enabled {
            return;
        }
        let timeout = Duration::from_millis(self.config.health_check.timeout_ms.max(100));
        let path = &self.config.health_check.path;

        for node in &self.nodes {
            if !node.enabled {
                continue;
            }
            let addr = node.address.clone();
            let is_http_proto = matches!(
                self.config.protocol,
                vinnetou_config::UpstreamProtocol::Http1
                    | vinnetou_config::UpstreamProtocol::Http2
                    | vinnetou_config::UpstreamProtocol::WebSocket
            );
            let probe_fut = async {
                let mut stream = TcpStream::connect(&addr).await.map_err(|_| ())?;
                if !is_http_proto {
                    return Ok::<bool, ()>(true);
                }
                let probe = format!(
                    "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
                );
                stream.write_all(probe.as_bytes()).await.map_err(|_| ())?;
                let mut buf = [0u8; 256];
                let mut filled = 0usize;
                while filled < buf.len() {
                    let n = stream.read(&mut buf[filled..]).await.map_err(|_| ())?;
                    if n == 0 {
                        break;
                    }
                    filled += n;
                    if buf[..filled].windows(2).any(|w| w == b"\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..filled]);
                let ok = head.starts_with("HTTP/1.")
                    && (head.contains(" 200 ")
                        || head.contains(" 204 ")
                        || head.contains(" 301 ")
                        || head.contains(" 302 "));
                Ok(ok)
            };
            let ok = tokio::time::timeout(timeout, probe_fut)
                .await
                .is_ok_and(|res| res == Ok(true));
            node.mark_health(
                ok,
                self.config.health_check.healthy_threshold,
                self.config.health_check.unhealthy_threshold,
            );
        }
    }
}

/// Lock-free registry of all named upstream pools in `vinnetou.toml`.
pub struct BalancerRegistry {
    pools: ArcSwap<HashMap<String, Arc<UpstreamPoolRuntime>>>,
}

impl Default for BalancerRegistry {
    fn default() -> Self {
        Self::new(&[])
    }
}

impl BalancerRegistry {
    pub fn new(configs: &[UpstreamPoolConfig]) -> Self {
        Self::new_with_vhosts(configs, &[])
    }

    pub fn new_with_vhosts(
        configs: &[UpstreamPoolConfig],
        vhosts: &[VirtualHostConfig],
    ) -> Self {
        let map = Self::build_map(configs, vhosts);
        Self {
            pools: ArcSwap::from_pointee(map),
        }
    }

    pub fn reload(&self, configs: &[UpstreamPoolConfig]) {
        self.reload_with_vhosts(configs, &[]);
    }

    pub fn reload_with_vhosts(
        &self,
        configs: &[UpstreamPoolConfig],
        vhosts: &[VirtualHostConfig],
    ) {
        let map = Self::build_map(configs, vhosts);
        self.pools.store(Arc::new(map));
    }

    pub fn get(&self, name: &str) -> Option<Arc<UpstreamPoolRuntime>> {
        self.pools.load().get(name).cloned()
    }

    pub fn all_pools(&self) -> Vec<Arc<UpstreamPoolRuntime>> {
        self.pools.load().values().cloned().collect()
    }

    fn build_map(
        configs: &[UpstreamPoolConfig],
        vhosts: &[VirtualHostConfig],
    ) -> HashMap<String, Arc<UpstreamPoolRuntime>> {
        let mut fastcgi_upstreams = std::collections::HashSet::new();
        for vh in vhosts {
            if vh.php.enabled {
                if let Some(ref addr) = vh.php.fastcgi_addr {
                    let t = addr.trim();
                    if !t.is_empty() {
                        fastcgi_upstreams.insert(t);
                    }
                }
            }
            for rt in &vh.routes {
                if let RouteHandlerConfig::FastCgi { upstream, .. } = &rt.handler {
                    fastcgi_upstreams.insert(upstream.as_str());
                }
            }
        }

        configs
            .iter()
            .map(|c| {
                let mut effective = c.clone();
                // Ensure FastCGI pools never get probed with HTTP /healthz requests
                // even if the user omitted `protocol = "fast_cgi"` in [[upstreams]].
                if fastcgi_upstreams.contains(effective.name.as_str()) {
                    effective.protocol = UpstreamProtocol::FastCgi;
                }
                (
                    effective.name.clone(),
                    Arc::new(UpstreamPoolRuntime::from_config(effective)),
                )
            })
            .collect()
    }
}
