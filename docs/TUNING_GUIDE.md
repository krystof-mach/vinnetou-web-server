# Vinnetou Production Linux Kernel (`sysctl`) & Performance Tuning Guide

Vinnetou is designed to handle **100,000+ concurrent persistent connections** with minimal baseline RSS memory and sub-millisecond p99 proxy/static latency. To eliminate OS bottlenecks at high concurrency, apply the following kernel and process-level tunings on production Linux hosts.

---

## 1. File Descriptor & Process Limits (`/etc/security/limits.conf`)
Each client socket and upstream backend connection consumes one file descriptor. Increase soft and hard `nofile` limits above `server.max_connections`:

```ini
vinnetou soft nofile 1048576
vinnetou hard nofile 1048576
```

Systemd unit override (`/etc/systemd/system/vinnetou.service.d/limits.conf`):
```ini
[Service]
LimitNOFILE=1048576
```

---

## 2. Linux Network Stack (`sysctl` — `/etc/sysctl.d/99-vinnetou.conf`)

```sysctl
# Increase incoming SYN backlog and accept queue depth for traffic spikes
net.core.somaxconn = 65535
net.ipv4.tcp_max_syn_backlog = 65535
net.core.netdev_max_backlog = 262144

# Expand ephemeral port range for high-throughput reverse proxying to upstreams
net.ipv4.ip_local_port_range = 1024 65535

# Fast TIME_WAIT socket reuse & reduced FIN timeout
net.ipv4.tcp_tw_reuse = 1
net.ipv4.tcp_fin_timeout = 15

# TCP keepalive & BBR congestion control for lower tail latency
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.ipv4.tcp_fastopen = 3

# Generous socket buffer caps for HTTP/2, gRPC & QUIC/HTTP3 UDP traffic
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
```

Apply immediately:
```bash
sudo sysctl --system
```

---

## 3. Vinnetou Runtime & Engine Tuning (`vinnetou.toml`)

1. **Worker Threads (`server.workers`)**:
   - Set `workers = 0` to automatically match logical CPU cores (`tokio` work-stealing scheduler).
2. **I/O Engine (`server.io_engine`)**:
   - Use `"auto"` (selects optimal async reactor) or `"io_uring"` on Linux 6.1+ kernels.
3. **Zero-Disk-IO Directory Overrides**:
   - If you do not need `.htaccess` / `.vinnetou.toml` overrides, set `allow_directory_overrides = false` on hot VirtualHosts. When enabled, Vinnetou watches files with `inotify` and serves all matches strictly from RAM.
4. **Pre-compressed Static Assets**:
   - Pre-generate `.br` and `.zst` sidecar files alongside static bundles and keep `compression.precompressed_files = true` to avoid per-request compression CPU cost.
5. **Non-Blocking Access Logging**:
   - Keep `observability.access_log.buffer_capacity >= 4096` so disk I/O never stalls worker threads, or disable access logging on ultra-high-QPS edge nodes while retaining Prometheus `/metrics`.
6. **Per-VHost Ports (`ports` / `https_ports`)**:
   - Assign dedicated HTTP/HTTPS ports per `[[vhosts]]` block (or share a port across multiple domains with strict port isolation). Running `vinnetou reload` binds new vhost ports and retires removed ones dynamically.
7. **Slowloris Hardening (`[security.slowloris_protection]`)**:
   - Tune `header_read_timeout_secs` (default `5`) and `min_throughput_bps` (default `100`) globally or per vhost (`[vhosts.security.slowloris_protection]`); stalled or slow-trickle connections are terminated with `408 Request Timeout`.
8. **PHP-FPM via FastCGI (`protocol = "fast_cgi"`)**:
   - Use `protocol = "fast_cgi"` on PHP-FPM upstream pools and `path = "*.php"` with `type = "fast_cgi"` routes (`index_script = "index.php"`). Healthchecks for FastCGI pools perform TCP socket checks rather than HTTP `/healthz` probes (see `examples/php-fpm-vinnetou.toml`).

---

## 4. Verification & Self-Diagnostics
Run Vinnetou's built-in config checker and concurrency benchmark before cutting over production traffic:
```bash
vinnetou check -c vinnetou.toml
vinnetou bench -c vinnetou.toml --requests 10000 --concurrency 64
```
