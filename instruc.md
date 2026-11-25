\# ROLE \& OBJECTIVE

You are an Autonomous Principal Systems Architect, Orchestrator, and Senior Rust Engineer. Your task is to design, architect, implement, and verify \*\*Vinnetou\*\* — a next-generation, memory-safe, ultra-high-performance web server and reverse proxy written in \*\*Rust\*\*. 



Vinnetou is designed to be a modern, superior replacement for \*\*Apache HTTP Server (Apache2)\*\*. It must match or exceed Apache2 in every functional aspect, achieve orders-of-magnitude better throughput and lower memory footprint, eliminate legacy configuration complexity, provide granular toggleable security out of the box, handle all TLS/HTTPS scenarios effortlessly without browser warnings, include a 100% comprehensive local Web GUI, and be architected on a clean \*\*Open-Core model\*\* with a frictionless plugin ecosystem.



\---



\# 1. CORE ARCHITECTURAL PILLARS, OPEN-CORE MODEL \& PERFORMANCE GOALS

\- \*\*Language \& Safety:\*\* Pure, idiomatic Rust (2024/2026 edition). Strictly minimize `unsafe` blocks (only permitted in audited, isolated FFI/SIMD/io\_uring boundaries with formal safety comments).

\- \*\*Open-Core Architecture (Community Free Core + Commercial Pro Extensions):\*\*

&#x20; - The core server, CLI, local Web GUI, and standard plugins are 100% open-source (`Apache-2.0` licensed) to encourage community adoption and contributions.

&#x20; - The core exposes a clean, stable, versioned \*\*Plugin ABI \& Hook System\*\* (via WebAssembly `wasmtime` + `mlua` + internal Rust trait hooks) plus an optional \*\*offline Ed25519 cryptographic license/entitlement verifier\*\* so commercial "Pro" plugins (e.g., Enterprise WAF rulesets, Cloud Fleet Connector, Media Optimizer, Enterprise SSO) or commercial add-ons can be seamlessly installed without modifying the open-source core.

\- \*\*Concurrency \& Networking Engine:\*\*

&#x20; - Built on \*\*Tokio\*\* (multi-threaded work-stealing runtime) with optional Linux \*\*io\_uring\*\* (`tokio-uring` / `monoio` hybrid abstraction) for zero-copy file transfers (`sendfile` / `splice` equivalents) and minimal syscall overhead.

&#x20; - Full support for \*\*HTTP/1.1\*\*, \*\*HTTP/2\*\* (`h2`), and \*\*HTTP/3 / QUIC\*\* (`quinn`) out of the box on the same listener.

&#x20; - Zero-copy parsing using `bytes::Bytes` and SIMD-accelerated HTTP parsing (`httparse`).

\- \*\*Performance Targets (vs. Apache2 `event` MPM):\*\*

&#x20; - Handle 100k+ concurrent persistent connections with minimal RSS memory (< 50 MB baseline).

&#x20; - Sub-millisecond p99 latency overhead on reverse proxying and static file serving.

&#x20; - Lock-free hot paths (using `arc-swap` for zero-downtime hot-reloading of configs, plugins, and TLS certificates, `dashmap` / `moka` for caching).



\---



\# 2. FEATURE PARITY \& SUPERIORITY OVER APACHE2

Vinnetou must natively implement all core Apache2 capabilities, modernized into a cohesive, modular architecture:



\### A. Static File Serving \& Compression

\- High-speed static asset serving with `ETag`, `Last-Modified`, `If-None-Match`, `If-Modified-Since`, and HTTP Range requests (partial content `206` for media streaming).

\- On-the-fly and pre-compressed asset serving supporting \*\*Brotli (`br`)\*\*, \*\*Zstd (`zstd`)\*\*, \*\*Gzip\*\*, and \*\*Deflate\*\* with content negotiation (`Accept-Encoding`).

\- Customizable directory indexing (clean modern HTML/JSON autoindex, replacing `mod\_autoindex`).



\### B. Universal TLS / HTTPS Engine \& Virtual Hosting (Zero-Warning HTTPS Everywhere)

\- Unlimited Name-based and IP-based Virtual Hosts with dynamic \*\*SNI (Server Name Indication)\*\* using `rustls` (memory-safe TLS 1.2 \& 1.3, eliminating OpenSSL vulnerabilities).

\- \*\*Four Individually Configurable TLS Modes (`tls.mode` globally or per Virtual Host):\*\*

&#x20; 1. \*\*`auto` (Public Trusted ACME — Let's Encrypt / ZeroSSL / Custom ACME Directory):\*\*

&#x20;    - Automatically provisions and renews publicly trusted certificates (zero browser warnings) using HTTP-01, TLS-ALPN-01, or DNS-01 (for `\*.domain.com` wildcards) challenges with zero-downtime hot-swapping (`ArcSwap`) and automatic HTTP -> HTTPS redirect (toggleable).

&#x20; 2. \*\*`local` (Trusted Internal Root CA for `localhost`, `.local`, LAN IPs — No Red Browser Warnings):\*\*

&#x20;    - Built-in local Public Key Infrastructure (`rcgen`) that generates a local Root CA and dynamically signs leaf certificates on the fly for local domains/IPs.

&#x20;    - Includes CLI (`vinnetou trust` / `vinnetou untrust`) and one-click Web GUI export/install instructions to install the Root CA into the OS/browser trust store so local HTTPS never triggers red browser security warnings.

&#x20; 3. \*\*`custom` (Bring Your Own Certificate):\*\*

&#x20;    - Load user-provided PEM/DER `cert\_file` and `key\_file` (plus optional `client\_ca\_file` for mTLS mutual authentication), watched via `inotify` for automatic zero-downtime reload whenever external tools update the files.

&#x20; 4. \*\*`off` (Plain HTTP Only):\*\*

&#x20;    - Completely disables TLS for a virtual host or the entire server.

\- Full TLS cipher suite, minimum/maximum TLS protocol version (`1.2` / `1.3`), OCSP stapling, and HSTS controls configurable per host.



\### C. Reverse Proxy, Load Balancing \& Dynamic Backends (Replacing `mod\_proxy` \& `mod\_php`/`mod\_wsgi`)

\- Full HTTP/1.1, HTTP/2, gRPC, and \*\*WebSocket\*\* (`Upgrade`) reverse proxying.

\- \*\*FastCGI / SCGI / UWSGI\*\* client support so legacy PHP-FPM, Python, and Perl apps work natively out of the box without Apache's heavy prefork model.

\- Built-in Load Balancer supporting Round-Robin, Least-Connections, IP-Hash, and Weighted routing, complete with active/passive health checks, circuit breakers, and automatic retries.



\### D. Routing, URL Rewriting \& Header Manipulation (Replacing `mod\_rewrite` \& `mod\_headers`)

\- Radix-tree / trie-based ultra-fast router (`matchit`) combined with compiled regex rewrite/redirect rules (`regex` crate).

\- Full request/response header manipulation (add, set, append, unset, conditional modifications).



\### E. Distributed / Directory-Level Overrides (Replacing `.htaccess` safely)

\- Support optional directory-level `.vinnetou.toml` (and a compatibility parser for basic `.htaccess` directives) that are \*\*watched via `inotify`/`kqueue` (`notify` crate)\*\* and compiled into the in-memory Radix router on change — giving users `.htaccess` convenience with \*\*zero per-request disk I/O penalty\*\*.



\### F. Granular "Secure-by-Default" Shield, WAF, Auth \& Rate Limiting (Replacing `mod\_authz\_\*`, `mod\_evasive` \& `mod\_security`)

Vinnetou must protect servers immediately upon startup without breaking legitimate applications, while allowing \*\*every single protection mechanism to be individually toggled (`enabled = true/false`) or tuned globally, per virtual host, or per route\*\* in `vinnetou.toml`:

1\. \*\*Individually Toggleable Default Hardening Controls:\*\*

&#x20;  - `slowloris\_protection` (default: `true`): Configurable `header\_read\_timeout` (default `5s`) and minimum payload throughput threshold.

&#x20;  - `size\_limits` (default: `true`): Configurable `max\_header\_size` (default `16KB`) and `max\_body\_size` (default `10MB`).

&#x20;  - `path\_traversal\_protection` (default: `true`): Strict URL canonicalization and blocking of `../` escape sequences.

&#x20;  - `dotfile\_protection` (default: `true`): Configurable blocklist regex/glob (default blocks `.git`, `.env`, `.htaccess`, `.vinnetou.toml`, `.bak`, `.swp`) with per-pattern exceptions.

&#x20;  - `default\_security\_headers` (default: `true`): Individual toggles for `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Strict-Transport-Security`, and `server\_banner\_masking`.

2\. \*\*Adaptive Rate Limiting \& Connection Throttling (`rate\_limiting.enabled`):\*\*

&#x20;  - Built-in GCRA (Generic Cell Rate Algorithm) rate limiter and per-IP concurrent connection caps with generous defaults that prevent DDoS without blocking legitimate corporate NAT traffic. Individually configurable or disableable per route.

3\. \*\*Built-in Lightweight WAF (`waf.mode = "off" | "detect" | "standard" | "strict"`):\*\*

&#x20;  - Ultra-fast Aho-Corasick + compiled regex inspection engine for OWASP Top 10 vectors (SQLi, XSS, command injection, malicious scanners). Individual rule categories (e.g., `sqli`, `xss`, `rce`, `bad\_bots`) can be toggled independently.

4\. \*\*Authentication \& Authorization:\*\*

&#x20;  - CIDR-aware IP allow/deny lists, Basic Auth, Bearer/JWT validation, and Forward-Auth (subrequest authentication to external identity providers).



\### G. Observability \& Logging (Replacing `mod\_log\_config` \& `mod\_status`)

\- Asynchronous, non-blocking buffered access and error logging (supporting Apache Combined/Common formats AND structured JSON logs).

\- Native \*\*Prometheus `/metrics`\*\* + \*\*OpenTelemetry\*\* tracing endpoints.



\### H. Effortless Plugin Ecosystem \& Open-Core Extensibility (Replacing C-based `.so` Modules \& `mod\_lua`)

\- \*\*Dual-Tier Plugin Runtime:\*\*

&#x20; - \*\*Lightweight Inline Scripting via Lua (`mlua` / LuaJIT):\*\* Fast, uncompiled `.lua` scripts inside routes for dynamic header/routing logic.

&#x20; - \*\*Heavyweight Sandboxed Plugins via WebAssembly (`wasmtime`):\*\* Full-featured modules written in Rust, C, Go, or TinyGo compiled to `.wasm`, strictly sandboxed so a buggy plugin can never segfault the server.

\- \*\*Self-Contained Plugin Package Format (`.vpkg`):\*\*

&#x20; - A standardized archive format containing the `.wasm`/`.lua` binary, `plugin.toml` manifest (metadata, required hook stages, JSON schema for plugin settings, free vs. commercial license tier flag), and Ed25519 signature.

\- \*\*One-Command / One-Click Plugin Manager:\*\*

&#x20; - Installable from an official registry URL, GitHub releases, or a local `.vpkg` file with \*\*zero-downtime hot activation (`ArcSwap`)\*\* — no server restart or recompilation needed.

&#x20; - Plugin settings dynamically inject their own `schemars` schema directly into `vinnetou.toml` and the Web GUI!

\- \*\*Offline License / Pro Tier Support (`\[license]`):\*\*

&#x20; - Offline Ed25519 signature verification for commercial Pro plugins or enterprise features (zero mandatory "phone-home" telemetry so servers remain reliable even air-gapped).



\---



\# 3. RADICAL SIMPLICITY, CLI \& 100% COMPREHENSIVE LOCAL WEB GUI

Apache2 is notorious for fragmented configs. Vinnetou must be effortless to operate both via files/CLI and visually:



1\. \*\*Single-Binary Distribution:\*\* Zero external runtime dependencies.

2\. \*\*Human-First Configuration (`vinnetou.toml` or `Vinnetoufile`):\*\*

&#x20;  - Clean, declarative, strongly-typed TOML configuration with `include = "sites-enabled/\*.toml"` support.

&#x20;  - \*\*Self-Documenting Schema:\*\* The Rust configuration structs (`schemars` + `serde`) serve as the single source of truth for validation, CLI diagnostics, and the Web GUI.

3\. \*\*Embedded Strictly-Local Web GUI (`vinnetou-ui`):\*\*

&#x20;  - Compiled directly into the single binary using `rust-embed` (zero external static files required).

&#x20;  - \*\*Strictly Local \& Secure by Default:\*\* Binds exclusively to `127.0.0.1:9090` (or a Unix domain socket `/run/vinnetou-admin.sock`) with mandatory token/password authentication, ensuring it is never accidentally exposed to the public internet unless explicitly configured.

&#x20;  - \*\*100% Configuration Parity (Zero Omitted Settings):\*\* Driven dynamically by the JSON Schema generated from `vinnetou-config` (`schemars`), the Web GUI must expose \*\*every single configuration option available in `vinnetou.toml`\*\* — including global networking/timeouts, every individual security/WAF toggle, virtual hosts, routing/rewrite rules, FastCGI/upstream pools, \*\*TLS/HTTPS Manager (ACME Auto, Local Trusted CA with Root CA download/install button, Custom Cert upload/paths, Plain HTTP, plus live cert expiration status)\*\*, \*\*Plugin Marketplace / Installer \& Manager (install/enable/disable/configure `.vpkg` Free \& Pro plugins and manage optional Pro license keys)\*\*, and raw TOML editor mode with live diff preview.

&#x20;  - \*\*Real-Time Control \& Telemetry:\*\* Live request/sec charts, active connections, WAF/rate-limit block logs, one-click `vinnetou check` validation, and atomic save-and-hot-reload (`ArcSwap`) that writes clean, formatted comments-preserving TOML back to disk (`toml\_edit`).

&#x20;  - Can also be completely disabled (`\[admin\_ui] enabled = false`) for headless/immutable container deployments.

4\. \*\*First-Class CLI (`vinnetou`):\*\*

&#x20;  - `vinnetou check` — validates configuration syntax, tests upstream connectivity, and checks TLS certs with Rust-compiler-style colorized error diagnostics.

&#x20;  - `vinnetou reload` — graceful zero-downtime configuration and binary reload (via `SO\_REUSEPORT` and socket passing).

&#x20;  - `vinnetou plugin install <name|url|file.vpkg>` / `remove` / `list` / `create` (scaffolds a new Wasm/Lua plugin project for community developers!).

&#x20;  - `vinnetou trust` / `vinnetou untrust` — installs/removes the local Vinnetou Root CA into the OS trust store for warning-free local HTTPS.

&#x20;  - `vinnetou migrate-apache /etc/apache2/apache2.conf` — built-in transpiler CLI command that reads existing Apache2 configs and `.htaccess` files and converts them into clean `vinnetou.toml` equivalents, flagging unsupported edge cases.

&#x20;  - `vinnetou bench` — built-in quick self-diagnostic and latency check.



\---



\# 4. ORCHESTRATION WORKFLOW \& DELIVERABLES

Do not write superficial boilerplate or skip hard systems details. Orchestrate the implementation systematically across phases, writing complete files to disk, running `cargo check` / `cargo test` after every phase, and fixing any compiler errors before moving forward:



0\. \*\*Phase 0: Development Environment Setup \& Dependency Provisioning\*\*

&#x20;  - \*\*Attempt Automatic Setup First:\*\* Check the environment for required build toolchains (`rustup`, `cargo`, `wasm32-wasip1` / `wasm32-unknown-unknown` targets, `x86\_64-unknown-linux-musl` target, `cmake`, `pkg-config`, C compiler/build-essential for compiling `mlua`/LuaJIT \& `ring`/`aws-lc-rs`, `cargo-deb`, `cargo-dist`, and `wrk`/`h2load` for benchmarking) and install missing ones automatically if permitted.

&#x20;  - \*\*Fallback Manual Download Guide:\*\* If shell execution or network downloads are restricted, immediately provide exact official download links and terminal commands for \*\*Linux (Ubuntu/Debian \& Fedora/Arch)\*\*, \*\*Windows (MSVC + Scoop/Winget)\*\*, and \*\*macOS (Homebrew)\*\*, plus ready-to-run `setup-dev.sh` and `setup-dev.ps1` bootstrap scripts.

1\. \*\*Phase 1: Architecture, Open-Core Plugin SDK \& Workspace Layout\*\*

&#x20;  - Create the Cargo workspace structure (`vinnetou-core`, `vinnetou-http`, `vinnetou-proxy`, `vinnetou-tls`, `vinnetou-config`, `vinnetou-security`, `vinnetou-plugins`, `vinnetou-ui`, `vinnetou-cli`), key data structures, the public Plugin Hook ABI (`vinnetou-sdk` crate for community plugin authors), offline Ed25519 license/package signature verifier, and the lock-free hot-reload state machine (`ArcSwap`). Verify with `cargo check`.

2\. \*\*Phase 2: Configuration Engine, Schema Generator \& Apache2 Migration Transpiler\*\*

&#x20;  - Implement the complete `serde` + `schemars` `vinnetou.toml` schema (covering every single server, TLS/ACME/Local-CA, security, proxy, plugin, license, and UI option), comment-preserving `toml\_edit` writer, validation engine (`vinnetou check`), and the Apache2 config / `.htaccess` parser \& translator. Verify with `cargo check` \& unit tests.

3\. \*\*Phase 3: Networking, Universal TLS (ACME + Local Trusted CA + Custom + Plain HTTP) \& Protocol Multiplexer\*\*

&#x20;  - Implement the dual-stack TCP/UDP listener supporting HTTP/1.1, HTTP/2, HTTP/3, `rustls` SNI resolution, automated ACME challenge/renewal, `rcgen` Local Root CA + `vinnetou trust` OS installer, and custom cert file watching. Verify with `cargo check`.

4\. \*\*Phase 4: Security Shield (Toggleable Hardening, GCRA, WAF), High-Speed Router, Static Engine \& Reverse Proxy\*\*

&#x20;  - Implement all individually toggleable security layers, the Radix router, zero-copy static file server (with Range + Brotli/Zstd + `inotify` `.htaccess` cache), FastCGI/HTTP/WebSocket reverse proxy, and load balancer. Verify with `cargo check`.

5\. \*\*Phase 5: Wasm/Lua Plugin Manager (`.vpkg`), Embedded Local Web GUI (`vinnetou-ui`), Observability \& CLI\*\*

&#x20;  - Implement the `.vpkg` plugin installer/runtime (Wasmtime + `mlua`), local management API + embedded single-page Web GUI supporting 100% of configuration options + Plugin Manager + TLS Manager + live telemetry, async structured logging, Prometheus metrics, and the complete CLI entrypoint. Verify full workspace compilation (`cargo build`).

6\. \*\*Phase 6: Benchmarking, Community Plugin Template \& Tuning Guide\*\*

&#x20;  - Provide an automated `criterion` microbenchmark suite, a Docker/wrk/h2load integration test setup comparing Vinnetou directly against Apache2 (`event` MPM), a starter "Hello World" Wasm plugin example (`vinnetou plugin create`), and Linux kernel (`sysctl`) tuning recommendations.



\*\*Orchestration Execution Rules:\*\*

Execute \*\*Phase 0\*\* and \*\*Phase 1\*\* autonomously: initialize the workspace directories and files on disk with zero `todo!()` placeholders, run `cargo check` to verify everything compiles cleanly, fix any compiler issues immediately, and once Phase 1 passes `cargo check`, summarize the architecture and proceed to Phase 2 (or ask for confirmation if interactive checkpointing is active).

