use criterion::{black_box, criterion_group, criterion_main, Criterion};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use vinnetou_config::{RouteConfig, RouteHandlerConfig, VinnetouConfig, WafConfig};
use vinnetou_http::RouterTable;
use vinnetou_security::{GcraRateLimiter, WafEngine};

fn bench_router_and_security(c: &mut Criterion) {
    let mut cfg = VinnetouConfig::default();
    for i in 0..100 {
        cfg.vhosts[0].routes.push(RouteConfig {
            path: format!("/api/v1/resource_{i}/{{id}}"),
            methods: vec!["GET".into()],
            handler: RouteHandlerConfig::Respond {
                status: 200,
                body: "ok".into(),
                content_type: None,
            },
            rewrites: Vec::new(),
            headers: Vec::new(),
            security: None,
            cors: None,
            cache_ttl_secs: None,
            lua_script: None,
        });
    }
    let router = RouterTable::compile(&cfg).unwrap();
    c.bench_function("radix_router_resolve_100_routes", |b| {
        b.iter(|| {
            black_box(router.resolve("localhost", "/api/v1/resource_55/42", "GET"));
        });
    });

    let waf = WafEngine::new();
    let waf_cfg = WafConfig::default();
    let headers = BTreeMap::new();
    c.bench_function("waf_aho_corasick_clean_uri", |b| {
        b.iter(|| {
            black_box(waf.inspect(&waf_cfg, "/products/catalog?page=2&sort=asc", &headers, b""));
        });
    });

    let rl = GcraRateLimiter::new();
    let rl_cfg = vinnetou_config::RateLimitConfig::default();
    let ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 77));
    c.bench_function("gcra_rate_limit_check", |b| {
        b.iter(|| {
            black_box(rl.check_request(ip, &rl_cfg));
        });
    });
}

criterion_group!(benches, bench_router_and_security);
criterion_main!(benches);
