#![forbid(unsafe_code)]
//! Vinnetou Configuration Engine, `schemars` JSON Schema generator, validator,
//! comment-preserving TOML writer, and Apache2 migration transpiler.

pub mod apache_migrator;
pub mod model;
pub mod schema;
pub mod validator;
pub mod writer;

pub use apache_migrator::{
    migrate_apache_config, parse_htaccess_overrides, MigrationResult, MigrationWarning,
};
pub use model::{default_web_root, *};
pub use schema::{generate_config_schema, generate_full_json_schema};
pub use validator::{is_valid_cidr_or_ip, validate_config, ConfigDiagnostic, DiagnosticSeverity, ValidationReport};
pub use writer::{save_config_atomically, update_toml_preserving_comments, write_raw_atomically};

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn comment_preserving_writer_retains_user_comments() {
        let original = r#"# Main Vinnetou Configuration
[server]
# Public HTTP bind address
listen = "0.0.0.0:8080"
max_connections = 100000

[security.waf]
mode = "standard"
"#;
        let mut cfg = VinnetouConfig::default();
        cfg.server.listen = "0.0.0.0:80".to_string();
        cfg.security.waf.mode = WafMode::Strict;

        let updated = update_toml_preserving_comments(original, &cfg).unwrap();
        assert!(updated.contains("# Main Vinnetou Configuration"));
        assert!(updated.contains("# Public HTTP bind address"));
        assert!(updated.contains("listen = \"0.0.0.0:80\""));
        assert!(updated.contains("mode = \"strict\""));
    }

    #[test]
    fn json_schema_generation_injects_plugin_schemas() {
        let plugin_schema = serde_json::json!({
            "type": "object",
            "properties": {
                "api_key": { "type": "string" }
            }
        });
        let schema = generate_full_json_schema(&[("edge-cache".to_string(), plugin_schema)]);
        let root_str = serde_json::to_string(&schema).unwrap();
        assert!(root_str.contains("slowloris_protection"));
        assert!(root_str.contains("x-vinnetou-plugins"));
        assert!(root_str.contains("edge-cache"));
    }

    #[test]
    fn validator_catches_invalid_socket_regex_and_remote_admin_ui() {
        let mut cfg = VinnetouConfig::default();
        cfg.server.listen = "invalid_socket".to_string();
        cfg.admin_ui.bind_addr = "0.0.0.0:9090".to_string();
        cfg.admin_ui.allow_remote = false;
        cfg.security.waf.custom_patterns.push("[unclosed".to_string());
        cfg.security.auth.ip_allowlist.push("999.999.0.0/24".to_string());

        let report = validate_config(&cfg);
        assert!(!report.is_valid());
        assert!(report.error_count() >= 4);
        assert!(report.format_pretty(false).contains("E001"));
        assert!(report.format_pretty(false).contains("E010"));
    }

    #[test]
    fn include_glob_loads_virtual_hosts_from_sites_enabled() {
        let dir = tempdir().unwrap();
        let sites = dir.path().join("sites-enabled");
        std::fs::create_dir_all(&sites).unwrap();

        std::fs::write(
            sites.join("blog.toml"),
            r#"
[[vhosts]]
id = "blog"
domains = ["blog.local"]
root_dir = "/srv/blog"
"#,
        )
        .unwrap();

        let main_toml = dir.path().join("vinnetou.toml");
        std::fs::write(
            &main_toml,
            r#"
[server]
listen = "127.0.0.1:8080"
includes = ["sites-enabled/*.toml"]
"#,
        )
        .unwrap();

        let loaded = VinnetouConfig::load_from_file(&main_toml).unwrap();
        assert!(loaded.vhosts.iter().any(|v| v.id == "blog"));
    }

    #[test]
    fn apache_migrator_converts_vhost_balancer_rewrites_and_headers() {
        let apache = r#"
<Proxy balancer://mycluster>
    BalancerMember http://127.0.0.1:3001 loadfactor=2
    BalancerMember http://127.0.0.1:3002
    ProxySet lbmethod=bybusyness
</Proxy>

<VirtualHost *:443>
    ServerName app.example.com
    ServerAlias www.app.example.com
    DocumentRoot /var/www/app
    SSLEngine on
    SSLCertificateFile /etc/ssl/app.crt
    SSLCertificateKeyFile /etc/ssl/app.key
    ProxyPass /api balancer://mycluster/
    RewriteRule ^/old/(.*)$ /new/$1 [R=301,L]
    Header set X-Frame-Options "DENY"
    ErrorDocument 404 /custom-404.html
    Options -Indexes
</VirtualHost>
"#;
        let res = migrate_apache_config(apache).unwrap();
        assert_eq!(res.config.upstreams.len(), 1);
        assert_eq!(res.config.upstreams[0].name, "mycluster");
        assert_eq!(
            res.config.upstreams[0].strategy,
            LoadBalanceStrategy::LeastConnections
        );
        assert_eq!(res.config.upstreams[0].servers.len(), 2);

        let vh = &res.config.vhosts[0];
        assert_eq!(vh.domains, vec!["app.example.com", "www.app.example.com"]);
        assert_eq!(vh.tls.as_ref().unwrap().mode, TlsMode::Custom);
        assert_eq!(vh.rewrites.len(), 1);
        assert_eq!(vh.rewrites[0].redirect_status, Some(301));
        assert_eq!(vh.headers.len(), 1);
        assert_eq!(vh.error_pages.get("404").map(String::as_str), Some("/custom-404.html"));
        assert!(!vh.autoindex.enabled);
    }

    #[test]
    fn htaccess_parser_handles_rewrites_headers_and_indexes() {
        let htaccess = r#"
RewriteEngine On
RewriteRule ^legacy$ /modern [R=302,L]
Header set Cache-Control "max-age=3600"
Options +Indexes
Require ip 10.0.0.0/8
"#;
        let ov = parse_htaccess_overrides(htaccess).unwrap();
        assert_eq!(ov.rewrites.len(), 1);
        assert_eq!(ov.headers.len(), 1);
        assert!(ov.autoindex.unwrap().enabled);
        assert!(ov.security.unwrap().auth.unwrap().ip_allowlist.contains(&"10.0.0.0/8".to_string()));
    }

    #[test]
    fn per_vhost_ports_deserialize_validate_and_schema() {
        let toml_src = r#"
[server]
listen = "0.0.0.0:8080"
https_listen = "0.0.0.0:8443"

[tls]
mode = "local"

[[vhosts]]
id = "site_a"
domains = ["app.local"]
ports = [8081]
https_ports = [8444]

[[vhosts]]
id = "site_b"
domains = ["app.local"]
port = 8082
https_port = 8445

[[vhosts]]
id = "site_c"
domains = ["other.local"]
ports = [8081]
"#;
        let cfg: VinnetouConfig = toml::from_str(toml_src).unwrap();
        assert_eq!(cfg.vhosts[0].ports, vec![8081]);
        assert_eq!(cfg.vhosts[0].https_ports, vec![8444]);
        assert_eq!(cfg.vhosts[1].ports, vec![8082]);
        assert_eq!(cfg.vhosts[1].https_ports, vec![8445]);

        let report = validate_config(&cfg);
        assert!(report.is_valid(), "{}", report.format_pretty(false));

        let schema = generate_full_json_schema(&[]);
        let schema_str = serde_json::to_string(&schema).unwrap();
        assert!(schema_str.contains("\"ports\""));
        assert!(schema_str.contains("\"https_ports\""));

        // Duplicate domain on same port -> E051 error
        let mut dup_cfg = cfg.clone();
        dup_cfg.vhosts[1].ports = vec![8081];
        let dup_rep = validate_config(&dup_cfg);
        assert!(!dup_rep.is_valid());
        assert!(dup_rep.format_pretty(false).contains("E051"));

        // Port 0 -> E056 error
        let mut zero_cfg = cfg.clone();
        zero_cfg.vhosts[0].ports = vec![0];
        let zero_rep = validate_config(&zero_cfg);
        assert!(!zero_rep.is_valid());
        assert!(zero_rep.format_pretty(false).contains("E056"));

        // HTTP/HTTPS port collision -> E058 error
        let mut coll_cfg = cfg.clone();
        coll_cfg.vhosts[0].https_ports = vec![8081];
        let coll_rep = validate_config(&coll_cfg);
        assert!(!coll_rep.is_valid());
        assert!(coll_rep.format_pretty(false).contains("E058"));

        // HTTPS ports with tls.mode = "off" -> E059 error
        let mut off_cfg = cfg;
        off_cfg.tls.mode = TlsMode::Off;
        let off_rep = validate_config(&off_cfg);
        assert!(!off_rep.is_valid());
        assert!(off_rep.format_pretty(false).contains("E059"));
    }

    #[test]
    fn validator_warns_unmapped_global_ports_php_index_without_handler_and_public_metrics() {
        let mut cfg = VinnetouConfig::default();
        cfg.vhosts[0].ports = vec![8091];
        cfg.vhosts[0].https_ports = vec![8445];
        cfg.vhosts[0].index_files = vec!["index.php".into(), "index.html".into()];
        cfg.observability.prometheus.listen = PrometheusListenScope::Public;

        let rep = validate_config(&cfg);
        assert!(rep.is_valid());
        let txt = rep.format_pretty(false);
        assert!(txt.contains("W062"), "{txt}");
        assert!(txt.contains("W063"), "{txt}");
        assert!(txt.contains("W064"), "{txt}");

        // Enabling php.enabled + bind_unused_global_ports = false + admin metrics resolves all 3 warnings
        cfg.vhosts[0].php.enabled = true;
        cfg.server.bind_unused_global_ports = false;
        cfg.observability.prometheus.listen = PrometheusListenScope::Admin;
        let clean_rep = validate_config(&cfg);
        assert!(clean_rep.is_valid());
        assert_eq!(clean_rep.warning_count(), 0, "{}", clean_rep.format_pretty(false));
    }

    #[test]
    fn validator_rejects_unix_socket_exceeding_sun_len_and_invalid_dual_bind_addr() {
        let mut cfg = VinnetouConfig::default();
        cfg.admin_ui.enabled = true;
        cfg.admin_ui.bind_addr = "127.0.0.1:9090".into();
        cfg.admin_ui.unix_socket = Some(format!("/tmp/{}.sock", "a".repeat(120)));

        let report = validate_config(&cfg);
        assert!(!report.is_valid());
        let txt = report.format_pretty(false);
        assert!(txt.contains("E013"), "{txt}");

        let mut bad_dual = VinnetouConfig::default();
        bad_dual.admin_ui.enabled = true;
        bad_dual.admin_ui.unix_socket = Some("/run/vinnetou/admin.sock".into());
        bad_dual.admin_ui.bind_addr = "not_a_socket".into();
        let dual_rep = validate_config(&bad_dual);
        assert!(!dual_rep.is_valid());
        assert!(dual_rep.format_pretty(false).contains("E011"));

        let mut unix_only = VinnetouConfig::default();
        unix_only.admin_ui.enabled = true;
        unix_only.admin_ui.unix_socket = Some("/run/vinnetou/admin.sock".into());
        unix_only.admin_ui.bind_addr = "unix".into();
        let ok_rep = validate_config(&unix_only);
        assert!(ok_rep.is_valid(), "{}", ok_rep.format_pretty(false));
    }
}
