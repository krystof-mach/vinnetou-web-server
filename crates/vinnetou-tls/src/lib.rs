#![forbid(unsafe_code)]
//! Vinnetou Universal TLS/HTTPS Engine (Auto ACME, Local Trusted Root CA, Custom PEM/mTLS, Plain HTTP).

pub mod acme;
pub mod custom_tls;
pub mod local_ca;
pub mod resolver;

pub use acme::{AcmeCertMetadata, AcmeManager};
pub use custom_tls::{
    load_certified_key_from_files, load_certified_key_from_pem, load_client_ca_store,
    spawn_cert_file_watcher, LoadedTlsIdentity,
};
pub use local_ca::{GeneratedLeafBundle, LocalCaManager, TrustInstallOutcome, TrustStoreInstaller};
pub use resolver::{build_rustls_server_config, CertificateStatusEntry, DynamicSniResolver};

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use vinnetou_config::{CustomTlsConfig, LocalCaConfig, TlsMode, TlsSection, VinnetouConfig, VirtualHostConfig};

    #[test]
    fn local_ca_generates_root_and_signs_san_leaf_certificates() {
        let dir = tempdir().unwrap();
        let ca_cfg = LocalCaConfig {
            storage_dir: dir.path().to_string_lossy().into_owned(),
            common_name: "Vinnetou Test Root CA".into(),
            organization: "Vinnetou Test".into(),
            validity_days: 365,
            auto_trust_os: false,
        };
        let ca = LocalCaManager::load_or_init(ca_cfg).unwrap();
        assert!(dir.path().join("root-ca.pem").exists());
        assert!(dir.path().join("root-ca-key.pem").exists());

        let leaf = ca
            .issue_or_get_leaf("localhost", &["dev.local".into(), "127.0.0.1".into()])
            .unwrap();
        assert!(leaf.domains.contains(&"localhost".to_string()));
        assert!(leaf.domains.contains(&"dev.local".to_string()));
        assert!(leaf.domains.contains(&"127.0.0.1".to_string()));
        assert!(leaf.domains.contains(&"::1".to_string()));
        assert_eq!(leaf.certified_key.cert.len(), 2);

        // RFC 5280 §4.2 forbids duplicate extension OIDs on X.509 certificates
        use der::Decode;
        let parsed = x509_cert::Certificate::from_der(leaf.certified_key.cert[0].as_ref()).unwrap();
        let exts = parsed.tbs_certificate.extensions.as_ref().unwrap();
        let mut seen_oids = std::collections::HashSet::new();
        for ext in exts.iter() {
            assert!(
                seen_oids.insert(ext.extn_id),
                "Duplicate X.509 extension OID: {}",
                ext.extn_id
            );
        }

        // Reloading the CA from disk succeeds seamlessly
        let ca2 = LocalCaManager::load_or_init(ca.config().clone()).unwrap();
        assert_eq!(ca2.ca_cert_pem(), ca.ca_cert_pem());
    }

    #[test]
    fn dynamic_sni_resolver_supports_exact_wildcard_and_custom_certs() {
        let dir = tempdir().unwrap();
        let ca = LocalCaManager::load_or_init(LocalCaConfig {
            storage_dir: dir.path().join("ca").to_string_lossy().into_owned(),
            ..LocalCaConfig::default()
        })
        .unwrap();

        let custom_leaf = ca
            .issue_or_get_leaf("*.example.test", &["example.test".into()])
            .unwrap();
        let custom_cert_path = dir.path().join("custom.pem");
        let custom_key_path = dir.path().join("custom.key");
        std::fs::write(&custom_cert_path, &custom_leaf.cert_pem).unwrap();
        std::fs::write(&custom_key_path, &custom_leaf.key_pem).unwrap();

        let mut cfg = VinnetouConfig::default();
        cfg.tls.local_ca.storage_dir = dir.path().join("resolver-ca").to_string_lossy().into_owned();
        cfg.tls.acme.storage_dir = dir.path().join("acme").to_string_lossy().into_owned();
        cfg.vhosts.push(VirtualHostConfig {
            id: "wildcard_custom".into(),
            domains: vec!["*.example.test".into()],
            tls: Some(TlsSection {
                mode: TlsMode::Custom,
                custom: CustomTlsConfig {
                    cert_file: Some(custom_cert_path.to_string_lossy().into_owned()),
                    key_file: Some(custom_key_path.to_string_lossy().into_owned()),
                    ..CustomTlsConfig::default()
                },
                ..TlsSection::default()
            }),
            ..VirtualHostConfig::default()
        });

        let resolver = std::sync::Arc::new(DynamicSniResolver::from_config(&cfg).unwrap());
        assert!(resolver.resolve_for_hostname("localhost").is_some());
        assert!(resolver.resolve_for_hostname("api.example.test").is_some());
        assert_eq!(resolver.list_certificate_status().len(), 2);

        let rustls_cfg = build_rustls_server_config(resolver, &cfg).unwrap();
        assert_eq!(rustls_cfg.alpn_protocols.len(), 2);
    }

    #[test]
    fn acme_manager_handles_http01_tokens_and_cert_persistence() {
        let dir = tempdir().unwrap();
        let mut acme_cfg = vinnetou_config::AcmeConfig::default();
        acme_cfg.storage_dir = dir.path().join("acme").to_string_lossy().into_owned();

        let mgr = AcmeManager::new(acme_cfg).unwrap();
        mgr.set_http01_challenge("tok123", "tok123.thumbprint");
        assert_eq!(
            mgr.get_http01_response("tok123").as_deref(),
            Some("tok123.thumbprint")
        );
        assert!(mgr.needs_renewal("prod.example.com"));

        let ca = LocalCaManager::load_or_init(LocalCaConfig {
            storage_dir: dir.path().join("ca").to_string_lossy().into_owned(),
            ..LocalCaConfig::default()
        })
        .unwrap();
        let leaf = ca.issue_or_get_leaf("prod.example.com", &[]).unwrap();
        mgr.store_certificate(
            "prod.example.com",
            leaf.cert_pem.as_bytes(),
            leaf.key_pem.as_bytes(),
        )
        .unwrap();
        assert!(!mgr.needs_renewal("prod.example.com"));
        assert!(mgr.get_certificate("prod.example.com").is_some());
    }
}
