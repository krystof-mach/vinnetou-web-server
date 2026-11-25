#![forbid(unsafe_code)]
//! Vinnetou Core crate exports.

pub mod error;
pub mod license;
pub mod metrics;
pub mod state;

pub use error::{Result, VinnetouError};
pub use license::{
    LicenseEntitlement, LicensePayload, LicenseSigner, OfflineLicenseVerifier, VerifiedLicense,
};
pub use metrics::{
    LatencyBucketCounts, LatencyBuckets, SecurityBlockEvent, TelemetryRegistry, TelemetrySnapshot,
};
pub use state::{HotReloadEngine, RuntimeGeneration, VersionedState};

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use vinnetou_sdk::LicenseTier;

    #[test]
    fn offline_ed25519_license_sign_verify_and_tamper_detection() {
        let signer = LicenseSigner::generate();
        let verifier = signer.verifier();
        let now = Utc::now().timestamp();

        let payload = LicensePayload {
            license_id: "lic_001".to_string(),
            customer_org: "Acme Corp".to_string(),
            tier: LicenseTier::CommercialPro,
            entitlements: vec![
                "enterprise_waf".to_string(),
                "media_optimizer".to_string(),
            ],
            max_instances: 16,
            issued_at: now - 60,
            expires_at: now + 86_400,
        };

        let key = signer.sign_license(&payload).unwrap();
        let verified = verifier.verify_license_key_at(&key, now).unwrap();
        assert_eq!(verified.payload.customer_org, "Acme Corp");
        assert!(verified.has_entitlement("enterprise_waf"));
        assert!(!verified.has_entitlement("enterprise_sso"));

        // Expired check
        assert!(verifier.verify_license_key_at(&key, now + 100_000).is_err());

        // Tamper check
        let mut tampered = key.clone();
        tampered.pop();
        tampered.push(if key.ends_with('A') { 'B' } else { 'A' });
        assert!(verifier.verify_license_key_at(&tampered, now).is_err());
    }

    #[test]
    fn hot_reload_engine_swap_and_rollback() {
        let engine = HotReloadEngine::new("v1_state".to_string(), b"hash1", 1, 0);
        assert_eq!(engine.load().inner, "v1_state");
        assert_eq!(engine.load().generation.generation_id, 1);

        let g2 = engine.hot_swap("v2_state".to_string(), b"hash2", 2, 1, "gui_save");
        assert_eq!(g2.generation_id, 2);
        assert_eq!(engine.load().inner, "v2_state");

        let restored = engine.rollback().unwrap();
        assert_eq!(restored.generation_id, 1);
        assert_eq!(engine.load().inner, "v1_state");
        assert!(engine.history().len() >= 3);
    }

    #[test]
    fn telemetry_records_and_exports_prometheus() {
        let reg = TelemetryRegistry::new();
        reg.inc_connections();
        reg.record_request(200, 128, 2048, 320);
        reg.record_security_event(SecurityBlockEvent {
            timestamp: Utc::now(),
            client_ip: "198.51.100.4".to_string(),
            host: "example.com".to_string(),
            path: "/?q=UNION+SELECT".to_string(),
            rule: "sqli_union".to_string(),
            category: "waf".to_string(),
            status: 403,
            action: "block".to_string(),
        });

        let snap = reg.snapshot();
        assert_eq!(snap.total_requests, 1);
        assert_eq!(snap.active_connections, 1);
        assert_eq!(snap.status_2xx, 1);
        assert_eq!(snap.waf_blocks, 1);
        assert_eq!(snap.recent_security_events.len(), 1);

        let prom = reg.to_prometheus();
        assert!(prom.contains("vinnetou_requests_total 1"));
        assert!(prom.contains("vinnetou_security_blocks_total{kind=\"waf\"} 1"));
    }
}
