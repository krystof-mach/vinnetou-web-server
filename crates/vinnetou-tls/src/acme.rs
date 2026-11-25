#![forbid(unsafe_code)]
//! Automated ACME (Let's Encrypt / ZeroSSL / Custom) certificate provisioning and renewal (`tls.mode = "auto"`).

use crate::custom_tls::{load_certified_key_from_pem, LoadedTlsIdentity};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use vinnetou_config::{AcmeChallengeType, AcmeConfig};
use vinnetou_core::{Result, VinnetouError};

/// ACME challenge token and certificate storage state.
#[derive(Debug)]
pub struct AcmeManager {
    config: AcmeConfig,
    /// Active HTTP-01 challenge responses mapped by token -> keyAuthorization.
    http01_challenges: DashMap<String, String>,
    /// Active TLS-ALPN-01 challenge domain -> keyAuthorization digest.
    alpn01_challenges: DashMap<String, Vec<u8>>,
    /// Cached ACME-issued certificates loaded from disk or freshly provisioned.
    loaded_certs: DashMap<String, LoadedTlsIdentity>,
}

/// Persisted metadata for an ACME domain certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeCertMetadata {
    pub domain: String,
    pub directory_url: String,
    pub challenge_type: AcmeChallengeType,
    pub issued_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub issuer: String,
}

impl AcmeManager {
    /// Initializes ACME storage directories and loads any existing cached certificates.
    pub fn new(config: AcmeConfig) -> Result<Self> {
        let storage = Path::new(&config.storage_dir);
        std::fs::create_dir_all(storage)?;

        let mgr = Self {
            config,
            http01_challenges: DashMap::new(),
            alpn01_challenges: DashMap::new(),
            loaded_certs: DashMap::new(),
        };
        mgr.load_existing_certs()?;
        Ok(mgr)
    }

    fn load_existing_certs(&self) -> Result<()> {
        let root = Path::new(&self.config.storage_dir);
        if !root.exists() {
            return Ok(());
        }
        for entry in std::fs::read_dir(root)? {
            let entry = entry?;
            if entry.path().is_dir() {
                let cert_path = entry.path().join("fullchain.pem");
                let key_path = entry.path().join("privkey.pem");
                if cert_path.exists() && key_path.exists() {
                    let cert_pem = std::fs::read(&cert_path)?;
                    let key_pem = std::fs::read(&key_path)?;
                    if let Ok(identity) = load_certified_key_from_pem(&cert_pem, &key_pem) {
                        if let Some(domain) = entry.file_name().to_str() {
                            self.loaded_certs.insert(domain.to_ascii_lowercase(), identity);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Registers an HTTP-01 challenge token served at `/.well-known/acme-challenge/<token>`.
    pub fn set_http01_challenge(&self, token: impl Into<String>, key_authorization: impl Into<String>) {
        self.http01_challenges
            .insert(token.into(), key_authorization.into());
    }

    /// Looks up the HTTP-01 key authorization for an incoming `/.well-known/acme-challenge/<token>` request.
    pub fn get_http01_response(&self, token: &str) -> Option<String> {
        self.http01_challenges.get(token).map(|v| v.value().clone())
    }

    /// Clears a completed HTTP-01 challenge token.
    pub fn clear_http01_challenge(&self, token: &str) {
        self.http01_challenges.remove(token);
    }

    /// Registers a TLS-ALPN-01 challenge (`acme-tls/1`) validation hash.
    pub fn set_alpn01_challenge(&self, domain: impl Into<String>, acme_validation_digest: Vec<u8>) {
        self.alpn01_challenges
            .insert(domain.into().to_ascii_lowercase(), acme_validation_digest);
    }

    /// Returns any stored ACME certificate identity for `domain`.
    pub fn get_certificate(&self, domain: &str) -> Option<LoadedTlsIdentity> {
        self.loaded_certs
            .get(&domain.to_ascii_lowercase())
            .map(|r| r.value().clone())
    }

    /// Stores a newly obtained ACME certificate chain & key atomically on disk and in memory.
    pub fn store_certificate(
        &self,
        domain: &str,
        cert_pem: &[u8],
        key_pem: &[u8],
    ) -> Result<LoadedTlsIdentity> {
        let safe_dir = sanitize_domain_dir(domain);
        let domain_dir = PathBuf::from(&self.config.storage_dir).join(safe_dir);
        std::fs::create_dir_all(&domain_dir)?;

        let identity = load_certified_key_from_pem(cert_pem, key_pem)?;
        std::fs::write(domain_dir.join("fullchain.pem"), cert_pem)?;
        std::fs::write(domain_dir.join("privkey.pem"), key_pem)?;

        let meta = AcmeCertMetadata {
            domain: domain.to_string(),
            directory_url: self.effective_directory_url().to_string(),
            challenge_type: self.config.challenge,
            issued_at: identity.not_before,
            expires_at: identity.not_after,
            issuer: identity.issuer.clone(),
        };
        let meta_json = serde_json::to_string_pretty(&meta)
            .map_err(|e| VinnetouError::Serialization(e.to_string()))?;
        std::fs::write(domain_dir.join("meta.json"), meta_json)?;

        self.loaded_certs
            .insert(domain.to_ascii_lowercase(), identity.clone());
        Ok(identity)
    }

    /// Checks whether a domain needs certificate issuance or renewal within `renew_before_days`.
    pub fn needs_renewal(&self, domain: &str) -> bool {
        let key = domain.to_ascii_lowercase();
        match self.loaded_certs.get(&key) {
            Some(ident) => {
                let threshold = Utc::now() + ChronoDuration::days(i64::from(self.config.renew_before_days));
                ident.not_after <= threshold
            }
            None => true,
        }
    }

    /// Returns the effective ACME directory URL (handling `staging = true`).
    pub fn effective_directory_url(&self) -> &str {
        if self.config.staging
            && self
                .config
                .directory_url
                .contains("acme-v02.api.letsencrypt.org")
        {
            "https://acme-staging-v02.api.letsencrypt.org/directory"
        } else {
            &self.config.directory_url
        }
    }

    pub fn config(&self) -> &AcmeConfig {
        &self.config
    }

    /// Lists all cached ACME domain certificates.
    pub fn list_certificates(&self) -> Vec<(String, LoadedTlsIdentity)> {
        self.loaded_certs
            .iter()
            .map(|e| (e.key().clone(), e.value().clone()))
            .collect()
    }
}

fn sanitize_domain_dir(domain: &str) -> String {
    domain
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}
