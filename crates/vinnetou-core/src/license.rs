#![forbid(unsafe_code)]
//! Offline Ed25519 cryptographic license and `.vpkg` signature verification.
//!
//! Designed so air-gapped enterprise deployments never require phone-home telemetry.

use crate::error::{Result, VinnetouError};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::Utc;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vinnetou_sdk::LicenseTier;

/// Prefix for compact offline Vinnetou Pro license tokens.
pub const LICENSE_PREFIX: &str = "VINNETOU-PRO-";

/// Well-known commercial Pro entitlements verified offline.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicenseEntitlement {
    EnterpriseWaf,
    CloudFleetConnector,
    MediaOptimizer,
    EnterpriseSso,
    Custom(String),
}

impl LicenseEntitlement {
    /// Canonical string identifier for matching against `PluginManifest::required_entitlements`.
    pub fn as_str(&self) -> &str {
        match self {
            Self::EnterpriseWaf => "enterprise_waf",
            Self::CloudFleetConnector => "cloud_fleet_connector",
            Self::MediaOptimizer => "media_optimizer",
            Self::EnterpriseSso => "enterprise_sso",
            Self::Custom(s) => s.as_str(),
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name {
            "enterprise_waf" => Self::EnterpriseWaf,
            "cloud_fleet_connector" => Self::CloudFleetConnector,
            "media_optimizer" => Self::MediaOptimizer,
            "enterprise_sso" => Self::EnterpriseSso,
            other => Self::Custom(other.to_string()),
        }
    }
}

/// Signed claims inside a Vinnetou offline license key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicensePayload {
    pub license_id: String,
    pub customer_org: String,
    pub tier: LicenseTier,
    pub entitlements: Vec<String>,
    pub max_instances: u32,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Verified runtime license state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedLicense {
    pub payload: LicensePayload,
    pub fingerprint: String,
}

impl VerifiedLicense {
    /// Checks whether the verified license grants a given entitlement string.
    pub fn has_entitlement(&self, entitlement: &str) -> bool {
        self.payload
            .entitlements
            .iter()
            .any(|e| e == entitlement || e == "*")
    }
}

/// Offline Ed25519 signature verifier for Pro license keys and `.vpkg` plugin archives.
#[derive(Debug, Clone)]
pub struct OfflineLicenseVerifier {
    verifying_key: VerifyingKey,
}

impl OfflineLicenseVerifier {
    /// Constructs a verifier from a 32-byte raw Ed25519 public key.
    pub fn from_bytes(key_bytes: &[u8; 32]) -> Result<Self> {
        let verifying_key = VerifyingKey::from_bytes(key_bytes)
            .map_err(|e| VinnetouError::License(format!("Invalid Ed25519 public key: {e}")))?;
        Ok(Self { verifying_key })
    }

    /// Constructs a verifier from base64-encoded 32-byte public key material.
    pub fn from_base64(b64: &str) -> Result<Self> {
        let decoded = STANDARD
            .decode(b64.trim())
            .map_err(|e| VinnetouError::License(format!("Invalid base64 public key: {e}")))?;
        let bytes: [u8; 32] = decoded
            .try_into()
            .map_err(|_| VinnetouError::License("Ed25519 public key must be 32 bytes".into()))?;
        Self::from_bytes(&bytes)
    }

    /// Verifies a compact `VINNETOU-PRO-<payload_b64>.<sig_b64>` key completely offline.
    pub fn verify_license_key(&self, key_str: &str) -> Result<VerifiedLicense> {
        self.verify_license_key_at(key_str, Utc::now().timestamp())
    }

    /// Verifies a license key against an explicit Unix timestamp (useful for deterministic tests).
    pub fn verify_license_key_at(&self, key_str: &str, now_unix: i64) -> Result<VerifiedLicense> {
        let trimmed = key_str.trim();
        let body = trimmed.strip_prefix(LICENSE_PREFIX).ok_or_else(|| {
            VinnetouError::License(format!("License key must start with '{LICENSE_PREFIX}'"))
        })?;

        let (payload_b64, sig_b64) = body.split_once('.').ok_or_else(|| {
            VinnetouError::License("Malformed license key: missing '.' signature separator".into())
        })?;

        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|e| VinnetouError::License(format!("Invalid payload encoding: {e}")))?;

        let sig_bytes = URL_SAFE_NO_PAD
            .decode(sig_b64)
            .map_err(|e| VinnetouError::License(format!("Invalid signature encoding: {e}")))?;

        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| VinnetouError::License("Ed25519 signature must be 64 bytes".into()))?;
        let signature = Signature::from_bytes(&sig_arr);

        self.verifying_key
            .verify(&payload_bytes, &signature)
            .map_err(|_| VinnetouError::License("Ed25519 signature verification failed".into()))?;

        let payload: LicensePayload = serde_json::from_slice(&payload_bytes)
            .map_err(|e| VinnetouError::License(format!("Corrupt license payload JSON: {e}")))?;

        if payload.expires_at > 0 && now_unix > payload.expires_at {
            return Err(VinnetouError::License(format!(
                "License '{}' expired at timestamp {}",
                payload.license_id, payload.expires_at
            )));
        }

        if payload.issued_at > now_unix + 300 {
            return Err(VinnetouError::License(format!(
                "License '{}' issued_at timestamp is in the future",
                payload.license_id
            )));
        }

        let mut hasher = Sha256::new();
        hasher.update(&payload_bytes);
        let fingerprint = hex::encode(&hasher.finalize()[..12]);

        Ok(VerifiedLicense {
            payload,
            fingerprint,
        })
    }

    /// Verifies an arbitrary detached payload (e.g. `.vpkg` digest/manifest bytes) against a base64 signature.
    pub fn verify_detached_signature(&self, message: &[u8], signature_b64: &str) -> Result<()> {
        let sig_bytes = STANDARD
            .decode(signature_b64.trim())
            .or_else(|_| URL_SAFE_NO_PAD.decode(signature_b64.trim()))
            .map_err(|e| VinnetouError::License(format!("Invalid detached signature b64: {e}")))?;

        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| VinnetouError::License("Ed25519 signature must be 64 bytes".into()))?;
        let signature = Signature::from_bytes(&sig_arr);

        self.verifying_key.verify(message, &signature).map_err(|_| {
            VinnetouError::License("Detached Ed25519 package signature mismatch".into())
        })
    }

    /// Returns the public key bytes encoded in standard base64.
    pub fn public_key_base64(&self) -> String {
        STANDARD.encode(self.verifying_key.to_bytes())
    }
}

/// Offline Ed25519 signer for generating Pro license keys and signing `.vpkg` plugin packages.
#[derive(Clone)]
pub struct LicenseSigner {
    signing_key: SigningKey,
}

impl LicenseSigner {
    /// Generates a fresh Ed25519 keypair using OS CSPRNG.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        Self { signing_key }
    }

    /// Restores a signer from a 32-byte Ed25519 private seed.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    /// Returns the corresponding offline verifier.
    pub fn verifier(&self) -> OfflineLicenseVerifier {
        OfflineLicenseVerifier {
            verifying_key: self.signing_key.verifying_key(),
        }
    }

    /// Signs a `LicensePayload` into a `VINNETOU-PRO-...` license token.
    pub fn sign_license(&self, payload: &LicensePayload) -> Result<String> {
        let payload_bytes = serde_json::to_vec(payload)
            .map_err(|e| VinnetouError::Serialization(e.to_string()))?;
        let signature = self.signing_key.sign(&payload_bytes);
        let payload_b64 = URL_SAFE_NO_PAD.encode(&payload_bytes);
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        Ok(format!("{LICENSE_PREFIX}{payload_b64}.{sig_b64}"))
    }

    /// Signs arbitrary `.vpkg` bytes and returns a standard base64 Ed25519 signature.
    pub fn sign_detached(&self, message: &[u8]) -> String {
        let sig = self.signing_key.sign(message);
        STANDARD.encode(sig.to_bytes())
    }

    /// Exports the 32-byte private key seed as standard base64.
    pub fn secret_seed_base64(&self) -> String {
        STANDARD.encode(self.signing_key.to_bytes())
    }
}
