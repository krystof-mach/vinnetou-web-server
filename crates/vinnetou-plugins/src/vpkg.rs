#![forbid(unsafe_code)]
//! Self-contained `.vpkg` plugin archive builder, parser, SHA-256 integrity check,
//! and offline Ed25519 signature + Commercial Pro entitlement verifier.

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use vinnetou_core::{LicenseSigner, OfflineLicenseVerifier, Result, VerifiedLicense, VinnetouError};
use vinnetou_sdk::{LicenseTier, PluginManifest};

/// Wire format of a `.vpkg` self-contained Vinnetou plugin package.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VpkgPackage {
    pub magic: String,
    pub manifest: PluginManifest,
    pub payload_b64: String,
    pub sha256_digest: String,
    #[serde(default)]
    pub signature_b64: Option<String>,
}

/// Verified, unpacked `.vpkg` ready for runtime loading.
#[derive(Debug, Clone)]
pub struct UnpackedVpkg {
    pub manifest: PluginManifest,
    pub payload_bytes: Vec<u8>,
    pub sha256_digest: String,
    pub signature_verified: bool,
}

/// Computes canonical SHA-256 digest over manifest metadata and binary/script payload.
pub fn compute_vpkg_digest(manifest: &PluginManifest, payload_bytes: &[u8]) -> Result<String> {
    let manifest_json = serde_json::to_vec(manifest)
        .map_err(|e| VinnetouError::Serialization(e.to_string()))?;
    let mut hasher = Sha256::new();
    hasher.update(&manifest_json);
    hasher.update(b"::");
    hasher.update(payload_bytes);
    Ok(hex::encode(hasher.finalize()))
}

/// Packages a `PluginManifest` and `.wasm`/`.lua` payload into a signed or unsigned `.vpkg` archive.
pub fn build_vpkg(
    manifest: &PluginManifest,
    payload_bytes: &[u8],
    signer: Option<&LicenseSigner>,
) -> Result<VpkgPackage> {
    let digest = compute_vpkg_digest(manifest, payload_bytes)?;
    let signature_b64 = signer.map(|s| s.sign_detached(digest.as_bytes()));
    Ok(VpkgPackage {
        magic: "VPKG1".to_string(),
        manifest: manifest.clone(),
        payload_b64: STANDARD.encode(payload_bytes),
        sha256_digest: digest,
        signature_b64,
    })
}

/// Writes a `.vpkg` package to disk.
pub fn write_vpkg_file(path: impl AsRef<Path>, pkg: &VpkgPackage) -> Result<()> {
    let json = serde_json::to_vec_pretty(pkg)
        .map_err(|e| VinnetouError::Serialization(e.to_string()))?;
    if let Some(parent) = path.as_ref().parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, json)?;
    Ok(())
}

/// Reads and verifies a `.vpkg` package from disk.
pub fn load_vpkg_file(
    path: impl AsRef<Path>,
    verifier: Option<&OfflineLicenseVerifier>,
    active_license: Option<&VerifiedLicense>,
) -> Result<UnpackedVpkg> {
    let raw = std::fs::read(path.as_ref())?;
    parse_and_verify_vpkg(&raw, verifier, active_license)
}

/// Parses `.vpkg` bytes, validates SHA-256 digest, verifies Ed25519 signature (if present/required),
/// and enforces Pro license entitlements when `license_tier == CommercialPro`.
pub fn parse_and_verify_vpkg(
    raw: &[u8],
    verifier: Option<&OfflineLicenseVerifier>,
    active_license: Option<&VerifiedLicense>,
) -> Result<UnpackedVpkg> {
    let pkg: VpkgPackage = serde_json::from_slice(raw)
        .map_err(|e| VinnetouError::Plugin(format!("Invalid .vpkg archive format: {e}")))?;
    if pkg.magic != "VPKG1" {
        return Err(VinnetouError::Plugin(format!(
            "Unsupported .vpkg magic '{}'",
            pkg.magic
        )));
    }

    let payload_bytes = STANDARD
        .decode(pkg.payload_b64.trim())
        .map_err(|e| VinnetouError::Plugin(format!("Corrupt .vpkg base64 payload: {e}")))?;

    let computed_digest = compute_vpkg_digest(&pkg.manifest, &payload_bytes)?;
    if computed_digest != pkg.sha256_digest {
        return Err(VinnetouError::Plugin(format!(
            "SHA-256 integrity mismatch for plugin '{}'",
            pkg.manifest.id
        )));
    }

    let mut signature_verified = false;
    if let Some(v) = verifier {
        let sig = pkg.signature_b64.as_deref().ok_or_else(|| {
            VinnetouError::Plugin(format!(
                "Plugin '{}' is unsigned while signature verification is enabled",
                pkg.manifest.id
            ))
        })?;
        v.verify_detached_signature(pkg.sha256_digest.as_bytes(), sig)?;
        signature_verified = true;
    }

    if pkg.manifest.license_tier == LicenseTier::CommercialPro {
        let lic = active_license.ok_or_else(|| {
            VinnetouError::License(format!(
                "Commercial Pro plugin '{}' requires an active Vinnetou Pro license",
                pkg.manifest.id
            ))
        })?;
        for ent in &pkg.manifest.required_entitlements {
            if !lic.has_entitlement(ent) {
                return Err(VinnetouError::License(format!(
                    "Active license '{}' lacks required entitlement '{}' for plugin '{}'",
                    lic.payload.license_id, ent, pkg.manifest.id
                )));
            }
        }
    }

    Ok(UnpackedVpkg {
        manifest: pkg.manifest,
        payload_bytes,
        sha256_digest: pkg.sha256_digest,
        signature_verified,
    })
}
