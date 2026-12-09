#![forbid(unsafe_code)]
//! Pure-Rust X.509v3 Local Root CA and dynamic SAN leaf certificate generator (`tls.mode = "local"`),
//! plus OS trust store installer (`vinnetou trust` / `vinnetou untrust`).

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use dashmap::DashMap;
use der::asn1::{Ia5String, OctetString};
use der::pem::LineEnding;
use der::{DecodePem, Encode, EncodePem};
use p256::ecdsa::{SigningKey, VerifyingKey};
use pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rand::rngs::OsRng;
use rand::RngCore;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spki::SubjectPublicKeyInfoOwned;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::Arc;
use vinnetou_config::LocalCaConfig;
use vinnetou_core::{Result, VinnetouError};
use x509_cert::builder::{Builder, CertificateBuilder, Profile};
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::time::Validity;
use x509_cert::Certificate;

/// Cached leaf certificate bundle ready for `rustls` SNI handshakes.
#[derive(Clone)]
pub struct GeneratedLeafBundle {
    pub certified_key: Arc<CertifiedKey>,
    pub cert_pem: String,
    pub key_pem: String,
    pub domains: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub sha256_fingerprint: String,
}

/// Manages the local Vinnetou Root CA and issues SAN leaf certificates dynamically in pure Rust.
pub struct LocalCaManager {
    config: LocalCaConfig,
    ca_cert: Certificate,
    ca_cert_pem: String,
    ca_key: SigningKey,
    leaf_cache: DashMap<String, GeneratedLeafBundle>,
}

impl std::fmt::Debug for LocalCaManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalCaManager")
            .field("storage_dir", &self.config.storage_dir)
            .field("common_name", &self.config.common_name)
            .field("cached_leaves", &self.leaf_cache.len())
            .finish()
    }
}

impl LocalCaManager {
    /// Loads an existing Root CA from `config.storage_dir` or generates and persists a new one.
    pub fn load_or_init(config: LocalCaConfig) -> Result<Self> {
        let dir = Path::new(&config.storage_dir);
        std::fs::create_dir_all(dir)?;

        let cert_path = dir.join("root-ca.pem");
        let key_path = dir.join("root-ca-key.pem");

        if cert_path.exists() && key_path.exists() {
            let cert_pem = std::fs::read_to_string(&cert_path)?;
            let key_pem = std::fs::read_to_string(&key_path)?;
            let ca_cert = Certificate::from_pem(&cert_pem).map_err(|e| {
                VinnetouError::Tls(format!("Failed to parse stored Root CA cert: {e}"))
            })?;
            let ca_key = SigningKey::from_pkcs8_pem(&key_pem).map_err(|e| {
                VinnetouError::Tls(format!("Failed to parse stored Root CA key: {e}"))
            })?;

            return Ok(Self {
                config,
                ca_cert,
                ca_cert_pem: cert_pem,
                ca_key,
                leaf_cache: DashMap::new(),
            });
        }

        let (ca_cert, ca_cert_pem, ca_key, ca_key_pem) = Self::generate_root_ca(&config)?;
        std::fs::write(&cert_path, ca_cert_pem.as_bytes())?;
        write_private_key_secure(&key_path, ca_key_pem.as_bytes())?;

        Ok(Self {
            config,
            ca_cert,
            ca_cert_pem,
            ca_key,
            leaf_cache: DashMap::new(),
        })
    }

    fn generate_root_ca(
        config: &LocalCaConfig,
    ) -> Result<(Certificate, String, SigningKey, String)> {
        let ca_key = SigningKey::random(&mut OsRng);
        let verifying: VerifyingKey = *ca_key.verifying_key();
        let spki = SubjectPublicKeyInfoOwned::from_key(verifying)
            .map_err(|e| VinnetouError::Tls(format!("SPKI encode error: {e}")))?;

        let subject_str = format!(
            "CN={},O={}",
            escape_rdn(&config.common_name),
            escape_rdn(&config.organization)
        );
        let subject = Name::from_str(&subject_str)
            .map_err(|e| VinnetouError::Tls(format!("Invalid CA subject '{subject_str}': {e}")))?;

        let serial = random_serial()?;
        let validity = Validity::from_now(std::time::Duration::from_secs(
            u64::from(config.validity_days.max(30)) * 86_400,
        ))
        .map_err(|e| VinnetouError::Tls(format!("Invalid CA validity: {e}")))?;

        let builder = CertificateBuilder::new(
            Profile::Root,
            serial,
            validity,
            subject,
            spki,
            &ca_key,
        )
        .map_err(|e| VinnetouError::Tls(format!("CA builder init failed: {e}")))?;

        let cert = builder
            .build::<p256::ecdsa::DerSignature>()
            .map_err(|e| VinnetouError::Tls(format!("CA certificate signing failed: {e}")))?;

        let cert_pem = cert
            .to_pem(LineEnding::LF)
            .map_err(|e| VinnetouError::Tls(format!("CA PEM encode error: {e}")))?;
        let key_pem = ca_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| VinnetouError::Tls(format!("CA key PEM encode error: {e}")))?
            .to_string();

        Ok((cert, cert_pem, ca_key, key_pem))
    }

    /// Returns the filesystem path to the Local Root CA PEM file.
    pub fn ca_cert_path(&self) -> PathBuf {
        Path::new(&self.config.storage_dir).join("root-ca.pem")
    }

    /// Returns the Root CA certificate in PEM format for download/export in Web GUI.
    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    /// Issues (or returns cached) SAN leaf certificate signed by this Local Root CA.
    pub fn issue_or_get_leaf(&self, primary_domain: &str, extra_sans: &[String]) -> Result<GeneratedLeafBundle> {
        let cache_key = primary_domain.to_ascii_lowercase();
        if let Some(existing) = self.leaf_cache.get(&cache_key) {
            if existing.not_after > Utc::now() + ChronoDuration::days(7) {
                return Ok(existing.clone());
            }
        }

        let mut all_sans = Vec::new();
        all_sans.push(primary_domain.to_string());
        for s in extra_sans {
            if !all_sans.iter().any(|x| x.eq_ignore_ascii_case(s)) {
                all_sans.push(s.clone());
            }
        }
        if primary_domain.eq_ignore_ascii_case("localhost") {
            if !all_sans.iter().any(|s| s == "127.0.0.1") {
                all_sans.push("127.0.0.1".to_string());
            }
            if !all_sans.iter().any(|s| s == "::1") {
                all_sans.push("::1".to_string());
            }
        }

        let leaf_key = SigningKey::random(&mut OsRng);
        let leaf_verifying = *leaf_key.verifying_key();
        let spki = SubjectPublicKeyInfoOwned::from_key(leaf_verifying)
            .map_err(|e| VinnetouError::Tls(format!("Leaf SPKI error: {e}")))?;

        let subject = Name::from_str(&format!("CN={}", escape_rdn(primary_domain)))
            .map_err(|e| VinnetouError::Tls(format!("Invalid leaf CN '{primary_domain}': {e}")))?;

        let serial = random_serial()?;
        let now = Utc::now();
        let validity_days = 365u32;
        let validity = Validity::from_now(std::time::Duration::from_secs(
            u64::from(validity_days) * 86_400,
        ))
        .map_err(|e| VinnetouError::Tls(format!("Leaf validity error: {e}")))?;

        let mut builder = CertificateBuilder::new(
            Profile::Leaf {
                issuer: self.ca_cert.tbs_certificate.subject.clone(),
                enable_key_agreement: false,
                enable_key_encipherment: false,
            },
            serial,
            validity,
            subject,
            spki,
            &self.ca_key,
        )
        .map_err(|e| VinnetouError::Tls(format!("Leaf builder error: {e}")))?;

        let mut san_names = Vec::with_capacity(all_sans.len());
        for entry in &all_sans {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                let bytes = match ip {
                    IpAddr::V4(v4) => v4.octets().to_vec(),
                    IpAddr::V6(v6) => v6.octets().to_vec(),
                };
                let oct = OctetString::new(bytes)
                    .map_err(|e| VinnetouError::Tls(format!("IP SAN error: {e}")))?;
                san_names.push(GeneralName::IpAddress(oct));
            } else {
                let ia5 = Ia5String::new(entry.as_str())
                    .map_err(|e| VinnetouError::Tls(format!("DNS SAN '{entry}' error: {e}")))?;
                san_names.push(GeneralName::DnsName(ia5));
            }
        }
        builder
            .add_extension(&SubjectAltName(san_names))
            .map_err(|e| VinnetouError::Tls(format!("Failed to attach SAN extension: {e}")))?;

        // Profile::Leaf already inserts KeyUsage; adding it again violates RFC 5280 §4.2.
        // id-kp-serverAuth = 1.3.6.1.5.5.7.3.1
        let server_auth_oid = const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.1");
        builder
            .add_extension(&ExtendedKeyUsage(vec![server_auth_oid]))
            .map_err(|e| VinnetouError::Tls(format!("ExtendedKeyUsage error: {e}")))?;

        let leaf_cert = builder
            .build::<p256::ecdsa::DerSignature>()
            .map_err(|e| VinnetouError::Tls(format!("Leaf cert signing failed: {e}")))?;

        let leaf_der = leaf_cert
            .to_der()
            .map_err(|e| VinnetouError::Tls(format!("Leaf DER error: {e}")))?;
        let ca_der = self
            .ca_cert
            .to_der()
            .map_err(|e| VinnetouError::Tls(format!("CA DER error: {e}")))?;

        let cert_pem = leaf_cert
            .to_pem(LineEnding::LF)
            .map_err(|e| VinnetouError::Tls(format!("Leaf PEM error: {e}")))?;
        let key_pkcs8 = leaf_key
            .to_pkcs8_der()
            .map_err(|e| VinnetouError::Tls(format!("Leaf PKCS#8 DER error: {e}")))?;
        let key_pem = leaf_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|e| VinnetouError::Tls(format!("Leaf key PEM error: {e}")))?
            .to_string();

        let provider = rustls_rustcrypto::provider();
        let signing_key = provider
            .key_provider
            .load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                key_pkcs8.as_bytes().to_vec(),
            )))
            .map_err(|e| VinnetouError::Tls(format!("rustls private key load error: {e}")))?;

        let cert_chain = vec![
            CertificateDer::from(leaf_der.clone()),
            CertificateDer::from(ca_der),
        ];
        let certified_key = Arc::new(CertifiedKey::new(cert_chain, signing_key));

        let mut hasher = Sha256::new();
        hasher.update(&leaf_der);
        let sha256_fingerprint = hex::encode(hasher.finalize());

        let bundle = GeneratedLeafBundle {
            certified_key,
            cert_pem,
            key_pem,
            domains: all_sans,
            not_before: now,
            not_after: now + ChronoDuration::days(i64::from(validity_days)),
            sha256_fingerprint,
        };

        self.leaf_cache.insert(cache_key, bundle.clone());
        Ok(bundle)
    }

    pub fn config(&self) -> &LocalCaConfig {
        &self.config
    }
}

/// Result of OS trust store installation or removal (`vinnetou trust` / `vinnetou untrust`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrustInstallOutcome {
    pub os: String,
    pub executed: bool,
    pub message: String,
    pub command_ran: String,
}

/// Installs or removes the Vinnetou Local Root CA in the host OS trust store.
pub struct TrustStoreInstaller;

impl TrustStoreInstaller {
    /// Installs the Root CA certificate into the OS/browser trust store.
    pub fn install_local_ca(ca_cert_path: &Path) -> Result<TrustInstallOutcome> {
        let abs = std::fs::canonicalize(ca_cert_path).unwrap_or_else(|_| ca_cert_path.to_path_buf());
        let path_str = abs.to_string_lossy().to_string();

        if cfg!(target_os = "windows") {
            let output = Command::new("certutil")
                .args(["-user", "-addstore", "Root", &path_str])
                .output();
            match output {
                Ok(out) if out.status.success() => Ok(TrustInstallOutcome {
                    os: "windows".into(),
                    executed: true,
                    message: "Installed Vinnetou Root CA into Windows CurrentUser Root store".into(),
                    command_ran: format!("certutil -user -addstore Root \"{path_str}\""),
                }),
                Ok(out) => Ok(TrustInstallOutcome {
                    os: "windows".into(),
                    executed: false,
                    message: format!(
                        "certutil exited with {}: {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr)
                    ),
                    command_ran: format!("certutil -user -addstore Root \"{path_str}\""),
                }),
                Err(e) => Err(VinnetouError::Tls(format!("Failed to launch certutil: {e}"))),
            }
        } else if cfg!(target_os = "macos") {
            let output = Command::new("security")
                .args([
                    "add-trusted-cert",
                    "-d",
                    "-r",
                    "trustRoot",
                    "-k",
                    "/Library/Keychains/System.keychain",
                    &path_str,
                ])
                .output();
            match output {
                Ok(out) if out.status.success() => Ok(TrustInstallOutcome {
                    os: "macos".into(),
                    executed: true,
                    message: "Installed Vinnetou Root CA into macOS System Keychain".into(),
                    command_ran: format!(
                        "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"{path_str}\""
                    ),
                }),
                Ok(out) => Ok(TrustInstallOutcome {
                    os: "macos".into(),
                    executed: false,
                    message: format!(
                        "security command failed ({}): {}",
                        out.status,
                        String::from_utf8_lossy(&out.stderr)
                    ),
                    command_ran: format!(
                        "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"{path_str}\""
                    ),
                }),
                Err(e) => Err(VinnetouError::Tls(format!("Failed to run security tool: {e}"))),
            }
        } else {
            // Linux: copy to /usr/local/share/ca-certificates/vinnetou-root-ca.crt & update-ca-certificates
            let debian_dst = Path::new("/usr/local/share/ca-certificates/vinnetou-root-ca.crt");
            if let Ok(()) = std::fs::copy(&abs, debian_dst).map(|_| ()) {
                if let Ok(out) = Command::new("update-ca-certificates").output() {
                    if out.status.success() {
                        return Ok(TrustInstallOutcome {
                            os: "linux".into(),
                            executed: true,
                            message: "Installed Vinnetou Root CA via update-ca-certificates".into(),
                            command_ran: "update-ca-certificates".into(),
                        });
                    }
                }
            }
            Ok(TrustInstallOutcome {
                os: "linux".into(),
                executed: false,
                message: "Root privileges required to modify system CA bundle; run the printed command with sudo".into(),
                command_ran: format!(
                    "sudo cp \"{path_str}\" /usr/local/share/ca-certificates/vinnetou-root-ca.crt && sudo update-ca-certificates"
                ),
            })
        }
    }

    /// Removes the Vinnetou Root CA from the OS trust store.
    pub fn uninstall_local_ca(common_name: &str) -> Result<TrustInstallOutcome> {
        if cfg!(target_os = "windows") {
            let output = Command::new("certutil")
                .args(["-user", "-delstore", "Root", common_name])
                .output();
            match output {
                Ok(out) if out.status.success() => Ok(TrustInstallOutcome {
                    os: "windows".into(),
                    executed: true,
                    message: format!("Removed '{common_name}' from Windows CurrentUser Root store"),
                    command_ran: format!("certutil -user -delstore Root \"{common_name}\""),
                }),
                Ok(out) => Ok(TrustInstallOutcome {
                    os: "windows".into(),
                    executed: false,
                    message: String::from_utf8_lossy(&out.stdout).to_string(),
                    command_ran: format!("certutil -user -delstore Root \"{common_name}\""),
                }),
                Err(e) => Err(VinnetouError::Tls(format!("Failed to run certutil: {e}"))),
            }
        } else if cfg!(target_os = "macos") {
            Ok(TrustInstallOutcome {
                os: "macos".into(),
                executed: false,
                message: "Run security delete-certificate with admin privileges".into(),
                command_ran: format!("sudo security delete-certificate -c \"{common_name}\""),
            })
        } else {
            let debian_dst = Path::new("/usr/local/share/ca-certificates/vinnetou-root-ca.crt");
            if debian_dst.exists() && std::fs::remove_file(debian_dst).is_ok() {
                let _ = Command::new("update-ca-certificates").output();
                return Ok(TrustInstallOutcome {
                    os: "linux".into(),
                    executed: true,
                    message: "Removed Vinnetou Root CA from system store".into(),
                    command_ran: "rm /usr/local/share/ca-certificates/vinnetou-root-ca.crt && update-ca-certificates".into(),
                });
            }
            Ok(TrustInstallOutcome {
                os: "linux".into(),
                executed: false,
                message: "Run removal command with sudo".into(),
                command_ran: "sudo rm -f /usr/local/share/ca-certificates/vinnetou-root-ca.crt && sudo update-ca-certificates".into(),
            })
        }
    }

    /// Returns copy-paste OS instructions for trusting the Local Root CA.
    pub fn manual_instructions(ca_cert_path: &Path) -> String {
        let p = ca_cert_path.display();
        format!(
            "Windows (User Store): certutil -user -addstore Root \"{p}\"\n\
             Linux (Debian/Ubuntu): sudo cp \"{p}\" /usr/local/share/ca-certificates/vinnetou-root-ca.crt && sudo update-ca-certificates\n\
             Linux (Fedora/RHEL):   sudo cp \"{p}\" /etc/pki/ca-trust/source/anchors/vinnetou-root-ca.crt && sudo update-ca-trust\n\
             macOS (Keychain):      sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain \"{p}\""
        )
    }
}

fn random_serial() -> Result<SerialNumber> {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes[0] &= 0x7F;
    bytes[0] |= 0x01;
    SerialNumber::new(&bytes).map_err(|e| VinnetouError::Tls(format!("Serial number error: {e}")))
}

fn escape_rdn(val: &str) -> String {
    val.replace(',', "\\,")
}

pub(crate) fn write_private_key_secure(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(())
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, bytes)
    }
}
