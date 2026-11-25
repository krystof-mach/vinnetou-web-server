#![forbid(unsafe_code)]
//! Bring-your-own PEM/DER certificate loading, mTLS client CA parsing, and `notify` hot-reload watcher.

use chrono::{DateTime, TimeZone, Utc};
use der::Decode;
use notify::{Event, RecommendedWatcher, RecursiveMode, Watcher};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use sha2::{Digest, Sha256};
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::mpsc;
use vinnetou_core::{Result, VinnetouError};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::Certificate;

/// Parsed TLS certificate identity ready for `rustls` SNI serving and GUI inspection.
#[derive(Clone)]
pub struct LoadedTlsIdentity {
    pub certified_key: Arc<CertifiedKey>,
    pub domains: Vec<String>,
    pub issuer: String,
    pub not_before: DateTime<Utc>,
    pub not_after: DateTime<Utc>,
    pub sha256_fingerprint: String,
}

impl std::fmt::Debug for LoadedTlsIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoadedTlsIdentity")
            .field("domains", &self.domains)
            .field("issuer", &self.issuer)
            .field("not_after", &self.not_after)
            .field("sha256_fingerprint", &self.sha256_fingerprint)
            .finish()
    }
}

/// Loads a PEM-encoded certificate chain and private key from files on disk.
pub fn load_certified_key_from_files(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<LoadedTlsIdentity> {
    let cert_bytes = std::fs::read(cert_path.as_ref()).map_err(|e| {
        VinnetouError::Tls(format!(
            "Unable to read cert file '{}': {e}",
            cert_path.as_ref().display()
        ))
    })?;
    let key_bytes = std::fs::read(key_path.as_ref()).map_err(|e| {
        VinnetouError::Tls(format!(
            "Unable to read key file '{}': {e}",
            key_path.as_ref().display()
        ))
    })?;
    load_certified_key_from_pem(&cert_bytes, &key_bytes)
}

/// Parses PEM certificate chain and PKCS#8 / SEC1 / PKCS#1 private key bytes using `rustls-rustcrypto`.
pub fn load_certified_key_from_pem(cert_pem: &[u8], key_pem: &[u8]) -> Result<LoadedTlsIdentity> {
    let mut cert_reader = BufReader::new(cert_pem);
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut cert_reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| VinnetouError::Tls(format!("Failed to parse PEM certificates: {e}")))?;

    if certs.is_empty() {
        return Err(VinnetouError::Tls(
            "Certificate PEM contains zero certificates".into(),
        ));
    }

    let mut key_reader = BufReader::new(key_pem);
    let key_der: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut key_reader)
        .map_err(|e| VinnetouError::Tls(format!("Failed to parse private key PEM: {e}")))?
        .ok_or_else(|| VinnetouError::Tls("Private key PEM contains no recognized key".into()))?;

    let provider = rustls_rustcrypto::provider();
    let signing_key = provider
        .key_provider
        .load_private_key(key_der)
        .map_err(|e| VinnetouError::Tls(format!("Failed to load private key into rustls: {e}")))?;

    let leaf_der = certs[0].as_ref();
    let (domains, issuer, not_before, not_after) = extract_x509_metadata(leaf_der);

    let mut hasher = Sha256::new();
    hasher.update(leaf_der);
    let sha256_fingerprint = hex::encode(hasher.finalize());

    let certified_key = Arc::new(CertifiedKey::new(certs, signing_key));
    Ok(LoadedTlsIdentity {
        certified_key,
        domains,
        issuer,
        not_before,
        not_after,
        sha256_fingerprint,
    })
}

/// Loads optional mTLS client Root CA certificates into a `rustls::RootCertStore`.
pub fn load_client_ca_store(client_ca_path: impl AsRef<Path>) -> Result<rustls::RootCertStore> {
    let bytes = std::fs::read(client_ca_path.as_ref())?;
    let mut reader = BufReader::new(bytes.as_slice());
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| VinnetouError::Tls(format!("Client CA PEM parse error: {e}")))?;

    let mut store = rustls::RootCertStore::empty();
    for cert in certs {
        store
            .add(cert)
            .map_err(|e| VinnetouError::Tls(format!("Failed to add client CA cert: {e}")))?;
    }
    Ok(store)
}

/// Starts a filesystem watcher over custom certificate files and emits changed paths over an async channel.
pub fn spawn_cert_file_watcher(
    paths: Vec<PathBuf>,
) -> Result<(RecommendedWatcher, mpsc::UnboundedReceiver<PathBuf>)> {
    let (tx, rx) = mpsc::unbounded_channel();
    let mut watcher = notify::recommended_watcher(move |res: std::result::Result<Event, notify::Error>| {
        if let Ok(event) = res {
            if event.kind.is_modify() || event.kind.is_create() {
                for p in event.paths {
                    let _ = tx.send(p);
                }
            }
        }
    })
    .map_err(|e| VinnetouError::Tls(format!("Failed to initialize cert watcher: {e}")))?;

    for path in paths {
        let target = path.parent().unwrap_or(path.as_path());
        if target.exists() {
            watcher
                .watch(target, RecursiveMode::NonRecursive)
                .map_err(|e| VinnetouError::Tls(format!("Failed to watch '{}': {e}", target.display())))?;
        }
    }

    Ok((watcher, rx))
}

fn extract_x509_metadata(der_bytes: &[u8]) -> (Vec<String>, String, DateTime<Utc>, DateTime<Utc>) {
    let Ok(cert) = Certificate::from_der(der_bytes) else {
        let now = Utc::now();
        return (Vec::new(), "Unknown".into(), now, now);
    };

    let issuer = cert.tbs_certificate.issuer.to_string();
    let nb = time_to_utc(&cert.tbs_certificate.validity.not_before);
    let na = time_to_utc(&cert.tbs_certificate.validity.not_after);

    let mut domains = Vec::new();
    if let Some(exts) = &cert.tbs_certificate.extensions {
        for ext in exts.iter() {
            // id-ce-subjectAltName = 2.5.29.17
            if ext.extn_id == const_oid::ObjectIdentifier::new_unwrap("2.5.29.17") {
                if let Ok(san) = SubjectAltName::from_der(ext.extn_value.as_bytes()) {
                    for gn in san.0 {
                        match gn {
                            GeneralName::DnsName(dns) => domains.push(dns.to_string()),
                            GeneralName::IpAddress(ip) => {
                                let b = ip.as_bytes();
                                if b.len() == 4 {
                                    domains.push(
                                        std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string(),
                                    );
                                } else if b.len() == 16 {
                                    let arr: [u8; 16] = b.try_into().unwrap_or([0; 16]);
                                    domains.push(std::net::Ipv6Addr::from(arr).to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    (domains, issuer, nb, na)
}

fn time_to_utc(t: &x509_cert::time::Time) -> DateTime<Utc> {
    let secs = t.to_unix_duration().as_secs() as i64;
    Utc.timestamp_opt(secs, 0).single().unwrap_or_else(Utc::now)
}
