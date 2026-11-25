#![forbid(unsafe_code)]
//! Universal SNI Certificate Resolver, certificate inventory, and `rustls` ServerConfig builder.

use crate::acme::AcmeManager;
use crate::custom_tls::{load_certified_key_from_files, load_client_ca_store, LoadedTlsIdentity};
use crate::local_ca::LocalCaManager;
use arc_swap::ArcSwap;
use chrono::{DateTime, Utc};
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;
use vinnetou_config::{TlsMode, TlsVersion, VinnetouConfig};
use vinnetou_core::{Result, VinnetouError};

/// Live certificate status record displayed in the Web GUI TLS Manager and CLI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateStatusEntry {
    pub vhost_id: String,
    pub domains: Vec<String>,
    pub mode: TlsMode,
    pub issuer: String,
    pub not_before: Option<DateTime<Utc>>,
    pub not_after: Option<DateTime<Utc>>,
    pub days_remaining: Option<i64>,
    pub sha256_fingerprint: Option<String>,
    pub trusted: bool,
    pub status_note: String,
}

#[derive(Default)]
struct TlsRoutingTable {
    exact: HashMap<String, Arc<CertifiedKey>>,
    wildcards: Vec<(String, Arc<CertifiedKey>)>,
    vhost_modes: HashMap<String, TlsMode>,
    vhost_sans: HashMap<String, Vec<String>>,
    inventory: Vec<CertificateStatusEntry>,
    default_key: Option<Arc<CertifiedKey>>,
}

/// Lock-free dynamic SNI resolver backing all HTTPS listeners (`Auto`, `Local`, `Custom`, `Off`).
pub struct DynamicSniResolver {
    table: ArcSwap<TlsRoutingTable>,
    local_ca: Arc<LocalCaManager>,
    acme: Arc<AcmeManager>,
}

impl std::fmt::Debug for DynamicSniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicSniResolver")
            .field("local_ca", &self.local_ca)
            .finish()
    }
}

impl DynamicSniResolver {
    /// Builds a resolver from `VinnetouConfig` and provisions initial local/custom/ACME certs.
    pub fn from_config(config: &VinnetouConfig) -> Result<Self> {
        let local_ca = Arc::new(LocalCaManager::load_or_init(config.tls.local_ca.clone())?);
        let acme = Arc::new(AcmeManager::new(config.tls.acme.clone())?);
        let resolver = Self {
            table: ArcSwap::from_pointee(TlsRoutingTable::default()),
            local_ca,
            acme,
        };
        resolver.reload_from_config(config)?;
        Ok(resolver)
    }

    /// Rebuilds the SNI routing table atomically without dropping active TLS connections.
    pub fn reload_from_config(&self, config: &VinnetouConfig) -> Result<()> {
        let mut next = TlsRoutingTable::default();

        for vhost in &config.vhosts {
            let effective_tls = vhost.tls.as_ref().unwrap_or(&config.tls);
            match effective_tls.mode {
                TlsMode::Off => {
                    next.inventory.push(CertificateStatusEntry {
                        vhost_id: vhost.id.clone(),
                        domains: vhost.domains.clone(),
                        mode: TlsMode::Off,
                        issuer: "Plain HTTP (TLS disabled)".into(),
                        not_before: None,
                        not_after: None,
                        days_remaining: None,
                        sha256_fingerprint: None,
                        trusted: false,
                        status_note: "TLS disabled for this virtual host".into(),
                    });
                }
                TlsMode::Local => {
                    let primary = vhost
                        .domains
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "localhost".to_string());
                    let leaf = self.local_ca.issue_or_get_leaf(&primary, &vhost.domains)?;
                    for d in &vhost.domains {
                        let lower = d.to_ascii_lowercase();
                        next.vhost_modes.insert(lower.clone(), TlsMode::Local);
                        next.vhost_sans.insert(lower.clone(), vhost.domains.clone());
                        Self::insert_cert(&mut next, &lower, leaf.certified_key.clone());
                    }
                    if next.default_key.is_none() {
                        next.default_key = Some(leaf.certified_key.clone());
                    }
                    let days = (leaf.not_after - Utc::now()).num_days();
                    next.inventory.push(CertificateStatusEntry {
                        vhost_id: vhost.id.clone(),
                        domains: leaf.domains.clone(),
                        mode: TlsMode::Local,
                        issuer: config.tls.local_ca.common_name.clone(),
                        not_before: Some(leaf.not_before),
                        not_after: Some(leaf.not_after),
                        days_remaining: Some(days),
                        sha256_fingerprint: Some(leaf.sha256_fingerprint),
                        trusted: true,
                        status_note: "Signed by Vinnetou Local Root CA (run 'vinnetou trust' to install in OS)".into(),
                    });
                }
                TlsMode::Custom => {
                    let cert_opt = effective_tls.custom.cert_file.as_deref();
                    let key_opt = effective_tls.custom.key_file.as_deref();
                    if let (Some(cert_p), Some(key_p)) = (cert_opt, key_opt) {
                        match load_certified_key_from_files(cert_p, key_p) {
                            Ok(identity) => {
                                Self::register_loaded_identity(
                                    &mut next,
                                    &vhost.id,
                                    &vhost.domains,
                                    TlsMode::Custom,
                                    identity,
                                    "Custom PEM certificate loaded",
                                );
                            }
                            Err(e) => {
                                next.inventory.push(CertificateStatusEntry {
                                    vhost_id: vhost.id.clone(),
                                    domains: vhost.domains.clone(),
                                    mode: TlsMode::Custom,
                                    issuer: "Unavailable".into(),
                                    not_before: None,
                                    not_after: None,
                                    days_remaining: None,
                                    sha256_fingerprint: None,
                                    trusted: false,
                                    status_note: format!("Failed to load custom cert: {e}"),
                                });
                            }
                        }
                    }
                }
                TlsMode::Auto => {
                    let primary = vhost
                        .domains
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "localhost".to_string());
                    if let Some(identity) = self.acme.get_certificate(&primary) {
                        Self::register_loaded_identity(
                            &mut next,
                            &vhost.id,
                            &vhost.domains,
                            TlsMode::Auto,
                            identity,
                            "Active ACME certificate",
                        );
                    } else {
                        // Serve a temporary local cert until ACME HTTP-01/ALPN-01 completes
                        let fallback = self.local_ca.issue_or_get_leaf(&primary, &vhost.domains)?;
                        for d in &vhost.domains {
                            Self::insert_cert(
                                &mut next,
                                &d.to_ascii_lowercase(),
                                fallback.certified_key.clone(),
                            );
                        }
                        if next.default_key.is_none() {
                            next.default_key = Some(fallback.certified_key.clone());
                        }
                        next.inventory.push(CertificateStatusEntry {
                            vhost_id: vhost.id.clone(),
                            domains: vhost.domains.clone(),
                            mode: TlsMode::Auto,
                            issuer: format!("Pending ACME ({})", self.acme.effective_directory_url()),
                            not_before: Some(fallback.not_before),
                            not_after: Some(fallback.not_after),
                            days_remaining: Some((fallback.not_after - Utc::now()).num_days()),
                            sha256_fingerprint: Some(fallback.sha256_fingerprint),
                            trusted: false,
                            status_note: "Awaiting ACME challenge completion (fallback local cert active)".into(),
                        });
                    }
                }
            }
        }

        if next.default_key.is_none() && config.tls.mode != TlsMode::Off {
            let leaf = self
                .local_ca
                .issue_or_get_leaf("localhost", &["127.0.0.1".into()])?;
            next.default_key = Some(leaf.certified_key);
        }

        self.table.store(Arc::new(next));
        Ok(())
    }

    fn register_loaded_identity(
        table: &mut TlsRoutingTable,
        vhost_id: &str,
        vhost_domains: &[String],
        mode: TlsMode,
        identity: LoadedTlsIdentity,
        note: &str,
    ) {
        for d in vhost_domains.iter().chain(identity.domains.iter()) {
            Self::insert_cert(table, &d.to_ascii_lowercase(), identity.certified_key.clone());
        }
        if table.default_key.is_none() {
            table.default_key = Some(identity.certified_key.clone());
        }
        let days = (identity.not_after - Utc::now()).num_days();
        table.inventory.push(CertificateStatusEntry {
            vhost_id: vhost_id.to_string(),
            domains: if identity.domains.is_empty() {
                vhost_domains.to_vec()
            } else {
                identity.domains
            },
            mode,
            issuer: identity.issuer,
            not_before: Some(identity.not_before),
            not_after: Some(identity.not_after),
            days_remaining: Some(days),
            sha256_fingerprint: Some(identity.sha256_fingerprint),
            trusted: true,
            status_note: note.to_string(),
        });
    }

    fn insert_cert(table: &mut TlsRoutingTable, domain: &str, key: Arc<CertifiedKey>) {
        if let Some(suffix) = domain.strip_prefix("*.") {
            table.wildcards.push((format!(".{suffix}"), key));
        } else {
            table.exact.insert(domain.to_string(), key);
        }
    }

    /// Resolves a certificate for an explicit hostname (useful outside TLS handshakes and in tests).
    pub fn resolve_for_hostname(&self, server_name: &str) -> Option<Arc<CertifiedKey>> {
        let sni = server_name.to_ascii_lowercase();
        let table = self.table.load();

        if let Some(exact) = table.exact.get(&sni) {
            return Some(exact.clone());
        }
        for (suffix, key) in &table.wildcards {
            if sni.ends_with(suffix.as_str()) {
                return Some(key.clone());
            }
        }
        if let Some(TlsMode::Local) = table.vhost_modes.get(&sni) {
            let extra = table.vhost_sans.get(&sni).map(Vec::as_slice).unwrap_or(&[]);
            if let Ok(bundle) = self.local_ca.issue_or_get_leaf(&sni, extra) {
                return Some(bundle.certified_key);
            }
        }
        table.default_key.clone()
    }

    pub fn local_ca(&self) -> &Arc<LocalCaManager> {
        &self.local_ca
    }

    pub fn acme(&self) -> &Arc<AcmeManager> {
        &self.acme
    }

    /// Returns the live certificate status table for Web GUI and CLI display.
    pub fn list_certificate_status(&self) -> Vec<CertificateStatusEntry> {
        self.table.load().inventory.clone()
    }
}

impl ResolvesServerCert for DynamicSniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match client_hello.server_name() {
            Some(name) => self.resolve_for_hostname(name),
            None => self.table.load().default_key.clone(),
        }
    }
}

/// Builds a pure-Rust `rustls::ServerConfig` backed by `rustls-rustcrypto` and `DynamicSniResolver`.
pub fn build_rustls_server_config(
    resolver: Arc<DynamicSniResolver>,
    config: &VinnetouConfig,
) -> Result<Arc<rustls::ServerConfig>> {
    let provider = Arc::new(rustls_rustcrypto::provider());

    let mut versions: Vec<&'static rustls::SupportedProtocolVersion> = Vec::new();
    match (config.tls.min_version, config.tls.max_version) {
        (TlsVersion::Tls13, _) => versions.push(&rustls::version::TLS13),
        (TlsVersion::Tls12, TlsVersion::Tls12) => versions.push(&rustls::version::TLS12),
        _ => {
            versions.push(&rustls::version::TLS13);
            versions.push(&rustls::version::TLS12);
        }
    }

    let builder = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&versions)
        .map_err(|e| VinnetouError::Tls(format!("TLS protocol version config error: {e}")))?;

    let mut server_cfg = if let Some(ref client_ca_path) = config.tls.custom.client_ca_file {
        let store = load_client_ca_store(client_ca_path)?;
        let verifier = WebPkiClientVerifier::builder(Arc::new(store))
            .build()
            .map_err(|e| VinnetouError::Tls(format!("mTLS client verifier error: {e}")))?;
        builder
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(resolver)
    } else {
        builder.with_no_client_auth().with_cert_resolver(resolver)
    };

    server_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(server_cfg))
}
