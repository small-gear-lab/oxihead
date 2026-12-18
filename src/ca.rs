use std::{
    fmt, fs,
    io::Write,
    net::IpAddr,
    num::NonZeroUsize,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Context, Result};
use lru::LruCache;
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::{
    ServerConfig,
    crypto::{CryptoProvider, ring::sign::any_supported_type},
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use tracing::{debug, warn};

use crate::rules::{Patterns, normalize_host};

const CACHE_SIZE: usize = 1024;

/// The one crypto provider of the process, passed explicitly to every TLS and QUIC config.
///
/// It is ring: rustls deprecates it because it has no post-quantum key exchange, but aws-lc-rs would need
/// cmake to build. The peers fall back to X25519, so nothing breaks. Revisit when that build is wanted.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| Arc::new(rustls::crypto::ring::default_provider()))
        .clone()
}

/// The local CA. It issues a leaf certificate per host name, on demand.
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cache: Mutex<LruCache<String, Arc<CertifiedKey>>>,
    cert_path: PathBuf,
}

impl Ca {
    pub fn load_or_create(dir: &Path) -> Result<Arc<Self>> {
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key");
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;

        let issuer = if cert_path.exists() && key_path.exists() {
            let cert_pem = fs::read_to_string(&cert_path)
                .with_context(|| format!("cannot read {}", cert_path.display()))?;
            let key_pem = fs::read_to_string(&key_path)
                .with_context(|| format!("cannot read {}", key_path.display()))?;
            let key = KeyPair::from_pem(&key_pem).context("cannot parse the CA key")?;
            Issuer::from_ca_cert_pem(&cert_pem, key).context("cannot parse the CA certificate")?
        } else {
            let key = KeyPair::generate()?;
            let mut params = CertificateParams::new(Vec::<String>::new())?;
            params
                .distinguished_name
                .push(DnType::OrganizationName, "hdr-proxy");
            params
                .distinguished_name
                .push(DnType::CommonName, "hdr-proxy local CA");
            params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
            let cert = params.self_signed(&key)?;

            // The key can sign a certificate for any site: only the owner may read it.
            write_file(&key_path, key.serialize_pem().as_bytes(), 0o600)?;
            write_file(&cert_path, cert.pem().as_bytes(), 0o644)?;
            tracing::info!("created a new CA: {}", cert_path.display());
            Issuer::new(params, key)
        };

        Ok(Arc::new(Ca {
            issuer,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(CACHE_SIZE).unwrap())),
            cert_path,
        }))
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    pub fn certified_key(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let host = normalize_host(host);
        if let Some(found) = self.cache.lock().unwrap().get(&host) {
            return Ok(found.clone());
        }

        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.subject_alt_names = vec![match host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(
                host.clone()
                    .try_into()
                    .with_context(|| format!("{host:?} cannot be a certificate name"))?,
            ),
        }];
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer)?;

        let der = PrivatePkcs8KeyDer::from(key.serialize_der());
        let signing_key = any_supported_type(&PrivateKeyDer::from(der))?;
        let certified = Arc::new(CertifiedKey::new(vec![cert.der().clone()], signing_key));
        debug!("issued a certificate for {host}");
        self.cache.lock().unwrap().put(host, certified.clone());
        Ok(certified)
    }

    /// A TLS server config that issues the certificate for the SNI of each handshake.
    /// `fallback` is used when the client sends no SNI. `deny` refuses the handshake for those hosts.
    pub fn server_config(
        self: &Arc<Self>,
        alpn: &[&[u8]],
        fallback: Option<String>,
        deny: Option<Arc<Patterns>>,
    ) -> Arc<ServerConfig> {
        let mut config = ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .expect("the provider supports the default TLS versions")
            .with_no_client_auth()
            .with_cert_resolver(Arc::new(SniResolver {
                ca: self.clone(),
                fallback,
                deny,
            }));
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        Arc::new(config)
    }
}

fn write_file(path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("cannot create {}", path.display()))?;
    file.write_all(content)?;
    Ok(())
}

struct SniResolver {
    ca: Arc<Ca>,
    fallback: Option<String>,
    deny: Option<Arc<Patterns>>,
}

impl fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SniResolver")
            .field("fallback", &self.fallback)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = client_hello
            .server_name()
            .map(str::to_owned)
            .or_else(|| self.fallback.clone())?;
        if self.deny.as_ref().is_some_and(|deny| deny.matches(&name)) {
            debug!("refusing the handshake for the bypassed host {name}");
            return None;
        }
        match self.ca.certified_key(&name) {
            Ok(key) => Some(key),
            Err(error) => {
                warn!("cannot issue a certificate for {name}: {error:#}");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("hdr-proxy-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn creates_then_reloads_the_ca_and_issues_certificates() {
        let dir = temp_dir("ca");
        let created = Ca::load_or_create(&dir).unwrap();
        assert!(dir.join("ca.pem").exists());
        let mode = fs::metadata(dir.join("ca.key")).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );

        let first = created.certified_key("www.example.com").unwrap();
        let again = created.certified_key("WWW.Example.com.").unwrap();
        assert!(Arc::ptr_eq(&first, &again), "the same host hits the cache");
        created.certified_key("127.0.0.1").unwrap();
        created.certified_key("[::1]").unwrap();

        let reloaded = Ca::load_or_create(&dir).unwrap();
        reloaded.certified_key("example.org").unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }
}
