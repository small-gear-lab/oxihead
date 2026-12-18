use std::{
    fmt, fs,
    io::Write,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    num::NonZeroUsize,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Context, Result, anyhow, bail};
use lru::LruCache;
use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints, SanType,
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
///
/// With `ca_domains` the CA carries name constraints: even its key, in other hands, cannot sign a certificate
/// that a verifier accepts for a name outside those domains (nor for an IP address).
pub struct Ca {
    issuer: Issuer<'static, KeyPair>,
    cache: Mutex<LruCache<String, Arc<CertifiedKey>>>,
    cert_path: PathBuf,
    /// The permitted domains, normalized. Empty: no name constraints.
    permitted: Vec<String>,
}

/// The domains of `ca_domains`, normalized and sorted. `example.com` stands for itself and its subdomains.
fn normalize_domains(domains: &[String]) -> Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for domain in domains {
        let name = normalize_host(domain.trim());
        let valid = !name.is_empty()
            && !name.starts_with('.')
            && !name.contains("..")
            && name.parse::<IpAddr>().is_err()
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.');
        if !valid {
            bail!(
                "ca_domains: {domain:?} is not a domain name \
                 (letters, digits, `-` and `.` only; no `*`, no leading dot, no IP address)"
            );
        }
        if !out.contains(&name) {
            out.push(name);
        }
    }
    out.sort();
    Ok(out)
}

/// The domains that the name constraints of a CA certificate permit.
fn permitted_domains_of(cert_pem: &str) -> Result<Vec<String>> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes())
        .map_err(|error| anyhow!("cannot read the CA certificate: {error}"))?;
    let cert = pem
        .parse_x509()
        .map_err(|error| anyhow!("cannot parse the CA certificate: {error}"))?;
    let mut names = Vec::new();
    let constraints = cert
        .name_constraints()
        .map_err(|error| anyhow!("cannot read the name constraints of the CA: {error}"))?;
    if let Some(constraints) = constraints {
        for subtree in constraints.value.permitted_subtrees.iter().flatten() {
            if let x509_parser::extensions::GeneralName::DNSName(name) = &subtree.base {
                names.push(name.to_ascii_lowercase());
            }
        }
    }
    names.sort();
    Ok(names)
}

fn describe(domains: &[String]) -> String {
    if domains.is_empty() {
        "none".to_owned()
    } else {
        domains.join(", ")
    }
}

impl Ca {
    /// Loads the CA, or creates it when there is none. A CA whose name constraints differ from `domains`
    /// is refused: `--new-ca` makes one that matches.
    pub fn load_or_create(dir: &Path, domains: &[String]) -> Result<Arc<Self>> {
        let permitted = normalize_domains(domains)?;
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key");
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;

        let issuer = if cert_path.exists() && key_path.exists() {
            Self::load(&cert_path, &key_path, &permitted)?
        } else {
            Self::create(&cert_path, &key_path, &permitted)?
        };
        Ok(Self::build(issuer, cert_path, permitted))
    }

    /// Removes the CA of `dir`, if any, and creates a new one. The browsers have to trust the new
    /// certificate, and to forget the old one.
    pub fn renew(dir: &Path, domains: &[String]) -> Result<Arc<Self>> {
        let permitted = normalize_domains(domains)?;
        let cert_path = dir.join("ca.pem");
        let key_path = dir.join("ca.key");
        fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
        for path in [&cert_path, &key_path] {
            match fs::remove_file(path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).with_context(|| format!("cannot remove {}", path.display()));
                }
            }
        }
        let issuer = Self::create(&cert_path, &key_path, &permitted)?;
        Ok(Self::build(issuer, cert_path, permitted))
    }

    fn build(
        issuer: Issuer<'static, KeyPair>,
        cert_path: PathBuf,
        permitted: Vec<String>,
    ) -> Arc<Self> {
        Arc::new(Ca {
            issuer,
            cache: Mutex::new(LruCache::new(NonZeroUsize::new(CACHE_SIZE).unwrap())),
            cert_path,
            permitted,
        })
    }

    fn load(
        cert_path: &Path,
        key_path: &Path,
        permitted: &[String],
    ) -> Result<Issuer<'static, KeyPair>> {
        let cert_pem = fs::read_to_string(cert_path)
            .with_context(|| format!("cannot read {}", cert_path.display()))?;
        let key_pem = fs::read_to_string(key_path)
            .with_context(|| format!("cannot read {}", key_path.display()))?;

        let have = permitted_domains_of(&cert_pem)?;
        if have != permitted {
            bail!(
                "the CA in {} permits: {}; the config says ca_domains: {}. \
                 Run `hdr-proxy --new-ca` to make a CA that matches (the browsers then have to trust the new \
                 certificate), or put ca_domains back as it was",
                cert_path.display(),
                describe(&have),
                describe(permitted),
            );
        }

        let key = KeyPair::from_pem(&key_pem).context("cannot parse the CA key")?;
        Issuer::from_ca_cert_pem(&cert_pem, key).context("cannot parse the CA certificate")
    }

    fn create(
        cert_path: &Path,
        key_path: &Path,
        permitted: &[String],
    ) -> Result<Issuer<'static, KeyPair>> {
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
        if !permitted.is_empty() {
            params.name_constraints = Some(NameConstraints {
                permitted_subtrees: permitted
                    .iter()
                    .map(|domain| GeneralSubtree::DnsName(domain.clone()))
                    .collect(),
                // Constraints on DNS names say nothing about IP addresses: exclude all of them.
                excluded_subtrees: vec![
                    GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                        0,
                    )),
                    GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(
                        IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                        0,
                    )),
                ],
            });
        }
        let cert = params.self_signed(&key)?;

        // The key can sign a certificate for any site the CA permits: only the owner may read it.
        write_file(key_path, key.serialize_pem().as_bytes(), 0o600)?;
        write_file(cert_path, cert.pem().as_bytes(), 0o644)?;
        tracing::info!(
            "created a new CA: {} (permitted domains: {})",
            cert_path.display(),
            describe(permitted)
        );
        Ok(Issuer::new(params, key))
    }

    pub fn cert_path(&self) -> &Path {
        &self.cert_path
    }

    /// Whether this CA may sign for the host. Without `ca_domains` it may for any name; with them, only for
    /// those domains and their subdomains, and never for an IP address.
    pub fn permits(&self, host: &str) -> bool {
        if self.permitted.is_empty() {
            return true;
        }
        let host = normalize_host(host);
        if host.parse::<IpAddr>().is_ok() {
            return false;
        }
        self.permitted
            .iter()
            .any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
    }

    pub fn certified_key(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let host = normalize_host(host);
        if !self.permits(&host) {
            bail!("{host} is outside the domains this CA may sign for (ca_domains)");
        }
        if let Some(found) = self.cache.lock().unwrap().get(&host) {
            return Ok(found.clone());
        }
        let certified = self.issue(&host)?;
        self.cache.lock().unwrap().put(host, certified.clone());
        Ok(certified)
    }

    /// Issues a certificate for the host, whatever the name constraints say.
    fn issue(&self, host: &str) -> Result<Arc<CertifiedKey>> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.subject_alt_names = vec![match host.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName(
                host.try_into()
                    .with_context(|| format!("{host:?} cannot be a certificate name"))?,
            ),
        }];
        params.is_ca = IsCa::NoCa;
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let cert = params.signed_by(&key, &self.issuer)?;

        let der = PrivatePkcs8KeyDer::from(key.serialize_der());
        let signing_key = any_supported_type(&PrivateKeyDer::from(der))?;
        debug!("issued a certificate for {host}");
        Ok(Arc::new(CertifiedKey::new(
            vec![cert.der().clone()],
            signing_key,
        )))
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
        if !self.ca.permits(&name) {
            debug!("refusing the handshake for {name}: outside ca_domains");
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
        let created = Ca::load_or_create(&dir, &[]).unwrap();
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

        let reloaded = Ca::load_or_create(&dir, &[]).unwrap();
        reloaded.certified_key("example.org").unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    fn domains(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| item.to_string()).collect()
    }

    /// Whether a verifier that trusts the CA (what a browser does) accepts the certificate for the name.
    fn verifies(ca: &Ca, certified: &CertifiedKey, name: &str) -> bool {
        use rustls::{
            RootCertStore,
            client::{WebPkiServerVerifier, danger::ServerCertVerifier},
            pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
        };

        let mut roots = RootCertStore::empty();
        let pem = fs::read(ca.cert_path()).unwrap();
        roots
            .add(CertificateDer::from_pem_slice(&pem).unwrap())
            .unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
            .build()
            .unwrap();
        verifier
            .verify_server_cert(
                &certified.cert[0],
                &[],
                &ServerName::try_from(name).unwrap(),
                &[],
                UnixTime::now(),
            )
            .is_ok()
    }

    #[test]
    fn a_constrained_ca_signs_only_for_its_domains() {
        let dir = temp_dir("constrained");
        let ca = Ca::load_or_create(&dir, &domains(&["example.com"])).unwrap();

        for host in ["example.com", "www.example.com", "A.B.Example.COM."] {
            assert!(ca.permits(host), "{host}");
            ca.certified_key(host).unwrap();
        }
        for host in [
            "badexample.com",
            "example.org",
            "example.com.attacker.test",
            "com",
            "127.0.0.1",
            "[::1]",
        ] {
            assert!(!ca.permits(host), "{host}");
            assert!(ca.certified_key(host).is_err(), "{host}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_ca_without_ca_domains_permits_every_name() {
        let dir = temp_dir("open");
        let ca = Ca::load_or_create(&dir, &[]).unwrap();
        assert!(ca.permits("example.org"));
        assert!(ca.permits("127.0.0.1"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_name_constraints_hold_even_if_the_key_signs_for_another_name() {
        let dir = temp_dir("enforced");
        let constrained =
            Ca::load_or_create(&dir.join("constrained"), &domains(&["example.com"])).unwrap();
        let open = Ca::load_or_create(&dir.join("open"), &[]).unwrap();

        // `issue` signs whatever it is asked: what is under test is the verifier, not our own check.
        let inside = constrained.issue("www.example.com").unwrap();
        assert!(verifies(&constrained, &inside, "www.example.com"));
        let outside = constrained.issue("www.example.org").unwrap();
        assert!(!verifies(&constrained, &outside, "www.example.org"));
        let ip = constrained.issue("127.0.0.1").unwrap();
        assert!(!verifies(&constrained, &ip, "127.0.0.1"));

        // The control: without the constraints the same certificate is accepted.
        let control = open.issue("www.example.org").unwrap();
        assert!(verifies(&open, &control, "www.example.org"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_ca_has_to_match_ca_domains() {
        let dir = temp_dir("match");
        Ca::load_or_create(&dir, &domains(&["example.com", "example.net"])).unwrap();

        // the order, the case and a trailing dot do not matter
        Ca::load_or_create(&dir, &domains(&["EXAMPLE.net.", "example.com"])).unwrap();

        for other in [domains(&["example.org"]), domains(&["example.com"]), vec![]] {
            let error = Ca::load_or_create(&dir, &other).err().unwrap();
            assert!(format!("{error:#}").contains("--new-ca"), "{error:#}");
        }
        fs::remove_dir_all(&dir).unwrap();

        // and the other way round: a CA without constraints, a config with some
        Ca::load_or_create(&dir, &[]).unwrap();
        assert!(Ca::load_or_create(&dir, &domains(&["example.com"])).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_new_ca_replaces_the_old_one() {
        let dir = temp_dir("renew");
        Ca::load_or_create(&dir, &[]).unwrap();
        let old = fs::read_to_string(dir.join("ca.pem")).unwrap();

        let renewed = Ca::renew(&dir, &domains(&["example.com"])).unwrap();
        assert_ne!(old, fs::read_to_string(dir.join("ca.pem")).unwrap());
        assert!(!renewed.permits("example.org"));
        let mode = fs::metadata(dir.join("ca.key")).unwrap().permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o600
        );

        // it now matches the config, and loads without complaint
        Ca::load_or_create(&dir, &domains(&["example.com"])).unwrap();
        // there being no CA at all is fine too
        fs::remove_dir_all(&dir).unwrap();
        Ca::renew(&dir, &[]).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn domains_are_normalized_and_bad_ones_refused() {
        assert_eq!(
            normalize_domains(&domains(&["Example.COM.", "example.com", "a.example.net"])).unwrap(),
            ["a.example.net", "example.com"]
        );
        for bad in [
            "*.example.com",
            ".example.com",
            "",
            "127.0.0.1",
            "a..b",
            "ex ample.com",
        ] {
            assert!(normalize_domains(&domains(&[bad])).is_err(), "{bad:?}");
        }
    }
}
