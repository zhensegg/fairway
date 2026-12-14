//! SNI certificate selection shared by TCP TLS and QUIC.
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::sync::watch;

pub const ACME_ALPN: &[u8] = b"acme-tls/1";

pub(crate) fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

#[derive(Debug)]
pub(crate) struct Identity {
    pub key: Arc<CertifiedKey>,
    pub renew_at: i64,
    pub expires: i64,
}

#[derive(Default, Debug)]
pub(crate) struct Site {
    pub active: ArcSwapOption<Identity>,
    pub challenge: ArcSwapOption<CertifiedKey>,
}

pub(crate) type Sites = BTreeMap<String, Arc<Site>>;

#[derive(Debug)]
pub struct DynCertResolver {
    fixed: Option<Arc<CertifiedKey>>,
    pub(crate) sites: watch::Sender<Sites>,
}

impl DynCertResolver {
    pub fn with_active(active: CertifiedKey) -> Self {
        Self {
            fixed: Some(Arc::new(active)),
            sites: watch::Sender::new(Sites::new()),
        }
    }

    fn select(&self, name: &str, challenge: bool) -> Option<Arc<CertifiedKey>> {
        let sites = self.sites.borrow();
        let site = sites.get(&name.trim_end_matches('.').to_ascii_lowercase())?;
        if challenge {
            return site.challenge.load_full();
        }
        let current = site.active.load_full()?;
        (now() < current.expires).then(|| current.key.clone())
    }
}

impl ResolvesServerCert for DynCertResolver {
    fn resolve(&self, hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        if let Some(key) = &self.fixed {
            return Some(key.clone());
        }
        // RFC 8737 requires a single ALPN value. Never send a challenge to
        // a browser, even when its ClientHello offers multiple protocols.
        let mut challenge = false;
        if let Some(protocols) = hello.alpn() {
            let mut count = 0;
            for protocol in protocols {
                count += 1;
                challenge |= protocol == ACME_ALPN;
            }
            if challenge && count != 1 {
                return None;
            }
        }
        self.select(hello.server_name()?, challenge)
    }
}

pub struct TlsFrontend {
    pub config: Arc<rustls::ServerConfig>,
    pub resolver: Arc<DynCertResolver>,
}

fn frontend(resolver: DynCertResolver) -> Arc<TlsFrontend> {
    let resolver = Arc::new(resolver);
    let mut sc = rustls::ServerConfig::builder_with_provider(Arc::new(crate::tlsfront::provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports default TLS versions")
        .with_no_client_auth()
        .with_cert_resolver(resolver.clone());
    sc.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    if resolver.fixed.is_none() {
        sc.alpn_protocols.push(ACME_ALPN.to_vec());
    }
    Arc::new(TlsFrontend {
        config: Arc::new(sc),
        resolver,
    })
}

pub fn static_frontend(cert_path: &str, key_path: &str) -> Result<Arc<TlsFrontend>, String> {
    Ok(frontend(DynCertResolver::with_active(load_certified_key(
        cert_path, key_path,
    )?)))
}

pub(crate) fn dynamic_frontend(sites: Sites) -> Arc<TlsFrontend> {
    frontend(DynCertResolver {
        fixed: None,
        sites: watch::Sender::new(sites),
    })
}

pub fn load_certified_key(cert_path: &str, key_path: &str) -> Result<CertifiedKey, String> {
    let pem = std::fs::read(cert_path).map_err(|e| format!("cert {cert_path}: {e}"))?;
    let key_pem = std::fs::read(key_path).map_err(|e| format!("key {key_path}: {e}"))?;
    parse_key(&pem, &key_pem)
}

pub(crate) fn parse_key(chain: &[u8], key: &[u8]) -> Result<CertifiedKey, String> {
    use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
    let certs = CertificateDer::pem_slice_iter(chain)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("cert parse: {e}"))?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| "invalid or missing private key")?;
    let ck = CertifiedKey::from_der(certs, key, &crate::tlsfront::provider())
        .map_err(|e| format!("certificate/key: {e}"))?;
    ck.keys_match()
        .map_err(|e| format!("certificate/key mismatch: {e}"))?;
    Ok(ck)
}

pub fn tls_alpn_challenge_cert(
    domain: &str,
    digest: impl AsRef<[u8]>,
) -> Result<CertifiedKey, String> {
    let digest: &[u8; 32] = digest
        .as_ref()
        .try_into()
        .map_err(|_| "invalid challenge digest")?;
    let kp =
        rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|e| e.to_string())?;
    let mut params =
        rcgen::CertificateParams::new(vec![domain.to_string()]).map_err(|e| e.to_string())?;
    params
        .custom_extensions
        .push(rcgen::CustomExtension::new_acme_identifier(digest));
    let cert = params.self_signed(&kp).map_err(|e| e.to_string())?;
    // WebPKI deliberately rejects the ACME-only critical extension on a normal
    // leaf. This ephemeral proof is self-signed with the same key just generated.
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(kp.serialize_der()).into();
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|e| e.to_string())?;
    Ok(CertifiedKey::new(vec![cert.der().clone()], signer))
}

// Keep the ring provider shared by Quinn, ACME and both engines. It offers
// classical key exchange only. A PQ migration requires changing all TLS clients.
#[allow(deprecated)]
pub fn provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
