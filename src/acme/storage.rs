//! A single atomic PEM bundle per site. Never share credentials or certificates
//! between staging, production and a custom directory.
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::Arc;

use instant_acme::{Account, AccountBuilder, LetsEncrypt, NewAccount};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

use crate::config::AcmeConfig;
use crate::config_store::atomic_write;
use crate::tlsfront::{now, parse_key, Identity, Site, Sites};

pub(super) struct Storage {
    url: String,
    path: PathBuf,
}

impl Storage {
    pub fn new(cfg: &AcmeConfig) -> Self {
        let url = cfg.directory_url.as_deref().unwrap_or_else(|| {
            if cfg.staging {
                LetsEncrypt::Staging.url()
            } else {
                LetsEncrypt::Production.url()
            }
        });
        let path = PathBuf::from(&cfg.storage_dir).join(format!("{:x}", Sha256::digest(url)));
        Self {
            url: url.into(),
            path,
        }
    }

    pub fn prepare(&self, cfg: &AcmeConfig) -> Result<(), String> {
        if cfg.ca_root.is_some() {
            builder(cfg)?;
        }
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            dir.mode(0o700);
        }
        dir.create(&self.path)
            .map_err(|e| format!("ACME storage: {e}"))?;
        let path = self.path.join("account.json");
        // Import a pre-upgrade account only if its CA matches. Do not copy
        // old, shared multi-SAN keys into per-domain slots.
        let legacy = PathBuf::from(&cfg.storage_dir).join("account.json");
        if !path.exists() && legacy.is_file() {
            let raw = fs::read(legacy).map_err(|e| e.to_string())?;
            if serde_json::from_slice::<serde_json::Value>(&raw)
                .is_ok_and(|v| v["directory"] == self.url)
            {
                atomic_write(&path, &raw).map_err(|e| e.to_string())?;
            }
        }
        Ok(())
    }

    pub async fn account(&self, cfg: &AcmeConfig) -> Result<Account, String> {
        let path = self.path.join("account.json");
        let client = builder(cfg)?;
        match fs::read(&path) {
            Ok(raw) => {
                let credentials =
                    serde_json::from_slice(&raw).map_err(|e| format!("account.json parse: {e}"))?;
                client
                    .from_credentials(credentials)
                    .await
                    .map_err(|e| format!("restore account: {e}"))
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let contact = format!("mailto:{}", cfg.email);
                let (account, credentials) = client
                    .create(
                        &NewAccount {
                            contact: &[&contact],
                            terms_of_service_agreed: true,
                            only_return_existing: false,
                        },
                        self.url.clone(),
                        None,
                    )
                    .await
                    .map_err(|e| format!("create account: {e}"))?;
                let json = serde_json::to_vec(&credentials).map_err(|e| e.to_string())?;
                atomic_write(&path, &json).map_err(|e| format!("save account: {e}"))?;
                Ok(account)
            }
            Err(e) => Err(format!("read account: {e}")),
        }
    }

    pub fn sites(&self, cfg: &AcmeConfig, previous: &Sites) -> Sites {
        cfg.domains.iter().map(|name| {
            let site = previous.get(name).cloned().unwrap_or_else(|| {
                let site = Arc::new(Site::default());
                match fs::read(self.bundle(name)) {
                    Ok(pem) => match identity(name, &pem, now()) {
                        Ok(cert) => site.active.store(Some(Arc::new(cert))),
                        Err(error) => tracing::warn!(target:"fairway", %name, %error, "acme: ignoring invalid cached certificate"),
                    },
                    Err(e) if e.kind() == ErrorKind::NotFound => (),
                    Err(error) => tracing::error!(target:"fairway", %name, %error, "acme: cannot read certificate"),
                }
                site
            });
            (name.clone(), site)
        }).collect()
    }

    fn bundle(&self, domain: &str) -> PathBuf {
        let id = Sha256::digest(domain);
        self.path.join(format!("{id:x}.pem"))
    }

    pub fn save(&self, domain: &str, pem: &[u8]) -> Result<(), String> {
        atomic_write(&self.bundle(domain), pem).map_err(|e| format!("save certificate: {e}"))
    }
}

fn builder(cfg: &AcmeConfig) -> Result<AccountBuilder, String> {
    match &cfg.ca_root {
        Some(path) => Account::builder_with_root(path),
        None => Account::builder(),
    }
    .map_err(|e| format!("ACME client: {e}"))
}

pub(super) fn identity(domain: &str, bundle: &[u8], at: i64) -> Result<Identity, String> {
    let key = parse_key(bundle, bundle)?;
    let leaf = key.end_entity_cert().map_err(|e| e.to_string())?;
    let (_, cert) = parse_x509_certificate(leaf).map_err(|e| format!("invalid X.509: {e}"))?;
    let san = cert
        .subject_alternative_name()
        .map_err(|e| e.to_string())?
        .ok_or("missing SAN")?;
    if !matches!(san.value.general_names.as_slice(), [GeneralName::DNSName(name)] if name.eq_ignore_ascii_case(domain))
    {
        return Err("certificate SAN does not match domain".into());
    }
    let start = cert.validity().not_before.timestamp();
    let expires = cert.validity().not_after.timestamp();
    if at < start || at >= expires {
        return Err("certificate outside validity period".into());
    }
    let lifetime = expires - start;
    let renew_at = expires - lifetime / if lifetime <= 10 * 86400 { 2 } else { 3 };
    Ok(Identity {
        key: Arc::new(key),
        renew_at,
        expires,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{date_time_ymd, CertificateParams, KeyPair};

    fn test_cert(names: &[&str], short: bool) -> (String, String, i64, i64) {
        let mut params =
            CertificateParams::new(names.iter().map(|s| s.to_string()).collect::<Vec<_>>())
                .unwrap();
        params.not_before = date_time_ymd(2026, 1, 1);
        params.not_after = if short {
            date_time_ymd(2026, 1, 7)
        } else {
            date_time_ymd(2026, 4, 1)
        };
        let start = params.not_before.unix_timestamp();
        let end = params.not_after.unix_timestamp();
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        (cert.pem(), key.serialize_pem(), start, end)
    }

    #[test]
    fn renewal_uses_real_validity_even_after_restart() {
        for (short, days) in [(true, 3), (false, 60)] {
            let (cert, key, start, end) = test_cert(&["example.test"], short);
            let bundle = format!("{cert}{key}");
            let parse = |at| identity("example.test", bundle.as_bytes(), at);
            assert!(parse(start - 1).is_err());
            assert!(parse(end).is_err());
            for at in [start, end - 1] {
                let found = parse(at).unwrap();
                assert_eq!(found.expires, end);
                assert_eq!(found.renew_at, start + days * 86400);
            }
        }
    }

    #[test]
    fn bad_or_unrelated_keys_never_enter_a_site() {
        let (cert, key, at, _) = test_cert(&["a.test"], true);
        let (multi, wrong, _, _) = test_cert(&["a.test", "b.test"], true);
        for pem in [
            cert.clone(),
            key.clone(),
            format!("{cert}{wrong}"),
            format!("{multi}{wrong}"),
            "bad".into(),
        ] {
            assert!(identity("a.test", pem.as_bytes(), at).is_err());
        }
        let pem = format!("{cert}{key}");
        assert!(identity("b.test", pem.as_bytes(), at).is_err());
    }

    #[test]
    fn directories_have_independent_state() {
        let mut cfg: AcmeConfig = toml::from_str("email='admin@example.test'").unwrap();
        let prod = Storage::new(&cfg);
        cfg.staging = true;
        let staging = Storage::new(&cfg);
        cfg.staging = false;
        cfg.directory_url = Some("https://ca.test/dir".into());
        let local = Storage::new(&cfg);
        assert_ne!(prod.path, staging.path);
        assert_ne!(local.path, staging.path);
        assert_ne!(local.path, prod.path);
        assert_ne!(local.bundle("a.test"), local.bundle("b.test"));
    }
}
