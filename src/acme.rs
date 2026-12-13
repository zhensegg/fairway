//! One TLS-ALPN-01 order and renewal schedule per configured DNS name.
mod storage;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::sign::CertifiedKey;
use tokio::sync::{watch, OnceCell, Semaphore};
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use crate::config::AcmeConfig;
use crate::tlsfront::{self, now, DynCertResolver, Site, Sites, TlsFrontend};
use storage::Storage;

pub(crate) fn frontend(cfg: &AcmeConfig) -> Result<Arc<TlsFrontend>, String> {
    let store = Storage::new(cfg);
    store.prepare(cfg)?;
    Ok(tlsfront::dynamic_frontend(store.sites(cfg, &Sites::new())))
}

pub(crate) fn reconfigure(cfg: &AcmeConfig, resolver: &DynCertResolver) {
    let current = resolver.sites.borrow().clone();
    if current.keys().eq(cfg.domains.iter()) {
        return;
    }
    let fresh = Storage::new(cfg).sites(cfg, &current);
    resolver.sites.send_replace(fresh);
}

struct Manager {
    cfg: AcmeConfig,
    storage: Storage,
    account: OnceCell<Account>,
    capacity: Semaphore,
}

impl Manager {
    async fn order(&self, domain: &str, site: &Site) -> Result<String, String> {
        let account = self
            .account
            .get_or_try_init(|| self.storage.account(&self.cfg))
            .await?;
        let identifiers = [Identifier::Dns(domain.to_owned())];
        let mut order = account
            .new_order(&NewOrder::new(&identifiers))
            .await
            .map_err(|e| format!("new order: {e}"))?;
        let mut proof = None;
        let mut authorizations = order.authorizations();
        while let Some(res) = authorizations.next().await {
            let mut authz = res.map_err(|e| format!("authorization: {e}"))?;
            match authz.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => (),
                status => return Err(format!("authorization status: {status:?}")),
            }
            let mut challenge = authz
                .challenge(ChallengeType::TlsAlpn01)
                .ok_or("no TLS-ALPN-01 challenge offered")?;
            if challenge.identifier().to_string() != domain || proof.is_some() {
                return Err("unexpected authorization identifier".into());
            }
            let key =
                tlsfront::tls_alpn_challenge_cert(domain, challenge.key_authorization().digest())?;
            proof = Some(Proof::publish(site, key));
            challenge
                .set_ready()
                .await
                .map_err(|e| format!("set ready: {e}"))?;
        }
        let policy = RetryPolicy::default().timeout(Duration::from_secs(120));
        let status = order
            .poll_ready(&policy)
            .await
            .map_err(|e| format!("order: {e}"))?;
        drop(proof);
        if status != OrderStatus::Ready {
            return Err(format!("unexpected order status: {status:?}"));
        }
        let key = order
            .finalize()
            .await
            .map_err(|e| format!("finalize: {e}"))?;
        let chain = order
            .poll_certificate(&policy)
            .await
            .map_err(|e| format!("certificate: {e}"))?;
        Ok(format!("{chain}\n{key}"))
    }

    async fn issue(&self, domain: &str, site: &Site) -> Result<(), String> {
        let permit = self.capacity.acquire().await.map_err(|e| e.to_string())?;
        let bundle = timeout(Duration::from_secs(300), self.order(domain, site))
            .await
            .map_err(|_| "order timed out")??;
        drop(permit);
        let identity = storage::identity(domain, bundle.as_bytes(), now())?;
        // A temporary disk failure must not trigger repeated orders at the CA.
        // Keep the previous pair active until its replacement is durable.
        loop {
            if identity.renew_at <= now() {
                return Err("issued certificate already due for renewal".into());
            }
            match self.storage.save(domain, bundle.as_bytes()) {
                Ok(()) => break,
                Err(error) => {
                    tracing::error!(target:"fairway", %domain, %error, "acme: retrying certificate storage in 60s");
                    sleep(Duration::from_secs(60)).await;
                }
            }
        }
        tracing::info!(target:"fairway", %domain, expires=identity.expires, renew_at=identity.renew_at, "acme: installed certificate");
        site.active.store(Some(Arc::new(identity)));
        Ok(())
    }

    async fn maintain(self: Arc<Self>, domain: String, site: Arc<Site>) {
        let mut retry = 60;
        loop {
            let due = site.active.load().as_ref().map_or(0, |cert| cert.renew_at);
            let delay = due - now();
            if delay > 0 {
                // Recheck the wall clock periodically, including after machine sleep.
                sleep(Duration::from_secs(delay.min(3600) as u64)).await;
                continue;
            }
            match self.issue(&domain, &site).await {
                Ok(()) => retry = 60,
                Err(error) => {
                    tracing::error!(target:"fairway", %domain, %error, retry, "acme: issuance failed");
                    sleep(Duration::from_secs(retry)).await;
                    retry = (retry * 2).min(3600);
                }
            }
        }
    }
}

// Removing a domain, cancellation, timeout and all error paths must clear its proof.
struct Proof<'a>(&'a Site);

impl<'a> Proof<'a> {
    fn publish(site: &'a Site, key: CertifiedKey) -> Self {
        site.challenge.store(Some(Arc::new(key)));
        Self(site)
    }
}

impl Drop for Proof<'_> {
    fn drop(&mut self) {
        self.0.challenge.store(None);
    }
}

async fn manage(
    cfg: AcmeConfig,
    resolver: Arc<DynCertResolver>,
    mut shutdown: watch::Receiver<bool>,
) {
    let manager = Arc::new(Manager {
        storage: Storage::new(&cfg),
        cfg,
        account: OnceCell::new(),
        capacity: Semaphore::new(4),
    });
    let mut sites = resolver.sites.subscribe();
    let mut tasks: BTreeMap<String, (Arc<Site>, JoinHandle<()>)> = BTreeMap::new();
    loop {
        {
            let current = sites.borrow_and_update();
            tasks.retain(|name, (site, task)| {
                let keep = current.get(name).is_some_and(|s| Arc::ptr_eq(s, site));
                if !keep {
                    task.abort();
                }
                keep
            });
            for (name, site) in current.iter() {
                tasks.entry(name.clone()).or_insert_with(|| {
                    let task = tokio::spawn(manager.clone().maintain(name.clone(), site.clone()));
                    (site.clone(), task)
                });
            }
        }
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = sites.changed() => (),
        }
    }
    for (_, (_, task)) in tasks {
        task.abort();
    }
}

pub fn spawn_manager(
    cfg: AcmeConfig,
    resolver: Arc<DynCertResolver>,
    shutdown: watch::Receiver<bool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("acme runtime");
        rt.block_on(manage(cfg, resolver, shutdown));
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn proof_is_scoped_and_removed_on_error() {
        let site = Site::default();
        let attempt = || -> Result<(), String> {
            let _proof =
                Proof::publish(&site, tlsfront::tls_alpn_challenge_cert("a.test", [7; 32])?);
            assert!(site.challenge.load().is_some());
            assert!(site.active.load().is_none());
            Err("challenge refused".into())
        };
        assert_eq!(attempt().unwrap_err(), "challenge refused");
        assert!(site.challenge.load().is_none());
    }
}
