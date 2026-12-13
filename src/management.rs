//! Opt-in management. The machine owner controls where traffic may go.
//! A committed journal is the only mutable source of managed routing state.
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, Method, Request, Response};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::config::{Config, HealthCheck, Protocol, RouteConfig, Strategy, UpstreamConfig};
use crate::core::{build_snapshot, SharedSnap};
use crate::worker::DynBody;

const HISTORY: usize = 16;
const MAX_BODY: usize = 65536;
type Failure = (u16, &'static str);
type ResultJson = Result<Value, Failure>;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub apps: BTreeMap<String, App>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct App {
    port: u16,
    health_path: String,
}

fn identifier(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_'))
}

fn path(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 256
        && !s.contains(['?', '#', '\\'])
        && s.bytes().all(|c| c.is_ascii_graphic())
}

impl Policy {
    pub fn validate(&self, cfg: &Config) -> Result<(), String> {
        let admin = cfg
            .admin
            .addr
            .parse::<SocketAddr>()
            .map_err(|_| "management requires a loopback admin socket")?;
        if !admin.ip().is_loopback()
            || admin.port() == 0
            || !(32..=256).contains(&cfg.admin.token.len())
            || !cfg.admin.token.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(
                "management requires loopback admin and a private token (32-256 ASCII bytes)"
                    .into(),
            );
        }
        let http = cfg
            .listeners
            .http
            .addr
            .parse::<SocketAddr>()
            .map_err(|_| "invalid listener")?;
        if !cfg.routes.is_empty()
            || !cfg.upstreams.is_empty()
            || cfg.tunnel.is_some()
            || !cfg.listeners.sni.is_empty()
            || !cfg.listeners.udp.is_empty()
            || cfg.acme.as_ref().is_some_and(|c| !c.domains.is_empty())
        {
            return Err("managed nodes require dedicated listeners and derive routes and ACME names from the journal".into());
        }
        if self.apps.len() > 32
            || self.apps.iter().any(|(id, app)| {
                !identifier(id)
                    || [0, admin.port(), http.port()].contains(&app.port)
                    || !path(&app.health_path)
            })
        {
            return Err("invalid app id, health path or reserved port (max 32 apps)".into());
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Site {
    host: String,
    path: String,
    apps: Vec<String>,
    strategy: Strategy,
    retries: u32,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    sites: Vec<Site>,
    max_body_bytes: u64,
    request_timeout_ms: u64,
    max_conns: usize,
    access_log: bool,
}

impl Plan {
    fn build(&self, base: &Config) -> Result<Config, Failure> {
        let invalid = (422, "invalid_plan");
        if self.sites.len() > 128
            || !(1..=1_073_741_824).contains(&self.max_body_bytes)
            || !(100..=300_000).contains(&self.request_timeout_ms)
            || !(1..=500_000).contains(&self.max_conns)
        {
            return Err(invalid);
        }
        let mut cfg = base.clone();
        let policy = cfg.management.take().ok_or(invalid)?;
        cfg.global.max_body_bytes = self.max_body_bytes;
        cfg.global.max_conns = self.max_conns;
        cfg.global.access_log = self.access_log;
        cfg.global.request_timeout_ms = Some(self.request_timeout_ms);
        for (i, site) in self.sites.iter().enumerate() {
            if !path(&site.path)
                || site.apps.is_empty()
                || site.apps.len() > 8
                || site.apps.iter().collect::<BTreeSet<_>>().len() != site.apps.len()
            {
                return Err(invalid);
            }
            let name = format!("site_{i}");
            let mut hosts = Vec::new();
            let mut check = None;
            for id in &site.apps {
                let app = policy.apps.get(id).ok_or((422, "app_not_allowed"))?;
                if check.is_some_and(|old| old != &app.health_path) {
                    return Err((422, "different_health_paths"));
                }
                check = Some(&app.health_path);
                hosts.push(format!("127.0.0.1:{}", app.port));
            }
            cfg.upstreams.push(UpstreamConfig {
                name: name.clone(),
                hosts,
                strategy: site.strategy,
                protocol: Protocol::Http1,
                tls: false,
                ca_cert: None,
                retries: site.retries,
                breaker_5xx: 5,
                health_check: check.map(|p| HealthCheck {
                    path: p.clone(),
                    interval_secs: 10,
                    timeout_ms: 1500,
                }),
            });
            cfg.routes.push(RouteConfig {
                host: Some(site.host.clone()),
                path: site.path.clone(),
                upstream: name,
            });
        }
        if let Some(acme) = &mut cfg.acme {
            acme.domains = acme.names(&cfg.routes).map_err(|_| invalid)?;
        }
        // Keep the empty, waiting-for-first-site state valid in ACME mode.
        if !cfg.routes.is_empty() {
            cfg.validate().map_err(|_| invalid)?;
        }
        Ok(cfg)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Revision {
    number: u64,
    id: String,
    digest: String,
    at: i64,
    plan: Plan,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Change {
    id: String,
    base: u64,
    kind: String,
    plan: Option<Plan>,
    target: Option<u64>,
}

pub struct Control {
    base: Config,
    file: PathBuf,
    history: Mutex<Vec<Revision>>,
}

impl Control {
    pub(crate) fn open(cfg: &mut Config, file: PathBuf) -> Result<Self, String> {
        let base = cfg.clone();
        let history: Vec<Revision> = match std::fs::read(&file) {
            Ok(raw) => serde_json::from_slice(&raw).map_err(|_| "invalid management journal")?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![Revision {
                id: "initial".into(),
                digest: String::new(),
                number: 0,
                at: 0,
                plan: Plan {
                    sites: vec![],
                    max_body_bytes: cfg.global.max_body_bytes,
                    max_conns: cfg.global.max_conns,
                    access_log: cfg.global.access_log,
                    request_timeout_ms: cfg.global.request_timeout_ms.unwrap_or(30000),
                },
            }],
            Err(e) => return Err(format!("management state: {e}")),
        };
        let latest = history.last().ok_or("empty management journal")?;
        *cfg = latest
            .plan
            .build(&base)
            .map_err(|(_, msg)| format!("management state: {msg}"))?;
        Ok(Self {
            base,
            file,
            history: Mutex::new(history),
        })
    }

    fn state(&self, snap: &SharedSnap) -> ResultJson {
        let history = self.history.try_lock().map_err(|_| (409, "busy"))?;
        let current = history.last().ok_or((500, "journal"))?;
        let snapshot = snap.load_full();
        let mut stats = crate::admin::stats_json(&snapshot.core, &snapshot.registry);
        for up in stats["upstreams"].as_array_mut().into_iter().flatten() {
            for host in up["hosts"].as_array_mut().into_iter().flatten() {
                if let Some(obj) = host.as_object_mut() {
                    obj.remove("addr");
                }
            }
        }
        let mut certs = BTreeMap::new();
        if let Some(tls) = &snapshot.core.tls {
            for (name, site) in tls.resolver.sites.borrow().iter() {
                let cert = site.active.load_full();
                let phase = match &cert {
                    Some(c) if c.expires <= crate::tlsfront::now() => "expired",
                    Some(c) if c.renew_at <= crate::tlsfront::now() => "renewing",
                    Some(_) => "active",
                    None => "pending",
                };
                certs.insert(name.clone(),json!({"status":phase,"expires":cert.as_ref().map(|c|c.expires),"renew_at":cert.as_ref().map(|c|c.renew_at)}));
            }
        }
        let apps: Vec<_> = self
            .base
            .management
            .as_ref()
            .ok_or((500, "policy"))?
            .apps
            .keys()
            .collect();
        let revisions: Vec<_> = history
            .iter()
            .rev()
            .map(|v| json!({"revision":v.number,"id":v.id,"at":v.at}))
            .collect();
        Ok(
            json!({"version":env!("CARGO_PKG_VERSION"),"revision":current.number,"plan":current.plan,
            "apps":apps,"history":revisions,"stats":stats,"certificates":certs,
            "automatic_https":self.base.acme.is_some()}),
        )
    }

    fn change(&self, snap: &SharedSnap, cmd: Change) -> ResultJson {
        let mut history = self.history.try_lock().map_err(|_| (409, "busy"))?;
        if !identifier(&cmd.id) {
            return Err((422, "invalid_id"));
        }
        let digest = format!(
            "{:x}",
            Sha256::digest(serde_json::to_vec(&cmd).map_err(|_| (400, "invalid_json"))?)
        );
        if let Some(prev) = history.iter().find(|r| r.id == cmd.id) {
            return if prev.digest == digest {
                Ok(json!({"revision":prev.number,"result":"applied"}))
            } else {
                Err((409, "id_reused"))
            };
        }
        let old = history.last().ok_or((500, "journal"))?;
        if cmd.base != old.number {
            return Err((409, "stale_revision"));
        }
        let plan = match (cmd.kind.as_str(), cmd.plan, cmd.target) {
            ("apply" | "validate", Some(p), None) => p,
            ("rollback", None, Some(target)) => history
                .iter()
                .find(|r| r.number == target)
                .ok_or((404, "unknown_revision"))?
                .plan
                .clone(),
            _ => return Err((422, "invalid_change")),
        };
        let cfg = plan.build(&self.base)?;
        let current = snap.load_full();
        let fresh = build_snapshot(
            &cfg,
            current.registry.shards.len(),
            0,
            current.core.tls.clone(),
        )
        .map_err(|_| (422, "preparation_failed"))?;
        // Never let an unrelated, already down app prevent repairs elsewhere.
        let mut probes = BTreeSet::new();
        for site in &plan.sites {
            for id in &site.apps {
                if cmd.kind != "apply"
                    || !old
                        .plan
                        .sites
                        .iter()
                        .any(|s| s.host == site.host && s.path == site.path && s.apps == site.apps)
                {
                    probes.insert(id.clone());
                }
            }
        }
        self.probe(probes)?;
        if cmd.kind == "validate" {
            return Ok(json!({"revision":old.number,"result":"valid"}));
        }
        let number = old.number.checked_add(1).ok_or((500, "journal"))?;
        let mut next = history.clone();
        next.push(Revision {
            number,
            id: cmd.id,
            digest,
            at: crate::tlsfront::now(),
            plan,
        });
        if next.len() > HISTORY {
            next.remove(0);
        }
        let data = serde_json::to_vec(&next).map_err(|_| (500, "journal"))?;
        crate::config_store::atomic_write(&self.file, &data)
            .map_err(|_| (503, "persistence_failed"))?;
        if let (Some(acme), Some(front)) = (&cfg.acme, &fresh.core.tls) {
            crate::acme::reconfigure(acme, &front.resolver);
        }
        snap.store(Arc::new(fresh));
        *history = next;
        Ok(json!({"revision":number,"result":"applied"}))
    }

    fn probe(&self, ids: BTreeSet<String>) -> Result<(), Failure> {
        if ids.is_empty() {
            return Ok(());
        }
        let policy = self.base.management.as_ref().ok_or((500, "policy"))?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| (503, "runtime"))?;
        rt.block_on(async {
            let mut checks = tokio::task::JoinSet::new();
            for id in ids {
                let app = policy.apps[&id].clone();
                checks.spawn(async move {
                    let addr = SocketAddr::from(([127, 0, 0, 1], app.port));
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        crate::health::tcp_ok(&addr, &app.health_path),
                    )
                    .await
                    .unwrap_or(false)
                });
            }
            while let Some(done) = checks.join_next().await {
                if !matches!(done, Ok(true)) {
                    return Err((422, "app_unhealthy"));
                }
            }
            Ok(())
        })
    }
}

async fn dispatch(
    control: Option<Arc<Control>>,
    snap: SharedSnap,
    req: Request<Incoming>,
) -> ResultJson {
    let control = control.ok_or((404, "management_disabled"))?;
    if req.uri().query().is_some() || req.headers().contains_key("origin") {
        return Err((400, "invalid_request"));
    }
    let command = match (req.method(), req.uri().path()) {
        (&Method::GET, "/v1/state") => None,
        (&Method::POST, "/v1/changes") => {
            if req
                .headers()
                .get("content-type")
                .and_then(|v| v.to_str().ok())
                != Some("application/json")
            {
                return Err((415, "json_required"));
            }
            let bytes = Limited::new(req.into_body(), MAX_BODY)
                .collect()
                .await
                .map_err(|_| (413, "payload_too_large"))?
                .to_bytes();
            Some(serde_json::from_slice::<Change>(&bytes).map_err(|_| (400, "invalid_json"))?)
        }
        (_, "/v1/state" | "/v1/changes") => return Err((405, "method_not_allowed")),
        _ => return Err((404, "not_found")),
    };
    tokio::task::spawn_blocking(move || match command {
        Some(change) => control.change(&snap, change),
        None => control.state(&snap),
    })
    .await
    .map_err(|_| (500, "internal"))?
}

pub(crate) async fn handle(
    control: Option<Arc<Control>>,
    snap: SharedSnap,
    req: Request<Incoming>,
) -> Response<DynBody> {
    let (status, ctype, value) = match dispatch(control, snap, req).await {
        Ok(v) => (200, "application/json", v),
        Err((code, reason)) => (
            code,
            "application/problem+json",
            json!({"type":format!("urn:fairway:{reason}"),"title":reason,"status":code}),
        ),
    };
    Response::builder()
        .status(status)
        .header("content-type", ctype)
        .header("cache-control", "no-store")
        .body(
            Full::new(Bytes::from(value.to_string()))
                .map_err(|never| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}
