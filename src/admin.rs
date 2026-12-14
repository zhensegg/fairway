use std::convert::Infallible;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::AUTHORIZATION;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::config::Config;
use crate::config_store::Store;
use crate::core::{Core, SharedSnap, Snapshot};
use crate::stats::Registry;
use crate::worker::{BoxError, DynBody, ACTIVE_CONNS};

/// Reloadable runtime shared between admin endpoint and SIGHUP handler.
#[derive(Clone)]
pub struct AdminCtx {
    control: Option<Arc<crate::management::Control>>,
    pub snap: SharedSnap,
    store: Arc<Store>,
    initial: Arc<Config>,
    lock: Arc<Mutex<()>>,
}

impl AdminCtx {
    pub fn new(
        snap: SharedSnap,
        store: Store,
        initial: &Config,
        control: Option<crate::management::Control>,
    ) -> Self {
        Self {
            control: control.map(Arc::new),
            snap,
            store: Arc::new(store),
            initial: Arc::new(initial.clone()),
            lock: Arc::new(Mutex::new(())),
        }
    }

    pub async fn reload(&self) -> Result<(), String> {
        let ctx = self.clone();
        tokio::task::spawn_blocking(move || ctx.apply())
            .await
            .map_err(|e| format!("reload task failed: {e}"))?
    }

    fn apply(&self) -> Result<(), String> {
        if self.control.is_some() {
            return Err(
                "managed node: submit a versioned change or restart for local policy changes"
                    .into(),
            );
        }
        let _guard = self.lock.lock().map_err(|_| "reload lock poisoned")?;
        let (cfg, bytes) = Store::read(&self.store.primary)?;
        let old = &self.initial;
        if cfg.management.is_some()
            || cfg.listeners != old.listeners
            || cfg.admin.addr != old.admin.addr
            || match (&cfg.acme, &old.acme) {
                (Some(new), Some(old)) => !new.same_settings(old),
                (None, None) => false,
                _ => true,
            }
            || cfg.global.workers != old.global.workers
            || cfg.global.pool_max_idle != old.global.pool_max_idle
            || cfg.global.pool_idle_timeout_secs != old.global.pool_idle_timeout_secs
        {
            return Err("listener, ACME, worker or pool changes require a restart".into());
        }
        let current = self.snap.load_full();
        let tls = if cfg.acme.is_some() {
            current.core.tls.clone()
        } else {
            None
        };
        let fresh = crate::core::build_snapshot(&cfg, current.registry.shards.len(), 0, tls)?;
        self.store.save(&bytes)?;
        if let (Some(acme), Some(front)) = (&cfg.acme, &fresh.core.tls) {
            crate::acme::reconfigure(acme, &front.resolver);
        }
        self.snap.store(Arc::new(fresh));
        tracing::info!(target: "fairway", "config reloaded from {}", self.store.primary.display());
        Ok(())
    }
}

pub async fn run_admin(
    ctx: AdminCtx,
    std_listener: std::net::TcpListener,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    let addr = ctx.snap.load().core.admin_addr.clone();
    let tcp = TcpListener::from_std(std_listener)?;
    let slots = Arc::new(tokio::sync::Semaphore::new(64));
    eprintln!("[fairway] admin listening on http://{addr} (GET /stats /healthz /upstreams /metrics, POST /reload)");
    loop {
        let stream = tokio::select! {
            _ = shutdown.changed() => break,
            s = tcp.accept() => match s {
                Ok((s, _)) => s,
                Err(_) => {tokio::time::sleep(std::time::Duration::from_millis(50)).await;continue;}
            },
        };
        let _ = stream.set_nodelay(true);
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let c = ctx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = service_fn(move |req: Request<Incoming>| {
                let c = c.clone();
                async move { Ok::<_, Infallible>(admin_handle(c, req).await) }
            });
            let _ = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                http1::Builder::new().serve_connection(TokioIo::new(stream), service),
            )
            .await;
        });
    }
    Ok(())
}

fn authorized(core: &Core, req: &Request<Incoming>) -> bool {
    if core.admin_token.is_empty() {
        return true; // dev mode
    }
    let mut values = req.headers().get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return false;
    };
    values.next().is_none()
        && bool::from(
            value
                .as_bytes()
                .ct_eq(format!("Bearer {}", core.admin_token).as_bytes()),
        )
}

fn unauthorized() -> Response<DynBody> {
    Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header("www-authenticate", "Bearer")
        .body(
            Full::new(Bytes::from("unauthorized\n"))
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

fn ok(body: Vec<u8>, ctype: &str) -> Response<DynBody> {
    Response::builder()
        .header("cache-control", "no-store")
        .status(StatusCode::OK)
        .header("content-type", ctype)
        .body(
            Full::new(Bytes::from(body))
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

async fn admin_handle(ctx: AdminCtx, req: Request<Incoming>) -> Response<DynBody> {
    let path = req.uri().path().to_string();

    if path == "/healthz" && req.method() == Method::GET {
        return ok(b"ok\n".to_vec(), "text/plain");
    }

    let snap: Arc<Snapshot> = ctx.snap.load_full();
    let core = &snap.core;

    if !authorized(core, &req) {
        return unauthorized();
    }
    if path.starts_with("/v1/") {
        return crate::management::handle(ctx.control, ctx.snap, req).await;
    }

    if req.headers().contains_key("origin")
        || req.headers().contains_key("sec-fetch-site")
        || req.uri().query().is_some()
    {
        return unauthorized();
    }
    match (req.method(), path.as_str()) {
        (&Method::GET, "/stats") => {
            let s =
                serde_json::to_vec_pretty(&stats_json(core, &snap.registry)).unwrap_or_default();
            ok(s, "application/json")
        }
        (&Method::GET, "/upstreams") => {
            let v = stats_json(core, &snap.registry);
            let s = serde_json::to_vec_pretty(&v["upstreams"]).unwrap_or_default();
            ok(s, "application/json")
        }
        (&Method::GET, "/metrics") => ok(
            render_prometheus(core, &snap.registry).into_bytes(),
            "text/plain; version=0.0.4",
        ),
        (&Method::POST, "/reload") => match ctx.reload().await {
            Ok(()) => ok(b"reloaded\n".to_vec(), "text/plain"),
            Err(e) => Response::builder()
                .status(StatusCode::INTERNAL_SERVER_ERROR)
                .body(
                    Full::new(Bytes::from(format!("reload failed: {e}\n")))
                        .map_err(|never: Infallible| match never {})
                        .boxed_unsync(),
                )
                .unwrap(),
        },
        _ => {
            let mut r = ok(b"not found\n".to_vec(), "text/plain");
            *r.status_mut() = StatusCode::NOT_FOUND;
            r
        }
    }
}

pub(crate) fn stats_json(core: &Core, registry: &Registry) -> Value {
    let elapsed = core.started.elapsed().as_secs_f64();
    let (traffic, groups) = registry.snapshot();
    let total = traffic.responses();
    let upstreams: Vec<Value> = core
        .upstreams
        .iter()
        .map(|u| {
            let hosts: Vec<Value> = u
                .hosts
                .iter()
                .enumerate()
                .map(|(hi, h)| {
                    let mut active = 0usize;
                    let mut requests = 0u64;
                    for s in &registry.shards {
                        active += s.host_active[u.idx][hi].load(Relaxed);
                        requests += s.host_requests[u.idx][hi].load(Relaxed);
                    }
                    json!({
                        "addr": h.addr,
                        "probe": h.probe.lock().unwrap().clone(),
                        "up": h.is_up(),
                        "healthy": h.is_healthy(),
                        "active": active,
                        "requests": requests,
                        "errors": h.errors.load(Relaxed),
                    })
                })
                .collect();
            json!({
                "traffic":groups[u.idx],
                "name": u.name,
                "strategy": match u.strategy {
                    crate::config::Strategy::RoundRobin => "round_robin",
                    crate::config::Strategy::LeastConn => "least_conn",
                },
                "protocol": match u.protocol {
                    crate::config::Protocol::Http1 => "http1",
                    crate::config::Protocol::Http2 => "h2",
                },
                "tls": u.tls.is_some(),
                "retries": u.retries,
                "health_check": u.health_check.is_some(),
                "hosts": hosts,
            })
        })
        .collect();
    json!({
        "generation":registry.generation,
        "elapsed_ms":core.started.elapsed().as_millis() as u64,
        "unmatched":groups.last(),
        "cancelled_total":traffic.cancelled,
        "latency_p95_us":traffic.percentile(95).unwrap_or(0),
        "uptime_secs": elapsed.round() as u64,
        "requests_total": total,
        "errors_total": traffic.errors(),
        "in_flight": registry.total_in_flight(),
        "rps": (total as f64 / elapsed.max(1e-9)) as u64,
        "latency_p50_us": traffic.percentile(50).unwrap_or(0),
        "latency_p90_us": traffic.percentile(90).unwrap_or(0),
        "latency_p99_us": traffic.percentile(99).unwrap_or(0),
        "avg_latency_us": traffic.latency_us.checked_div(total).unwrap_or(0),
        "active_conns": ACTIVE_CONNS.load(Relaxed),
        "tls_terminated": core.tls.is_some(),
        "upstreams": upstreams,
    })
}

fn render_prometheus(core: &Core, registry: &Registry) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(4096);

    let (traffic, groups) = registry.snapshot();
    let total = traffic.responses();
    writeln!(s, "# TYPE fairway_requests_total counter").unwrap();
    writeln!(s, "fairway_requests_total {total}").unwrap();
    writeln!(s, "# TYPE fairway_errors_total counter").unwrap();
    writeln!(s, "fairway_errors_total {}", traffic.errors()).unwrap();
    writeln!(s, "# TYPE fairway_in_flight gauge").unwrap();
    writeln!(s, "fairway_in_flight {}", registry.total_in_flight()).unwrap();
    writeln!(s, "# TYPE fairway_active_conns gauge").unwrap();
    writeln!(s, "fairway_active_conns {}", ACTIVE_CONNS.load(Relaxed)).unwrap();
    writeln!(s, "# TYPE fairway_uptime_seconds gauge").unwrap();
    writeln!(
        s,
        "fairway_uptime_seconds {}",
        core.started.elapsed().as_secs()
    )
    .unwrap();

    // Latency histogram (cumulative over power-of-two microsecond buckets).
    let hist = traffic.hist;
    let count: u64 = hist.iter().sum();
    writeln!(s, "# TYPE fairway_request_duration_seconds histogram").unwrap();
    let mut cum = 0u64;
    for (b, c) in hist[..hist.len() - 1].iter().enumerate() {
        cum += c;
        let upper_s = (1u128 << b.min(62)) as f64 / 1_000_000.0;
        writeln!(
            s,
            "fairway_request_duration_seconds_bucket{{le=\"{upper_s:.6}\"}} {cum}"
        )
        .unwrap();
    }
    writeln!(
        s,
        "fairway_request_duration_seconds_bucket{{le=\"+Inf\"}} {count}"
    )
    .unwrap();
    writeln!(
        s,
        "fairway_request_duration_seconds_sum {}",
        traffic.latency_us as f64 / 1_000_000.0
    )
    .unwrap();
    writeln!(s, "fairway_request_duration_seconds_count {count}").unwrap();

    writeln!(s, "# TYPE fairway_host_up gauge").unwrap();
    writeln!(s, "# TYPE fairway_host_healthy gauge").unwrap();
    writeln!(s, "# TYPE fairway_host_active gauge").unwrap();
    writeln!(s, "# TYPE fairway_host_requests_total counter").unwrap();
    writeln!(s, "# TYPE fairway_host_errors_total counter").unwrap();
    writeln!(s, "# TYPE fairway_responses_total counter").unwrap();
    let escape = |v: &str| {
        v.replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
    };
    for u in &core.upstreams {
        let name = escape(&u.name);
        for (code, count) in &groups[u.idx].codes {
            writeln!(
                s,
                "fairway_responses_total{{upstream=\"{name}\",code=\"{code}\"}} {count}"
            )
            .unwrap();
        }
        for (hi, h) in u.hosts.iter().enumerate() {
            let tag = format!("{{upstream=\"{}\",host=\"{}\"}}", name, h.addr);
            let mut active = 0usize;
            let mut requests = 0u64;
            for shard in &registry.shards {
                active += shard.host_active[u.idx][hi].load(Relaxed);
                requests += shard.host_requests[u.idx][hi].load(Relaxed);
            }
            writeln!(s, "fairway_host_up{tag} {}", u8::from(h.is_up())).unwrap();
            writeln!(s, "fairway_host_healthy{tag} {}", u8::from(h.is_healthy())).unwrap();
            writeln!(s, "fairway_host_active{tag} {active}").unwrap();
            writeln!(s, "fairway_host_requests_total{tag} {requests}").unwrap();
            writeln!(
                s,
                "fairway_host_errors_total{tag} {}",
                h.errors.load(Relaxed)
            )
            .unwrap();
        }
    }

    s
}
