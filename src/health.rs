use std::collections::HashMap;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::Full;
use hyper::client::conn::http2;
use hyper::{Method, Request};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::MissedTickBehavior;

use crate::config::Protocol;
use crate::core::SharedSnap;

#[derive(Clone, serde::Serialize)]
pub struct Probe {
    at: i64,
    latency_us: u64,
    code: Option<u16>,
    result: &'static str,
}

pub async fn run(snap: SharedSnap, mut shutdown: watch::Receiver<bool>) {
    let mut last_probe: HashMap<usize, Instant> = HashMap::new();
    let mut generation = String::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = shutdown.changed() => break,
            _ = tick.tick() => {}
        }
        let snapshot = snap.load_full();
        // Idle sockets must expire even when there are no subsequent requests.
        for shard in &snapshot.registry.shards {
            for pool in shard.pools.iter().flatten().filter_map(|p| p.get()) {
                pool.reap();
            }
        }
        if generation != snapshot.registry.generation {
            last_probe.clear();
            generation.clone_from(&snapshot.registry.generation);
        }
        // Managed routes can share the same app. Probe it once per batch.
        let mut batch = HashMap::new();
        let now = Instant::now();
        for up in &snapshot.core.upstreams {
            let Some(hc) = &up.health_check else { continue };
            let interval = Duration::from_secs(hc.interval_secs.max(1));
            if last_probe
                .get(&up.idx)
                .is_some_and(|t| now.duration_since(*t) < interval)
            {
                continue;
            }
            last_probe.insert(up.idx, now);
            for host in &up.hosts {
                batch
                    .entry((
                        host.addr,
                        hc.path.clone(),
                        hc.timeout_ms,
                        matches!(up.protocol, Protocol::Http2),
                    ))
                    .or_insert_with(Vec::new)
                    .push(host.clone());
            }
        }
        let mut tasks = tokio::task::JoinSet::new();
        for ((addr, path, ms, h2), hosts) in batch {
            if tasks.len() >= 32 {
                tasks.join_next().await;
            }
            tasks.spawn(async move {
                let started = Instant::now();
                let result = tokio::time::timeout(Duration::from_millis(ms.max(100)), async {
                    if h2 {
                        h2_status(&addr, &path).await
                    } else {
                        tcp_status(&addr, &path).await
                    }
                })
                .await;
                let probe = Probe {
                    at: crate::tlsfront::now(),
                    latency_us: started.elapsed().as_micros() as u64,
                    code: result.as_ref().ok().copied().flatten(),
                    result: match result {
                        Err(_) => "timeout",
                        Ok(None) => "unreachable",
                        Ok(Some(200..=299)) => "ok",
                        Ok(Some(_)) => "http_error",
                    },
                };
                for host in hosts {
                    let ok = probe.result == "ok";
                    if host.is_up() && !ok {
                        tracing::warn!(target: "fairway", "health check FAILED for {}", host.addr);
                    }
                    host.set_healthy(ok);
                    *host.probe.lock().unwrap() = Some(probe.clone());
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }
}

pub(crate) async fn tcp_ok(addr: &std::net::SocketAddr, path: &str) -> bool {
    matches!(tcp_status(addr, path).await, Some(200..=299))
}

async fn h2_status(addr: &std::net::SocketAddr, path: &str) -> Option<u16> {
    let s = match TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(_) => return None,
    };
    let _ = s.set_nodelay(true);
    let (mut tx, conn) = match http2::handshake(TokioExecutor::new(), TokioIo::new(s)).await {
        Ok(x) => x,
        Err(_) => return None,
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let uri = format!("http://{addr}{path}");
    let req = match Request::builder()
        .method(Method::GET)
        .uri(uri)
        .body(Full::new(Bytes::new()))
    {
        Ok(r) => r,
        Err(_) => return None,
    };
    if let Ok(resp) = tx.send_request(req).await {
        return Some(resp.status().as_u16());
    }
    None
}

async fn tcp_status(addr: &std::net::SocketAddr, path: &str) -> Option<u16> {
    let Ok(stream) = TcpStream::connect(addr).await else {
        return None;
    };
    let Ok((mut client, conn)) = hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    else {
        return None;
    };
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let Ok(req) = Request::get(path)
        .header("host", addr.to_string())
        .header("connection", "close")
        .body(Full::new(Bytes::new()))
    else {
        return None;
    };
    client
        .send_request(req)
        .await
        .ok()
        .map(|resp| resp.status().as_u16())
}
