use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Body;
use hyper::header::{HeaderMap, HeaderValue};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode, Uri};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpListener as TokioListener;
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::core::{Core, Snapshot};

use crate::pool::Pool;

pub type DynBody = http_body_util::combinators::UnsyncBoxBody<Bytes, hyper::Error>;
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
];

pub static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);
static REQ_ID_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn strip_hop_by_hop(hm: &mut HeaderMap) {
    for k in HOP_BY_HOP {
        hm.remove(*k);
    }
}

pub struct WorkerCtx {
    pub snap: crate::core::SharedSnap,
    pub shard_idx: usize,
    pub pool: tokio::sync::Mutex<Pool>,
}

/// Downstream socket: plain TCP or TLS (ALPN-negotiated).
enum ServerIo {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for ServerIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ServerIo::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ServerIo::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            ServerIo::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ServerIo::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ServerIo::Plain(s) => Pin::new(s).poll_flush(cx),
            ServerIo::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ServerIo::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ServerIo::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

pub struct ConnGuard;

impl ConnGuard {
    pub fn acquire(limit: usize) -> Option<Self> {
        let cur = ACTIVE_CONNS.fetch_add(1, Relaxed);
        if cur >= limit {
            ACTIVE_CONNS.fetch_sub(1, Relaxed);
            None
        } else {
            Some(ConnGuard)
        }
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        ACTIVE_CONNS.fetch_sub(1, Relaxed);
    }
}

/// One accept loop per worker thread; each connection is served on the same thread.
pub async fn run_worker(
    listener: TokioListener,
    ctx: Arc<WorkerCtx>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    loop {
        let stream = tokio::select! {
            _ = shutdown.changed() => break,
            s = listener.accept() => match s {
                Ok((s, _)) => s,
                Err(_) => break,
            },
        };
        let _ = stream.set_nodelay(true);

        let snap = ctx.snap.load();
        let core = &snap.core;
        let Some(guard) = ConnGuard::acquire(core.max_conns) else {
            tracing::warn!(target: "fairway", "connection limit {} reached, dropping", core.max_conns);
            drop(stream);
            continue;
        };
        let tls = core.tls.as_ref().map(|front| front.config.clone());
        let timeout = core.header_read_timeout;
        let ctx = ctx.clone();
        // A persistent connection for one site must not stall other sites on this worker.
        tokio::spawn(async move {
            let _guard = guard;
            if let Some(config) = tls {
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                match tokio::time::timeout(timeout, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => {
                        let alpn = s.get_ref().1.alpn_protocol();
                        if alpn != Some(crate::tlsfront::ACME_ALPN) {
                            let h2 = alpn == Some(b"h2");
                            serve_conn(ServerIo::Tls(Box::new(s)), ctx, h2).await;
                        }
                    }
                    Ok(Err(e)) => tracing::debug!(target: "fairway", "tls handshake failed: {e}"),
                    Err(_) => tracing::debug!(target: "fairway", "tls handshake timed out"),
                }
            } else {
                serve_conn(ServerIo::Plain(stream), ctx, false).await;
            }
        });
    }
    Ok(())
}

async fn serve_conn(io: ServerIo, ctx: Arc<WorkerCtx>, alpn_h2: bool) {
    let remote = peer_of(&io);
    let svc_ctx = ctx.clone();
    let service = service_fn(move |req| handle(svc_ctx.clone(), remote, req));
    let snap = ctx.snap.load();
    let http2_only = alpn_h2 || snap.core.http2_only;
    let header_to = snap.core.header_read_timeout;

    let mut builder = auto::Builder::new(TokioExecutor::new());
    let res = if http2_only {
        builder
            .http2_only()
            .serve_connection(TokioIo::new(io), service)
            .await
    } else {
        builder
            .http1()
            .pipeline_flush(true)
            .header_read_timeout(Some(header_to))
            .timer(TokioTimer::new())
            .serve_connection(TokioIo::new(io), service)
            .await
    };
    if let Err(e) = res {
        tracing::debug!(target: "fairway", "conn error: {e}");
    }
}

fn peer_of(io: &ServerIo) -> Option<SocketAddr> {
    match io {
        ServerIo::Plain(s) => s.peer_addr().ok(),
        ServerIo::Tls(s) => s.get_ref().0.peer_addr().ok(),
    }
}

fn gen_request_id() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let n = REQ_ID_COUNTER.fetch_add(1, Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    format!("{nanos:08x}{n:08x}")
}

#[derive(Debug)]
enum FwdError {
    InvalidHost,
    NoRoute,
    NoHealthyHost,
    Timeout,
    Backend,
    BodyTooLarge,
}

impl FwdError {
    fn status_code(&self) -> StatusCode {
        match self {
            FwdError::InvalidHost => StatusCode::BAD_REQUEST,
            FwdError::NoRoute => StatusCode::NOT_FOUND,
            FwdError::NoHealthyHost => StatusCode::SERVICE_UNAVAILABLE,
            FwdError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            FwdError::Backend => StatusCode::BAD_GATEWAY,
            FwdError::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        }
    }

    fn label(&self) -> &'static str {
        match self {
            FwdError::InvalidHost => "invalid_host",
            FwdError::NoRoute => "no_route",
            FwdError::NoHealthyHost => "no_healthy",
            FwdError::Timeout => "timeout",
            FwdError::Backend => "backend_error",
            FwdError::BodyTooLarge => "body_too_large",
        }
    }
}

fn error_response(err: &FwdError, req_id: Option<&str>) -> Response<DynBody> {
    let code = err.status_code();
    let msg = match err {
        FwdError::InvalidHost => "invalid host\n",
        FwdError::NoRoute => "no route\n",
        FwdError::NoHealthyHost => "no healthy upstream host\n",
        FwdError::Timeout => "upstream timeout\n",
        FwdError::Backend => "upstream error\n",
        FwdError::BodyTooLarge => "request body too large\n",
    };
    let mut b = Response::builder()
        .status(code)
        .header("content-type", "text/plain; charset=utf-8");
    if let Some(id) = req_id {
        b = b.header("x-request-id", id);
    }
    b.body(
        Full::new(Bytes::from(msg))
            .map_err(|never: Infallible| match never {})
            .boxed_unsync(),
    )
    .unwrap()
}

struct ForwardResult {
    resp: Response<DynBody>,
    upstream_label: String,
}

pub(crate) async fn handle<B>(
    ctx: Arc<WorkerCtx>,
    remote: Option<SocketAddr>,
    req: Request<B>,
) -> Result<Response<DynBody>, Infallible>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Send + Unpin + 'static,
{
    let start = Instant::now();
    let snap = ctx.snap.load_full();
    let core = &snap.core;
    let shard = &snap.registry.shards[ctx.shard_idx];

    let mut observation = shard.start();

    let method = req.method().clone();

    // Authenticated CONNECT tunnel ingress.
    if method == Method::CONNECT {
        let response = handle_connect(core.clone(), req);
        observation.finish(response.status().as_u16(), true);
        return Ok(response);
    }
    let path = req.uri().path().to_string();

    let req_id = if core.request_id_enabled {
        Some(
            match req
                .headers()
                .get("x-request-id")
                .and_then(|v| v.to_str().ok())
            {
                Some(s) => s.to_string(),
                None => gen_request_id(),
            },
        )
    } else {
        None
    };

    let fr = forward(ctx.as_ref(), &snap, remote, req, &mut observation).await;
    let proxy_error = fr.is_err();

    let (mut resp, upstream_label) = match fr {
        Ok(fr) => (fr.resp, fr.upstream_label),
        Err(e) => {
            let label = format!("err:{}", e.label());
            (error_response(&e, req_id.as_deref()), label)
        }
    };
    observation.finish(resp.status().as_u16(), proxy_error);
    if let Some(id) = &req_id {
        if let Ok(v) = HeaderValue::from_str(id) {
            resp.headers_mut().insert("x-request-id", v);
        }
    }

    if core.access_log {
        let status = resp.status().as_u16();
        let lat_ms = start.elapsed().as_secs_f64() * 1000.0;
        let remote_s = remote.map(|a| a.to_string()).unwrap_or_default();
        if core.json_log {
            let obj = serde_json::json!({
                "msg": "access",
                "method": method.as_str(),
                "path": path,
                "status": status,
                "latency_ms": lat_ms,
                "upstream": upstream_label,
                "remote": remote_s,
                "request_id": req_id,
            });
            tracing::info!("{obj}");
        } else {
            tracing::info!(
                "{method} {path} {status} {lat_ms:.1}ms up={upstream_label} remote={remote_s}"
            );
        }
    }

    Ok(resp)
}

/// CONNECT proxying: validate token, answer 200, splice raw bytes to target.
fn handle_connect<B>(core: Arc<Core>, mut req: Request<B>) -> Response<DynBody>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Send + Unpin + 'static,
{
    let Some(tunnel) = &core.tunnel else {
        return plain_status(StatusCode::FORBIDDEN, "tunnel disabled");
    };
    if !tunnel.enabled {
        return plain_status(StatusCode::FORBIDDEN, "tunnel disabled");
    }
    let ok = req
        .headers()
        .get("proxy-authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| v == format!("Bearer {}", tunnel.token))
        .unwrap_or(false);
    if !ok {
        return plain_status(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "bad proxy credentials",
        );
    }

    let authority = req.uri().to_string();
    if !authority.contains(':') {
        return plain_status(StatusCode::BAD_GATEWAY, "CONNECT requires host:port");
    }

    tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(&mut req).await {
            Ok(u) => u,
            Err(e) => {
                tracing::debug!(target: "fairway", "connect upgrade failed: {e}");
                return;
            }
        };
        let target = match TcpStream::connect(&authority).await {
            Ok(t) => {
                let _ = t.set_nodelay(true);
                t
            }
            Err(e) => {
                tracing::debug!(target: "fairway", "connect target {authority}: {e}");
                return;
            }
        };
        let mut io = TokioIo::new(upgraded);
        let mut target = target;
        let copied = tokio::io::copy_bidirectional(&mut io, &mut target).await;
        if copied.is_err() {
            tracing::debug!(target: "fairway", "connect tunnel closed with error");
        }
    });

    plain_status(StatusCode::OK, "")
}

fn plain_status(code: StatusCode, msg: &'static str) -> Response<DynBody> {
    Response::builder()
        .status(code)
        .header("content-type", "text/plain; charset=utf-8")
        .body(
            Full::new(Bytes::from(msg))
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
        )
        .unwrap()
}

async fn forward<B>(
    ctx: &WorkerCtx,
    snap: &Arc<Snapshot>,
    remote: Option<SocketAddr>,
    req: Request<B>,
    observation: &mut crate::stats::Observation<'_>,
) -> Result<ForwardResult, FwdError>
where
    B: Body<Data = Bytes, Error = hyper::Error> + Send + 'static,
{
    let core: &Core = &snap.core;
    let shard = &snap.registry.shards[ctx.shard_idx];

    let (mut parts, body) = req.into_parts();
    let downstream_version = parts.version;

    let hosts = parts
        .headers
        .get_all(hyper::header::HOST)
        .iter()
        .map(HeaderValue::as_bytes);
    let upstream = core
        .router
        .select(&parts.uri, hosts)
        .map_err(|_| FwdError::InvalidHost)?
        .ok_or(FwdError::NoRoute)?;
    observation.route(upstream.idx);

    // body size limit on content-length fast path
    let clen = parts
        .headers
        .get("content-length")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if clen.is_some_and(|c| c > core.max_body_bytes) {
        return Err(FwdError::BodyTooLarge);
    }

    strip_hop_by_hop(&mut parts.headers);

    // XFF with trusted-proxy logic
    let ip = remote.map(|r| r.ip().to_string());
    let trusted = remote
        .map(|r| core.trusted_proxies.contains(r.ip()))
        .unwrap_or(false);
    if let Some(ip) = &ip {
        let xff = if trusted {
            match parts
                .headers
                .get("x-forwarded-for")
                .and_then(|v| v.to_str().ok())
            {
                Some(prev) => format!("{prev}, {ip}"),
                None => ip.clone(),
            }
        } else {
            ip.clone() // overwrite spoofed chain
        };
        if let Ok(v) = HeaderValue::from_str(&xff) {
            parts.headers.insert("x-forwarded-for", v);
        }
    }

    let actives = &shard.host_active[upstream.idx];
    let host_idx = match shard.lb.pick(upstream, actives) {
        Some(i) => i,
        None => return Err(FwdError::NoHealthyHost),
    };
    let host = upstream.hosts[host_idx].clone();

    let pq = parts
        .uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| hyper::http::uri::PathAndQuery::from_static("/"));
    // The low-level Hyper client expects origin-form for HTTP/1 backends.
    let mut uri = Uri::builder().path_and_query(pq);
    match upstream.protocol {
        crate::config::Protocol::Http1 => {
            parts.version = hyper::Version::HTTP_11;
            parts.headers.insert(
                hyper::header::HOST,
                HeaderValue::from_str(host.authority.as_str()).map_err(|_| FwdError::Backend)?,
            );
        }
        crate::config::Protocol::Http2 => {
            parts.version = hyper::Version::HTTP_2;
            uri = uri
                .scheme(if upstream.tls_enabled {
                    "https"
                } else {
                    "http"
                })
                .authority(host.authority.clone());
        }
    }
    parts.uri = uri.build().map_err(|_| FwdError::Backend)?;
    let has_body = parts.headers.contains_key("content-length")
        || parts.headers.contains_key("transfer-encoding");
    let idempotent = matches!(
        parts.method,
        Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE
    );

    // Head snapshot for safe retries of bodyless requests.
    let retry_head = if !has_body && idempotent && upstream.retries > 0 {
        Some(parts.clone())
    } else {
        None
    };

    let mut attempt = 0usize;
    let attempts = 1usize
        + retry_head
            .as_ref()
            .map(|_| upstream.retries as usize)
            .unwrap_or(0);

    let _active = crate::stats::Active::new(&actives[host_idx]);
    shard.host_requests[upstream.idx][host_idx].fetch_add(1, Relaxed);
    let mut base_req = Some(Request::from_parts(parts, body.boxed_unsync()));
    let result = loop {
        attempt += 1;
        let out_req: Request<crate::pool::AnyBody> = match base_req.take() {
            Some(original) => original,
            None => Request::from_parts(
                retry_head.clone().expect("only retry bodyless requests"),
                Full::new(Bytes::new())
                    .map_err(|never: Infallible| match never {})
                    .boxed_unsync(),
            ),
        };

        let fut = {
            let pool = &ctx.pool;
            let addr = host.addr;
            let proto = upstream.protocol;
            let tls = upstream.tls.clone();
            let sn = host.authority.host().to_string();
            async move {
                let mut pool = pool.lock().await;
                pool.request(addr, proto, tls.as_ref(), &sn, out_req).await
            }
        };

        let sent = match core.request_timeout {
            Some(d) => match tokio::time::timeout(d, fut).await {
                Ok(inner) => inner,
                Err(_elapsed) => {
                    host.mark_failure();
                    host.errors.fetch_add(1, Relaxed);
                    break Err(FwdError::Timeout);
                }
            },
            None => fut.await,
        };

        match sent {
            Ok(resp) => {
                host.note_status(resp.status().as_u16());
                break Ok(resp);
            }
            Err(e) => {
                host.mark_failure();
                host.errors.fetch_add(1, Relaxed);
                if attempt >= attempts {
                    break Err(FwdError::Backend);
                }
                tracing::warn!(target: "fairway", "upstream {} failed ({e}), retry {attempt}/{}", host.addr, attempts - 1);
            }
        }
    };

    match result {
        Ok(resp) => {
            let (mut rparts, rbody) = resp.into_parts();
            rparts.version = downstream_version;
            strip_hop_by_hop(&mut rparts.headers);
            Ok(ForwardResult {
                resp: Response::from_parts(rparts, rbody.boxed_unsync()),
                upstream_label: host.authority.as_str().to_string(),
            })
        }
        Err(e) => Err(e),
    }
}
