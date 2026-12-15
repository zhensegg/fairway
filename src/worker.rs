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

pub type DynBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxError>;
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

const HOP_BY_HOP: &[&str] = &[
    "connection",
    "proxy-connection",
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
    let named: Vec<_> = hm
        .get_all("connection")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| hyper::header::HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        hm.remove(name);
    }
    for k in HOP_BY_HOP {
        hm.remove(*k);
    }
}

pub struct WorkerCtx {
    pub snap: crate::core::SharedSnap,
    pub shard_idx: usize,
    pub max_idle: usize,
    pub idle_timeout: std::time::Duration,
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
    let mut connections = tokio::task::JoinSet::new();
    loop {
        let stream = tokio::select! {
            _ = connections.join_next(), if !connections.is_empty() => continue,
            _ = shutdown.changed() => break,
            s = listener.accept() => match s {
                Ok((s, _)) => s,
                Err(_) => {tokio::time::sleep(std::time::Duration::from_millis(50)).await; continue;},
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
        let stop = shutdown.clone();
        connections.spawn(async move {
            let _guard = guard;
            if let Some(config) = tls {
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                match tokio::time::timeout(timeout, acceptor.accept(stream)).await {
                    Ok(Ok(s)) => {
                        let alpn = s.get_ref().1.alpn_protocol();
                        if alpn != Some(crate::tlsfront::ACME_ALPN) {
                            let h2 = alpn == Some(b"h2");
                            serve_conn(ServerIo::Tls(Box::new(s)), ctx, h2, stop).await;
                        }
                    }
                    Ok(Err(e)) => tracing::debug!(target: "fairway", "tls handshake failed: {e}"),
                    Err(_) => tracing::debug!(target: "fairway", "tls handshake timed out"),
                }
            } else {
                serve_conn(ServerIo::Plain(stream), ctx, false, stop).await;
            }
        });
    }
    drop(listener);
    // Keep this runtime alive while Hyper flushes outstanding responses.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    Ok(())
}

async fn serve_conn(
    io: ServerIo,
    ctx: Arc<WorkerCtx>,
    alpn_h2: bool,
    mut stop: watch::Receiver<bool>,
) {
    let remote = peer_of(&io);
    let svc_ctx = ctx.clone();
    let first = Arc::new(tokio::sync::Notify::new());
    let signal = first.clone();
    let service = service_fn(move |req| {
        signal.notify_one();
        handle(svc_ctx.clone(), remote, req)
    });
    let snap = ctx.snap.load();
    let http2_only = alpn_h2 || snap.core.http2_only;
    let header_to = snap.core.header_read_timeout;

    drop(snap);
    // Hyper starts the HTTP/1 timer after protocol detection. Cover silent
    // TCP peers and incomplete HTTP/2 prefaces before dispatch as well.
    let serve = async {
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http2()
            .max_concurrent_streams(100)
            .max_header_list_size(65536);
        if http2_only {
            builder = builder.http2_only();
        } else {
            builder
                .http1()
                .pipeline_flush(true)
                .header_read_timeout(Some(header_to))
                .timer(TokioTimer::new());
        }
        let conn = builder.serve_connection(TokioIo::new(io), service);
        tokio::pin!(conn);
        let res = tokio::select! {
            result=&mut conn=>result,
            _=stop.changed()=>{
                conn.as_mut().graceful_shutdown();
                conn.await
            }
        };
        if let Err(e) = res {
            tracing::debug!(target: "fairway", "conn error: {e}");
        }
    };
    tokio::pin!(serve);
    tokio::select! {
        _=&mut serve=>{},
        ok=tokio::time::timeout(header_to,first.notified())=>if ok.is_ok(){serve.await}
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
    BadRequest,
    UploadTimeout,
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
            FwdError::BadRequest => StatusCode::BAD_REQUEST,
            FwdError::UploadTimeout => StatusCode::REQUEST_TIMEOUT,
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
            FwdError::BadRequest => "bad_request",
            FwdError::UploadTimeout => "upload_timeout",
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
        FwdError::BadRequest => "bad request\n",
        FwdError::UploadTimeout => "upload timeout\n",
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

/// Bound a stalled response without imposing a total lifetime on active streams.
/// Start the timer only when the downstream polls for another frame.
struct ResponseBody {
    inner: crate::pool::AnyBody,
    idle: Option<std::time::Duration>,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl Body for ResponseBody {
    type Data = Bytes;
    type Error = BoxError;
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        use std::future::Future;
        if let Poll::Ready(frame) = Pin::new(&mut self.inner).poll_frame(cx) {
            self.timer = None;
            return Poll::Ready(frame.map(|f| f.map_err(Into::into)));
        }
        if let Some(idle) = self.idle {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Some(Err("upstream body timeout".into())));
            }
        }
        Poll::Pending
    }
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
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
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
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
{
    let Some(tunnel) = &core.tunnel else {
        return plain_status(StatusCode::FORBIDDEN, "tunnel disabled");
    };
    if !tunnel.enabled {
        return plain_status(StatusCode::FORBIDDEN, "tunnel disabled");
    }
    use subtle::ConstantTimeEq;
    let mut auth = req.headers().get_all("proxy-authorization").iter();
    let ok = auth.next().is_some_and(|v| {
        bool::from(
            v.as_bytes()
                .ct_eq(format!("Bearer {}", tunnel.token).as_bytes()),
        )
    }) && auth.next().is_none();
    if !ok {
        return plain_status(
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
            "bad proxy credentials",
        );
    }

    let timeout = core.header_read_timeout;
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
        let target = match tokio::time::timeout(timeout, TcpStream::connect(&authority)).await {
            Err(_) => return,
            Ok(Ok(t)) => {
                let _ = t.set_nodelay(true);
                t
            }
            Ok(Err(e)) => {
                tracing::debug!(target: "fairway", "connect target: {e}");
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

const READING: usize = 0;
const DONE: usize = 1;
const TOO_LARGE: usize = 2;
const MALFORMED: usize = 3;

/// Enforce the budget on decoded data frames, including H2 requests without
/// Content-Length. Signal downstream errors separately from upstream failures.
struct GuardBody<B> {
    inner: B,
    remaining: u64,
    state: Arc<AtomicUsize>,
}
impl<B: Body<Data = Bytes> + Unpin> Body for GuardBody<B>
where
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        let frame = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
        let frame = match frame {
            Some(Ok(frame)) => frame,
            Some(Err(e)) => {
                self.state.store(MALFORMED, Relaxed);
                return Poll::Ready(Some(Err(e.into())));
            }
            None => {
                self.state.store(DONE, Relaxed);
                return Poll::Ready(None);
            }
        };
        if let Some(data) = frame.data_ref() {
            let Some(left) = self.remaining.checked_sub(data.len() as u64) else {
                self.state.store(TOO_LARGE, Relaxed);
                return Poll::Ready(Some(Err("body limit exceeded".into())));
            };
            self.remaining = left;
        }
        if self.inner.is_end_stream() {
            self.state.store(DONE, Relaxed);
        }
        Poll::Ready(Some(Ok(frame)))
    }
}

async fn forward<B>(
    ctx: &WorkerCtx,
    snap: &Arc<Snapshot>,
    remote: Option<SocketAddr>,
    req: Request<B>,
    observation: &mut crate::stats::Observation<'_>,
) -> Result<ForwardResult, FwdError>
where
    B: Body<Data = Bytes> + Send + Unpin + 'static,
    B::Error: Into<BoxError>,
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

    let has_body = !body.is_end_stream();
    let transfer = parts.headers.get_all("transfer-encoding");
    if transfer.iter().count() > 1
        || transfer
            .iter()
            .any(|v| !v.as_bytes().eq_ignore_ascii_case(b"chunked"))
        || (parts.headers.contains_key("content-length")
            && parts.headers.contains_key("transfer-encoding"))
        || parts.headers.get_all("host").iter().count() > 1
    {
        return Err(FwdError::BadRequest);
    }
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
    parts.headers.remove("expect"); // downstream handles Continue
    parts.headers.remove("forwarded");
    parts.headers.remove("x-real-ip");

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
    if has_body
        && !parts.headers.contains_key("content-length")
        && upstream.protocol == crate::config::Protocol::Http1
    {
        parts
            .headers
            .insert("transfer-encoding", HeaderValue::from_static("chunked"));
    }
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
    let state = Arc::new(AtomicUsize::new(if has_body { READING } else { DONE }));
    let upload = GuardBody {
        inner: body,
        remaining: core.max_body_bytes,
        state: state.clone(),
    };
    let mut base_req = Some(Request::from_parts(parts, upload.boxed_unsync()));
    let start = Instant::now();
    let result = loop {
        attempt += 1;
        let out_req: Request<crate::pool::Upload> = match base_req.take() {
            Some(original) => original,
            None => Request::from_parts(
                retry_head.clone().expect("only retry bodyless requests"),
                Full::new(Bytes::new())
                    .map_err(|never: Infallible| match never {})
                    .boxed_unsync(),
            ),
        };

        let fut = {
            let pool = shard.pools[upstream.idx][host_idx]
                .get_or_init(|| Pool::new(ctx.max_idle, ctx.idle_timeout));
            let addr = host.addr;
            let proto = upstream.protocol;
            let tls = upstream.tls.clone();
            let sn = host.authority.host().to_string();
            async move { pool.request(addr, proto, tls.as_ref(), &sn, out_req).await }
        };

        let sent = match core.request_timeout {
            Some(d) => match tokio::time::timeout(d.saturating_sub(start.elapsed()), fut).await {
                Ok(inner) => inner,
                Err(_elapsed) => {
                    if state.load(Relaxed) == READING {
                        break Err(FwdError::UploadTimeout);
                    }
                    host.mark_failure();
                    host.errors.fetch_add(1, Relaxed);
                    break Err(FwdError::Timeout);
                }
            },
            None => fut.await,
        };

        match state.load(Relaxed) {
            TOO_LARGE => break Err(FwdError::BodyTooLarge),
            MALFORMED => break Err(FwdError::BadRequest),
            _ => {}
        }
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
                resp: Response::from_parts(
                    rparts,
                    ResponseBody {
                        inner: rbody,
                        idle: core.request_timeout,
                        timer: None,
                    }
                    .boxed_unsync(),
                ),
                upstream_label: host.authority.as_str().to_string(),
            })
        }
        Err(e) => Err(e),
    }
}
