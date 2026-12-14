//! HTTP/3 (QUIC) frontend: accepts h3 connections and feeds requests into the
//! same shared pipeline as the TCP listeners.

use std::net::SocketAddr;

use std::sync::Arc;

use bytes::{Buf, Bytes};
use h3::server::RequestStream;
use http_body_util::BodyExt;

use hyper::{Request, Response};
use tokio::sync::watch;

use crate::core::SharedSnap;
use crate::worker::{BoxError, DynBody, WorkerCtx};

async fn send_response_h3<S>(
    mut stream: RequestStream<S, Bytes>,
    resp: Response<DynBody>,
) -> Result<(), BoxError>
where
    S: h3::quic::SendStream<Bytes>,
{
    let (parts, mut body) = resp.into_parts();
    let out = Response::from_parts(parts, ());
    stream.send_response(out).await?;
    while let Some(frame) = body.frame().await {
        let frame = frame?;
        if let Ok(data) = frame.into_data() {
            stream.send_data(data).await?;
        } // trailers dropped (unsupported in v1 path)
    }
    stream.finish().await?;
    Ok(())
}

// Feed QUIC DATA through the same streaming upload budget as HTTP/1 and HTTP/2.
// Backpressure stays with the transport rather than buffering entire requests.
struct H3Upload<S>(RequestStream<S, Bytes>);
impl<S: h3::quic::RecvStream + Unpin> hyper::body::Body for H3Upload<S> {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, BoxError>>> {
        use std::task::{ready, Poll};
        Poll::Ready(match ready!(self.0.poll_recv_data(cx)) {
            Ok(Some(mut chunk)) => Some(Ok(hyper::body::Frame::data(
                chunk.copy_to_bytes(chunk.remaining()),
            ))),
            Ok(None) => None,
            Err(e) => Some(Err(e.into())),
        })
    }
}

async fn handle_h3_request<S>(
    ctx: Arc<WorkerCtx>,
    remote: SocketAddr,
    req: Request<()>,
    stream: RequestStream<S, Bytes>,
) -> Result<(), BoxError>
where
    S: h3::quic::BidiStream<Bytes>,
    S::RecvStream: Send + Unpin + 'static,
{
    let (send_half, recv_half) = stream.split();
    let req_in = req.map(|_| H3Upload(recv_half));
    // Shared pipeline with the TCP path (routing, retries, breaker, access log).
    let resp = crate::worker::handle(ctx, Some(remote), req_in).await?;

    send_response_h3(send_half, resp).await
}

pub async fn run(
    addr: SocketAddr,
    snap: SharedSnap,
    ctx: Arc<WorkerCtx>,
    shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    run_on(std::net::UdpSocket::bind(addr)?, snap, ctx, shutdown).await
}

pub async fn run_on(
    socket: std::net::UdpSocket,
    snap: SharedSnap,
    ctx: Arc<WorkerCtx>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), BoxError> {
    use quinn::crypto::rustls::QuicServerConfig;

    // Clone the active TLS server config and narrow ALPN to h3.
    let snapshot = snap.load();
    let tls_front = snapshot
        .core
        .tls
        .as_ref()
        .ok_or("http3 requires TLS (listeners.http.tls or [acme])")?;
    let mut sc = (*tls_front.config).clone();
    sc.alpn_protocols = vec![b"h3".to_vec()];
    drop(snapshot);

    let qcfg = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(sc)?));
    let addr = socket.local_addr()?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(qcfg),
        socket,
        Arc::new(quinn::TokioRuntime),
    )?;
    eprintln!("[fairway] http3 listening on udp://{addr} (h3)");
    loop {
        let incoming = tokio::select! {
            _ = shutdown.changed() => { endpoint.close(0u32.into(), b"shutdown"); break; }
            i = endpoint.accept() => match i {
                Some(i) => i,
                None => break,
            },
        };
        let remote: SocketAddr = incoming.remote_address();
        let (limit, timeout) = {
            let snapshot = ctx.snap.load();
            (snapshot.core.max_conns, snapshot.core.header_read_timeout)
        };
        let Some(guard) = crate::worker::ConnGuard::acquire(limit) else {
            incoming.refuse();
            continue;
        };
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let _guard = guard;
            let Ok(Ok(conn)) = tokio::time::timeout(timeout, incoming).await else {
                return;
            };
            let mut h3conn =
                match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await {
                    Ok(c) => c,
                    Err(e) => {
                        tracing::debug!(target: "fairway", "h3 handshake failed: {e}");
                        return;
                    }
                };
            loop {
                match h3conn.accept().await {
                    Ok(Some(resolver)) => {
                        let ctx = ctx.clone();
                        tokio::spawn(async move {
                            let Ok(resolved) =
                                tokio::time::timeout(timeout, resolver.resolve_request()).await
                            else {
                                return;
                            };
                            match resolved {
                                Ok((req, stream)) => {
                                    if let Err(e) =
                                        handle_h3_request(ctx, remote, req, stream).await
                                    {
                                        tracing::debug!(target: "fairway", "h3 request failed: {e}");
                                    }
                                }
                                Err(e) => {
                                    tracing::debug!(target: "fairway", "h3 resolve failed: {e}");
                                }
                            }
                        });
                    }
                    Ok(None) => break,
                    Err(e) => {
                        tracing::debug!(target: "fairway", "h3 accept error: {e}");
                        break;
                    }
                }
            }
        });
    }
    Ok(())
}
