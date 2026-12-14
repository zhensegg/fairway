use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::Mutex;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper::client::conn::http2;
use hyper::{Request, Response};
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::Protocol;

pub type AnyBody = http_body_util::combinators::UnsyncBoxBody<Bytes, hyper::Error>;

pub type Upload = http_body_util::combinators::UnsyncBoxBody<Bytes, crate::worker::BoxError>;
type H1Tx = http1::SendRequest<Upload>;
type H2Tx = http2::SendRequest<Upload>;

/// Client-side socket: plain TCP or TLS (tokio-rustls).
pub enum UpStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for UpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            UpStream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for UpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            UpStream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_flush(cx),
            UpStream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            UpStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            UpStream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn connect_upstream(
    addr: SocketAddr,
    tls: Option<&Arc<TlsConnector>>,
    server_name: &str,
) -> Result<UpStream, ConnError> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    match tls {
        None => Ok(UpStream::Plain(tcp)),
        Some(connector) => {
            let name = rustls::pki_types::ServerName::try_from(server_name.to_string())
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
            let s = connector.connect(name, tcp).await?;
            Ok(UpStream::Tls(Box::new(s)))
        }
    }
}

#[derive(Debug)]
pub enum ConnError {
    Io(std::io::Error),
    Hyper(hyper::Error),
    Exhausted,
}

impl From<std::io::Error> for ConnError {
    fn from(e: std::io::Error) -> Self {
        ConnError::Io(e)
    }
}

impl From<hyper::Error> for ConnError {
    fn from(e: hyper::Error) -> Self {
        ConnError::Hyper(e)
    }
}

impl std::fmt::Display for ConnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConnError::Io(e) => write!(f, "io: {e}"),
            ConnError::Hyper(e) => write!(f, "hyper: {e}"),
            ConnError::Exhausted => write!(f, "connection attempts exhausted"),
        }
    }
}

struct Idle {
    tx: H1Tx,
    pushed_at: Instant,
}

#[derive(Default)]
struct HostPool {
    h1: std::collections::VecDeque<Idle>,
    h2: Option<H2Tx>,
}

/// One pool per snapshot, worker and target. Only lock for checkout/return,
/// never while opening a connection, sending a body or waiting for a response.
pub struct Pool {
    max_idle: usize,
    idle_timeout: Duration,
    idle: Mutex<HostPool>,
}

impl Pool {
    pub fn new(max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            max_idle,
            idle_timeout,
            idle: Mutex::default(),
        }
    }

    async fn connect_h1(
        &self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
    ) -> Result<H1Tx, ConnError> {
        let s = connect_upstream(addr, tls, server_name).await?;
        let (tx, conn): (H1Tx, _) = http1::handshake(TokioIo::new(s)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(tx)
    }

    async fn connect_h2(
        &self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
    ) -> Result<H2Tx, ConnError> {
        let s = connect_upstream(addr, tls, server_name).await?;
        let (tx, conn): (H2Tx, _) = http2::handshake(TokioExecutor::new(), TokioIo::new(s)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(tx)
    }

    pub async fn request(
        &self,
        addr: SocketAddr,
        protocol: Protocol,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
        req: Request<Upload>,
    ) -> Result<Response<AnyBody>, ConnError> {
        match protocol {
            Protocol::Http1 => self.h1_request(addr, tls, server_name, req).await,
            Protocol::Http2 => self.h2_request(addr, tls, server_name, req).await,
        }
    }

    fn take_idle(&self) -> Option<H1Tx> {
        let mut hp = self.idle.lock().unwrap();
        while let Some(idle) = hp.h1.pop_back() {
            if idle.pushed_at.elapsed() <= self.idle_timeout && idle.tx.is_ready() {
                return Some(idle.tx);
            }
        }
        None
    }
    fn push_idle(&self, tx: H1Tx) {
        let mut hp = self.idle.lock().unwrap();
        if hp.h1.len() < self.max_idle {
            hp.h1.push_back(Idle {
                tx,
                pushed_at: Instant::now(),
            });
        }
    }

    async fn h1_request(
        &self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
        req: Request<Upload>,
    ) -> Result<Response<AnyBody>, ConnError> {
        let mut tx = match self.take_idle() {
            Some(tx) => tx,
            None => self.connect_h1(addr, tls, server_name).await?,
        };
        let response = tx.send_request(req).await?;
        self.push_idle(tx);
        Ok(response.map(|body| body.boxed_unsync()))
    }

    async fn h2_request(
        &self,
        addr: SocketAddr,
        tls: Option<&Arc<TlsConnector>>,
        server_name: &str,
        req: Request<Upload>,
    ) -> Result<Response<AnyBody>, ConnError> {
        for _attempt in 0..2 {
            let cached = self.idle.lock().unwrap().h2.take();
            let mut tx = match cached {
                Some(tx) => tx,
                None => match self.connect_h2(addr, tls, server_name).await {
                    Ok(t) => t,
                    Err(e) => return Err(e),
                },
            };
            if tx.ready().await.is_err() {
                continue; // dead mux conn, reconnect
            }
            match tx.send_request(req).await {
                Ok(resp) => {
                    self.idle.lock().unwrap().h2 = Some(tx);
                    return Ok(resp.map(|b| b.boxed_unsync()));
                }
                Err(_) => {
                    drop(tx);
                    return Err(ConnError::Exhausted);
                }
            }
        }
        Err(ConnError::Exhausted)
    }
}
