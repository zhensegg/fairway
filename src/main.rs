use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::net::TcpListener;
use tokio::sync::watch;

use fairway::admin::AdminCtx;
use fairway::config_store::{Boot, Store};
use fairway::worker::WorkerCtx;

#[cfg(all(unix, feature = "takeover"))]
use std::os::unix::io::RawFd;
#[cfg(not(all(unix, feature = "takeover")))]
type RawFd = i32;

/// Windows/no-feature shim: takeover is a unix capability.
fn tcp_from_fd(fd: RawFd) -> Result<std::net::TcpListener, String> {
    #[cfg(all(unix, feature = "takeover"))]
    {
        fairway::takeover::tcp_from_fd(fd).map_err(|e| e.to_string())
    }
    #[cfg(not(all(unix, feature = "takeover")))]
    {
        let _ = fd;
        Err("takeover requires unix + takeover feature".into())
    }
}

fn udp_from_fd(fd: RawFd) -> Result<std::net::UdpSocket, String> {
    #[cfg(all(unix, feature = "takeover"))]
    {
        fairway::takeover::udp_from_fd(fd).map_err(|e| e.to_string())
    }
    #[cfg(not(all(unix, feature = "takeover")))]
    {
        let _ = fd;
        Err("takeover requires unix + takeover feature".into())
    }
}

#[cfg(all(unix, feature = "takeover"))]
use std::os::unix::io::AsRawFd;

#[cfg(feature = "pin_workers")]
fn pin_worker(i: usize) {
    if let Some(ids) = core_affinity::get_core_ids() {
        if let Some(id) = ids.get(i % ids.len()) {
            core_affinity::set_for_current(*id);
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(config_path) = fairway::cli::startup(env!("CARGO_BIN_NAME"))? else {
        return Ok(());
    };

    fairway::tlsfront::provider()
        .install_default()
        .map_err(|e| format!("crypto provider: {e:?}"))?;

    let Boot {
        control,
        store,
        config: cfg,
        workers,
        snapshot,
        pending,
    } = Store::new(&config_path)?.boot(None, true)?;
    let builder = tracing_subscriber::fmt()
        .with_target(false)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        );
    if cfg.global.log_format == "json" {
        builder.json().init();
    } else {
        builder.init();
    }
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut handles: Vec<std::thread::JoinHandle<()>> = Vec::new();

    // ---- listeners: bind (or take over) everything up front ----
    // Canonical FD order for hot upgrade:
    //   [http x workers][admin][sni x M][udp x K]
    // QUIC is not part of the takeover protocol. Reserve the port before
    // asking a running parent to drain or promoting the new configuration.
    let quic_socket = if cfg.listeners.http.http3 {
        let addr: std::net::SocketAddr = cfg.listeners.http.addr.parse()?;
        Some(std::net::UdpSocket::bind(addr).map_err(|e| format!("HTTP/3 UDP {addr}: {e}"))?)
    } else {
        None
    };
    #[cfg(all(unix, feature = "takeover"))]
    let takeover_path_env = std::env::var("FAIRWAY_TAKEOVER_SOCK")
        .or_else(|_| std::env::var("HYO_TAKEOVER_SOCK"))
        .ok();
    #[cfg(not(all(unix, feature = "takeover")))]
    let takeover_path_env: Option<String> = None;

    let mut fd_cursor = workers;
    #[cfg(all(unix, feature = "takeover"))]
    let takeover_fds = if let Some(path) = &takeover_path_env {
        let count = workers + 1 + cfg.listeners.sni.len() + cfg.listeners.udp.len();
        Some(fairway::takeover::recv_listener_fds(path, count)?)
    } else {
        None
    };
    #[cfg(not(all(unix, feature = "takeover")))]
    let takeover_fds: Option<Vec<RawFd>> = None;
    let http_listeners = match &takeover_fds {
        Some(fds) => fds[..workers]
            .iter()
            .map(|&fd| tcp_from_fd(fd))
            .collect::<Result<Vec<_>, _>>()?,
        None => make_listeners(&cfg.listeners.http.addr, workers)?,
    };
    #[cfg(all(unix, feature = "takeover"))]
    let mut takeover_send_fds: Vec<RawFd> = http_listeners.iter().map(AsRawFd::as_raw_fd).collect();
    let admin_listener = match &takeover_fds {
        Some(fds) => tcp_from_fd(fds[fd_cursor])?,
        None => {
            let l = std::net::TcpListener::bind(&cfg.admin.addr)?;
            l.set_nonblocking(true)?;
            l
        }
    };
    if admin_listener.local_addr()? != cfg.admin.addr.parse::<std::net::SocketAddr>()? {
        return Err("inherited admin address does not match configuration".into());
    }
    #[cfg(all(unix, feature = "takeover"))]
    takeover_send_fds.push(admin_listener.as_raw_fd());
    fd_cursor += 1;
    let mut sni_listeners = Vec::new();
    for sl in &cfg.listeners.sni {
        let l = match &takeover_fds {
            Some(fds) => tcp_from_fd(fds[fd_cursor])?,
            None => {
                let l = std::net::TcpListener::bind(&sl.addr)?;
                l.set_nonblocking(true)?;
                l
            }
        };
        #[cfg(all(unix, feature = "takeover"))]
        takeover_send_fds.push(l.as_raw_fd());
        fd_cursor += 1;
        sni_listeners.push(l);
    }
    let mut udp_sockets = Vec::new();
    for ul in &cfg.listeners.udp {
        let s = match &takeover_fds {
            Some(fds) => udp_from_fd(fds[fd_cursor])?,
            None => {
                let s = std::net::UdpSocket::bind(&ul.addr)?;
                s.set_nonblocking(true)?;
                s
            }
        };
        #[cfg(all(unix, feature = "takeover"))]
        takeover_send_fds.push(s.as_raw_fd());
        fd_cursor += 1;
        udp_sockets.push(s);
    }

    if let Some(bytes) = pending {
        store.save(&bytes)?;
    }
    let tls_front = snapshot.core.tls.clone();
    if let (Some(ac), Some(front)) = (&cfg.acme, &tls_front) {
        handles.push(fairway::acme::spawn_manager(
            ac.clone(),
            front.resolver.clone(),
            shutdown_rx.clone(),
        ));
    }
    let snap_shared = Arc::new(ArcSwap::from_pointee(snapshot));
    let admin = AdminCtx::new(snap_shared.clone(), store, &cfg, control);

    eprintln!(
        "[fairway] config: {} upstream(s), {} route(s), {} worker thread(s), tls={} acme={} takeover={}",
        cfg.upstreams.len(),
        cfg.routes.len(),
        workers,
        tls_front.is_some(),
        cfg.acme.is_some(),
        takeover_path_env.is_some(),
    );

    // Health checks.
    {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("health runtime");
            rt.block_on(async move { fairway::health::run(snap, shutdown).await });
        });
    }

    // Admin (pre-bound listener).
    {
        let admin_ctx = admin.clone();
        let shutdown = shutdown_rx.clone();
        let l = admin_listener;
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("admin runtime");
            if let Err(e) =
                rt.block_on(async move { fairway::admin::run_admin(admin_ctx, l, shutdown).await })
            {
                eprintln!("[fairway] admin error: {e}");
            }
        });
    }

    // SIGHUP -> hot reload (unix).
    #[cfg(unix)]
    {
        let admin_ctx = admin.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("sighup runtime");
            rt.block_on(async move {
                let mut sig =
                    match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
                        Ok(s) => s,
                        Err(_) => return,
                    };
                while sig.recv().await.is_some() {
                    if let Err(e) = admin_ctx.reload().await {
                        eprintln!("[fairway] SIGHUP reload failed: {e}");
                    }
                }
            });
        });
    }

    // HTTP workers (thread-per-core).
    for (i, l) in http_listeners.into_iter().enumerate() {
        let ctx = Arc::new(WorkerCtx {
            snap: snap_shared.clone(),
            shard_idx: i,
            max_idle: cfg.global.pool_max_idle,
            idle_timeout: Duration::from_secs(cfg.global.pool_idle_timeout_secs),
        });
        let shutdown = shutdown_tx.subscribe();
        handles.push(std::thread::spawn(move || {
            #[cfg(feature = "pin_workers")]
            pin_worker(i);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("worker runtime");
            let res = rt.block_on(async move {
                let listener = TcpListener::from_std(l)?;
                fairway::worker::run_worker(listener, ctx, shutdown).await
            });
            if let Err(e) = res {
                eprintln!("[fairway] worker {i} error: {e}");
            }
        }));
    }

    // HTTP/3 (QUIC) frontend on its own runtime thread.
    if let Some(socket) = quic_socket {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        handles.push(std::thread::spawn(move || {
            #[cfg(feature = "pin_workers")]
            pin_worker(workers);
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("http3 runtime");
            let ctx = Arc::new(WorkerCtx {
                snap,
                shard_idx: workers,
                max_idle: cfg.global.pool_max_idle,
                idle_timeout: Duration::from_secs(cfg.global.pool_idle_timeout_secs),
            });
            if let Err(e) = rt.block_on(async move {
                fairway::http3::run_on(socket, ctx.snap.clone(), ctx, shutdown).await
            }) {
                eprintln!("[fairway] http3 error: {e}");
            }
        }));
    }

    // SNI passthrough routers (pre-bound).
    for sl in &cfg.listeners.sni {
        let snap = snap_shared.clone();
        let shutdown = shutdown_rx.clone();
        let addr = sl.addr.clone();
        let l = sni_listeners.remove(0);
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("sni runtime");
            if let Err(e) = rt.block_on(async move {
                let listener = TcpListener::from_std(l)?;
                fairway::l4::run_sni(listener, addr, snap, shutdown).await
            }) {
                eprintln!("[fairway] sni error: {e}");
            }
        }));
    }

    // UDP relays (pre-bound).
    for ul in &cfg.listeners.udp {
        let shutdown = shutdown_rx.clone();
        let target = ul.target.clone();
        let timeout = ul.idle_timeout_secs;
        let s = udp_sockets.remove(0);
        handles.push(std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("udp runtime");
            if let Err(e) =
                rt.block_on(async move { fairway::l4::run_udp(s, target, timeout, shutdown).await })
            {
                eprintln!("[fairway] udp error: {e}");
            }
        }));
    }

    // Parent only: serve hot-upgrade handoffs to a future instance.
    #[cfg(all(unix, feature = "takeover"))]
    if takeover_path_env.is_none() {
        let path = fairway::takeover::sock_path(&cfg.listeners.http.addr);
        let all_fds: Vec<RawFd> = takeover_send_fds.clone();
        let tx = shutdown_tx.clone();
        std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("takeover runtime");
            if let Err(e) = rt.block_on(async move {
                fairway::takeover::serve_takeover(path, Arc::new(all_fds), tx, shutdown_rx).await
            }) {
                eprintln!("[fairway] takeover error: {e}");
            }
        });
    }
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let mut stop = shutdown_tx.subscribe();
        #[cfg(unix)]
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut term) => {
                    term.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();
        if !*stop.borrow() {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {},
                _ = terminate => {},
                _ = stop.changed() => {},
            }
        }
        eprintln!("[fairway] shutting down");
        let _ = shutdown_tx.send(true);
    });

    for h in handles {
        let _ = h.join();
    }
    Ok(())
}

/// Bind or take over a TCP listener depending on the takeover mode.
fn make_listeners(
    addr: &str,
    n: usize,
) -> Result<Vec<std::net::TcpListener>, Box<dyn std::error::Error>> {
    #[cfg(unix)]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        let sa: std::net::SocketAddr = addr.parse()?;
        let domain = if sa.is_ipv4() {
            Domain::IPV4
        } else {
            Domain::IPV6
        };
        let listeners: std::io::Result<Vec<std::net::TcpListener>> = {
            (0..n)
                .map(|_| {
                    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
                    sock.set_reuse_port(true)?;
                    sock.bind(&sa.into())?;
                    sock.listen(4096)?;
                    Ok(sock.into())
                })
                .collect()
        };
        match listeners {
            Ok(v) => {
                for l in &v {
                    l.set_nonblocking(true)?;
                }
                return Ok(v);
            }
            Err(e) => {
                eprintln!("[fairway] reuseport bind failed ({e}), falling back to shared socket")
            }
        }
    }
    let first = std::net::TcpListener::bind(addr)?;
    first.set_nonblocking(true)?;
    (0..n)
        .map(|_| first.try_clone().map_err(Into::into))
        .collect()
}
