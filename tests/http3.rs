//! HTTP/3 reuses the router and needs an extra registry shard after a reload.
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::Arc;
use std::time::Duration;

use bytes::Buf;
use quinn::crypto::rustls::QuicClientConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Proxy(Child, PathBuf);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = fs::remove_dir_all(&self.1);
    }
}

async fn backend(label: &'static str) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut input = [0; 1024];
            let n = stream.read(&mut input).await.unwrap();
            if n == 0 {
                continue;
            }
            if input[..n].starts_with(b"POST / ") {
                // Wait for Fairway to cancel the over-budget upload.
                let _ = stream.read_to_end(&mut Vec::new()).await;
                continue;
            }
            assert!(input[..n].starts_with(b"GET / "));
            let response =
                format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\n{label}");
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    addr
}

#[tokio::test]
async fn hosts_survive_reload_on_one_quic_connection() {
    tokio::time::timeout(Duration::from_secs(15), run())
        .await
        .unwrap();
}

async fn run() {
    fairway::tlsfront::provider().install_default().unwrap();
    let dir = std::env::temp_dir().join(format!("fairway-h3-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let identity =
        rcgen::generate_simple_self_signed(vec!["a.test".into(), "b.test".into()]).unwrap();
    fs::write(dir.join("cert.pem"), identity.cert.pem()).unwrap();
    fs::write(dir.join("key.pem"), identity.key_pair.serialize_pem()).unwrap();

    let web = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = web.local_addr().unwrap();
    let udp = UdpSocket::bind(addr).unwrap();
    let admin = TcpListener::bind("127.0.0.1:0").unwrap();
    let control = admin.local_addr().unwrap();
    let a = backend("A").await;
    let b = backend("B").await;
    let config = format!(
        r#"
[listeners.http]
addr="{addr}"
http3=true
tls={{cert="cert.pem",key="key.pem"}}
[admin]
addr="{control}"
[global]
workers=1
max_body_bytes=16
[[upstreams]]
name="a"
hosts=["{a}"]
[[upstreams]]
name="b"
hosts=["{b}"]
[[routes]]
host="a.test"
path="/"
upstream="a"
[[routes]]
host="b.test"
path="/"
upstream="b"
"#
    );
    let path = dir.join("config.toml");
    fs::write(&path, &config).unwrap();
    drop((web, udp, admin));
    let child = Command::new(env!("CARGO_BIN_EXE_fairway"))
        .current_dir(&dir)
        .env("FAIRWAY_STATE_DIR", &dir)
        .spawn()
        .unwrap();
    let _proxy = Proxy(child, dir);
    let admin_addr = control;
    let mut control = loop {
        if let Ok(stream) = TcpStream::connect(control) {
            break stream;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    control
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(identity.cert.der().clone()).unwrap();
    let mut tls =
        rustls::ClientConfig::builder_with_provider(Arc::new(fairway::tlsfront::provider()))
            .with_safe_default_protocol_versions()
            .expect("ring supports default TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).unwrap(),
    )));
    let quic = client.connect(addr, "a.test").unwrap().await.unwrap();
    let (mut driver, mut sender) = h3::client::new(h3_quinn::Connection::new(quic))
        .await
        .unwrap();
    tokio::spawn(async move {
        driver.wait_idle().await;
    });
    for (index, (host, body)) in [
        ("a.test", "A"),
        ("b.test", "B"),
        ("a.test", "B"),
        ("other.test", "no route"),
    ]
    .into_iter()
    .enumerate()
    {
        if index == 2 {
            fs::write(&path, config.replace("upstream=\"a\"", "upstream=\"b\"")).unwrap();
            control.write_all(b"POST /reload HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            let mut reply = String::new();
            control.read_to_string(&mut reply).unwrap();
            assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
        }
        let req = hyper::Request::builder()
            .uri(format!("https://{host}/"))
            .body(())
            .unwrap();
        let mut stream = sender.send_request(req).await.unwrap();
        stream.finish().await.unwrap();
        let response = stream.recv_response().await.unwrap();
        assert_eq!(response.status(), if index == 3 { 404 } else { 200 });
        let mut data = Vec::new();
        while let Some(mut buf) = stream.recv_data().await.unwrap() {
            data.extend(buf.copy_to_bytes(buf.remaining()));
        }
        assert_eq!(String::from_utf8(data).unwrap().trim(), body);
    }
    let req = hyper::Request::builder()
        .method("POST")
        .uri("https://a.test/")
        .body(())
        .unwrap();
    let mut upload = sender.send_request(req).await.unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"0123456789"))
        .await
        .unwrap();
    upload
        .send_data(bytes::Bytes::from_static(b"0123456"))
        .await
        .unwrap();
    upload.finish().await.unwrap();
    assert_eq!(upload.recv_response().await.unwrap().status(), 413);
    let mut admin = TcpStream::connect(admin_addr).unwrap();
    admin
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    admin
        .write_all(b"GET /stats HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut raw = String::new();
    admin.read_to_string(&mut raw).unwrap();
    let stats: serde_json::Value =
        serde_json::from_str(raw.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(stats["requests_total"], 3);
    assert_eq!(stats["unmatched"]["codes"]["404"], 1);
    assert_eq!(stats["upstreams"][1]["traffic"]["codes"]["200"], 1);
}
