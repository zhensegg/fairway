# Zhensegg Fairway

Fairway is a self-hosted HTTP reverse proxy and L4 gateway written in Rust.
One TOML file configures routes, upstreams, TLS and health checks.
The default `fairway` binary uses Tokio and Hyper. The optional
`fairway-uring` binary is an experimental Linux HTTP/1.1 engine.

**Status: experimental.** Use a test server. [Automatic HTTPS](docs/CONFIGURATION.md#acme)
issues and renews a certificate per domain. CI exercises the full ACME
flow against Pebble. Test your public DNS and port mapping with staging first.
Binary handoff remains experimental.
See [recovery](docs/CONFIGURATION.md#reload-and-upgrade) for state storage.

## Zhensegg Cloud integration

The optional [management API and installer](docs/MANAGEMENT.md) connect a
dedicated Linux VPS to an owner using a single-use token. The outbound agent
can report status, deploy a validated plan or restore a revision. The
[OpenAPI 3.1 contract](docs/openapi.yaml) includes a reference control plane.
Standalone configurations keep their existing file-based workflow.

## Run the demo

```sh
git clone https://github.com/zhensegg/fairway.git
cd fairway
docker compose up -d --build
curl http://127.0.0.1:8080/api/x
docker compose exec fairway curl -fsS http://127.0.0.1:9999/metrics
```

Compose starts two example backends. Admin stays on container loopback.
Review [security and migration notes](docs/SECURITY.md) before upgrading.

## Build from source

```sh
cargo build --locked --release --bin fairway
./target/release/fairway check config.toml
./target/release/fairway config.toml
```

The included `config.toml` routes to local backends on ports 9001 and 9002.
Start them in separate terminals with `cargo run --example upstream -- 127.0.0.1:9001 up1`
and `cargo run --example upstream -- 127.0.0.1:9002 up2`. Check the proxy on
port 8080. Send SIGHUP or `POST /reload` on the admin listener to reload routes.

## Migrating from hyo

* The executable, systemd service, service account and Compose service are
  now named `fairway`. Update paths to `/usr/local/bin/fairway` and
  `/etc/fairway/config.toml`. Preserve your config and certificate storage.
  Stop the old instance before switching services.
* Prometheus series use `fairway_` instead of `hyo_`. Update dashboards
  and alerts before switching. Log targets now use `fairway`.
* Use `FAIRWAY_WORKERS` for the io_uring engine and `FAIRWAY_TAKEOVER_SOCK`
  for experimental handoff. Their former `HYO_` names remain fallbacks.

## Docs

| doc | contents |
|---|---|
| [Configuration](docs/CONFIGURATION.md) | every section, every knob |
| [Tunnels & VPN](docs/TUNNELS_VPN.md) | SNI router, UDP relay, CONNECT, recipes |
| [Architecture](docs/ARCHITECTURE.md) | thread-per-core, pools, sharded stats, io_uring |
| [Benchmarks](docs/BENCHMARKS.md) | methodology, numbers, how to reproduce |

## License

See [LICENSE](LICENSE).

