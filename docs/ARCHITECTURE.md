# Architecture

Zhensegg Fairway is a **thread-per-core** edge proxy. Each worker thread owns a slice of
everything: its own accept loop, its own upstream connection pools, its own
load-balancer state and its own statistics shard. Cross-thread sharing is
reduced to rare, read-mostly atomics (host health), so there is no cache-line
ping-pong on the hot path.

## Release boundary

Fairway runs on the VPS with a local TOML file. The default Tokio/Hyper
engine is the first release target. The optional io_uring engine shares
configuration and routing, and needs separate transport tests.

```text
operator -> local TOML         -> Config -> validated snapshot
Cloud -> outbound agent -> local API -> managed revision journal
                                                           |
visitor -> listener -> HTTP worker -> router -> upstream   |
                           ^-------------------------------+
```

* **One configuration contract.** Keep static validation in `config` and
  runtime preparation in `core`. Startup and reload must agree on valid
  input. Keep sockets, DNS and ACME out of static checks. A successful
  check cannot prove the public site works.
* **One request path per engine.** Keep routing decisions in the shared
  router. Worker threads never call Cloud. This lets a VPS continue serving
  its last accepted routes during a control plane outage.
* **Separate management.** The [outbound agent](MANAGEMENT.md) passes typed
  plans to the local admin listener. Fairway checks the owner's app registry,
  probes changed targets and atomically persists the revision before swapping
  the snapshot. Cloud verifies actual publication externally as a separate step.

## Two engines

| engine | runtime | role |
|---|---|---|
| `fairway` | tokio + hyper 1.x | full-featured default: HTTP/1.1, h2, H3 frontend, TLS, tunnels |
| `fairway-uring` | monoio + io_uring | maximum-throughput HTTP/1.1 with a hand-written codec |

Both share the same configuration, routing table, health checking and metrics.

## Request path (hyper engine)

```
client ──▶ accept loop (SO_REUSEPORT, one per worker)
             └─▶ hyper auto (h1/h2 by ALPN) or quinn+h3
                    └─▶ router (longest prefix, zero alloc)
                           └─▶ LB pick (RR cursor / power-of-two-choices)
                                  └─▶ per-worker connection pool
                                         ├─ h1: keep-alive deque, is_ready()-gated
                                         └─ h2: a multiplexed connection per target
```

* **Router** — prefixes sorted by length; returns an `Arc` clone, no strings.
* **LB** — round-robin via a worker-local cursor; least-conn is approximated by
  *power-of-two-choices* against worker-local activity counters.
* **Pool** — each snapshot owns a lazy pool per worker and configured
  target. The HTTP/1 deque returns ready senders only. On a cold HTTP/2
  target, one request establishes the connection while others wait for the
  same sender. The lock is released before sending requests. The health
  task retires idle senders even when no further requests arrive. Switching
  configuration retires old pools and their TLS settings.
* **Uploads** — HTTP/1, HTTP/2 and HTTP/3 stream through a shared byte
  budget. The experimental io_uring engine enforces the limit in its
  HTTP/1 relay. An upload with a body is never retried.
* **Retries & breaker** — idempotent bodyless requests retry up to
  `upstream.retries`; hosts are ejected into passive cooldown after
  `breaker_5xx` consecutive 5xx.

## Stats

Every counter lives in the worker's shard and is written only by that thread.
`/stats` and `/metrics` sum shards on read. Latency uses log2 microsecond
histograms per shard, merged into p50/p90/p99 and Prometheus buckets.

## Hot reload

Config → new immutable `Snapshot { core, registry }` swapped through
`arc_swap::ArcSwap`. Workers load the snapshot once per request; listeners,
threads remain active. Each new snapshot starts with empty pools. SIGHUP or `POST /reload` on the admin listener.

## Shutdown

The default engine handles SIGTERM and SIGINT. TCP workers stop accepting
connections and give HTTP/1 and HTTP/2 responses up to ten seconds to drain.
QUIC and L4 sessions may be interrupted. A service restart still has a gap
between listeners. See the [load test guide](LOAD.md) for reproduction.

## Hot upgrade

The Docker and installer builds omit takeover. The optional Unix `takeover` feature passes listening descriptors over
`/tmp/fairway-takeover-<port>` to a process started with
`FAIRWAY_TAKEOVER_SOCK=<path>`. This is experimental. The parent signals
handoff before confirming child readiness. In-flight connections may drop.
The takeover protocol does not transfer the HTTP/3 socket. Use a regular
restart for HTTP/3 upgrades. A busy QUIC port aborts startup before the
parent drains or the last-good file changes.

## io_uring engine (`fairway-uring`)

Same sharding model, but the data path is a hand-written HTTP/1.1 codec
(httparse) over [monoio]. Connection buffers are reused `Vec`s driven by
io_uring read/write completion; the upstream pool keeps HTTP/1 sockets per target. Admin, metrics and health checks
stay on tokio in a background thread — they are off the hot path.
