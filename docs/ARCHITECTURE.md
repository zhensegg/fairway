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
                                         ├─ h1: keep-alive deque, ready()-gated
                                         └─ h2: one multiplexed stream per host
```

* **Router** — prefixes sorted by length; returns an `Arc` clone, no strings.
* **LB** — round-robin via a worker-local cursor; least-conn is approximated by
  *power-of-two-choices* against worker-local activity counters.
* **Pool** — `HashMap<addr, VecDeque<Idle>>`. A returned connection becomes
  reusable as soon as its response body drains (`ready()` gate); dead sockets
  are evicted lazily and retried once on a fresh connection.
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
threads and pools are untouched. SIGHUP or `POST /reload` on the admin listener.

## Hot upgrade

The optional Unix `takeover` feature passes listening descriptors over
`/tmp/fairway-takeover-<port>` to a process started with
`FAIRWAY_TAKEOVER_SOCK=<path>`. This is experimental. The parent signals
handoff before confirming child readiness. In-flight connections may drop.
The takeover protocol does not transfer the HTTP/3 socket. Use a regular
restart for HTTP/3 upgrades. A busy QUIC port aborts startup before the
parent drains or the last-good file changes.

## io_uring engine (`fairway-uring`)

Same sharding model, but the data path is a hand-written HTTP/1.1 codec
(httparse) over [monoio]. Connection buffers are reused `Vec`s driven by
io_uring read/write completion; the upstream pool keeps plain sockets plus one
multiplexed h2 connection when configured. Admin, metrics and health checks
stay on tokio in a background thread — they are off the hot path.
