# Fairway v0.3.0-beta.1 load tests

## Reproduce

On Linux x86-64 install h2load (nghttp2-client), OpenSSL and Python 3.10+.
Use an otherwise idle machine, with no inherited proxy settings.

~~~sh
ulimit -n 8192
cargo build --locked --release --features pin_workers --bin fairway --example upstream
python3 tests/load.py --soak 300
~~~

The script starts only loopback services on temporary ports. It runs seven
100,000-request batches followed by the timed reload test. CI runs a shorter
20-second reload test on the executable extracted from the Docker image.
The checks require successful responses, worker placement, HTTP/2 socket
reuse and recovery of file descriptor counts. Throughput is reported rather
than used as a pass criterion.

## Local measurements

WSL2, Core i7-14700KF, 28 visible logical CPUs, four Fairway workers,
four Tokio backend threads, h2load 1.68.0. All processes ran on the same
host. Each GET returned a small JSON body from the example backend.
These are individual local runs. Client scheduling, CPU sharing, connection
setup and the per-request timing log affect the results. Do not use these
numbers as Internet capacity or latency guarantees.

| Client → upstream | Connections × streams | Requests/s | p50 ms | p95 ms | p99 ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| HTTP/1.1 → HTTP/1.1 | 16 × 1 | 129966 | 0.108 | 0.196 | 0.251 |
| HTTP/1.1 → HTTP/1.1 | 256 × 1 | 84383 | 0.555 | 0.911 | 1.207 |
| HTTP/1.1 → HTTP/1.1 | 1024 × 1 | 45408 | 0.923 | 2.343 | 24.130 |
| HTTP/2 → HTTP/1.1 | 16 × 16 | 91900 | 0.730 | 1.151 | 1.423 |
| HTTP/2 → HTTP/2 | 16 × 16 | 244848 | 0.889 | 1.272 | 1.510 |
| TLS HTTP/1.1 → HTTP/1.1 | 64 × 1 | 223553 | 0.212 | 0.393 | 0.547 |
| TLS HTTP/2 → HTTP/1.1 | 16 × 16 | 89472 | 0.735 | 1.102 | 1.380 |

All seven batches completed with HTTP 200. The 1,024-connection test
shows a pronounced tail. Peak sampled RSS was about 57 MiB in that run.
The process retained some allocator memory after the burst. Open file
descriptors returned to 42 after each batch with the idle timeout set to
one second. At 256 concurrent HTTP/2 streams the backend's sampled
descriptor increase fell from 237 in the old release build to four.
Thread affinity covered four CPUs instead of one.

## Sustained traffic and failure handling

With 64 HTTP/1.1 connections and repeated 100,000-request batches, the
five-minute run completed 59,800,000 requests without HTTP failures,
transport errors or client timeouts. The client reported about 212,331
requests/s during active batches. Including process starts and gaps
between batches, that is about 199,000 requests/s over the full interval.

The harness triggered 585 reloads. Fairway accepted 468 valid changes
and rejected 117 malformed configurations while continuing to serve the
last accepted route. Fairway averaged 298% CPU (about three cores).
RSS samples at the four quarter boundaries were 16020, 15308, 15268 and
15668 KiB. File descriptors went from 42 to a sampled peak of 193 and
back to 42. A five-minute run can catch rapid growth but cannot rule out
slow leaks. Tests on the intended VPS with representative traffic remain
important, particularly for long streams and bandwidth-heavy workloads.

The release checks also include a blocking upstream request during SIGTERM,
10,000 deterministic configuration mutations, a systemd guest with an
offline Cloud service, forced process termination and version changes
during HTTPS traffic. The guest reports interruptions separately because
a single proxy cannot accept new connections between service instances.
In the local QEMU run, two clients received 261 correct responses and
recorded 108 interrupted attempts across a forced crash, an update and
two rollbacks. This fault-injection count is separate from the steady
traffic results. It does not estimate normal uptime.
The separate protocol suite checks HTTP/3 routing and the managed ACME
suite uses a local test CA. The throughput table covers HTTP/1.1 and HTTP/2.
