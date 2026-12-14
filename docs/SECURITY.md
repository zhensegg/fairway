# Fairway security and upgrade notes

## Before upgrading

* Run the new binary's `fairway check` on the intended configuration.
  Replace public tokenless admin bindings in existing deployments, including
  any last-good copy that might be used for recovery. Use numeric loopback
  with a private token. Keep the primary and state directory accessible
  only to the service account and trusted administrators.
* Compose now keeps admin inside the container. Run
  `docker compose exec fairway curl -fsS http://127.0.0.1:9999/metrics`.
  Host port 9999 is no longer published. Do not mount an old wildcard
  admin configuration without a strong token.
* Check timeout and upload settings for long-running requests. See
  [configuration](CONFIGURATION.md). Change clients that depend on short
  tokens or ignored global/admin options before rollout.
* Prefer the default Tokio engine. The Linux io_uring HTTP/1 implementation
  and Unix binary handoff are experimental. The packaged binary omits
  handoff. Use an ordinary service restart for upgrades.

## Trust boundaries

| Input | Boundary |
| --- | --- |
| Public HTTP traffic | Per-connection and upload limits, header and request deadlines, route validation, isolated pools. Do not trust visitor-supplied forwarding or identity headers in apps. Configure only actual ingress proxies as trusted. |
| Local admin | Standalone loopback without a token trusts every local process. Protect it even on loopback on shared servers. GET /healthz is intentionally unauthenticated. No browser clients. |
| Agent | Outbound HTTPS. Local app allowlist, private admin token and revision journal remain on the host. A compromised management account can republish allowed apps. |
| Cloud API | [Reference backend](MANAGEMENT.md) for private use behind a gateway. Add authenticated sessions, account permissions, audit logs, quotas and domain ownership checks in Cloud before admitting customers. |
| Upstreams | Treat published apps as trusted destinations. Restrict outbound access separately. Disable CONNECT unless intentionally operating a tunnel. |
| Logs | Access logs can contain visitor addresses, paths and request IDs. Keep them private or disable logging. Do not put credentials in paths. |

## Checks

CI verifies the locked dependency graph on pushes, pull requests and a weekly
schedule. The pinned cargo-audit archive is checked against SHA-256. Known
vulnerabilities, unsound and yanked dependencies fail the job. Inspect
unmaintained warnings separately. At this update, fxhash and pin-utils
are transitive through optional monoio. Review them before promoting
io_uring. The ring provider uses classical key exchange.

Run `cargo audit --deny unsound --deny yanked`, the two cargo test modes
in CI, `python3 tests/live.py` and the management, monitoring, ACME and
container suites after changes. See the [CI workflow](../.github/workflows/ci.yml)
for the full Linux setup. Record the commit and advisory database date
when reporting results. A passing run covers tested cases and published
advisories. Production rollout still needs load and endurance testing,
independent review, resource limits and a recovery drill.
