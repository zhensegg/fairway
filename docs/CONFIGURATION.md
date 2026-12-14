# Configuration

## Check a file before applying it

Run `fairway check /etc/fairway/config.toml`, or `fairway check` to
check `config.toml` in the working directory. `fairway-uring` accepts the
same commands. A successful check exits with 0. Errors go to stderr with
a nonzero exit code. Use `--version` to identify the installed binary.

The check uses the same TOML loader and static validation as startup and
reload. It checks the HTTP listen address, admin and upstream address
formats, upstream names and route references. It does not bind sockets,
resolve DNS, read certificates, contact a CA or probe applications.
Check the candidate before replacing the current file, keep a backup
and verify the actual route after reload.

The examples below show the available sections.

## listeners

```toml
[listeners.http]
addr  = "0.0.0.0:8080"      # TCP: HTTP/1.1 + h2 (ALPN when TLS)
http2_only = false          # h2 prior knowledge, no TLS
http3 = false               # QUIC/h3 on the same port (needs TLS or [acme])

# Static certificates (skip when using [acme]):
tls = { cert = "cert.pem", key = "key.pem" }

[[listeners.sni]]           # L4 TLS passthrough router
addr = "0.0.0.0:8443"
default = "10.0.0.9:443"    # optional fallback target
[[listeners.sni.routes]]
name   = "web.example.com"  # exact match or "*.example.com"
target = "10.0.0.5:443"

[[listeners.udp]]           # raw UDP session relay
addr              = "0.0.0.0:51820"
target            = "10.0.0.6:51820"
idle_timeout_secs = 60
```

## admin

```toml
[admin]
addr  = "127.0.0.1:9999"
token = ""                  # Bearer token for /stats /metrics /reload; empty only on standalone loopback
```

Endpoints: `GET /stats`, `GET /upstreams`, `GET /metrics` (Prometheus),
`POST /reload`, `GET /healthz` (no auth).

Use a numeric address and a nonzero port. An empty token is permitted only
on a standalone loopback address. Any configured admin token, and the token
for an enabled CONNECT tunnel, must be 32 to 256 visible ASCII bytes without
spaces. Use independent random values, for example generated locally by
`openssl rand -hex 32`. Keep configuration and backups private. Managed
mode always requires both a loopback listener and a token.

The admin listener is plain HTTP. Keep it on loopback. Use a protected
tunnel or a TLS gateway for remote administration. A token alone does not
encrypt traffic. A standalone token change takes effect on successful
reload. Update any local monitoring clients at the same time. For more
details see [security and upgrades](SECURITY.md).

## global

```toml
[global]
workers                = 0        # 0 = one thread per core
pool_max_idle          = 512      # idle conns per upstream host, per worker
pool_idle_timeout_secs = 90
passive_cooldown_secs  = 5        # host skip window after a failure
request_timeout_ms     = 30000    # "null" disables
header_read_timeout_ms = 10000    # slowloris guard
max_body_bytes         = 33554432
max_conns              = 200000
access_log             = true
log_format             = "text"   # or "json"
request_id             = true     # generate/propagate x-request-id
trusted_proxies        = ["10.0.0.0/8"]  # IPv4 CIDRs; XFF from these is trusted
```

The body limit counts decoded HTTP data bytes before forwarding, including
uploads without Content-Length. Larger uploads receive 413. A streaming
backend may already have received earlier frames. Commit writes only after
the full request finishes. A timeout during upload can return 408. An
upstream timeout before response headers can return 504. After response
headers a stalled body can only be terminated, not replaced with a new status.

The request timeout covers connection setup, upload, retries and waiting
for response headers together. It also limits idle waits for subsequent
upstream response data. Set it above your longest expected pause, including
SSE heartbeat intervals. Explicit `"null"` disables this deadline in standalone
mode. The header timeout covers TLS negotiation and initial HTTP dispatch
separately. Upgraded tunnels have separate lifetimes.

Allowed ranges include 100 to 300000 ms for header reads, 1 to 86400000 ms
for request timeouts, 0 to 86400 s for passive cooldown and 0 to 1024
workers. max_conns must be positive. Unknown admin and global keys fail
validation. Use `fairway check` before deployment.

## acme

Fairway requests a separate certificate and key for each configured DNS
name. It learns names from `routes.host`, never from incoming connections.
Use either `[acme]` or static `[listeners.http.tls]`.

Point every public A/AAAA record at this instance and forward **TCP 443**
directly to the TLS listener. The validation handshake must reach Fairway
with its original SNI and ALPN. For Docker, publish `443:8443` and mount
the configuration and a persistent state volume. The demo Compose file
only exposes HTTP by default. UDP on 443 is optional for HTTP/3.

Start with this example. Replace both domains, the email and the app addresses.

```toml
[listeners.http]
addr = "0.0.0.0:8443"
[admin]
addr = "127.0.0.1:9999"
[acme]
email = "you@example.com"
staging = true

[[upstreams]]
name = "web"
hosts = ["127.0.0.1:3000"]
[[upstreams]]
name = "api"
hosts = ["127.0.0.1:4000"]
[[routes]]
host = "example.com"
path = "/"
upstream = "web"
[[routes]]
host = "api.example.com"
path = "/"
upstream = "api"
```

1. Run `fairway check config.toml`, then start Fairway. Check logs for
   `acme: installed certificate` for each name. Staging certificates are
   intentionally untrusted by browsers.
2. Set `staging = false` and restart to request publicly trusted certificates.
   Production is the default when `staging` is omitted. Each API directory
   has separate credentials and certificates.
3. Add or remove a route and reload. New names start issuance asynchronously.
   A successful reload confirms configuration acceptance. Verify each site
   over HTTPS after issuance. Unknown names and names awaiting their first
   certificate fail the TLS handshake. Removing a name stops serving its
   certificate on new handshakes and cancels renewal.

For path-only routing set `domains = ["example.com", "api.example.com"]`
under `[acme]`. An explicit nonempty list must include every route host.
Update it when changing routes. TLS-ALPN-01 supports exact DNS names here.
Wildcards and IP addresses are rejected. There is no port 80 redirect.

Renewal starts with a third of the actual lifetime remaining, or half for
certificates valid up to ten days. Failed orders retry with exponential
backoff, starting at one minute and capped at an hour. The previous key
stays available until expiry. A failure on one site does not block the others.

Keep `storage_dir` private, writable and persistent. It defaults to
`$FAIRWAY_STATE_DIR/acme` (`/var/lib/fairway/acme` with Docker or systemd),
otherwise `data/acme`. Preserve this directory across upgrades. The account
and each combined certificate/key PEM are written atomically with mode
0600 on Linux. An old account in that directory is imported if the CA
matches. Legacy shared certificates are reissued individually. For a private
CA set `directory_url` to its HTTPS directory and optionally `ca_root` to a
PEM trust anchor for that API. Omit `staging` with custom directories.

CI runs `python3 tests/acme.py` with Pebble and pebble-challtestsrv on
loopback. It verifies challenge validation, separate certificates, reload,
renewal and recovery without contacting a public CA.

## tunnel

Authenticated CONNECT ingress on regular listeners.

```toml
[tunnel]
enabled = true
token   = "<generate locally>"  # Replace with 32+ random ASCII characters before enabling.
```

Clients: `curl -x http://fairway:8080 --proxy-header "Proxy-Authorization: Bearer <token>" https://target/`

## upstreams & routes

```toml
[[upstreams]]
name         = "app"
hosts        = ["127.0.0.1:3000"]  # ip:port or hostname:port (DNS at start)
strategy     = "least_conn"        # or "round_robin"
protocol     = "http1"             # or "h2"
tls          = false               # TLS to upstream (system roots)
# ca_cert    = ""                  # optional custom CA pem
retries      = 1                   # idempotent bodyless requests only
breaker_5xx  = 5                   # consecutive 5xx -> eject to cooldown
health_check = { path = "/healthz", interval_secs = 5, timeout_ms = 2000 }

[[routes]]
path     = "/api"     # longest prefix wins
upstream = "app"
```

## Multiple domains on one HTTP listener

```toml
[[upstreams]]
name = "web"
hosts = ["127.0.0.1:3000"]
[[upstreams]]
name = "api"
hosts = ["127.0.0.1:4000"]

[[routes]]
host = "a.test"
path = "/"
upstream = "web"
[[routes]]
host = "b.test"
path = "/"
upstream = "api"
```

Set `host` on every route to restrict routing to exact domain names.
Use ASCII or Punycode without ports or wildcards. Case, a final dot and
the request port do not affect matching. The longest path prefix wins
within that domain. Unknown sites or unmatched paths return 404.
Missing, invalid or conflicting HTTP host values return 400.
Duplicate routes and mixed scoped/unscoped rules are rejected.
Omit `host` everywhere for the original path-only mode.

Fairway routes by HTTP Host or :authority after TLS negotiation.
For HTTPS use [automatic certificates](#acme) or a static certificate
covering all configured names. L4 SNI passthrough is separate.

## Reload and upgrade

Send SIGHUP or `POST /reload` to refresh routes and upstreams. Both use a
single lock and persist the accepted TOML before swapping the in-memory
snapshot. A failed reload keeps the current routes. Changes to listener
settings, the admin address, ACME settings other than the domain list,
worker count or pool sizes require restart.

On startup Fairway prepares the primary file first. If it is missing,
invalid or cannot build a snapshot (for example a bad TLS file), Fairway
tries `<config>.last-good` and logs the recovery. Repair the primary and
reload it. Fairway never overwrites that file. A port conflict fails startup
without changing the backup. A valid snapshot does not imply healthy
applications. Check HTTP responses separately.

The state directory must be writable and private. By default backups sit
beside the config. Set `FAIRWAY_STATE_DIR` to an existing directory to
store them there instead. Use a distinct directory per instance when
filenames coincide. Docker Compose and systemd use `/var/lib/fairway`.
Backups contain secrets and use mode 0600 on Linux. External certificates
and keys are not copied. `fairway check` never reads or writes backups.

See [architecture](ARCHITECTURE.md#hot-upgrade) for experimental binary handoff.
