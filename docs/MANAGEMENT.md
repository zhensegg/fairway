# Fairway management v1

The [OpenAPI contract](openapi.yaml) connects the future Zhensegg Cloud UI
to dedicated VPS nodes. This repo includes the proxy, outbound agent,
installer and a single-host **reference** backend. No hosted account system,
public download service or browser UI is deployed by this repo.

~~~mermaid
flowchart LR
  UI[Panel] --> B[Authenticated Cloud backend]
  B -->|owner key| C[Control API]
  C --> DB[(SQLite)]
  A[Agent] -->|outbound HTTPS sync| C
  A -->|loopback bearer| F[Fairway]
  F --> J[(Private revision journal)]
  F --> P[Allowed local apps]
  V[Visitor] -->|HTTPS| F
~~~

## Bootstrapping the panel backend

Use a private working directory and Python 3.10+ with OpenSSL. Run from the
repo root. Use your own API TLS certificate and matching key. The server
binds to 127.0.0.1. Terminate public TLS at a properly configured gateway
with request limits, authentication for panel operations and rate limiting.
Keep the reference server private. Do not expose Python's test HTTP server
directly to the Internet.

~~~sh
umask 077
mkdir -p data
cargo build --locked --release --bin fairway
sh deploy/package.sh
python3 cloud/control.py --db data/cloud.db owner-key account_123
python3 cloud/control.py --db data/cloud.db serve \
  --cert /private/api.pem --key /private/api.key \
  --origin https://cloud.example.com --dist dist
~~~

The first Python command prints a private **backend** credential once.
Associate it with the authenticated account in a secret store. Running
the command again for that account rotates its panel credential. Do not
return this key to JavaScript. The account ID comes from the authenticated
session at your backend. Ignore any browser-supplied owner ID. The API
stores SHA-256 digests of random keys. Back up the database privately.

The CI artifact `fairway-linux-x86_64` contains `install.sh`, the release
archive and `SHA256SUMS`. You can unpack the artifact as `dist/` instead of
compiling locally. Serve only the two exact `/dist/` download paths, the
enrollment endpoint and node sync through the public gateway. Pin the
configured public origin. Do not derive it from request headers. Refresh
the reference server after replacing the artifact pair. The two checksums
pin the downloads to the trusted panel response. They do not prove build
provenance if the panel itself is compromised.

## Add server

1. From the backend, call `POST /v1/tokens` with the account bearer and
   `{"label":"Production VPS","scope":"manage"}`. Choose `read` for monitoring.
2. Show `install_command` and the one-time `token` separately. Without a
   configured distribution the command is null. A ticket expires in 600
   seconds and can be consumed only once. Cancel an unused ticket with
   `DELETE /v1/tokens/{id}` using its returned digest.
3. On a fresh x86-64 Linux systemd host with sudo, curl, Python 3.10+,
   CA roots, tar, sha256sum, flock and runuser, run the generated command. Enter an ACME
   contact email, allowed apps such as `web:3000:/health api:4000:/ready`,
   then paste the ticket at the hidden prompt. No ticket in the URL or
   shell history. Keep TCP 443 free and reachable. Admin uses loopback 9999.
   The script refuses an existing installation. It will not replace Nginx.
4. The installer reports the account ID, node ID and scope. The agent stores
   the node key in `/var/lib/fairway-agent/identity.json` with mode 0600.
   The panel sees a node immediately after exchange. Wait for a heartbeat
   with non-null `state` before enabling changes. If setup failed after
   exchange, revoke the incomplete node and issue a new ticket.

The installer opts into production ACME for explicitly managed domains.
For an isolated test use the Pebble suite. Point DNS for every published
host at the VPS. Each approved app has one local HTTP health path returning
2xx to a loopback request. Grant only apps meant to be exposed. A group
of load-balanced apps must share a health path. No IPs, ports, filesystem
paths, host commands or private TLS keys are accepted in remote plans.

## Manage an installed server

Use the [installation and recovery guide](INSTALLATION.md) for updates,
release rollback, uninstall, offline restore and permanent deletion.
Run these commands locally over a trusted administrator session.

## Implement the screens

All JSON calls use `Content-Type: application/json`. Authenticate with
`Authorization: Bearer <key>` over HTTPS. Only the local listener uses
HTTP. Browser origins are rejected. The backend must enforce user sessions,
CSRF protections, access checks and audit which person requested a change.

| Screen | Backend call | What to display |
| --- | --- | --- |
| Servers | GET /v1/nodes | Label, scope, revoked, last_seen. Page with after. |
| Server | GET /v1/nodes/{node} | Current revision, apps, plan, TLS status and counters |
| [Monitoring](MONITORING.md) | GET /v1/nodes/{node}/monitoring | Health by domain and prefix, traffic charts and incident history |
| Validate | POST /v1/nodes/{node}/changes | kind validate with full candidate plan |
| Publish | POST /v1/nodes/{node}/changes | kind apply, fresh id, observed base |
| Progress | GET /v1/nodes/{node}/changes/{id} | Pending, expired or finished with receipt |
| History | GET /v1/nodes/{node}/changes | Latest 25 operations, page with before |
| Revert | POST /v1/nodes/{node}/changes | kind rollback with target revision |
| Disconnect | DELETE /v1/nodes/{node} | Revoke future sync, leave traffic running |

Edit a copy of the complete current plan when creating, updating or
deleting a route. Omitted sites disappear on apply. Confirm destructive
changes in the UI. To publish the first site, submit the following JSON.

~~~json
{
  "id": "deploy_001",
  "base": 0,
  "kind": "apply",
  "plan": {
    "sites": [
      {"host":"app.example.com","path":"/","apps":["web"],"strategy":"round_robin","retries":1}
    ],
    "max_body_bytes": 33554432,
    "request_timeout_ms": 30000,
    "max_conns": 200000,
    "access_log": false
  }
}
~~~

Use a unique UUID for each operation. Repeat the same ID and body after
a lost response. Validation probes all selected applications. Apply probes
new routes and changes to their app groups. Existing unrelated failures
do not prevent repairs. Rollback rechecks all targets and writes a new
revision. For example, `{"id":"restore_003","base":2,"kind":"rollback","target":1}`
commits revision 3 using revision 1. The node retains the last 16 revisions
including its current plan.

A 202 response acknowledges queueing only. Poll the change resource.
A finished job includes `receipt.status` and a result or error. A successful
commit returns `{"revision":1,"result":"applied"}`. Check the observed
revision and verify DNS, certificate, public response and expected content
independently. A certificate can still be pending. Counters describe the
current proxy snapshot and reset on a change. Upstream `site_0` corresponds
to `plan.sites[0]`. Host counters follow the configured app order.

## Local ownership and recovery

The agent calls only `GET /v1/state` and `POST /v1/changes` on loopback.
These endpoints require opt-in and a private admin bearer. Example local
policy fragment, alongside listeners, admin and optional ACME settings:

~~~toml
[management.apps]
web = { port = 3000, health_path = "/health" }
api = { port = 4000, health_path = "/ready" }
~~~

Use a unique 32+ byte secret and an admin loopback IP. Managed TOML omits
routes, upstreams, tunnels, SNI/UDP relay rules and explicit ACME domains.
The application list, listener ports, ACME account, admin credential and
service privileges stay under local control. Change them locally and
restart. Remove app references from the active plan before retiring an app.
Managed mode disables file reloads. Ordinary standalone mode requires no
Cloud service or agent.

The proxy and agent run under distinct users. A one-shot boot unit selects the committed release. To disconnect
locally, use `sudo systemctl disable --now fairway-agent`. Revoke the node in
Cloud as well. This does not undo a change already delivered. To re-enroll,
stop the agent, revoke the old identity, archive its identity and pending
receipt privately outside the agent directory, then run
`sudo -u fairway-agent python3 -I /run/fairway-active/agent.py enroll https://cloud.example.com`
with a new ticket and re-enable the service. Only reassign a machine after
reviewing its existing applications, certificates and history.

Back up `/etc/fairway/config.toml`, `/var/lib/fairway` and agent credentials
privately. The managed journal is `<config>.last-good.managed.json` inside
the state directory. Missing journal means an empty installation. Corrupt
journals fail startup and require recovery from backup. The agent never
starts a shell, reads TLS keys or needs the Docker socket.

## Errors and compatibility

| Status | Meaning |
| --- | --- |
| 400 / 413 / 415 | Malformed request, excessive size or wrong content type |
| 401 / 403 | Bad credential or insufficient scope |
| 404 / 405 | Unknown resource, wrong account or unsupported method |
| 409 | Busy, offline, conflicting operation ID or stale revision. Refresh before retrying. |
| 410 | Revoked node |
| 422 | Invalid plan, unapproved app or failed readiness probe |
| 500 / 503 | Local runtime, database or persistence failure |

Errors use problem JSON with `status`, `type` and `title`. The existing
local bearer gate returns plain text on 401. The maximum change is 64 KiB.
One pending change per node expires after 120 seconds. Sync normally occurs
every 12–18 seconds. After 90 seconds without a report the backend declines
new work. On expiry after delivery, reconcile the actual revision before
retrying. Expiry is not proof that the action never ran. Preserve additive
response fields. Breaking changes require a new version alongside v1 and
notice before retiring v1.

## Architecture decisions

* **Outbound agent.** Keep request handling independent of Cloud and avoid
  public admin sockets. Polling adds a short delay. Credentials, health probes
  and web traffic stay on the VPS except for the agent's own sync credential.
* **Typed plans and a local allowlist.** Bound the rights of a compromised
  account. The price is local registration of each eligible application.
* **Single writer and atomic journal.** Persist the prepared plan before
  switching the in-memory snapshot. Crash recovery loads that revision.
  This assumes one Fairway process per state directory. Persistence does
  not guarantee external availability.
* **Single-host control service.** SQLite serializes ticket consumption
  and queued jobs. Use a transactional shared store, authentication gateway,
  request quotas, retention policy and operator audit for multi-instance Cloud.

## Verification

Run `python3 tests/management.py` after a debug build on Linux. The Pebble
suite also verifies managed TLS activation, restart and removal. The
[VM test](INSTALLATION.md#verification) exercises systemd across a real
reboot and runs the full installation and removal lifecycle.
