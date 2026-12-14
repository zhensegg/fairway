"""Fairway v1 reference control plane. Run behind the Cloud backend, never in the browser."""

import argparse
import contextlib
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import ssl
import time
from urllib.parse import urlsplit, parse_qs

if __package__:
    from . import monitoring
else:
    import monitoring

BUNDLE = "fairway-linux-x86_64.tar.gz"
DIST = ("install.sh", BUNDLE)
NODE = r"[a-f0-9]{32}"
JOB = r"[a-zA-Z0-9_-]{1,64}"


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True, allow_nan=False)


class Problem(Exception):
    def __init__(self, status, code):
        self.status, self.code = status, code


def check(ok, status=400, code="invalid_request"):
    if not ok:
        raise Problem(status, code)


@contextlib.contextmanager
def tx(path):
    with contextlib.closing(sqlite3.connect(path, timeout=5)) as db:
        db.row_factory = sqlite3.Row
        with db:
            db.execute("BEGIN IMMEDIATE")
            yield db


def init(path):
    with tx(path) as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS owners(owner TEXT PRIMARY KEY, key_hash TEXT UNIQUE);
        CREATE TABLE IF NOT EXISTS tokens(hash TEXT PRIMARY KEY, owner TEXT, label TEXT,
                                           scope TEXT, expires INTEGER);
        CREATE TABLE IF NOT EXISTS nodes(id TEXT PRIMARY KEY, owner TEXT, label TEXT, scope TEXT,
                                          key_hash TEXT UNIQUE, last_seen INTEGER, state TEXT, revoked INTEGER);
        CREATE INDEX IF NOT EXISTS by_owner ON nodes(owner,id);
        CREATE TABLE IF NOT EXISTS jobs(node TEXT, id TEXT, body TEXT, created INTEGER, expires INTEGER,
                                         receipt TEXT, PRIMARY KEY(node,id));
        CREATE INDEX IF NOT EXISTS pending ON jobs(node,receipt,expires);
        """)
        db.executescript(monitoring.SCHEMA)
        monitoring.prune(db, int(time.time()))


def issue_owner_key(path, owner):
    check(re.fullmatch(JOB, owner))
    key = "panel_" + secrets.token_urlsafe(32)
    with tx(path) as db:
        db.execute("INSERT OR REPLACE INTO owners VALUES(?,?)", (owner, digest(key)))
    return key


def release(origin, folder):
    if not folder:
        return None
    check(re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?", origin))
    sums = {}
    for name in DIST:
        with (folder / name).open("rb") as f:
            sha = hashlib.sha256()
            for chunk in iter(lambda: f.read(65536), b""):
                sha.update(chunk)
            sums[name] = sha.hexdigest()
    # The panel returns the command and one-time code separately. No shell interpolation of user input.
    return (
        "(set -eu; f=$(mktemp); trap 'rm -f -- \"$f\"' EXIT; "
        f"curl -q -fsS --max-time 60 --max-filesize 1048576 --proto '=https' {origin}/dist/install.sh -o \"$f\"; "
        f'echo "{sums["install.sh"]}  $f" | sha256sum -c -; '
        f'sudo sh "$f" {origin} {sums[BUNDLE]})'
    )


def operate(db, method, path, query, key, body, command):
    now = int(time.time())
    auth = digest(key)
    if method == "POST" and path == "/v1/enrollments":
        check(not body)
        ticket = db.execute(
            "SELECT * FROM tokens WHERE hash=? AND expires>?", (auth, now)
        ).fetchone()
        check(ticket, 401, "invalid_ticket")
        db.execute("DELETE FROM tokens WHERE hash=?", (auth,))
        node = secrets.token_hex(16)
        token = "node_" + secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO nodes VALUES(?,?,?,?,?,NULL,NULL,NULL)",
            (node, ticket["owner"], ticket["label"], ticket["scope"], digest(token)),
        )
        return 201, dict(
            node=node, owner=ticket["owner"], scope=ticket["scope"], key=token
        )

    sync = re.fullmatch(f"/v1/nodes/({NODE})/sync", path)
    if method == "POST" and sync:
        node = sync[1]
        item = db.execute(
            "SELECT * FROM nodes WHERE id=? AND key_hash=?", (node, auth)
        ).fetchone()
        check(item, 401, "invalid_node")
        check(not item["revoked"], 410, "revoked")
        check(body.get("owner") == item["owner"], 403, "wrong_owner")
        check(set(body) == {"owner", "state", "receipt"})
        state, receipt = body["state"], body["receipt"]
        check(
            state is None
            or (isinstance(state, dict) and type(state.get("revision")) is int)
        )
        monitoring.ingest(db, node, state, now)
        if receipt is not None:
            check(isinstance(receipt, dict) and isinstance(receipt.get("id"), str))
            check(
                set(receipt) == {"id", "status", "result"}
                and type(receipt["status"]) is int
                and isinstance(receipt["result"], dict)
                and len(encode(receipt)) < 1024
            )
            db.execute(
                "UPDATE jobs SET receipt=? WHERE node=? AND id=? AND receipt IS NULL",
                (encode(receipt), node, receipt["id"]),
            )
        db.execute(
            "UPDATE nodes SET last_seen=?,state=? WHERE id=?",
            (now, encode(state), node),
        )
        job = db.execute(
            "SELECT body FROM jobs WHERE node=? AND receipt IS NULL AND expires>?",
            (node, now),
        ).fetchone()
        return 200, dict(
            owner=item["owner"],
            node=node,
            scope=item["scope"],
            change=json.loads(job[0]) if job and state is not None else None,
        )

    panel = db.execute("SELECT owner FROM owners WHERE key_hash=?", (auth,)).fetchone()
    check(panel, 401, "unauthorized")
    owner = panel[0]
    if path == "/v1/tokens" and method == "POST":
        check(
            set(body) == {"label", "scope"}
            and isinstance(body["label"], str)
            and 1 <= len(body["label"].strip()) <= 80
            and body["scope"] in ("read", "manage")
        )
        db.execute("DELETE FROM tokens WHERE expires<=?", (now,))
        code = "join_" + secrets.token_urlsafe(32)
        db.execute(
            "INSERT INTO tokens VALUES(?,?,?,?,?)",
            (digest(code), owner, body["label"], body["scope"], now + 600),
        )
        return 201, dict(
            id=digest(code), token=code, expires=now + 600, install_command=command
        )

    cancel = re.fullmatch(r"/v1/tokens/([a-f0-9]{64})", path)
    if cancel and method == "DELETE":
        removed = db.execute(
            "DELETE FROM tokens WHERE owner=? AND hash=?", (owner, cancel[1])
        )
        check(removed.rowcount, 404, "not_found")
        return 200, dict(revoked=True)

    if path == "/v1/nodes" and method == "GET":
        cursor = parse_qs(query).get("after", [""])[0]
        check(not cursor or re.fullmatch(NODE, cursor))
        rows = db.execute(
            "SELECT id,label,scope,last_seen,revoked FROM nodes WHERE owner=? AND id>? ORDER BY id LIMIT 51",
            (owner, cursor),
        ).fetchall()
        return 200, dict(
            items=[dict(r) for r in rows[:50]],
            after=rows[49]["id"] if len(rows) > 50 else None,
        )

    match = re.fullmatch(
        f"/v1/nodes/({NODE})(?:/monitoring|/changes(?:/({JOB}))?)?", path
    )
    check(match, 404, "not_found")
    node, job_id = match.groups()
    row = db.execute(
        "SELECT * FROM nodes WHERE owner=? AND id=?", (owner, node)
    ).fetchone()
    check(row, 404, "not_found")
    if path == f"/v1/nodes/{node}/monitoring":
        check(method == "GET", 405, "method_not_allowed")
        return 200, monitoring.report(db, row, query, now)
    if path == f"/v1/nodes/{node}":
        if method == "DELETE":
            db.execute(
                "UPDATE nodes SET revoked=COALESCE(revoked,?) WHERE id=?", (now, node)
            )
            db.execute(
                "UPDATE jobs SET expires=? WHERE node=? AND receipt IS NULL",
                (now, node),
            )
            return 200, dict(revoked=True)
        check(method == "GET", 405, "method_not_allowed")
        return 200, dict(
            id=node,
            label=row["label"],
            scope=row["scope"],
            last_seen=row["last_seen"],
            revoked=row["revoked"],
            state=json.loads(row["state"] or "null"),
        )

    if not job_id and method == "GET":
        before = parse_qs(query).get("before", ["9223372036854775807"])[0]
        check(
            re.fullmatch(r"[0-9]{1,19}", before)
            and 0 < int(before) <= 9223372036854775807
        )
        jobs = db.execute(
            "SELECT rowid,* FROM jobs WHERE node=? AND rowid<? ORDER BY rowid DESC LIMIT 26",
            (node, int(before)),
        ).fetchall()
        items = []
        for job in jobs[:25]:
            change = json.loads(job["body"])
            items.append(
                dict(
                    id=job["id"],
                    created=job["created"],
                    kind=change["kind"],
                    base=change["base"],
                    status="finished"
                    if job["receipt"]
                    else "expired"
                    if job["expires"] <= now
                    else "pending",
                    receipt=json.loads(job["receipt"] or "null"),
                )
            )
        return 200, dict(
            items=items, before=str(jobs[24]["rowid"]) if len(jobs) > 25 else None
        )

    if job_id:
        check(method == "GET", 405, "method_not_allowed")
        job = db.execute(
            "SELECT * FROM jobs WHERE node=? AND id=?", (node, job_id)
        ).fetchone()
        check(job, 404, "not_found")
        return 200, dict(
            id=job_id,
            change=json.loads(job["body"]),
            created=job["created"],
            expires=job["expires"],
            status="finished"
            if job["receipt"]
            else "expired"
            if job["expires"] <= now
            else "pending",
            receipt=json.loads(job["receipt"] or "null"),
        )
    check(method == "POST", 405, "method_not_allowed")
    check(not row["revoked"], 410, "revoked")
    check(row["scope"] == "manage", 403, "read_only")
    check(
        isinstance(body.get("id"), str)
        and re.fullmatch(JOB, body["id"])
        and type(body.get("base")) is int
        and body["base"] >= 0
    )
    check(body.get("kind") in ("apply", "rollback", "validate"))
    field = "target" if body["kind"] == "rollback" else "plan"
    check(set(body) == {"id", "kind", "base", field})
    check(
        type(body[field]) is int if field == "target" else isinstance(body[field], dict)
    )
    raw = encode(body)
    check(len(raw) <= 65536, 413, "payload_too_large")
    job = db.execute(
        "SELECT body FROM jobs WHERE node=? AND id=?", (node, body["id"])
    ).fetchone()
    if job:
        check(job[0] == raw, 409, "id_reused")
        return 202, dict(id=body["id"])
    state = json.loads(row["state"] or "null")
    check(state and row["last_seen"] >= now - 90, 409, "node_unavailable")
    check(body["base"] == state["revision"], 409, "stale_revision")
    check(
        not db.execute(
            "SELECT 1 FROM jobs WHERE node=? AND receipt IS NULL AND expires>?",
            (node, now),
        ).fetchone(),
        409,
        "pending_change",
    )
    db.execute(
        "INSERT INTO jobs VALUES(?,?,?,?,?,NULL)",
        (node, body["id"], raw, now, now + 120),
    )
    return 202, dict(id=body["id"])


class Handler(BaseHTTPRequestHandler):
    def handle(self):
        try:
            super().handle()
        except (ssl.SSLError, ConnectionError, TimeoutError):
            pass

    def log_message(self, *_):
        pass  # Never log incoming credentials or request bodies.

    def reply(self, status, payload):
        data = encode(payload).encode()
        self.send_response(status)
        self.send_header(
            "Content-Type",
            "application/problem+json" if status >= 400 else "application/json",
        )
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def serve_api(self):
        try:
            url = urlsplit(self.path)
            check(
                not url.netloc
                and (
                    not url.query
                    or (
                        (
                            url.path == "/v1/nodes"
                            or url.path.endswith(("/changes", "/monitoring"))
                        )
                        and self.command == "GET"
                    )
                )
            )
            if (
                self.command == "GET"
                and self.server.folder
                and url.path in ["/dist/" + f for f in DIST]
            ):
                with (self.server.folder / url.path[6:]).open("rb") as f:
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header(
                        "Content-Length", str(os.fstat(f.fileno()).st_size)
                    )
                    self.end_headers()
                    while chunk := f.read(65536):
                        self.wfile.write(chunk)
                return
            auth = self.headers.get_all("Authorization", [])
            check(
                len(auth) == 1
                and re.fullmatch(r"Bearer [a-zA-Z0-9_-]{32,100}", auth[0]),
                401,
                "unauthorized",
            )
            check(
                "Origin" not in self.headers and "Transfer-Encoding" not in self.headers
            )
            body = {}
            if self.command == "POST":
                check(
                    self.headers.get_content_type() == "application/json",
                    415,
                    "json_required",
                )
                check(len(self.headers.get_all("Content-Length", [])) == 1)
                size = int(self.headers["Content-Length"])
                limit = 4 * 1024 * 1024 if url.path.endswith("/sync") else 524288
                check(0 < size <= limit, 413, "payload_too_large")
                body = json.loads(self.rfile.read(size))
                check(isinstance(body, dict))
            with tx(self.server.db) as db:
                status, result = operate(
                    db,
                    self.command,
                    url.path,
                    url.query,
                    auth[0][7:],
                    body,
                    self.server.install,
                )
            self.reply(status, result)
        except Problem as e:
            self.reply(
                e.status,
                dict(status=e.status, type="urn:fairway:" + e.code, title=e.code),
            )
        except (ValueError, TypeError, RecursionError):
            self.reply(
                400,
                dict(
                    status=400,
                    type="urn:fairway:invalid_request",
                    title="invalid_request",
                ),
            )
        except (sqlite3.Error, OSError):
            self.reply(
                503,
                dict(status=503, type="urn:fairway:unavailable", title="unavailable"),
            )

    do_GET = do_POST = do_DELETE = serve_api


def server(path, address, cert, key, origin=None, folder=None):
    init(path)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)

    class Server(ThreadingHTTPServer):
        next_prune = 0

        def service_actions(self):
            if time.monotonic() >= self.next_prune:
                self.next_prune = time.monotonic() + 3600
                try:
                    with tx(self.db) as db:
                        monitoring.prune(db, int(time.time()))
                except sqlite3.Error:
                    self.next_prune = time.monotonic() + 60

        def get_request(self):
            conn, peer = super().get_request()
            conn.settimeout(10)
            return context.wrap_socket(
                conn, server_side=True, do_handshake_on_connect=False
            ), peer

    app = Server(address, Handler)
    app.db = path
    app.folder = folder
    app.install = release(origin, folder)
    return app


if __name__ == "__main__":
    os.umask(0o077)
    cli = argparse.ArgumentParser()
    cli.add_argument("--db", required=True)
    ops = cli.add_subparsers(dest="action", required=True)
    add = ops.add_parser("owner-key")
    add.add_argument("owner")
    run = ops.add_parser("serve")
    run.add_argument("--cert", required=True)
    run.add_argument("--key", required=True)
    run.add_argument("--port", default=9443, type=int)
    run.add_argument("--origin")
    run.add_argument("--dist", type=Path)
    args = cli.parse_args()
    init(args.db)
    if args.action == "owner-key":
        print(issue_owner_key(args.db, args.owner))
    else:
        with server(
            args.db,
            ("127.0.0.1", args.port),
            args.cert,
            args.key,
            args.origin,
            args.dist,
        ) as app:
            app.serve_forever()
