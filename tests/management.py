"""Run a real node, two panel accounts, an HTTPS control plane and the packaged agent."""

import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from live import app, request, BIN

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "cloud"), str(ROOT / "deploy")]
import control  # noqa: E402
import agent  # noqa: E402


def site(host="a.test", app_id="web", path="/"):
    return dict(host=host, path=path, apps=[app_id], strategy="round_robin", retries=1)


def change(id, base, *sites, kind="apply"):
    return dict(
        id=id,
        base=base,
        kind=kind,
        plan=dict(
            sites=list(sites),
            max_body_bytes=1048576,
            max_conns=500,
            request_timeout_ms=3000,
            access_log=False,
        ),
    )


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.conf = self.root / "proxy.toml"
        self.key = secrets.token_urlsafe(48)
        self.a, self.b = app("A"), app("B")
        for backend in [self.a, self.b]:
            self.addCleanup(backend.server_close)
            self.addCleanup(backend.shutdown)
        with socket.socket() as one, socket.socket() as two:
            for s in (one, two):
                s.bind(("127.0.0.1", 0))
            self.port, self.admin = one.getsockname()[1], two.getsockname()[1]
        self.dead = socket.socket()
        self.dead.bind(("127.0.0.1", 0))
        self.addCleanup(self.dead.close)
        self.conf.write_text(f"""
[listeners.http]
addr="127.0.0.1:{self.port}"
[admin]
addr="127.0.0.1:{self.admin}"
token="{self.key}"
[global]
workers=2
[management.apps]
web={{port={self.a.server_port},health_path="/ready"}}
api={{port={self.b.server_port},health_path="/ready"}}
offline={{port={self.dead.getsockname()[1]},health_path="/ready"}}
""")
        self.addCleanup(self.stop)
        self.start()

    def start(self):
        self.proc = subprocess.Popen(
            [BIN, self.conf],
            cwd=self.root,
            stderr=subprocess.PIPE,
            stdout=subprocess.DEVNULL,
            env={**os.environ, "FAIRWAY_STATE_DIR": str(self.root)},
        )
        for _ in range(150):
            if self.proc.poll() is not None:
                self.fail(self.proc.stderr.read().decode())
            try:
                if request(self.admin, "/healthz") == (200, "ok"):
                    return
            except OSError:
                pass
            time.sleep(0.025)
        self.fail("proxy failed to start")

    def stop(self):
        self.proc.kill()
        self.proc.communicate(timeout=4)
        for _ in range(150):
            with socket.socket() as sock:
                sock.settimeout(0.1)
                if sock.connect_ex(("127.0.0.1", self.port)) != 0:
                    return
            time.sleep(0.01)
        self.fail("old listener still active")

    def local(self, cmd=None):
        return agent.local(self.admin, self.key, cmd)

    def setup_cloud(self):
        self.cert = self.root / "cloud.pem"
        private = self.root / "cloud.key"
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-nodes",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-subj",
                "/CN=localhost",
                "-addext",
                "subjectAltName=IP:127.0.0.1",
                "-days",
                "1",
                "-keyout",
                private,
                "-out",
                self.cert,
            ],
            capture_output=True,
            check=True,
        )
        self.db = self.root / "panel.db"
        self.dist = self.root / "dist"
        subprocess.run(
            ["sh", "deploy/package.sh", BIN.with_name("fairway"), self.dist],
            cwd=ROOT,
            check=True,
        )
        self.server = control.server(
            self.db,
            ("127.0.0.1", 0),
            self.cert,
            private,
            "https://localhost",
            self.dist,
        )
        self.origin = f"https://127.0.0.1:{self.server.server_port}"
        self.server.install = control.release(self.origin, self.dist)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.alice = control.issue_owner_key(self.db, "alice")
        self.bob = control.issue_owner_key(self.db, "bob")
        self.folder = self.root / "node"
        self.folder.mkdir()
        (self.folder / "admin.token").write_text(self.key)

    def api(self, path, body=None, key=None, method=None):
        conn = http.client.HTTPSConnection(
            "127.0.0.1",
            self.server.server_port,
            timeout=5,
            context=ssl.create_default_context(cafile=self.cert),
        )
        return agent.request(
            conn,
            method or ("GET" if body is None else "POST"),
            "/v1/" + path,
            key or self.alice,
            body,
        )

    def ticket(self, scope="manage"):
        code, ticket = self.api("tokens", dict(label="vps", scope=scope))
        self.assertEqual(code, 201)
        self.assertNotIn(ticket["token"], ticket["install_command"])
        return ticket["token"]


class Node(Fixture):
    def test_api_guards(self):
        def raw(path, token=None, data=None, ctype="application/json", headers=None):
            h = {"Content-Type": ctype, **(headers or {})}
            if token:
                h["Authorization"] = "Bearer " + token
            conn = http.client.HTTPConnection("127.0.0.1", self.admin, timeout=4)
            try:
                conn.request(
                    "GET" if data is None else "POST", path, body=data, headers=h
                )
                resp = conn.getresponse()
                resp.read()
                return resp.status
            finally:
                conn.close()

        self.assertEqual(raw("/v1/state"), 401)
        self.assertEqual(raw("/v1/state", "wrong"), 401)
        self.assertEqual(raw("/v1/state?token=" + self.key), 401)
        self.assertEqual(
            raw("/v1/state", self.key, headers={"Origin": "https://other.test"}), 400
        )
        self.assertEqual(raw("/v1/changes", self.key, "{}", "text/plain"), 415)
        self.assertEqual(raw("/v1/changes", self.key, "x" * 65537), 413)
        self.assertEqual(raw("/v1/changes", self.key, "{"), 400)
        self.assertEqual(raw("/v1/changes", self.key), 405)
        self.assertEqual(raw("/v1/not-found", self.key), 404)
        self.assertEqual(self.local(dict(change("one", 0), shell="no"))[0], 400)
        self.assertEqual(
            self.local(change("one", 0, site(app_id="not_allowed")))[0], 422
        )
        self.assertEqual(self.local(change("one", 0, site(), site()))[0], 422)
        self.assertEqual(self.local(change("one", 0, site(path="/a?token=no")))[0], 422)
        self.assertEqual(self.local()[1]["revision"], 0)
        self.assertNotIn(self.key, json.dumps(self.local()[1]))
        self.assertNotIn("127.0.0.1", json.dumps(self.local()[1]))
        original = self.conf.read_text()
        for bad in [
            original.replace(self.key, ""),
            original.replace("127.0.0.1:" + str(self.admin), "0.0.0.0:9999"),
            original.replace(str(self.a.server_port), str(self.admin)),
            original.replace("/ready", "/x?secret=1"),
        ]:
            self.conf.write_text(bad)
            result = subprocess.run([BIN, "check", self.conf], capture_output=True)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(self.key.encode(), result.stderr)
        self.conf.write_text(original)

    def test_revisions(self):
        valid = change("dry", 0, site(), kind="validate")
        self.assertEqual(self.local(valid), (200, {"revision": 0, "result": "valid"}))
        self.assertEqual(request(self.port)[0], 404)
        first = change("create", 0, site(), site("b.test", "api"))
        self.assertEqual(self.local(first)[0], 200)
        self.assertEqual(self.local(first)[1]["revision"], 1)
        self.assertEqual(self.local(change("create", 1))[0], 409)
        self.assertEqual(request(self.port), (200, "A/"))
        self.assertEqual(request(self.port, "/", "b.test"), (200, "B/"))
        self.assertEqual(
            self.local(change("broken", 1, site(app_id="offline")))[1]["title"],
            "app_unhealthy",
        )
        self.assertEqual(request(self.port), (200, "A/"))

        def attempt(i):
            return self.local(change(f"switch{i}", 1, site(app_id="api")))[0]

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            self.assertEqual(sorted(pool.map(attempt, range(4))), [200, 409, 409, 409])
        self.assertEqual(request(self.port), (200, "B/"))
        self.assertEqual(request(self.port, "/", "b.test")[0], 404)
        journal = self.root / "proxy.toml.last-good.managed.json"
        self.assertEqual(journal.stat().st_mode & 0o777, 0o600)
        self.assertNotIn(self.key, journal.read_text())
        self.stop()
        self.start()
        self.assertEqual(self.local()[1]["revision"], 2)
        self.assertEqual(request(self.port), (200, "B/"))
        self.assertEqual(
            self.local(dict(id="back", base=2, kind="rollback", target=1))[1][
                "revision"
            ],
            3,
        )
        self.assertEqual(request(self.port), (200, "A/"))
        self.assertEqual(self.local(change("stale", 2))[0], 409)
        self.assertEqual(
            self.local(dict(id="lost", base=3, kind="rollback", target=50))[0], 404
        )
        journal.rename(self.root / "saved")
        journal.mkdir()
        self.assertEqual(self.local(change("persist", 3))[0], 503)
        self.assertEqual(request(self.port), (200, "A/"))
        journal.rmdir()
        (self.root / "saved").rename(journal)
        self.assertEqual(self.local(change("delete", 3))[0], 200)
        self.assertEqual(request(self.port)[0], 404)
        self.a.shutdown()
        self.a.server_close()
        self.assertEqual(
            self.local(dict(id="down", base=4, kind="rollback", target=1))[1]["title"],
            "app_unhealthy",
        )

    def test_cloud(self):
        self.setup_cloud()
        self.assertEqual(
            self.api("tokens", dict(label="vps", scope="manage", owner="bob"))[0], 400
        )
        code = self.ticket()
        self.assertEqual(self.api("enrollments", dict(owner="bob"), code)[0], 400)
        with self.assertRaises(agent.ProtocolError):
            agent.enroll(
                self.folder, self.origin.replace("https:", "http:"), self.cert, code
            )
        with self.assertRaises(ssl.SSLCertVerificationError):
            agent.enroll(self.folder, self.origin, None, code)
        node = agent.enroll(self.folder, self.origin, self.cert, code)
        self.assertEqual(self.api("enrollments", {}, code)[0], 401)
        self.assertNotIn(code, self.db.read_bytes().decode(errors="ignore"))
        identity = self.folder / "identity.json"
        self.assertEqual(identity.stat().st_mode & 0o777, 0o600)
        info = json.loads(identity.read_text())
        self.assertNotIn(info["key"].encode(), self.db.read_bytes())
        self.assertNotIn(code, identity.read_text())
        self.assertEqual(info["owner"], "alice")
        self.assertEqual(self.api("nodes", key=self.bob)[1]["items"], [])
        url = "nodes/" + node
        changes = url + "/changes"
        apply = change("add", 0, site())
        self.assertEqual(self.api(url, key=self.bob)[0], 404)
        self.assertEqual(self.api(changes, apply, self.bob)[0], 404)
        self.assertEqual(self.api(url, key=self.bob, method="DELETE")[0], 404)
        self.assertEqual(self.api("nodes", key=info["key"])[0], 401)
        self.assertEqual(
            self.api(url + "/sync", dict(owner="bob"), info["key"])[0], 403
        )
        self.assertEqual(self.api(changes, apply)[0], 409)

        def sync():
            agent.sync(self.folder, self.admin, self.cert)

        sync()
        self.assertEqual(self.api(changes, apply)[0], 202)
        self.assertEqual(self.api(changes, apply)[0], 202)
        self.assertEqual(self.api(changes, change("another", 0))[0], 409)
        sync()
        self.assertEqual(request(self.port), (200, "A/"))
        self.assertEqual(self.api(changes)[1]["items"][0]["id"], "add")
        self.assertEqual(self.api(changes, key=self.bob)[0], 404)
        self.assertEqual(self.api(changes + "/add")[1]["change"], apply)
        self.assertEqual(
            self.api(changes + "/add")[1]["receipt"]["result"]["revision"], 1
        )
        self.assertEqual(self.api(changes + "/add", key=self.bob)[0], 404)
        node_data = self.api(url)[1]
        self.assertIsNotNone(node_data["last_seen"])
        for secret in [self.key, info["key"], code, "127.0.0.1"]:
            self.assertNotIn(secret, json.dumps(node_data))
        self.assertEqual(self.api(changes, change("old", 0))[0], 409)
        self.assertEqual(
            self.api(changes, change("bad", 1, site(app_id="offline")))[0], 202
        )
        sync()
        self.assertEqual(self.api(changes + "/bad")[1]["receipt"]["status"], 422)
        self.assertEqual(request(self.port), (200, "A/"))
        self.assertEqual(
            self.api(changes, change("update", 1, site(app_id="api")))[0], 202
        )
        sync()
        self.assertEqual(request(self.port), (200, "B/"))
        self.assertEqual(
            self.api(changes, dict(id="undo", kind="rollback", target=1, base=2))[0],
            202,
        )
        sync()
        self.assertEqual(request(self.port), (200, "A/"))
        self.assertEqual(self.api(url, method="DELETE")[0], 200)
        with self.assertRaises(agent.Revoked):
            sync()
        self.assertEqual(self.api(changes, change("revoked", 3))[0], 410)
        self.server.shutdown()
        self.server.server_close()
        with self.assertRaises(OSError):
            sync()
        self.stop()
        self.start()
        self.assertEqual(request(self.port), (200, "A/"))

    @unittest.skipIf(
        BIN.name.endswith("-uring"), "the installation package uses the default engine"
    )
    def test_install_and_scopes(self):
        self.setup_cloud()
        cancel = self.ticket()
        path = "tokens/" + control.digest(cancel)
        self.assertEqual(self.api(path, key=self.bob, method="DELETE")[0], 404)
        self.assertEqual(self.api(path, method="DELETE")[0], 200)
        self.assertEqual(self.api("enrollments", {}, cancel)[0], 401)
        expired = self.ticket()
        with control.tx(self.db) as db:
            db.execute("UPDATE tokens SET expires=0")
        self.assertEqual(self.api("enrollments", {}, expired)[0], 401)
        race = self.ticket()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            self.assertEqual(
                sorted(
                    pool.map(lambda _: self.api("enrollments", {}, race)[0], range(2))
                ),
                [201, 401],
            )
        ticket = self.ticket("read")
        stage = self.root / "staging"
        stage.mkdir()
        for name in control.DIST:
            subprocess.run(
                [
                    "curl",
                    "-fsS",
                    "--cacert",
                    self.cert,
                    self.origin + "/dist/" + name,
                    "-o",
                    stage / name,
                ],
                check=True,
            )
            self.assertEqual(
                (stage / name).read_bytes(), (self.dist / name).read_bytes()
            )
        subprocess.run(["tar", "xzf", control.BUNDLE], cwd=stage, check=True)
        env = {**os.environ, "SSL_CERT_FILE": str(self.cert)}
        self.stop()
        with socket.socket() as one, socket.socket() as two:
            for sock in (one, two):
                sock.bind(("127.0.0.1", 0))
            self.port, self.admin = one.getsockname()[1], two.getsockname()[1]
        prepare = subprocess.run(
            [
                sys.executable,
                "-B",
                "-c",
                f"import bootstrap; bootstrap.main({self.port},{self.admin})",
                self.origin,
            ],
            cwd=stage,
            input=f"test@example.com\nweb:{self.a.server_port}:/ready\n{ticket}\n",
            text=True,
            capture_output=True,
            env=env,
            timeout=15,
        )
        self.assertEqual(prepare.returncode, 0, prepare.stderr)
        self.assertNotIn(ticket, prepare.stdout + prepare.stderr)
        data = json.loads((stage / "identity.json").read_text())
        self.assertEqual(data["scope"], "read")
        self.key = (stage / "admin.token").read_text()
        self.conf = stage / "config.toml"
        self.start()
        subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "agent.py",
                "--dir",
                stage,
                "--port",
                str(self.admin),
                "--ca",
                self.cert,
                "once",
            ],
            cwd=stage,
            check=True,
            timeout=15,
        )
        url = "nodes/" + data["node"]
        self.assertEqual(self.api(url)[1]["state"]["revision"], 0)
        self.assertEqual(self.api(url + "/changes", change("no", 0))[0], 403)
        self.assertEqual(self.local()[1]["revision"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
