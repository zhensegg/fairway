"""End-to-end HTTPS with real ACME orders, isolated DNS and short-lived Pebble certs."""
import http.client
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
import time
import unittest
import secrets
import sys

from live import BIN, app, request

LOOPBACK = "127.0.0.1"


def stop(proc):
    if proc.poll() is None:
        proc.terminate()
        proc.wait(timeout=5)


def wait_for(predicate, seconds=15):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        result = predicate()
        if result:
            return result
        time.sleep(0.15)
    raise AssertionError(f"timed out waiting for {predicate.__name__}")


class AutoHttps(unittest.TestCase):
    def spawn(self, name, *args, **env):
        with (self.root / (name + ".log")).open("ab") as log:
            proc = subprocess.Popen(args, cwd=self.root, env={**os.environ, **env},
                                    stdout=log, stderr=subprocess.STDOUT)
        self.addCleanup(stop, proc)
        return proc

    def setup_ca(self):
        def openssl(*args):
            subprocess.run(["openssl", *args], cwd=self.root, check=True, capture_output=True)

        # A local trust anchor for the ACME API, separate from the CA issuing site certificates.
        openssl("req", "-x509", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-subj", "/CN=API root", "-keyout", "ca.key", "-out", "ca.pem", "-days", "1")
        openssl("req", "-nodes", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-subj", "/CN=localhost", "-keyout", "api.key", "-out", "api.csr")
        (self.root / "extensions").write_text("subjectAltName=IP:127.0.0.1\n")
        openssl("x509", "-req", "-in", "api.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
                "-CAcreateserial", "-out", "api.pem", "-days", "1", "-extfile", "extensions")
        dns = f"{LOOPBACK}:{self.dns}"
        self.spawn("dns", "pebble-challtestsrv", "-dnsserver", dns, "-defaultIPv6", "",
                   "-management", f"{LOOPBACK}:0", "-tlsalpn01", "", "-http01", "", "-https01", "", "-doh", "")
        pebble = {
            "listenAddress": f"{LOOPBACK}:{self.api}", "managementListenAddress": f"{LOOPBACK}:{self.mgmt}",
            "certificate": "api.pem", "privateKey": "api.key", "tlsPort": self.port,
            "httpPort": 5002, "keyAlgorithm": "ecdsa", "domainBlocklist": ["blocked.test"],
            "retryAfter": {"authz": 1, "order": 1},
            "profiles": {"default": {"description": "test", "validityPeriod": 42}},
        }
        (self.root / "pebble.json").write_text(json.dumps({"pebble": pebble}))
        self.ca = self.spawn("ca", "pebble", "-config", "pebble.json", "-dnsserver", dns,
                             PEBBLE_VA_NOSLEEP="1", PEBBLE_WFE_NONCEREJECT="0",
                             PEBBLE_AUTHZREUSE="0")

        def get_root():
            try:
                return subprocess.check_output([
                    "curl", "--max-time", "2", "--noproxy", "*", "-fs", "--cacert", self.root / "ca.pem",
                    f"https://{LOOPBACK}:{self.mgmt}/roots/0"], text=True)
            except subprocess.CalledProcessError:
                return None

        self.issuer = wait_for(get_root)
        (self.root / "issuer.pem").write_text(self.issuer)
        self.context = ssl.create_default_context(cadata=self.issuer)
        self.context.set_alpn_protocols(["http/1.1"])

    def configure(self, names):
        data = f"""
[listeners.http]
addr = "{LOOPBACK}:{self.port}"
[admin]
addr = "{LOOPBACK}:{self.admin}"
[global]
workers = 2
[acme]
email = "admin@example.net"
directory_url = "https://{LOOPBACK}:{self.api}/dir"
ca_root = "ca.pem"
"""
        for name in names:
            data += f"""
[[upstreams]]
name = "{name}"
hosts = ["{LOOPBACK}:{self.backends[name].server_port}"]
[[routes]]
host = "{name}"
path = "/"
upstream = "{name}"
"""
        self.conf.write_text(data)

    def start(self):
        self.proxy = self.spawn("fairway", BIN, self.conf, FAIRWAY_STATE_DIR=str(self.root), RUST_LOG="info")

        def ready():
            self.assertIsNone(self.proxy.poll())
            try:
                return request(self.admin, "/healthz") == (200, "ok")
            except OSError:
                return False
        wait_for(ready)

    def reload(self):
        return request(self.admin, "/reload", method="POST")[0]

    def visit(self, name):
        with socket.create_connection((LOOPBACK, self.port), timeout=3) as sock:
            with self.context.wrap_socket(sock, server_hostname=name) as tls:
                cert = tls.getpeercert()
                self.assertEqual(cert["subjectAltName"], (("DNS", name),))
                tls.sendall(f"GET / HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n".encode())
                with http.client.HTTPResponse(tls) as response:
                    response.begin()
                    self.assertEqual(response.status, 200)
                    self.assertEqual(response.read().decode(), name + "/")
                return cert["serialNumber"]

    def issued(self, name):
        def check():
            try:
                return self.visit(name)
            except ssl.SSLCertVerificationError:
                raise
            except (ssl.SSLError, ConnectionResetError):
                return None
        return wait_for(check, 30)

    def rejected(self, name, protocols):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        # Inspect the handshake itself; even a self-signed fallback must not be sent.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.set_alpn_protocols(protocols)
        with socket.create_connection((LOOPBACK, self.port), timeout=3) as sock:
            with self.assertRaises((ssl.SSLError, ConnectionResetError)):
                with context.wrap_socket(sock, server_hostname=name):
                    pass

    def test_https(self):
        self.fixture(self.exercise)

    def test_managed_https(self):
        self.fixture(self.managed_https)

    def fixture(self, workflow):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.conf = self.root / "config.toml"
        sockets = [socket.socket() for _ in range(5)]
        for sock in sockets:
            sock.bind((LOOPBACK, 0))
        self.port, self.admin, self.api, self.mgmt, self.dns = [s.getsockname()[1] for s in sockets]
        for sock in sockets:
            sock.close()
        self.backends = {}
        for host in ("a.test", "b.test", "c.test", "blocked.test"):
            server = app(host)
            self.backends[host] = server
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)
        try:
            workflow()
        except Exception:
            for log in sorted(self.root.glob("*.log")):
                print(log.name, log.read_text()[-2400:])
            raise

    def managed_https(self):
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deploy"))
        import agent
        self.setup_ca()
        self.configure([])
        key = secrets.token_urlsafe(48)
        config = self.conf.read_text().replace("[admin]", f'[admin]\ntoken="{key}"')
        self.conf.write_text(config + f'\n[management.apps]\nweb={{port={self.backends["a.test"].server_port},health_path="/ready"}}\n')
        self.start()
        def api(change=None):
            status, data = agent.local(self.admin, key, change)
            self.assertEqual(status, 200, data)
            return data
        initial = api()
        self.assertEqual(initial["certificates"], {})
        plan = initial["plan"]
        plan["sites"] = [dict(host="a.test", path="/", apps=["web"], strategy="round_robin", retries=0)]
        api(dict(id="add", base=0, kind="apply", plan=plan))
        serial = self.issued("a.test")
        state = api()
        self.assertEqual(state["stats"]["upstreams"][0]["traffic"]["codes"], {"200": 1})
        status = state["certificates"]["a.test"]
        self.assertEqual(status["status"], "active")
        self.assertLess(status["renew_at"], status["expires"])
        stop(self.proxy)
        self.start()
        self.assertEqual(self.visit("a.test"), serial)
        api(dict(id="remove", base=1, kind="rollback", target=0))
        self.assertEqual(api()["certificates"], {})
        self.rejected("a.test", ["http/1.1"])

    def exercise(self):
        self.setup_ca()
        self.configure(["a.test", "b.test", "blocked.test"])
        self.start()
        a, b = self.issued("a.test"), self.issued("b.test")
        self.assertNotEqual(a, b)
        if not BIN.name.endswith("-uring"):
            for name in ("a.test", "b.test"):
                result = subprocess.check_output([
                    "curl", "--max-time", "5", "--noproxy", "*", "--http2", "-fsS", "--cacert", self.root / "issuer.pem",
                    "--resolve", f"{name}:{self.port}:{LOOPBACK}", "-w", "|%{http_version}",
                    f"https://{name}:{self.port}/"
                ], text=True)
                self.assertEqual(result, name + "/|2")
        self.rejected("blocked.test", ["http/1.1"])
        self.rejected("unknown.test", ["http/1.1"])
        self.rejected("a.test", ["acme-tls/1"])
        self.rejected("a.test", ["acme-tls/1", "http/1.1"])
        files = list((self.root / "acme").glob("*/*"))
        self.assertEqual(len(files), 3)
        self.assertTrue(all(f.stat().st_mode & 0o777 == 0o600 for f in files))
        account = next(f for f in files if f.name == "account.json")
        credentials = account.read_bytes()
        stop(self.proxy)
        self.start()
        self.assertEqual((self.visit("a.test"), self.visit("b.test")), (a, b))
        self.configure(["a.test", "c.test"])
        self.assertEqual(self.reload(), 200)
        self.rejected("b.test", ["http/1.1"])
        c = self.issued("c.test")
        self.assertEqual(self.visit("a.test"), a)
        self.conf.write_text("invalid = [")
        self.assertEqual(self.reload(), 500)
        self.assertEqual(self.visit("c.test"), c)

        def renewed():
            current = (self.visit("a.test"), self.visit("c.test"))
            return current if current[0] != a and current[1] != c else None

        pair = wait_for(renewed, 36)
        self.assertEqual(account.read_bytes(), credentials)
        self.rejected("a.test", ["acme-tls/1"])
        stop(self.ca)
        stop(self.proxy)
        # Missing CA and invalid config: recover routes and renewed keys from disk.
        self.start()
        self.assertEqual((self.visit("a.test"), self.visit("c.test")), pair)
        self.rejected("b.test", ["http/1.1"])
        log = self.root / "fairway.log"
        failures = log.read_text().count("acme: issuance failed")

        def renewals_failed():
            return log.read_text().count("acme: issuance failed") >= failures + 2

        wait_for(renewals_failed, 30)
        self.assertEqual((self.visit("a.test"), self.visit("c.test")), pair)
        self.assertEqual(account.read_bytes(), credentials)


if __name__ == "__main__":
    unittest.main(verbosity=2)
