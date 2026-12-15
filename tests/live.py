"""Linux black-box tests. Run with FAIRWAY_BIN pointing at the built executable."""
import concurrent.futures
import http.client
import os
import json
import secrets
from pathlib import Path
import signal
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BIN = Path(os.environ.get("FAIRWAY_BIN", "target/debug/fairway")).resolve()



class Backend(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            self.connection.settimeout(3)
            body = bytearray()
            if self.headers.get("Transfer-Encoding") == "chunked":
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    n = int(line, 16)
                    body.extend(self.rfile.read(n))
                    if self.rfile.read(2) != b"\r\n":
                        return
                    if not n:
                        break
            else:
                n = int(self.headers["Content-Length"])
                body.extend(self.rfile.read(n))
                if len(body) != n:
                    return
            self.server.received.append(bytes(body))
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    def do_GET(self):
        if self.path == "/stalled":
            self.send_response(200)
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"x")
            self.server.resume.wait(3)
            return
        if self.path == "/pause":
            self.server.started.set()
            self.server.resume.wait(3)
        if self.path == "/headers":
            self.server.seen = {k.lower():v for k,v in self.headers.items()}
        data = (self.server.label + self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            pass  # Health probes only need response headers.

    def log_message(self, *_):
        pass


def app(label):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    server.label = label
    server.received = []
    threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()
    return server


def request(port, path="/", host="a.test", method="GET"):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
    try:
        conn.request(method, path, headers={"Host": host})
        response = conn.getresponse()
        return response.status, response.read().decode().strip()
    finally:
        conn.close()


class Fairway(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.conf = self.root / "proxy.toml"
        self.backup = self.root / "proxy.toml.last-good"
        self.a, self.b = app("A"), app("B")
        for backend in (self.a, self.b):
            self.addCleanup(backend.server_close)
            self.addCleanup(backend.shutdown)
        with socket.socket() as x, socket.socket() as y:
            for sock in (x, y):
                sock.bind(("127.0.0.1", 0))
            self.http, self.admin = x.getsockname()[1], y.getsockname()[1]
        self.base = f"""
[listeners.http]
addr = "127.0.0.1:{self.http}"
[admin]
addr = "127.0.0.1:{self.admin}"
[global]
workers = 2
access_log = false
[[upstreams]]
name = "a"
hosts = ["127.0.0.1:{self.a.server_port}"]
"""
        self.second = f"""
[[upstreams]]
name = "b"
hosts = ["127.0.0.1:{self.b.server_port}"]
"""
        self.first = self.base + '[[routes]]\npath="/"\nupstream="a"\n'
        self.next = self.base + self.second + '[[routes]]\npath="/"\nupstream="b"\n'
        self.sites = self.base + self.second + """
[[routes]]
host="A.Test."
path="/"
upstream="a"
[[routes]]
host="a.test"
path="/api"
upstream="b"
[[routes]]
host="a.test"
path="/api/v2"
upstream="a"
[[routes]]
host="b.test"
path="/"
upstream="b"
"""
        self.conf.write_text(self.first)
        self.proc = None
        self.addCleanup(self.stop)

    def start(self, *, expect_failure=False, **env):
        self.proc = subprocess.Popen([BIN, self.conf], cwd=self.root, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.PIPE, env={**os.environ, "FAIRWAY_STATE_DIR": str(self.root), **env})
        if expect_failure:
            _, err = self.proc.communicate(timeout=6)
            self.assertNotEqual(self.proc.returncode, 0)
            return err
        for _ in range(250):
            if self.proc.poll() is not None:
                self.fail(self.proc.stderr.read().decode())
            try:
                if request(self.admin, "/healthz") == (200, "ok"):
                    return
            except OSError:
                pass
            time.sleep(0.02)
        self.fail("proxy did not start")

    def stop(self):
        if self.proc is not None:
            if self.proc.poll() is None:
                self.proc.kill()
            self.proc.communicate(timeout=5)
            self.proc = None
            # Linux can retain a listener until outstanding io_uring accepts are cancelled.
            # Wait for the old socket to disappear before starting a new SO_REUSEPORT group.
            for _ in range(100):
                with socket.socket() as sock:
                    sock.settimeout(0.1)
                    if sock.connect_ex(("127.0.0.1", self.http)) != 0:
                        return
                time.sleep(0.01)
            self.fail("proxy listener still active after process exit")

    def reload(self):
        return request(self.admin, "/reload", method="POST")[0]

    @unittest.skipIf("uring" in BIN.name, "Tokio shutdown")
    def test_sigterm_drains_active_request(self):
        self.a.started, self.a.resume = threading.Event(), threading.Event()
        self.start()
        with concurrent.futures.ThreadPoolExecutor(1) as pool:
            result = pool.submit(request, self.http, "/pause")
            self.assertTrue(self.a.started.wait(3))
            self.proc.terminate()
            time.sleep(.15)
            self.a.resume.set()
            self.assertEqual(result.result(timeout=3), (200, "A/pause"))
            self.assertEqual(self.proc.wait(timeout=4), 0)

    def test_admin_policy_and_rotation(self):
        key = secrets.token_urlsafe(48)
        cfg = self.first.replace("[admin]", f'[admin]\ntoken="{key}"')
        self.conf.write_text(cfg)
        self.start()

        def admin(path, *tokens, origin=False):
            conn = http.client.HTTPConnection("127.0.0.1", self.admin, timeout=3)
            conn.putrequest("POST" if path == "/reload" else "GET", path)
            for token in tokens:
                conn.putheader("Authorization", "Bearer " + token)
            if origin:
                conn.putheader("Origin", "https://example.test")
            conn.endheaders()
            resp = conn.getresponse()
            self.assertNotIn(key.encode(), resp.read())
            conn.close()
            return resp.status

        for path in ["/stats", "/metrics", "/upstreams", "/reload"]:
            self.assertEqual(admin(path), 401)
            self.assertEqual(admin(path, key, key), 401)
            self.assertEqual(admin(path, key, origin=True), 401)
            self.assertEqual(admin(path, key), 200)
        self.assertEqual(admin("/stats?token=" + key), 401)
        self.conf.write_text(cfg.replace(key, "short"))
        self.assertEqual(admin("/reload", key), 500)
        self.assertEqual(admin("/stats", key), 200)
        rotated = secrets.token_urlsafe(48)
        self.conf.write_text(cfg.replace(key, rotated))
        self.assertEqual(admin("/reload", key), 200)
        self.assertEqual(admin("/stats", key), 401)
        self.assertEqual(admin("/stats", rotated), 200)

    def test_upload_budget(self):
        self.conf.write_text(self.sites.replace("[global]", "[global]\nmax_body_bytes=16\nrequest_timeout_ms=500"))
        self.start()

        def upload(body):
            conn = http.client.HTTPConnection("127.0.0.1", self.http, timeout=3)
            try:
                conn.request("POST", "/", body, headers={"Host": "a.test"}, encode_chunked=not isinstance(body,bytes))
                resp = conn.getresponse()
                return resp.status, resp.read()
            finally:
                conn.close()

        for body in [b"x"*16, [b"x"*10,b"x"*6]]:
            self.assertEqual(upload(body), (200,b"x"*16))
        for body in [b"x"*17, [b"x"*10,b"x"*7], [b"x"*17]]:
            self.assertEqual(upload(body)[0],413)
        self.assertEqual(self.a.received,[b"x"*16]*2)
        with socket.create_connection(("127.0.0.1",self.http),timeout=3) as sock:
            sock.sendall(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 8\r\n\r\nx")
            self.assertIn(b"408",sock.recv(512))
        self.assertEqual(request(self.http),(200,"A/"))
        stats=json.loads(request(self.admin,"/stats")[1])
        self.assertEqual(stats["in_flight"],0)
        self.assertEqual(stats["errors_total"],0)

    def test_invalid_length_does_not_reach_app(self):
        self.conf.write_text(self.sites)
        self.start()
        for value in ("invalid", "-1", "18446744073709551616"):
            conn = http.client.HTTPConnection("127.0.0.1", self.http, timeout=3)
            try:
                conn.request("POST", "/", headers={"Host": "a.test", "Content-Length": value})
                self.assertEqual(conn.getresponse().status, 400)
            finally:
                conn.close()
        self.assertEqual(self.a.received, [])
        self.assertEqual(request(self.http), (200, "A/"))

    def test_stalled_response_and_headers(self):
        self.a.resume = threading.Event()
        self.conf.write_text(self.sites.replace("[global]", "[global]\nheader_read_timeout_ms=300\nrequest_timeout_ms=350"))
        self.start()
        with socket.create_connection(("127.0.0.1", self.http),timeout=2) as idle:
            self.assertEqual(idle.recv(1), b"")
        conn=http.client.HTTPConnection("127.0.0.1",self.http,timeout=2)
        try:
            conn.request("GET","/stalled",headers={"Host":"a.test"})
            resp=conn.getresponse()
            self.assertEqual(resp.status,200)
            with self.assertRaises(http.client.IncompleteRead):
                resp.read()
        finally:
            self.a.resume.set()
            conn.close()
        self.assertEqual(request(self.http),(200,"A/"))

    def test_isolated_workers_and_headers(self):
        self.a.started = threading.Event()
        self.a.resume = threading.Event()
        self.conf.write_text(self.sites.replace("workers = 2","workers = 1"))
        self.start()
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            slow=pool.submit(request,self.http,"/pause")
            try:
                self.assertTrue(self.a.started.wait(2))
                fast=pool.submit(request,self.http,"/","b.test")
                self.assertEqual(fast.result(timeout=1),(200,"B/"))
            finally:
                self.a.resume.set()
            self.assertEqual(slow.result()[0],200)
        conn=http.client.HTTPConnection("127.0.0.1",self.http,timeout=3)
        conn.request("GET","/headers",headers={"Host":"a.test","Connection":"X-Local","X-Local":"private",
                     "X-Forwarded-For":"192.0.2.1","X-Real-IP":"192.0.2.1","Forwarded":"for=192.0.2.1",
                     "Proxy-Authorization":"private"})
        self.assertEqual(conn.getresponse().status,200)
        conn.close()
        self.assertEqual(self.a.seen["x-forwarded-for"],"127.0.0.1")
        for key in ["forwarded","x-real-ip","x-local","proxy-authorization"]:
            self.assertNotIn(key,self.a.seen)

    @unittest.skipIf(BIN.name.endswith("-uring"),"HTTP/2 requires the default engine")
    def test_h2_upload(self):
        cert, config=self.tls_config()
        self.conf.write_text(config.replace("[global]", "[global]\nmax_body_bytes=16"))
        self.start()
        for size,status in [(16,200),(17,413)]:
            output=subprocess.check_output(["curl","-sS","--http2","--max-time","4","--noproxy","*","--cacert",cert,
                "--resolve",f"a.test:{self.http}:127.0.0.1","-H","Content-Length:","--data-binary","@-",
                "-w","|%{http_code}|%{http_version}",f"https://a.test:{self.http}/"],input=b"x"*size)
            self.assertTrue(output.endswith(f"|{status}|2".encode()),output)
        self.assertEqual(self.a.received,[b"x"*16])

    def test_sites_and_prefixes(self):
        self.conf.write_text(self.sites)
        self.start()
        for host, path, body in [
            ("a.test", "/", "A/"),
            ("B.TEST.:443", "/", "B/"),
            ("a.test:80", "/api?foo=1", "B/api?foo=1"),
            ("a.test", "/api/v2/test", "A/api/v2/test"),
            ("a.test", "/apix", "A/apix"),
            ("b.test", "/api/v2/test", "B/api/v2/test"),
        ]:
            with self.subTest(host=host, path=path):
                self.assertEqual(request(self.http, path, host), (200, body))
        for host in ("unknown.test", "x.a.test", "a.test.example"):
            self.assertEqual(request(self.http, "/", host)[0], 404)
        self.assertEqual(request(self.http, "/", "a.test:bad")[0], 400)
        self.assertEqual(request(self.http, "http://b.test/", "a.test")[0], 400)

    def test_one_worker_serves_other_site_during_keepalive(self):
        self.conf.write_text(self.sites.replace("workers = 2", "workers = 1"))
        self.start()
        with socket.create_connection(("127.0.0.1", self.http), timeout=3) as idle:
            idle.sendall(b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: keep-alive\r\n\r\n")
            self.assertIn(b"200", idle.recv(512))
            self.assertEqual(request(self.http, "/", "b.test"), (200, "B/"))

    def test_live_site_changes_survive_restart(self):
        self.start()
        self.conf.write_text(self.sites)
        self.assertEqual(self.reload(), 200)
        self.assertEqual(request(self.http, "/", "b.test"), (200, "B/"))
        self.conf.write_text(self.sites.replace('host="b.test"', 'host="a.test"'))
        self.assertEqual(self.reload(), 500)
        self.assertEqual(self.backup.read_text(), self.sites)
        self.stop()
        self.start()
        self.assertEqual(request(self.http, "/", "b.test"), (200, "B/"))
        self.assertEqual(request(self.http, "/", "other.test")[0], 404)

    def tls_config(self):
        cert, key = self.root / "cert.pem", self.root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-nodes", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-subj", "/CN=a.test",
                        "-addext", "subjectAltName=DNS:a.test,DNS:b.test,DNS:unknown.test",
                        "-keyout", key, "-out", cert, "-days", "1"], check=True, capture_output=True)
        tls = f'tls = {{ cert = "{cert}", key = "{key}" }}\n'
        return cert, self.sites.replace("[admin]", tls + "[admin]")

    @unittest.skipIf(BIN.name.endswith("-uring"), "HTTP/3 requires the default engine")
    def test_busy_quic_port_preserves_backup(self):
        _, config = self.tls_config()
        self.backup.write_text(self.first)
        with socket.socket(type=socket.SOCK_DGRAM) as busy:
            busy.bind(("127.0.0.1", self.http))
            self.conf.write_text(config.replace("[admin]", "http3=true\n[admin]"))
            self.assertIn(b"HTTP/3 UDP", self.start(expect_failure=True))
            self.assertEqual(self.backup.read_text(), self.first)

    def test_static_tls_virtual_hosts(self):
        cert, config = self.tls_config()
        self.conf.write_text(config)
        self.start()
        # An idle listener must still accept the next CA validation or browser.
        time.sleep(0.65)
        versions = ["1.1"] if BIN.name.endswith("-uring") else ["1.1", "2"]
        for version in versions:
            for name, result in [("a.test", "A/|200"), ("b.test", "B/|200"), ("unknown.test", "no route|404")]:
                with self.subTest(version=version, name=name):
                    out = subprocess.check_output([
                        "curl", "--silent", "--show-error", "--http" + version, "--max-time", "5",
                        "--noproxy", "*", "--cacert", cert, "--resolve", f"{name}:{self.http}:127.0.0.1",
                        "-w", "|%{http_code}|%{http_version}", f"https://{name}:{self.http}/"
                    ], text=True)
                    self.assertEqual(out.replace("\n", ""), result + "|" + version)

    def test_reload_crash_recover_repair(self):
        self.start()
        self.assertEqual(request(self.http), (200, "A/"))
        self.assertEqual(self.backup.read_text(), self.first)
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)
        self.conf.write_text(self.next)
        self.assertEqual(self.reload(), 200)
        self.assertEqual(request(self.http), (200, "B/"))
        self.assertEqual(self.backup.read_text(), self.next)
        bad = self.next.replace('upstream="b"', 'upstream="missing"')
        self.conf.write_text(bad)
        self.assertEqual(self.reload(), 500)
        self.assertEqual(request(self.http), (200, "B/"))
        self.stop()
        self.start()
        self.assertEqual(request(self.http), (200, "B/"))
        self.assertEqual(self.conf.read_text(), bad)
        self.assertEqual(self.backup.read_text(), self.next)
        self.conf.write_text(self.first)
        self.assertEqual(self.reload(), 200)
        self.assertEqual(self.backup.read_text(), self.first)
        self.assertEqual(request(self.http), (200, "A/"))

    def test_sighup_and_parallel_api_reload(self):
        self.start()
        self.conf.write_text(self.next)
        self.proc.send_signal(signal.SIGHUP)
        for _ in range(100):
            if self.backup.read_text() == self.next:
                break
            time.sleep(0.02)
        self.assertEqual(self.backup.read_text(), self.next)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            self.assertEqual(list(pool.map(lambda _: self.reload(), range(8))), [200] * 8)
        self.assertEqual(request(self.http), (200, "B/"))
        self.assertEqual(self.backup.read_text(), self.next)
        self.assertFalse(list(self.root.glob("*.tmp.*")))

    def test_bad_primary_missing_or_corrupt_backup(self):
        self.conf.write_text("invalid = [")
        self.assertIn(b"recovery failed", self.start(expect_failure=True))
        self.assertFalse(self.backup.exists())
        self.backup.write_text("also invalid")
        self.assertIn(b"recovery failed", self.start(expect_failure=True))
        self.backup.write_text(self.first)
        self.conf.unlink()
        self.start()
        self.assertEqual(request(self.http), (200, "A/"))
        self.assertFalse(self.conf.exists())

    def test_preparation_failure_and_restart_only_change(self):
        self.start()
        self.conf.write_text(self.next.replace("workers = 2", "workers = 3"))
        self.assertEqual(self.reload(), 500)
        self.conf.write_text(self.next.replace("[global]", '[global]\ntrusted_proxies=["bad"]'))
        self.assertEqual(self.reload(), 500)
        self.assertEqual(self.backup.read_text(), self.first)
        self.stop()
        self.start()
        self.assertEqual(request(self.http), (200, "A/"))
        self.assertEqual(self.backup.read_text(), self.first)

    def test_storage_and_bind_failure_do_not_promote_config(self):
        self.start()
        self.backup.rename(self.root / "saved")
        self.backup.mkdir()
        self.conf.write_text(self.next)
        self.assertEqual(self.reload(), 500)
        self.assertEqual(request(self.http), (200, "A/"))
        self.assertFalse(list(self.root.glob("*.tmp.*")))
        self.stop()
        self.backup.rmdir()
        (self.root / "saved").rename(self.backup)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            self.conf.write_text(self.next.replace(f":{self.admin}", f":{sock.getsockname()[1]}"))
            self.start(expect_failure=True)
        self.assertEqual(self.backup.read_text(), self.first)

    def test_interrupted_backup_does_not_block_pid_reuse(self):
        self.start()
        # A previous container with PID 1 could have died before atomic rename.
        leftover = self.root / f"proxy.toml.last-good.tmp.{self.proc.pid}.1"
        leftover.write_text("partial")
        self.conf.write_text(self.next)
        self.assertEqual(self.reload(), 200)
        self.assertEqual(self.backup.read_text(), self.next)
        self.assertEqual(leftover.read_text(), "partial")

    def test_traffic_during_reloads(self):
        self.conf.write_text(self.sites)
        self.start()

        def traffic(host, expected):
            for _ in range(50):
                self.assertEqual(request(self.http, "/", host), expected)

        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            tasks = [pool.submit(traffic, host, expected) for host, expected in [
                ("a.test", (200, "A/")), ("b.test", (200, "B/")),
                ("unknown.test", (404, "no route")), ("A.TEST:80", (200, "A/"))]]
            for i in range(20):
                api = "a" if i % 4 < 2 else "b"
                candidate = self.sites.replace('path="/api"\nupstream="b"', f'path="/api"\nupstream="{api}"')
                if i % 2:
                    self.conf.write_text(candidate + "[invalid")
                    self.assertEqual(self.reload(), 500)
                else:
                    self.conf.write_text(candidate)
                    self.assertEqual(self.reload(), 200)
                    accepted = candidate
                    expected_api = (200, api.upper() + "/api")
                self.assertEqual(self.backup.read_text(), accepted)
                self.assertEqual(request(self.http, "/api", "a.test"), expected_api)
            for task in tasks:
                task.result()


if __name__ == "__main__":
    unittest.main(verbosity=2)
