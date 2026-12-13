"""Linux black-box tests. Run with FAIRWAY_BIN pointing at the built executable."""
import concurrent.futures
import http.client
import os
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
    def do_GET(self):
        data = (self.server.label + self.path).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *_):
        pass


def app(label):
    server = ThreadingHTTPServer(("127.0.0.1", 0), Backend)
    server.label = label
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


if __name__ == "__main__":
    unittest.main(verbosity=2)
