"""Black-box monitoring tests against both binaries and the real TLS sync API."""

import concurrent.futures
import http.client
import json
import time
import unittest

from live import Backend, request
from management import Fixture, agent, change, control, site

monitoring = control.monitoring


class Handler(Backend):
    def do_GET(self):
        if self.path == "/hints":
            self.wfile.write(b"HTTP/1.1 103 Early Hints\r\n\r\n")
        if self.path == "/slow":
            time.sleep(0.7)
        if self.path == "/ready" and self.server.failing:
            self.send_response(503)
        elif self.path.startswith("/api/error"):
            self.send_response(502)
        elif self.path.startswith("/missing"):
            self.send_response(404)
        else:
            return super().do_GET()
        self.send_header("Content-Length", "0")
        self.end_headers()


class Monitor(Fixture):
    def setUp(self):
        super().setUp()
        self.setup_cloud()
        for backend in (self.a, self.b):
            backend.failing = False
            backend.RequestHandlerClass = Handler
        self.node = agent.enroll(
            self.folder, self.origin, self.cert, self.ticket("read")
        )
        self.url = "nodes/" + self.node + "/monitoring"
        self.key_node = json.loads((self.folder / "identity.json").read_text())["key"]
        plan = change(
            "first",
            0,
            site("A.Test."),
            site("a.test", "api", "/api"),
            site("b.test", "api"),
        )
        plan["plan"]["request_timeout_ms"] = 300
        self.assertEqual(self.local(plan)[0], 200)

    def sync(self):
        agent.sync(self.folder, self.admin, self.cert)

    def report(self, query=""):
        code, data = self.api(self.url + query)
        self.assertEqual(code, 200, data)
        return data

    def wait_probe(self, result="ok"):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            groups = self.local()[1]["stats"]["upstreams"]
            probe = groups[0]["hosts"][0]["probe"]
            if (
                probe
                and probe["result"] == result
                and all(h["probe"] for g in groups for h in g["hosts"])
            ):
                return probe
            time.sleep(0.15)
        self.fail(f"missing health probe {result}")

    def test_traffic(self):
        self.assertEqual(self.report()["connection"], "waiting")
        self.wait_probe()
        self.sync()
        data = self.report()
        self.assertEqual(data["summary"]["requests"], 0)
        self.assertIsNone(data["summary"]["p95_us"])
        self.assertEqual([x["status"] for x in data["sites"]], ["up"] * 3)
        self.assertEqual(self.api(self.url, key=self.bob)[0], 404)
        self.assertEqual(self.api(self.url, key=self.key_node)[0], 401)
        self.assertEqual(self.api(self.url, {})[0], 405)
        for q in ["?owner=bob", "?window=2d", "?window=1h&window=6h", "?host=a.test"]:
            self.assertEqual(self.api(self.url + q)[0], 400)
        for path, host, status in [
            ("/missing?private=SECRET", "a.test", 404),
            ("/api/error", "a.test", 502),
            ("/", "unknown.test", 404),
            ("/", "b.test", 200),
        ]:
            self.assertEqual(request(self.port, path, host)[0], status)
        with concurrent.futures.ThreadPoolExecutor(4) as pool:
            jobs = [pool.submit(request, self.port) for _ in range(40)]
            self.sync()
            self.assertEqual([f.result()[0] for f in jobs], [200] * 40)
        self.sync()
        self.sync()
        data = self.report()
        for secret in ("SECRET", "unknown.test", "127.0.0.1", self.key, self.key_node):
            self.assertNotIn(secret, json.dumps(data))
        self.assertEqual(data["summary"]["codes"], {"200": 41, "502": 1, "404": 2})
        self.assertEqual(data["summary"]["proxy_codes"], {"404": 1})
        self.assertEqual(data["summary"]["app_errors"], 1)
        self.assertGreater(data["summary"]["rps"], 0)
        self.assertEqual(
            [e["value"] for e in data["events"] if e["kind"] == "app_error"], ["502"]
        )
        self.assertEqual(data["summary"]["proxy_errors"], 0)
        self.assertEqual(
            sum(p["traffic"]["requests"] for p in data["series"] if p["traffic"]), 44
        )
        self.assertGreater(data["summary"]["avg_us"], 0)
        self.assertGreater(data["summary"]["p95_us"], 0)
        self.assertEqual(data["gauges"]["in_flight"], 0)
        self.assertEqual([s["status"] for s in data["sites"]], ["up", "degraded", "up"])
        filtered = self.report("?host=a.test&path=%2Fapi&window=7d")
        self.assertEqual(len(filtered["sites"]), 1)
        self.assertEqual(filtered["summary"]["codes"], {"502": 1})
        self.assertEqual(len(filtered["series"]), 168)
        self.assertEqual(filtered["series"][0]["traffic"], None)

        conn = http.client.HTTPConnection("127.0.0.1", self.admin, timeout=3)
        conn.request("GET", "/metrics", headers={"Authorization": "Bearer " + self.key})
        metrics = conn.getresponse().read().decode()
        conn.close()
        self.assertEqual(metrics.count("# TYPE fairway_host_up "), 1)
        for line in [
            "fairway_request_duration_seconds_count 44",
            "fairway_errors_total 1",
            'fairway_responses_total{upstream="site_1",code="502"} 1',
        ]:
            self.assertIn(line, metrics.splitlines())

        self.assertEqual(
            self.local(change("reorder", 1, site("b.test", "api"), site("a.test")))[0],
            200,
        )
        request(self.port)
        self.sync()
        self.assertEqual(self.report()["summary"]["requests"], 45)
        self.assertEqual(self.report("?host=a.test&path=/")["summary"]["requests"], 42)
        self.assertIn("removed", [e["kind"] for e in self.report()["events"]])
        self.stop()
        self.sync()
        offline = self.report()
        self.assertEqual(offline["connection"], "proxy_unavailable")
        self.assertEqual(offline["sites"][0]["status"], "unknown")
        self.start()
        request(self.port)
        self.sync()
        self.assertEqual(self.report()["summary"]["requests"], 46)
        self.assertIn("restart", [e["kind"] for e in self.report()["events"]])
        with control.tx(self.db) as db:
            db.execute("UPDATE nodes SET last_seen=last_seen-100")
        self.assertEqual(self.report()["connection"], "offline")
        self.assertIsNone(self.report()["gauges"])
        self.api("nodes/" + self.node, method="DELETE")
        self.assertEqual(self.report()["connection"], "revoked")

    def test_probe_outage_and_recovery(self):
        self.wait_probe()
        self.sync()
        self.a.failing = True
        probe = self.wait_probe("http_error")
        self.assertEqual(probe["code"], 503)
        self.assertEqual(request(self.port)[0], 503)
        self.assertEqual(request(self.port, "/", "b.test")[0], 200)
        self.sync()
        data = self.report()
        self.assertEqual(data["sites"][0]["reason"], "no_healthy_app")
        self.assertEqual(data["sites"][2]["status"], "up")
        self.assertEqual(data["summary"]["proxy_codes"], {"503": 1})
        self.a.failing = False
        self.wait_probe()
        self.assertEqual(request(self.port)[0], 200)
        self.sync()
        data = self.report()
        self.assertEqual(data["sites"][0]["reason"], "recent_5xx")
        self.assertEqual(
            [
                e["value"]
                for e in data["events"]
                if e["kind"] == "health"
                and e.get("host") == "a.test"
                and e["path"] == "/"
            ],
            ["up", "down", "up"],
        )

    def test_capacity(self):
        apps = ["alias" + str(i) for i in range(8)]
        self.stop()
        self.conf.write_text(
            self.conf.read_text()
            + "".join(
                f'{a}={{port={self.a.server_port},health_path="/ready"}}\n'
                for a in apps
            )
        )
        self.start()
        sites = [dict(site(f"site{i}.test"), apps=apps) for i in range(128)]
        self.assertEqual(self.local(change("maximum", 1, *sites))[0], 200)
        self.wait_probe()
        self.assertEqual(request(self.port, "/", "site127.test")[0], 200)
        self.sync()
        data = self.report("?window=7d")
        self.assertEqual(data["summary"]["requests"], 1)
        self.assertEqual(len(data["sites"]), 128)
        self.assertEqual(data["sites"][127]["status"], "up")
        self.assertEqual(data["sites"][127]["recent"]["requests"], 1)

    def test_breaker_and_interim_responses(self):
        self.wait_probe()
        self.assertEqual(request(self.port, "/hints")[0], 200)
        for _ in range(5):
            self.assertEqual(request(self.port, "/api/error")[0], 502)
        self.assertEqual(request(self.port, "/api")[0], 503)
        self.assertEqual(request(self.port, "/", "b.test")[0], 200)
        self.sync()
        summary = self.report()["summary"]
        self.assertEqual(summary["codes"], {"200": 2, "502": 5, "503": 1})
        self.assertEqual(summary["proxy_codes"], {"503": 1})

    def test_gateway_errors(self):
        self.wait_probe()
        self.b.shutdown()
        self.b.server_close()
        self.assertEqual(request(self.port, "/", "b.test")[0], 502)
        self.assertEqual(request(self.port, "/slow")[0], 504)
        self.sync()
        data = self.report()
        self.assertEqual(data["summary"]["proxy_codes"], {"502": 1, "504": 1})
        self.assertEqual(data["summary"]["proxy_errors"], 2)
        self.assertEqual(
            sorted(e["value"] for e in data["events"] if e["kind"] == "proxy_error"),
            ["502", "504"],
        )
        self.assertEqual(data["summary"]["app_errors"], 0)

    def test_rates_and_stale_sync(self):
        sample = monitoring.summarize(
            {
                "elapsed_ms": 2000,
                "200": 19,
                "502": 1,
                "p502": 1,
                "h2": 19,
                "h9": 1,
                "latency_us": 540,
            }
        )
        self.assertEqual(
            (
                sample["rps"],
                sample["error_rate"],
                sample["p95_us"],
                sample["p99_us"],
                sample["avg_us"],
            ),
            (10, 0.05, 4, 512, 27),
        )
        self.wait_probe()
        old = self.local()[1]
        self.sync()
        self.assertEqual(self.local(change("new", 1, site()))[0], 200)
        self.sync()
        self.assertEqual(
            self.api(
                "nodes/" + self.node + "/sync",
                dict(owner="alice", state=old, receipt=None),
                self.key_node,
            )[0],
            400,
        )
        self.assertEqual(self.report()["revision"], 2)
        route = {"tls": "active", "certificate": {"expires": 100}, "apps": []}
        self.assertEqual(monitoring.health(route, 101), ("down", "certificate_expired"))
        route = {
            "tls": "off",
            "apps": [
                {"probe": {"at": 100, "result": "ok"}, "eligible": True},
                {"probe": {"at": 100, "result": "timeout"}, "eligible": False},
            ],
        }
        self.assertEqual(
            monitoring.health(route, 101), ("degraded", "partial_capacity")
        )
        self.assertEqual(
            monitoring.health(route, 146), ("unknown", "probe_unavailable")
        )

    def test_time_and_validation(self):
        self.wait_probe()
        request(self.port)
        state = self.local()[1]
        now = int(time.time())
        with control.tx(self.db) as db:
            monitoring.ingest(db, self.node, state, now - 200)
            monitoring.ingest(db, self.node, state, now)
            row = db.execute("SELECT * FROM nodes").fetchone()
            report = monitoring.report(db, row, "window=24h", now)
            self.assertEqual(report["summary"]["requests"], 1)
            self.assertTrue(report["series"][-1]["gap"])
            self.assertIsNone(report["summary"]["rps"])
            self.assertEqual(len(report["series"]), 96)
            self.assertIn("gap", [e["kind"] for e in report["events"]])
            monitoring.prune(db, now + monitoring.RETENTION + 120)
            for table in ("samples", "baseline", "events"):
                self.assertEqual(
                    db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], 0
                )
        self.sync()
        state["stats"]["upstreams"][0]["traffic"]["hist"] = []
        url = "nodes/" + self.node + "/sync"
        self.assertEqual(
            self.api(
                url, dict(owner="alice", state=state, receipt=None), self.key_node
            )[0],
            400,
        )
        self.assertEqual(self.report()["summary"]["requests"], 1)
        route = dict(tls="pending", apps=[])
        self.assertEqual(monitoring.health(route, now)[0], "pending")
        route["tls"] = "expired"
        self.assertEqual(monitoring.health(route, now)[0], "down")


if __name__ == "__main__":
    unittest.main(verbosity=2)
