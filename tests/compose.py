"""Build the real image and exercise Compose with an isolated state volume and no host ports."""
import json
from pathlib import Path
import subprocess
import tempfile
import time
import uuid


def run():
    project = "fairway-test-" + uuid.uuid4().hex[:12]
    with tempfile.TemporaryDirectory() as tmp:
        overlay = Path(tmp) / "compose.test.yml"
        overlay.write_text(f"""
services:
  fairway:
    image: {project}
    ports: !reset []
  upstream1:
    image: {project}
  upstream2:
    image: {project}
""")
        prefix = ["docker", "compose", "-p", project, "-f", "docker-compose.yml", "-f", str(overlay)]

        def compose(*args, **opts):
            return subprocess.run(prefix + list(args), check=opts.pop("check", True), text=True, **opts)

        def get(*args):
            return compose("exec", "-T", "fairway", *args, capture_output=True).stdout.strip()

        def put(config):
            compose("exec", "-T", "-u", "root", "fairway", "tee", "/etc/fairway/config.toml",
                    input=config, capture_output=True)

        def wait_ready():
            for _ in range(60):
                try:
                    if get("curl", "-fsS", "--max-time", "2", "http://127.0.0.1:9999/healthz") == "ok":
                        return
                except subprocess.CalledProcessError:
                    pass
                time.sleep(0.5)
            raise RuntimeError("proxy failed to start")

        def check_sites():
            for host, app in [("a.test", "up1"), ("b.test", "up2")]:
                body = get("curl", "-fsS", "-H", f"Host: {host}", "http://127.0.0.1:8080/demo")
                assert json.loads(body)["id"] == app, body
            assert get("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}",
                       "-H", "Host: unknown.test", "http://127.0.0.1:8080/demo") == "404"

        config = """[listeners.http]
addr="0.0.0.0:8080"
[admin]
addr="127.0.0.1:9999"
[global]
pool_max_idle=128
[[upstreams]]
name="one"
hosts=["upstream1:9001"]
[[upstreams]]
name="two"
hosts=["upstream2:9002"]
[[routes]]
host="a.test"
path="/"
upstream="one"
[[routes]]
host="b.test"
path="/"
upstream="two"
"""
        try:
            compose("build", "fairway")
            compose("up", "-d", "--no-build", "--pull", "never")
            wait_ready()
            assert get("id", "-u") != "0"
            # Same Docker network, separate container. Only the data port is reachable.
            peer = compose("exec", "-T", "upstream1", "curl", "--max-time", "3", "--noproxy", "*",
                           "-sS", "-o", "/dev/null", "-w", "%{http_code}", "http://fairway:9999/healthz",
                           capture_output=True, check=False)
            assert peer.returncode == 7 and peer.stdout == "000", peer
            assert "configuration OK" in get("fairway", "check", "/etc/fairway/config.toml")
            put(config)
            result = get("curl", "-sS", "-X", "POST", "http://127.0.0.1:9999/reload")
            assert result == "reloaded", result
            check_sites()
            put("bad = [")
            assert get("curl", "-s", "-o", "/dev/null", "-w", "%{http_code}", "-X", "POST",
                       "http://127.0.0.1:9999/reload") == "500"
            check_sites()
            compose("restart", "-t", "1", "fairway")
            wait_ready()
            check_sites()
            # Recreate with a missing primary but the same named volume.
            overlay.write_text(overlay.read_text().replace("    ports:", "    tmpfs: [/etc/fairway]\n    ports:"))
            compose("up", "-d", "--no-build", "--no-deps", "--force-recreate", "fairway")
            wait_ready()
            check_sites()
            print("Docker: routing, reload, restart and volume recovery passed")
        except Exception:
            compose("logs", "--tail", "40")
            raise
        finally:
            compose("down", "-t", "1", "--volumes")
            subprocess.run(["docker", "image", "rm", project], check=False)


if __name__ == "__main__":
    run()
