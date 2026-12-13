"""Run only in tests/installer.Dockerfile on an isolated network with no host mounts."""

from pathlib import Path
import http.client
import json
import ssl
import subprocess
import threading
import time

import agent
import control


def run():
    if (
        not Path("/test/installer-sandbox").is_file()
        or not Path("/.dockerenv").is_file()
    ):
        raise SystemExit("installer test requires its disposable container")
    # systemd is not PID 1 here. Verify real units and execute their commands under the real service users.
    shim = Path("/usr/sbin/systemctl")
    shim.write_text("""#!/bin/sh
set -eu
case "$1" in
  cat) exit 1 ;;
  daemon-reload) systemd-analyze verify /etc/systemd/system/fairway.service /etc/systemd/system/fairway-agent.service ;;
  enable)
    /usr/bin/systemctl --root=/ enable "$3"
    case "$3" in
      fairway.service) runuser -u fairway -- env FAIRWAY_STATE_DIR=/var/lib/fairway /usr/local/lib/fairway/fairway /etc/fairway/config.toml >/tmp/proxy.log 2>&1 & ;;
      fairway-agent.service) runuser -u fairway-agent -- /usr/bin/python3 -I -B /usr/local/lib/fairway/agent.py run >/tmp/agent.log 2>&1 & ;;
    esac ;;
  *) exit 2 ;;
esac
""")
    shim.chmod(0o755)
    cert = "/usr/local/share/ca-certificates/panel.crt"
    subprocess.run(
        [
            "openssl",
            "req",
            "-nodes",
            "-x509",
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
            "panel.key",
            "-out",
            cert,
        ],
        check=True,
    )
    subprocess.run(["update-ca-certificates"], check=True)
    origin = "https://127.0.0.1:9443"
    server = control.server(
        "panel.db", ("127.0.0.1", 9443), cert, "panel.key", origin, Path("dist")
    )
    key = control.issue_owner_key("panel.db", "alice")
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def api(path, body=None):
        conn = http.client.HTTPSConnection(
            "127.0.0.1", 9443, context=ssl.create_default_context(), timeout=4
        )
        return agent.request(conn, "POST" if body else "GET", "/v1/" + path, key, body)[
            1
        ]

    ticket = api("tokens", dict(label="vps", scope="manage"))
    cmd = ticket["install_command"]
    assert ticket["token"] not in cmd
    # Corrupted download fails before creating accounts or consuming the ticket.
    bundle = Path("dist", control.BUNDLE)
    valid = bundle.read_bytes()
    bundle.write_bytes(b"bad")
    assert subprocess.run(["sh", "-c", cmd], input="", text=True).returncode != 0
    assert not Path("/etc/fairway").exists()
    bundle.write_bytes(valid)
    result = subprocess.run(
        ["sh", "-c", cmd],
        input="admin@example.com\nweb:3000:/ready\n" + ticket["token"] + "\n",
        capture_output=True,
        text=True,
        timeout=45,
    )
    assert ticket["token"] not in result.stdout + result.stderr
    assert result.returncode == 0, (result.stdout, result.stderr)
    for i in range(50):
        nodes = api("nodes")["items"]
        if nodes and nodes[0]["last_seen"]:
            break
        time.sleep(0.2)
    assert len(nodes) == 1 and nodes[0]["last_seen"]
    state = api("nodes/" + nodes[0]["id"])["state"]
    assert (
        state["revision"] == 0 and state["automatic_https"] and state["apps"] == ["web"]
    )
    monitor = api("nodes/" + nodes[0]["id"] + "/monitoring")
    assert monitor["connection"] == "online" and monitor["summary"]["requests"] == 0
    identity = Path("/var/lib/fairway-agent/identity.json")
    assert identity.stat().st_mode & 0o777 == 0o600
    assert json.loads(identity.read_text())["owner"] == "alice"
    assert (
        subprocess.run(
            ["runuser", "-u", "fairway", "--", "test", "-r", identity]
        ).returncode
        != 0
    )
    assert (
        subprocess.run(
            [
                "runuser",
                "-u",
                "fairway-agent",
                "--",
                "test",
                "-r",
                "/etc/fairway/config.toml",
            ]
        ).returncode
        != 0
    )
    assert subprocess.run(["sh", "-c", cmd], input="", text=True).returncode != 0
    print("Verified curl, checksum, enrollment, units, permissions and first heartbeat")


if __name__ == "__main__":
    run()
