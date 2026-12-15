"""Destructive end-to-end checks, only inside the disposable offline QEMU guest."""

import concurrent.futures
import fcntl
import hashlib
import io
import os
import socket
import tarfile
from pathlib import Path
import http.client
import http.server
import shutil
import signal
import json
import ssl
import subprocess
import threading
import time

import agent
import control


CTL = Path("/usr/local/sbin/fairwayctl")
ACTIVE = Path("/run/fairway-active")
BACKUP = Path("/usr/local/lib/fairway.removed")
IDENTITY = Path("/var/lib/fairway-agent/identity.json")


def command(*args, fail=False, data="", timeout=120):
    result = subprocess.run(
        args, input=data, capture_output=True, text=True, timeout=timeout
    )
    if (result.returncode == 0) == fail:
        raise AssertionError((args, result.returncode, result.stdout, result.stderr))
    return result.stdout + result.stderr


def ctl(*args, **kw):
    return command(CTL, *args, **kw)


def revision():
    token = IDENTITY.with_name("admin.token").read_text().strip()
    return agent.local(9999, token)[1]["revision"]


class Web(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"fairway-test")

    def log_message(self, *_):
        pass


def seed_cert():
    # Simulate the cached result of an earlier successful ACME order. No external CA.
    command(
        "openssl",
        "req",
        "-nodes",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-subj",
        "/CN=site.test",
        "-addext",
        "subjectAltName=DNS:site.test",
        "-days",
        "1",
        "-keyout",
        "site.key",
        "-out",
        "site.crt",
    )
    (directory,) = Path("/var/lib/fairway/acme").iterdir()
    cache = directory / (hashlib.sha256(b"site.test").hexdigest() + ".pem")
    cache.write_bytes(Path("site.crt").read_bytes() + Path("site.key").read_bytes())
    cache.chmod(0o600)
    shutil.chown(cache, "fairway", "fairway")


def visit():
    assert (
        command(
            "curl",
            "-fsS",
            "--max-time",
            "8",
            "--cacert",
            "site.crt",
            "--resolve",
            "site.test:443:127.0.0.1",
            "https://site.test/",
        )
        == "fairway-test"
    )


def repack(bundle, valid, filename, replacement, symlink=False):
    with (
        tarfile.open(fileobj=io.BytesIO(valid), mode="r:gz") as src,
        tarfile.open(bundle, "w:gz", compresslevel=1) as dest,
    ):
        for item in src:
            data = src.extractfile(item).read()
            if item.name == filename:
                data = replacement
                item.size = len(data)
                if symlink:
                    item.type = tarfile.SYMTYPE
                    item.linkname = "/etc/passwd"
            dest.addfile(item, io.BytesIO(data))
    return hashlib.sha256(bundle.read_bytes()).hexdigest()


def run():
    assert "fairway.vm=1" in Path("/proc/cmdline").read_text().split()
    assert Path("/proc/1/comm").read_text().strip() == "systemd"
    web = http.server.ThreadingHTTPServer(("127.0.0.1", 3000), Web)
    threading.Thread(target=web.serve_forever, daemon=True).start()
    if Path("installed").exists():
        return after_reboot()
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
    with open("/etc/ssl/certs/ca-certificates.crt", "ab") as ca:
        ca.write(Path(cert).read_bytes())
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
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 9999))
        command("sh", "-c", cmd, fail=True)
        assert not Path("/etc/fairway").exists()
    # A bad service after enrollment must undo local changes and allow a fresh attempt.
    broken = api("tokens", dict(label="broken", scope="read"))
    bad = repack(
        bundle,
        valid,
        "fairway-agent.service",
        b"[Service]\nExecStart=/bin/false\n[Install]\nWantedBy=multi-user.target\n",
    )
    failure = command(
        "sh",
        "-c",
        cmd.replace(hashlib.sha256(valid).hexdigest(), bad),
        data="admin@example.com\nweb:3000:/ready\n" + broken["token"] + "\n",
        fail=True,
    )
    assert "Revoke the incomplete node" in failure and broken["token"] not in failure
    assert not CTL.exists() and not Path("/etc/fairway").exists()
    command("getent", "passwd", "fairway", fail=True)
    command("getent", "passwd", "fairway-agent", fail=True)
    bundle.write_bytes(valid)
    print("PASS failed installation cleanup")
    result = subprocess.run(
        ["sh", "-c", cmd],
        input="admin@example.com\nweb:3000:/ready\n" + ticket["token"] + "\n",
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert ticket["token"] not in result.stdout + result.stderr
    assert result.returncode == 0, (result.stdout, result.stderr)
    for i in range(50):
        nodes = [node for node in api("nodes")["items"] if node["label"] == "vps"]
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

    assert CTL.is_file(), "installer must install fairwayctl"
    print(
        "PASS installation, pinning, occupied port, identity, permissions and first heartbeat"
    )
    assert hashlib.sha256(valid).hexdigest() in ctl("status")
    ctl("rollback", fail=True)
    for name in ("fairway", "fairway-agent"):
        command("systemctl", "is-enabled", name)
    seed_cert()
    change = dict(
        id="edit",
        base=0,
        kind="apply",
        plan=dict(
            sites=[
                dict(
                    host="site.test",
                    path="/",
                    apps=["web"],
                    strategy="round_robin",
                    retries=0,
                )
            ],
            max_body_bytes=1048576,
            max_conns=500,
            request_timeout_ms=3000,
            access_log=False,
        ),
    )
    assert (
        agent.local(
            9999, identity.with_name("admin.token").read_text().strip(), change
        )[0]
        == 200
    )
    assert revision() == 1
    # Different gzip metadata gives us a second, valid pinned bundle on the HTTPS server.
    changed = bytearray(valid)
    changed[4] ^= 1
    bundle.write_bytes(changed)
    remote = hashlib.sha256(changed).hexdigest()
    ctl("update", remote)
    assert ACTIVE.resolve().name == remote and revision() == 1
    ctl("rollback")
    bundle.write_bytes(valid)
    visit()
    print("PASS pinned HTTPS update with the original identity")
    cache = Path("/var/lib/fairway/test-cache")
    cache.write_text("persistent")
    Path("identity.hash").write_text(hashlib.sha256(identity.read_bytes()).hexdigest())
    Path("installed").write_text(str(ACTIVE.resolve(strict=True)))
    # A power loss can discard an uncommitted /run switch.
    ACTIVE.unlink()
    ACTIVE.symlink_to("/nonexistent/trial")
    Path("boot").write_text(Path("/proc/sys/kernel/random/boot_id").read_text())
    print("Rebooting with no Cloud available")


def exercise_restarts(version, update, original):
    # The local application stays up. Allow refused connections during
    # documented restart windows, never a successful wrong response.
    done = threading.Event()
    context = ssl.create_default_context(cafile="site.crt")
    context.set_alpn_protocols(["http/1.1"])

    def traffic():
        served = interrupted = 0
        while not done.is_set():
            try:
                with socket.create_connection(("127.0.0.1", 443), timeout=4) as sock:
                    with context.wrap_socket(sock, server_hostname="site.test") as tls:
                        tls.sendall(
                            b"GET / HTTP/1.1\r\nHost: site.test\r\nConnection: close\r\n\r\n"
                        )
                        with http.client.HTTPResponse(tls) as response:
                            response.begin()
                            assert (
                                response.status == 200
                                and response.read() == b"fairway-test"
                            )
                served += 1
            except ssl.SSLCertVerificationError:
                raise
            except (OSError, http.client.IncompleteRead):
                interrupted += 1
            done.wait(0.08)
        return served, interrupted

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        workers = [pool.submit(traffic) for _ in range(2)]
        try:
            pid = command(
                "systemctl", "show", "-p", "MainPID", "--value", "fairway"
            ).strip()
            assert int(pid) > 1
            os.kill(int(pid), signal.SIGKILL)
            deadline = time.monotonic() + 25
            while True:
                new = command(
                    "systemctl", "show", "-p", "MainPID", "--value", "fairway"
                ).strip()
                if int(new) > 1 and new != pid:
                    try:
                        if revision() == 1:
                            break
                    except OSError:
                        pass
                assert time.monotonic() < deadline, "systemd did not recover the proxy"
                time.sleep(0.3)
            visit()
            update(version)
            assert ACTIVE.resolve().name == version and revision() == 1
            visit()
            ctl("rollback")
            assert str(ACTIVE.resolve()) == original and revision() == 1
            visit()
            ctl("rollback")
            assert ACTIVE.resolve().name == version and revision() == 1
            visit()
        finally:
            done.set()
        for worker in workers:
            served, interrupted = worker.result()
            assert served > 0
            print(
                f"PASS systemd crash and version switches under traffic: {served} HTTPS responses, {interrupted} interrupted"
            )


def after_reboot():
    assert (
        Path("boot").read_text() != Path("/proc/sys/kernel/random/boot_id").read_text()
    )
    for _ in range(60):
        try:
            if revision() == 1:
                break
        except OSError:
            time.sleep(0.25)
    original = Path("installed").read_text()
    assert str(ACTIVE.resolve(strict=True)) == original and revision() == 1
    command("systemctl", "is-active", "fairway-agent")
    # This application starts *after* the proxy. The first boot probe may
    # already have marked it unavailable. Allow one 10s health cycle.
    deadline = time.monotonic() + 18
    while True:
        token = IDENTITY.with_name("admin.token").read_text().strip()
        site = agent.local(9999, token)[1]["stats"]["upstreams"][0]
        if (site["hosts"][0].get("probe") or {}).get("result") == "ok":
            break
        assert time.monotonic() < deadline, site
        time.sleep(0.25)
    visit()
    print("PASS actual systemd reboot, offline operations and revision recovery")
    bundle = Path("dist", control.BUNDLE)
    valid = bundle.read_bytes()
    pin = hashlib.sha256(valid).hexdigest()

    def update(digest, **kwargs):
        return ctl("update", digest, "--file", bundle.absolute(), **kwargs)

    with open("/run/fairwayctl.lock", "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        update(pin, fail=True)
    update(pin)
    update("0" * 64, fail=True)
    update(repack(bundle, valid, "fairway", b"", True), fail=True)
    update(repack(bundle, valid, "agent.py", b"INVALID PYTHON"), fail=True)
    assert revision() == 1 and str(ACTIVE.resolve()) == original
    print(
        "PASS concurrent update lock, repeat update, bad digest, link and syntax rejection"
    )
    bad = repack(
        bundle, valid, "fairway", b'#!/bin/sh\n[ "$1" = check ] && exit 0\nexit 1\n'
    )
    assert "restored" in update(bad, fail=True).lower()
    assert str(ACTIVE.resolve()) == original and revision() == 1
    visit()
    bad_agent = repack(
        bundle,
        valid,
        "agent.py",
        b'import sys\nsys.exit(1 if "run" in sys.argv else 0)\n',
    )
    assert "restored" in update(bad_agent, fail=True).lower()
    command("systemctl", "is-active", "fairway-agent")
    visit()
    print("PASS failed proxy and agent starts with automatic recovery")
    version = repack(
        bundle, valid, "agent.py", Path("agent.py").read_bytes() + b"\n# test build B\n"
    )
    exercise_restarts(version, update, original)
    assert (
        Path("identity.hash").read_text()
        == hashlib.sha256(IDENTITY.read_bytes()).hexdigest()
    )
    prior = Path(original) / "agent.py"
    intact = prior.read_bytes()
    prior.write_bytes(intact + b"# changed outside installer")
    ctl("rollback", fail=True)
    prior.write_bytes(intact)
    assert ACTIVE.resolve().name == version
    command("systemctl", "disable", "--now", "fairway-agent")
    ACTIVE.unlink()
    ACTIVE.symlink_to(original)
    ctl("recover")
    assert ACTIVE.resolve().name == version and revision() == 1
    command("systemctl", "is-active", "fairway-agent", fail=True)
    visit()
    print("PASS upgrade, rollback, tamper rejection and offline recovery")
    ctl("uninstall", fail=True)
    unit = Path("/etc/systemd/system/fairway.service")
    before = unit.read_bytes()
    unit.write_bytes(before + b"# local edit\n")
    ctl("uninstall", "--yes", fail=True)
    assert revision() == 1 and unit.read_bytes() != before
    unit.write_bytes(before)
    ctl("uninstall", "--yes")
    assert not CTL.exists() and not ACTIVE.exists() and IDENTITY.exists()
    command("systemctl", "is-active", "fairway", fail=True)
    command(BACKUP / "fairwayctl", "restore")
    assert (
        revision() == 1
        and Path("/var/lib/fairway/test-cache").read_text() == "persistent"
    )
    assert (
        Path("identity.hash").read_text()
        == hashlib.sha256(IDENTITY.read_bytes()).hexdigest()
    )
    visit()
    command("systemctl", "is-active", "fairway-agent", fail=True)
    print("PASS reversible uninstall, preserving disabled agent and HTTPS")
    command("systemctl", "stop", "fairway")
    (ACTIVE / "agent.py").write_text("corrupted")
    ctl("recover")
    assert str(ACTIVE.resolve()) == original and revision() == 1
    visit()
    print("PASS recovery from damaged active release")
    marker = Path("/test/keep")
    marker.write_text("safe")
    Path("/var/lib/fairway/link").symlink_to(marker)
    ctl("uninstall", "--yes", "--purge")
    assert marker.read_text() == "safe"
    for path in (
        CTL,
        BACKUP,
        ACTIVE,
        Path("/usr/local/lib/fairway"),
        Path("/etc/fairway"),
        IDENTITY.parent,
        Path("/var/lib/fairway"),
    ):
        assert not os.path.lexists(path), path
    for name in ("fairway", "fairway-agent"):
        command("getent", "passwd", name, fail=True)
        command("getent", "group", name, fail=True)
    print("PASS purge and link safety")
    Path("complete").touch()


if __name__ == "__main__":
    run()
