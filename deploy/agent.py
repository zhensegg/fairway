"""Outbound-only Fairway agent. No inbound listener, shell or remote file operations."""

import argparse
import getpass
import http.client
import json
import os
from pathlib import Path
import random
import re
import ssl
import sys
import tempfile
import time
from urllib.parse import urlsplit


class ProtocolError(Exception):
    pass


class Revoked(Exception):
    pass


def private(path, data, create=False):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as f:
        try:
            json.dump(data, f)
            f.flush()
            os.fsync(f.fileno())
            if create:
                os.link(f.name, path)
            else:
                os.replace(f.name, path)
            fd = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            Path(f.name).unlink(missing_ok=True)


def request(conn, method, path, key, payload=None):
    try:
        headers = {"Authorization": "Bearer " + key, "Content-Type": "application/json"}
        raw = (
            json.dumps(payload, separators=(",", ":")) if payload is not None else None
        )
        conn.request(method, path, raw, headers)
        response = conn.getresponse()
        limit = 4 * 1024 * 1024 if path == "/v1/state" else 524288
        data = response.read(limit + 1)
        if len(data) > limit or 300 <= response.status < 400:
            raise ProtocolError
        value = json.loads(data)
        if not isinstance(value, dict):
            raise ProtocolError
        return response.status, value
    finally:
        conn.close()


def remote(origin, ca, path, key, body):
    if not re.fullmatch(r"https://[a-zA-Z0-9.-]+(:[0-9]{1,5})?", origin):
        raise ProtocolError
    host = urlsplit(origin)
    ctx = ssl.create_default_context(cafile=ca)
    return request(
        http.client.HTTPSConnection(host.hostname, host.port, context=ctx, timeout=10),
        "POST",
        path,
        key,
        body,
    )


def enroll(folder, origin, ca, ticket):
    target = folder / "identity.json"
    if target.exists() or not re.fullmatch("join_[A-Za-z0-9_-]{43}", ticket):
        raise ProtocolError
    code, info = remote(origin, ca, "/v1/enrollments", ticket, {})
    if code != 201 or set(info) != {"node", "owner", "scope", "key"}:
        raise ProtocolError
    if not (
        re.fullmatch("[a-f0-9]{32}", info["node"])
        and re.fullmatch("[A-Za-z0-9_-]{1,64}", info["owner"])
        and re.fullmatch("node_[A-Za-z0-9_-]{43}", info["key"])
        and info["scope"] in ("read", "manage")
    ):
        raise ProtocolError
    private(target, dict(info, origin=origin), create=True)
    return info["node"]


def local(port, token, change=None):
    path = "/v1/state" if change is None else "/v1/changes"
    return request(
        http.client.HTTPConnection("127.0.0.1", port, timeout=8),
        "GET" if change is None else "POST",
        path,
        token,
        change,
    )


def sync(folder, port, ca):
    identity = json.loads((folder / "identity.json").read_text())
    token = (folder / "admin.token").read_text().strip()
    receipt = folder / "receipt.json"
    for _ in range(2):
        try:
            status, state = local(port, token)
            if status != 200:
                state = None
        except (OSError, http.client.HTTPException):
            state = None
        ack = json.loads(receipt.read_text()) if receipt.exists() else None
        payload = dict(owner=identity["owner"], state=state, receipt=ack)
        code, reply = remote(
            identity["origin"],
            ca,
            "/v1/nodes/" + identity["node"] + "/sync",
            identity["key"],
            payload,
        )
        if code == 410:
            raise Revoked
        if code != 200 or any(
            reply.get(k) != identity[k] for k in ("owner", "node", "scope")
        ):
            raise ProtocolError
        receipt.unlink(missing_ok=True)
        cmd = reply["change"]
        if cmd is None:
            return
        if identity["scope"] != "manage" or state is None or not isinstance(cmd, dict):
            raise ProtocolError
        if not re.fullmatch("[a-zA-Z0-9_-]{1,64}", cmd["id"]):
            raise ProtocolError
        status, result = local(port, token, cmd)
        if status >= 500 or (status == 409 and result.get("title") == "busy"):
            raise ProtocolError
        private(receipt, dict(id=cmd["id"], status=status, result=result))


def main():
    os.umask(0o077)
    cli = argparse.ArgumentParser()
    cli.add_argument("--dir", type=Path, default=Path("/var/lib/fairway-agent"))
    cli.add_argument("--port", type=int, default=9999)
    cli.add_argument("--ca", type=Path)
    cmd = cli.add_subparsers(dest="action", required=True)
    join = cmd.add_parser("enroll")
    join.add_argument("origin")
    cmd.add_parser("once")
    cmd.add_parser("run")
    args = cli.parse_args()
    errors = (
        ValueError,
        TypeError,
        KeyError,
        RecursionError,
        OSError,
        http.client.HTTPException,
        ProtocolError,
    )
    if args.action == "enroll":
        try:
            ticket = (
                getpass.getpass("One-time Cloud token: ")
                if sys.stdin.isatty()
                else sys.stdin.readline(128).strip()
            )
            print("Enrolled node", enroll(args.dir, args.origin, args.ca, ticket))
            return 0
        except errors:
            print(
                "Enrollment failed. Check HTTPS, local state and ticket validity.",
                file=sys.stderr,
            )
            return 1
    delay = 5
    while True:
        try:
            sync(args.dir, args.port, args.ca)
            if args.action == "once":
                return 0
            delay = 5
            time.sleep(random.uniform(12, 18))
        except Revoked:
            print(
                "Cloud access revoked. Fairway will keep serving the current revision.",
                file=sys.stderr,
            )
            return 0
        except errors:
            print(
                "Sync unavailable. Keeping the last accepted revision.", file=sys.stderr
            )
            if args.action == "once":
                return 1
            time.sleep(random.uniform(delay, delay * 1.2))
            delay = min(delay * 2, 120)


if __name__ == "__main__":
    sys.exit(main())
