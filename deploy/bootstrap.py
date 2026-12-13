"""Prepare private files in a fresh staging directory, before changing the host."""

import getpass
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys

from agent import enroll, ProtocolError


def prepare(folder, email, apps, https_port, admin_port):
    if not re.fullmatch(r"[a-zA-Z0-9._+%-]+@[a-zA-Z0-9.-]+", email):
        raise ValueError("email")
    token = secrets.token_urlsafe(48)
    config = f"""
[listeners.http]
addr="0.0.0.0:{https_port}"
[admin]
addr="127.0.0.1:{admin_port}"
token="{token}"
[acme]
email={json.dumps(email)}
staging=false
[management.apps]
"""
    for spec in apps.split():
        name, port, *paths = spec.split(":")
        if not re.fullmatch("[a-zA-Z0-9_-]{1,64}", name) or len(paths) > 1:
            raise ValueError("invalid application")
        path = paths[0] if paths else "/"
        config += (
            f"{name} = {{ port = {int(port)}, health_path = {json.dumps(path)} }}\n"
        )
    for name, value in (("config.toml", config), ("admin.token", token)):
        with (folder / name).open("x") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(value)
    subprocess.run([folder / "fairway", "check", folder / "config.toml"], check=True)


def main(https_port=443, admin_port=9999):
    os.umask(0o077)
    folder = Path(__file__).resolve().parent
    try:
        for host, port in (("0.0.0.0", https_port), ("127.0.0.1", admin_port)):
            with socket.socket() as sock:
                sock.bind((host, port))
    except OSError:
        sys.exit(f"Port {port} is unavailable. Existing services left untouched.")
    try:
        email = input("Email for Let's Encrypt: ").strip()
        apps = input(
            "Allowed local apps, e.g. web:3000:/health api:4000:/ready (blank for none): "
        )
        prepare(folder, email, apps, https_port, admin_port)
        ticket = (
            getpass.getpass("One-time Cloud token: ")
            if sys.stdin.isatty()
            else sys.stdin.readline(128).strip()
        )
        node = enroll(folder, sys.argv[1], None, ticket)
        identity = json.loads((folder / "identity.json").read_text())
        print(
            f"Node {node} linked to account {identity['owner']} with {identity['scope']} access."
        )
    except (OSError, ValueError, ProtocolError, subprocess.CalledProcessError):
        sys.exit(
            "Setup failed. Check HTTPS, application settings and the one-time token."
        )


if __name__ == "__main__":
    main()
