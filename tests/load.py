"""Loopback-only release tests. Requires Linux, h2load and OpenSSL."""

import argparse
import contextlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time

HOST = "127.0.0.1"


def ports(n):
    with contextlib.ExitStack() as stack:
        sockets = [stack.enter_context(socket.socket()) for _ in range(n)]
        for sock in sockets:
            sock.bind((HOST, 0))
        return [s.getsockname()[1] for s in sockets]


def get(port, path, method="GET"):
    c = http.client.HTTPConnection(HOST, port, timeout=4)
    try:
        c.request(method, path)
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def process(stack, directory, binary, port, *args):
    log = stack.enter_context(open(directory / (binary.name + ".log"), "ab"))
    proc = subprocess.Popen(
        [binary, *args],
        cwd=directory,
        stdout=log,
        stderr=log,
        env={
            **os.environ,
            "FAIRWAY_STATE_DIR": str(directory),
            "TOKIO_WORKER_THREADS": "4",
        },
    )

    def stop():
        if proc.poll() is None:
            proc.kill()
        proc.wait(timeout=5)

    stack.callback(stop)
    for _ in range(250):
        if proc.poll() is not None:
            raise RuntimeError((directory / (binary.name + ".log")).read_text()[-1500:])
        try:
            with socket.create_connection((HOST, port), timeout=0.2):
                return proc
        except OSError:
            time.sleep(0.02)
    raise RuntimeError("service startup timeout")


def sample(proc):
    root = Path(f"/proc/{proc.pid}")
    cpu = sum(map(int, (root / "stat").read_text().split()[13:15])) / os.sysconf(
        "SC_CLK_TCK"
    )
    rss = (
        int((root / "statm").read_text().split()[1])
        * os.sysconf("SC_PAGE_SIZE")
        // 1024
    )
    return (len(list((root / "fd").iterdir())), rss, cpu)


def measure(args, mode, clients, streams, count, seconds=0, reloads=False):
    with contextlib.ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        front, admin, back = ports(3)
        tls = mode.startswith("tls")
        h2 = mode.endswith("h2")
        multiplex = mode == "h2-h2"
        upstream = process(
            stack,
            directory,
            args.upstream,
            back,
            *(["--h2"] if multiplex else []),
            f"{HOST}:{back}",
            "A",
        )
        config = directory / "proxy.toml"
        cert = ""
        if tls:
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
                    "-keyout",
                    "key.pem",
                    "-out",
                    "cert.pem",
                    "-days",
                    "1",
                ],
                check=True,
                cwd=directory,
                capture_output=True,
            )
            cert = 'tls={cert="cert.pem",key="key.pem"}'
        base = f"""
[listeners.http]
addr="{HOST}:{front}"
{cert}
[admin]
addr="{HOST}:{admin}"
[global]
workers={args.workers}
pool_idle_timeout_secs=1
access_log=false
[[upstreams]]
name="web"
protocol="{"h2" if multiplex else "http1"}"
hosts=["{HOST}:{back}"]
[[routes]]
path="/"
upstream="web"
"""
        config.write_text(base)
        proxy = process(stack, directory, args.binary, admin, config)
        assert get(admin, "/healthz")[1].strip() == b"ok"
        time.sleep(0.1)
        affinity = [
            sorted(os.sched_getaffinity(int(t.name)))
            for t in Path(f"/proc/{proxy.pid}/task").iterdir()
        ]
        pinned = {a[0] for a in affinity if len(a) == 1}
        initial = sample(proxy)
        peak_fds, peak_rss = initial[:2]
        backend_base = sample(upstream)[0]
        backend_peak = backend_base
        elapsed = requests = changes = 0
        rss_samples = []
        latency = []
        start = next_change = time.monotonic()
        while True:
            cmd = [
                "h2load",
                "-n",
                str(count),
                "-t",
                str(min(4, clients)),
                "-c",
                str(clients),
                "-m",
                str(streams),
            ]
            if not seconds:
                cmd.append(f"--log-file={directory}/timings")
            if not h2:
                cmd.append("--h1")
            cmd.append(f"{'https' if tls else 'http'}://{HOST}:{front}/test")
            with subprocess.Popen(
                cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True
            ) as load:
                try:
                    while load.poll() is None:
                        if time.monotonic() - start > seconds + 90:
                            raise TimeoutError("load client stalled")
                        fds, rss, _ = sample(proxy)
                        peak_fds = max(fds, peak_fds)
                        peak_rss = max(rss, peak_rss)
                        backend_peak = max(backend_peak, sample(upstream)[0])
                        if reloads and time.monotonic() >= next_change:
                            valid = changes % 5 != 4
                            config.write_text(
                                base.replace(
                                    'name="web"', f'name="web"\nretries={changes % 2}'
                                )
                                if valid
                                else "broken=["
                            )
                            assert get(admin, "/reload", "POST")[0] == (
                                200 if valid else 500
                            )
                            assert json.loads(get(front, "/check")[1])["id"] == "A"
                            changes += 1
                            next_change = time.monotonic() + 0.5
                        time.sleep(0.05)
                    out = load.stdout.read()
                finally:
                    if load.poll() is None:
                        load.kill()
            if (
                load.returncode
                or f"{count} 2xx" not in out
                or "0 failed, 0 errored, 0 timeout" not in out
            ):
                raise RuntimeError(out[-1400:])
            elapsed += (
                float(re.search(r"finished in [^,]+, ([0-9.]+) req/s", out)[1]) ** -1
                * count
            )
            if not seconds:
                for row in (directory / "timings").read_bytes().splitlines():
                    _, status, duration, *_ = row.split()
                    assert status == b"200"
                    latency.append(int(duration))
                assert len(latency) == count
                latency.sort()
            rss_samples.append(sample(proxy)[1])
            requests += count
            if time.monotonic() - start >= seconds:
                break
        end = sample(proxy)
        cpu = (end[2] - initial[2]) * 100 / (time.monotonic() - start)
        time.sleep(2)
        idle = sample(proxy)
        result = dict(
            mode=mode,
            wall_seconds=round(time.monotonic() - start - 2, 2),
            clients=clients,
            streams=streams,
            pinned=sorted(pinned),
            total=requests,
            rps=round(requests / elapsed),
            cpu_pct=round(cpu),
            rss_kib=[initial[1], max(peak_rss, end[1]), end[1], idle[1]],
            fds=[initial[0], peak_fds, idle[0]],
            backend_peak=backend_peak - backend_base,
            changes=changes,
        )
        if latency:
            result["latency_us_p50_p95_p99"] = [
                latency[len(latency) * p // 100] for p in (50, 95, 99)
            ]
        if len(rss_samples) > 10:
            result["rss_kib_by_quarter"] = [
                rss_samples[(len(rss_samples) * q // 4) - 1] for q in range(1, 5)
            ]
        print(json.dumps(result), flush=True)
        if not args.baseline:
            assert len(pinned) >= min(args.workers, len(os.sched_getaffinity(0))), (
                result
            )
            if multiplex:
                assert backend_peak - backend_base <= args.workers, result
            if len(rss_samples) > 10:
                assert idle[1] < rss_samples[len(rss_samples) // 2] + 32768, result
            assert idle[0] <= initial[0] + 2, result
        return result


if __name__ == "__main__":
    cli = argparse.ArgumentParser()
    cli.add_argument("--binary", type=Path, default=Path("target/release/fairway"))
    cli.add_argument(
        "--upstream", type=Path, default=Path("target/release/examples/upstream")
    )
    cli.add_argument("--workers", type=int, default=4)
    cli.add_argument("--baseline", action="store_true")
    cli.add_argument("--soak", type=int, default=0)
    args = cli.parse_args()
    args.binary = args.binary.resolve()
    args.upstream = args.upstream.resolve()
    for profile in (
        ("h1", 16, 1),
        ("h1", 256, 1),
        ("h1", 1024, 1),
        ("h2", 16, 16),
        ("h2-h2", 16, 16),
        ("tls-h1", 64, 1),
        ("tls-h2", 16, 16),
    ):
        measure(args, *profile, 100000)
    measure(args, "reload", 64, 1, 100000, max(5, args.soak), True)
