"""Convert node snapshots to bounded minute aggregates inside the sync transaction."""

from collections import Counter
import json
import re
from urllib.parse import parse_qs

RETENTION = 7 * 86400
WINDOWS = {
    "1h": (3600, 60),
    "6h": (21600, 300),
    "24h": (86400, 900),
    "7d": (RETENTION, 3600),
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS baseline(node TEXT PRIMARY KEY, at INTEGER, snapshot TEXT);
CREATE TABLE IF NOT EXISTS samples(node TEXT, route TEXT, minute INTEGER, traffic TEXT,
                                    PRIMARY KEY(node,route,minute)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS sample_expiry ON samples(minute);
CREATE INDEX IF NOT EXISTS recent_by_node ON samples(node,minute);
CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, node TEXT, at INTEGER,
                                   route TEXT, kind TEXT, value TEXT);
CREATE INDEX IF NOT EXISTS recent_events ON events(node,seq);
CREATE INDEX IF NOT EXISTS event_expiry ON events(at);
"""


def dump(data):
    return json.dumps(data, separators=(",", ":"), allow_nan=False)


def require(ok):
    if not ok:
        raise ValueError("bad monitoring data")


def count(n):
    return type(n) is int and 0 <= n < 2**64


def counters(t):
    """Sparse counters for subtraction and merging. No labels from visitor requests."""
    require(isinstance(t, dict))
    out = Counter()
    for field, prefix in (("codes", ""), ("proxy_codes", "p")):
        values = t[field]
        require(isinstance(values, dict))
        for code, n in values.items():
            require(re.fullmatch("[1-9][0-9]{2}", code) and count(n))
            if prefix:
                require(n <= out[code])
            out[prefix + code] = n
    require(
        isinstance(t["hist"], list)
        and len(t["hist"]) == 32
        and all(map(count, t["hist"]))
    )
    require(sum(t["hist"]) == sum(t["codes"].values()))
    for i, n in enumerate(t["hist"]):
        if n:
            out[f"h{i}"] = n
    for field in ("cancelled", "latency_us"):
        require(count(t[field]))
        out[field] = t[field]
    return out


def summarize(data, details=True):
    elapsed = data.get("elapsed_ms", 0)
    codes = {k: n for k, n in data.items() if k.isdigit()}
    total = sum(codes.values())
    client = sum(n for k, n in codes.items() if k.startswith("4"))
    errors = sum(n for k, n in codes.items() if k.startswith("5"))
    proxy = sum(n for k, n in data.items() if k.startswith("p5"))

    def percentile(rank):
        if not total:
            return None
        seen = 0
        for i in range(31):
            seen += data.get(f"h{i}", 0)
            if seen * 100 >= rank * total:
                return 1 << i
        return None

    result = dict(
        requests=total,
        client_errors=client,
        server_errors=errors,
        proxy_errors=proxy,
        app_errors=errors - proxy,
        cancelled=data.get("cancelled", 0),
        observed_ms=elapsed,
        rps=round(total * 1000 / elapsed, 5)
        if elapsed and not data.get("gap")
        else None,
        error_rate=round(errors / total, 6) if total else None,
        avg_us=round(data.get("latency_us", 0) / total, 2) if total else None,
        p50_us=percentile(50),
        p95_us=percentile(95),
        p99_us=percentile(99),
    )
    if details:
        result.update(
            codes=codes,
            proxy_codes={k[1:]: n for k, n in data.items() if k.startswith("p")},
        )
    return result


def route_key(host, path):
    require(isinstance(host, str) and re.fullmatch(r"[a-zA-Z0-9.-]{1,254}", host))
    require(isinstance(path, str) and path.startswith("/") and len(path) <= 256)
    return host.lower().removesuffix(".") + path


def split_key(route):
    host, _, path = route.partition("/")
    return dict(host=host, path="/" + path) if host else {}


def extract(state):
    stats = state["stats"]
    require(
        isinstance(stats["generation"], str)
        and re.fullmatch("[0-9]{1,32}", stats["generation"])
    )
    require(count(stats["elapsed_ms"]))
    sites = state["plan"]["sites"]
    ups = stats["upstreams"]
    require(
        isinstance(sites, list)
        and isinstance(ups, list)
        and len(sites) == len(ups) <= 128
    )
    routes = {}
    totals = {"*": counters(stats["unmatched"])}
    for index, (site, up) in enumerate(zip(sites, ups)):
        key = route_key(site["host"], site["path"])
        require(key not in routes and up["name"] == f"site_{index}")
        totals[key] = counters(up["traffic"])
        apps = []
        require(
            isinstance(site["apps"], list)
            and isinstance(up["hosts"], list)
            and 1 <= len(site["apps"]) == len(up["hosts"]) <= 8
        )
        for app, h in zip(site["apps"], up["hosts"]):
            require(isinstance(app, str) and re.fullmatch("[a-zA-Z0-9_-]{1,64}", app))
            probe = h["probe"]
            if probe is not None:
                require(
                    isinstance(probe, dict)
                    and probe["result"]
                    in ("ok", "timeout", "http_error", "unreachable")
                    and count(probe["at"])
                    and count(probe["latency_us"])
                    and (probe["code"] is None or count(probe["code"]))
                )
                probe = {k: probe[k] for k in ("at", "latency_us", "result", "code")}
            require(type(h["healthy"]) is bool)
            apps.append(dict(id=app, eligible=h["healthy"], probe=probe))
        cert = state["certificates"].get(split_key(key)["host"])
        if cert is not None:
            require(cert["status"] in ("active", "pending", "expired", "renewing"))
            require(
                all(cert[k] is None or count(cert[k]) for k in ("expires", "renew_at"))
            )
            cert = {k: cert[k] for k in ("status", "expires", "renew_at")}
        tls = (
            cert["status"]
            if cert
            else "pending"
            if state["automatic_https"]
            else "static"
            if stats["tls_terminated"]
            else "off"
        )
        routes[key] = dict(apps=apps, tls=tls, certificate=cert)
    for k in ("in_flight", "active_conns", "uptime_secs"):
        require(count(stats[k]))
    return dict(
        generation=stats["generation"],
        elapsed=stats["elapsed_ms"],
        routes=routes,
        totals=totals,
        revision=state["revision"],
        gauges={k: stats[k] for k in ("in_flight", "active_conns", "uptime_secs")},
    )


def health(route, now):
    cert = route.get("certificate")
    if route["tls"] == "expired" or (
        cert and cert["expires"] is not None and cert["expires"] <= now
    ):
        return "down", "certificate_expired"
    if route["tls"] == "pending":
        return "pending", "certificate_pending"
    apps = route["apps"]
    if any(not a["probe"] or not -30 <= now - a["probe"]["at"] <= 45 for a in apps):
        return "unknown", "probe_unavailable"
    ready = sum(a["eligible"] and a["probe"]["result"] == "ok" for a in apps)
    if not ready:
        return "down", "no_healthy_app"
    if ready < len(apps):
        return "degraded", "partial_capacity"
    return "up", None


def prune(db, now):
    cutoff = now - RETENTION
    db.execute("DELETE FROM samples WHERE minute<?", (cutoff // 60 * 60,))
    db.execute("DELETE FROM events WHERE at<?", (cutoff,))
    db.execute("DELETE FROM baseline WHERE at<?", (cutoff,))


def ingest(db, node, state, now):
    if (
        not state
        or not isinstance(state.get("stats"), dict)
        or "generation" not in state["stats"]
    ):
        return  # Agents reporting unavailable state or pre-monitoring Fairway.
    try:
        current = extract(state)
    except (AttributeError, KeyError, IndexError, TypeError) as e:
        raise ValueError("invalid snapshot") from e
    row = db.execute(
        "SELECT at,snapshot FROM baseline WHERE node=?", (node,)
    ).fetchone()
    prev = json.loads(row[1]) if row else {}
    same = prev.get("generation") == current["generation"]
    prior = prev.get("prior", [])
    require(current["generation"] not in prior)
    if prev and not same:
        prior = (prior + [prev["generation"]])[-16:]
    current["prior"] = prior
    if same:
        require(
            prev["elapsed"] <= current["elapsed"]
            and prev["routes"].keys() == current["routes"].keys()
        )

    def event(key, kind, value):
        db.execute(
            "INSERT INTO events(node,at,route,kind,value) VALUES(?,?,?,?,?)",
            (node, now, key, kind, value),
        )

    if prev and not same:
        event(
            "",
            "revision" if prev["revision"] != current["revision"] else "restart",
            str(current["revision"]),
        )
    gap = bool(row and now - row[0] > 90)
    if gap:
        event("", "gap", str(now - row[0]))
    for key, route in current["routes"].items():
        old = prev.get("routes", {}).get(key)
        status, _ = health(route, now)
        if not old or health(old, row[0])[0] != status:
            event(key, "health", status)
        if (not old or old["tls"] != route["tls"]) and route["tls"] != "off":
            event(key, "tls", route["tls"])
    for key in prev.get("routes", {}).keys() - current["routes"].keys():
        event(key, "removed", "removed")
    minute = now // 60 * 60
    elapsed = current["elapsed"] - (prev["elapsed"] if same else 0)
    # A late first contact has no known start within this reporting window.
    baseline_only = not same and elapsed > 90000
    changes = {}
    combined = Counter()
    for key, data in current["totals"].items():
        delta = data.copy()
        if same:
            delta.subtract(prev["totals"][key])
            require(all(n >= 0 for n in delta.values()))
        delta = Counter() if baseline_only else +delta
        require(all(n <= delta[k[1:]] for k, n in delta.items() if k.startswith("p")))
        combined.update(delta)
        delta["elapsed_ms"] = 0 if baseline_only else elapsed
        if gap or baseline_only:
            delta["gap"] = 1
        changes[key] = delta
    if changes["*"].get("gap"):
        combined["gap"] = 1
    combined["elapsed_ms"] = 0 if baseline_only else elapsed
    changes[""] = combined
    # Merge retries and several syncs in the same minute. Empty rows indicate
    # observed idle time, absent rows indicate no measurement.
    for key, data in changes.items():
        old = db.execute(
            "SELECT traffic FROM samples WHERE node=? AND route=? AND minute=?",
            (node, key, minute),
        ).fetchone()
        previous = json.loads(old[0]) if old else {}
        if key and key != "*":
            # Only the first observation of each failing status/source per minute.
            for code, n in list(data.items()):
                if code.startswith("5"):
                    proxied = data.get("p" + code, 0)
                    before = previous.get("p" + code, 0)
                    if proxied and not before:
                        event(key, "proxy_error", code)
                    if n > proxied and previous.get(code, 0) == before:
                        event(key, "app_error", code)
        data.update(previous)
        db.execute(
            "INSERT OR REPLACE INTO samples VALUES(?,?,?,?)",
            (node, key, minute, dump(data)),
        )
    db.execute(
        "INSERT OR REPLACE INTO baseline VALUES(?,?,?)", (node, now, dump(current))
    )
    db.execute(
        "DELETE FROM events WHERE node=? AND seq <= (SELECT seq FROM events WHERE node=? ORDER BY seq DESC LIMIT 1 OFFSET 1000)",
        (node, node),
    )


def report(db, row, query, now):
    params = parse_qs(
        query, strict_parsing=True, keep_blank_values=True, max_num_fields=3
    )
    require(
        set(params) <= {"window", "host", "path"}
        and all(len(v) == 1 for v in params.values())
    )
    window = params.get("window", ["1h"])[0]
    require(window in WINDOWS and ("host" in params) == ("path" in params))
    selected = (
        route_key(params["host"][0], params["path"][0]) if "host" in params else ""
    )
    length, step = WINDOWS[window]
    node = row["id"]
    end = (now // 60 + 1) * 60
    start = end - length
    points = {}
    total = Counter()
    for minute, raw in db.execute(
        "SELECT minute,traffic FROM samples WHERE node=? AND route=? AND minute>=? AND minute<? ORDER BY minute",
        (node, selected, start, end),
    ):
        bucket = start + ((minute - start) // step) * step
        data = json.loads(raw)
        point = points.setdefault(bucket, Counter())
        point.update(data)
        point["minutes"] += 1
        total.update(data)
    chart = []
    for at in range(start, end, step):
        point = points.get(at)
        chart.append(
            dict(
                at=at,
                minutes=point["minutes"] if point else 0,
                gap=bool(point and point["gap"]),
                traffic=summarize(point, False) if point is not None else None,
            )
        )
    baseline = db.execute(
        "SELECT at,snapshot FROM baseline WHERE node=? AND at>=?",
        (node, now - RETENTION),
    ).fetchone()
    snapshot = json.loads(baseline[1]) if baseline else {}
    stats = (json.loads(row["state"] or "null") or {}).get("stats")
    if row["revoked"]:
        connection = "revoked"
    elif row["last_seen"] is None:
        connection = "waiting"
    elif now - row["last_seen"] > 90:
        connection = "offline"
    elif row["state"] in (None, "null"):
        connection = "proxy_unavailable"
    elif (
        not baseline
        or baseline[0] != row["last_seen"]
        or not isinstance(stats, dict)
        or "generation" not in stats
    ):
        connection = "unsupported"
    else:
        connection = "online"
    recent = {}
    for key, raw in db.execute(
        "SELECT route,traffic FROM samples WHERE node=? AND minute>=? AND minute<?",
        (node, end - 300, end),
    ):
        recent.setdefault(key, Counter()).update(json.loads(raw))
    sites = []
    for key, route in snapshot.get("routes", {}).items():
        if selected and selected != key:
            continue
        data = recent.get(key)
        status, reason = (
            health(route, now) if connection == "online" else ("unknown", connection)
        )
        if status == "up" and data and any(k.startswith("5") for k in data):
            status, reason = "degraded", "recent_5xx"
        sites.append(
            dict(
                **split_key(key),
                **route,
                status=status,
                reason=reason,
                recent=summarize(data) if data is not None else None,
            )
        )
    events = [
        dict(at=at, **split_key(key), kind=kind, value=value)
        for at, key, kind, value in db.execute(
            "SELECT at,route,kind,value FROM events WHERE node=? AND at>=? AND (?='' OR route='' OR route=?) ORDER BY seq DESC LIMIT 50",
            (node, start, selected, selected),
        )
    ]
    return dict(
        connection=connection,
        last_seen=row["last_seen"],
        sampled_at=baseline[0] if baseline else None,
        revision=snapshot.get("revision"),
        gauges=snapshot.get("gauges") if connection == "online" else None,
        sites=sites,
        events=events,
        window=window,
        step=step,
        as_of=now,
        summary=summarize(total) if points else None,
        series=chart,
    )
