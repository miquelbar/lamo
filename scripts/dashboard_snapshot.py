"""Decode the narrow telemetry contract accepted from a remote node."""

import json
import math

from .dashboard_probe import BUCKETS, WINDOWS


MAX_NUMBER = 2 ** 53 - 1
MAX_TIMESTAMP = 253402300799
STATES = {"healthy", "running", "warning", "down", "unknown", "absent"}


def reject_constant(_value):
    raise ValueError("Non-finite telemetry")


def document(output):
    return json.loads(output, parse_constant=reject_constant)


def record(value):
    if not isinstance(value, dict):
        raise ValueError("Expected telemetry object")
    return value


def items(value, limit):
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError("Invalid telemetry collection")
    return value


def label(value, limit=253):
    if value is None:
        return None
    if isinstance(value, str) and len(value) <= limit and value.isprintable():
        return value
    if value == "":
        return ""
    raise ValueError("Invalid telemetry label")


def number(value, maximum=MAX_NUMBER):
    if value is None:
        return None
    if type(value) in (float, int) and 0 <= value <= maximum and math.isfinite(value):
        return value
    raise ValueError("Invalid telemetry number")


def state(value):
    return value if isinstance(value, str) and value in STATES else "unknown"


def volume(value):
    row = record(value)
    return {
        "source": label(row.get("source"), 1024), "mapper": label(row.get("mapper")),
        "ready": row.get("ready") is True, "declared": row.get("declared") is True,
    }


def history(value):
    def metrics(values):
        columns = items(values, 3)
        if len(columns) != 3:
            raise ValueError("Invalid resource columns")
        return [number(column) for column in columns]

    windows = {}
    for key in WINDOWS:
        row = record(record(value).get(key))
        series = items(row.get("series"), BUCKETS)
        if len(series) != BUCKETS:
            raise ValueError("Invalid time buckets")
        windows[key] = {"average": metrics(row.get("average")), "series": [metrics(bucket) for bucket in series]}
    return windows


def audit(value):
    row = record(value)
    cves = [
        {key: label(record(item).get(key)) for key in ("id", "severity", "package", "installed", "fixed")}
        for item in items(row.get("cves"), 50)
    ]
    return {
        "at": number(row.get("at"), MAX_TIMESTAMP), "status": label(row.get("status"), 32),
        **{key: number(row.get(key)) for key in ("critical", "high", "behind")}, "cves": cves,
    }


def application(value):
    row = record(value)
    name = label(row.get("name"), 64)
    if not name:
        raise ValueError("Missing application name")
    operators = row.get("operators")
    if operators is not None:
        report = record(operators)
        operators = {
            "at": number(report.get("at"), MAX_TIMESTAMP), "complete": report.get("complete") is True,
            "domains": [
                {"domain": label(item.get("domain")), "total": number(item.get("total")),
                 "blocked": number(item.get("blocked")),
                 "operators": [label(isp, 32) for isp in items(item.get("operators"), 10)]}
                for item in map(record, items(report.get("domains"), 128))
            ],
        }
    traffic = row.get("traffic")
    attempt = row.get("attempt")
    if traffic is not None:
        traffic = record(traffic)
        traffic = {
            **{key: number(traffic.get(key)) for key in ("requests", "client", "server")},
            "at": number(traffic.get("at"), MAX_TIMESTAMP),
        }
    if attempt is not None:
        attempt = record(attempt)
        attempt = {
            "status": label(attempt.get("status"), 32), "duration": number(attempt.get("duration")),
            **{key: number(attempt.get(key), MAX_TIMESTAMP) for key in ("started", "finished")},
        }
    return {
        "name": name, "domain": label(row.get("domain")) or "", "operators": operators,
        "domains": [domain for item in items(row.get("domains"), 128) if (domain := label(item))],
        "slot": label(row.get("slot"), 20), "container": label(row.get("container")),
        "status": state(row.get("status")), "history": history(row.get("history")),
        "volumes": [volume(item) for item in items(row.get("volumes"), 128)], "traffic": traffic,
        "deployed": number(row.get("deployed"), MAX_TIMESTAMP), "commit": label(row.get("commit"), 128),
        "rollback": row.get("rollback") is True,
        "attempt": attempt, "audit": audit(row["audit"]) if row.get("audit") is not None else None,
    }


def maintenance(value):
    if value is None:
        return None
    data = record(value)
    return {
        **{key: number(data.get(key), MAX_TIMESTAMP) for key in ("at", "started", "checked", "last", "schedule")},
        **{key: number(data.get(key)) for key in ("security", "queued")},
        **{key: data.get(key) is True for key in ("failed", "missing", "degraded", "reboot")},
        "kernel": label(data.get("kernel")),
        "events": [{"at": number(record(event).get("at"), MAX_TIMESTAMP),
                    **{key: label(event.get(key), 512) for key in ("action", "detail", "origin")}}
                   for event in items(data.get("events"), 50)],
    }


def decode(output):
    result = record(document(output))
    host = record(result.get("host"))
    crowdsec = record(result.get("crowdsec"))
    fail2ban = record(result.get("fail2ban"))
    volumes = result.get("host_volumes")
    apps = [application(item) for item in items(result.get("apps"), 256)]
    return {
        "at": number(result.get("at"), MAX_TIMESTAMP),
        "maintenance": maintenance(result.get("maintenance")),
        "host": {
            **{key: number(host.get(key), 100) for key in ("cpu", "ram", "disk")},
            **{key: number(host.get(key)) for key in ("uptime", "cores")},
        },
        "caddy": state(result.get("caddy")),
        "crowdsec": {
            "engine": state(crowdsec.get("engine")), "bouncer": state(crowdsec.get("bouncer")),
            "dropped": number(crowdsec.get("dropped")),
        },
        "fail2ban": {"status": state(fail2ban.get("status")), "active": None, "total": None},
        "apps": apps, "domains": sorted({domain for app in apps for domain in app["domains"]}),
        "host_volumes": [volume(item) for item in items(volumes, 256)] if volumes is not None else None,
    }


def error_report(output, detail):
    data = record(document(output))
    if "error" in data:
        return {"error": label(data["error"])}
    if detail:
        return {
            "available": [label(slot, 5) for slot in items(data["available"], 2)],
            "lines": [{"time": label(line["time"], 40), "slot": label(line["slot"], 5),
                       "detail": label(line["detail"], 400)} for line in items(data["lines"], 50)],
        }
    return {
        "events": [{"id": label(event["id"], 24), "ts": number(event["ts"], MAX_TIMESTAMP),
                    "status": number(event["status"], 599), "method": label(event["method"], 8),
                    "route": label(event["route"], 180), "ms": number(event["ms"], 86400000)}
                   for event in items(data["events"], 100)],
        "partial": bool(data["partial"]),
    }
