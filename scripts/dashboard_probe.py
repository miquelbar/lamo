"""Read-only snapshot sent over SSH to an existing Bover installation."""

import http.client
import json
import math
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import time
from contextlib import closing, nullcontext
from pathlib import Path


WINDOWS = {"1h": 3600, "24h": 86400, "7d": 604800}
BUCKETS = 24


def cpu_times():
    values = list(map(int, Path("/proc/stat").read_text().splitlines()[0].split()[1:9]))
    return sum(values), sum(values[3:5])


def host_resources():
    total_before, idle_before = cpu_times()
    memory = {
        key: int(value.split()[0]) * 1024
        for line in Path("/proc/meminfo").read_text().splitlines()
        for key, value in [line.split(":", 1)]
        if key in {"MemTotal", "MemAvailable"}
    }
    disk = shutil.disk_usage("/")
    uptime = float(Path("/proc/uptime").read_text().split()[0])
    time.sleep(0.25)
    total_after, idle_after = cpu_times()
    elapsed = total_after - total_before
    return {
        "cpu": round(100 * (1 - (idle_after - idle_before) / elapsed), 1) if elapsed else None,
        "ram": round(100 * (1 - memory["MemAvailable"] / memory["MemTotal"]), 1),
        "disk": round(100 * disk.used / disk.total, 1),
        "uptime": int(uptime),
        "cores": os.cpu_count(),
    }


def container_status(container, docker_available):
    if not docker_available:
        return "unknown"
    if not container or container.get("State") in {"exited", "dead", "created"}:
        return "down"
    if container.get("State") != "running":
        return "warning"
    description = container.get("Status", "")
    if "(unhealthy)" in description or "(health: starting)" in description:
        return "warning"
    return "healthy" if "(healthy)" in description else "running"


def caddy_status(container, docker_available):
    status = container_status(container, docker_available)
    if status not in {"running", "healthy"}:
        return status
    try:
        result = subprocess.run(
            ["docker", "exec", "caddy-gateway", "wget", "-q", "--spider", "-T", "2",
             "http://127.0.0.1:2019/config/"],
            timeout=3, capture_output=True,
        )
        return "healthy" if result.returncode == 0 else "warning"
    except (OSError, subprocess.SubprocessError):
        return "warning"


def service_status(unit):
    try:
        result = subprocess.run(
            ["systemctl", "show", unit, "-p", "LoadState", "-p", "ActiveState", "--value"],
            timeout=2, capture_output=True, text=True,
        )
    except (OSError, subprocess.SubprocessError):
        return "unknown"
    values = result.stdout.splitlines()
    if "not-found" in values:
        return "absent"
    if "active" in values:
        return "healthy"
    return "down" if "loaded" in values else "unknown"


def crowdsec_status():
    engine = service_status("crowdsec")
    bouncer = service_status("crowdsec-firewall-bouncer")
    drops = None
    if bouncer == "healthy":
        connection = http.client.HTTPConnection("127.0.0.1", 60601, timeout=1)
        try:
            connection.request("GET", "/metrics")
            response = connection.getresponse()
            if response.status == 200:
                values = re.findall(
                    r"^fw_bouncer_dropped_packets(?:\{[^\n]*\})?\s+([^\s]+)",
                    response.read(1024 * 1024).decode(), re.MULTILINE,
                )
                numbers = [float(value) for value in values]
                if numbers and all(math.isfinite(value) and value >= 0 for value in numbers):
                    drops = int(sum(numbers))
        except (OSError, http.client.HTTPException, ValueError):
            pass
        finally:
            connection.close()
    return {"engine": engine, "bouncer": bouncer, "dropped": drops}


def mounted_luks2(mountinfo=Path("/proc/self/mountinfo"), devices=Path("/sys/dev/block")):
    """Report Linux mounts backed by a verified LUKS2 device-mapper device."""
    volumes = {}
    checked_devices = {}
    try:
        mounts = mountinfo.read_text().splitlines()
    except OSError:
        return None
    for line in mounts:
        device, _root, target = line.split()[2:5]
        if device not in checked_devices:
            dm = devices / device / "dm"
            try:
                uuid = (dm / "uuid").read_text().strip()
                checked_devices[device] = (dm / "name").read_text().strip() if uuid.startswith("CRYPT-LUKS2-") else None
            except FileNotFoundError:
                checked_devices[device] = None
            except OSError:
                return None
        mapper = checked_devices[device]
        if mapper:
            source = re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), target)
            volumes[source, mapper] = {"source": source, "mapper": mapper, "ready": True, "declared": False}
    return volumes


def resource_history(db, name, now):
    result = {}
    for window, duration in WINDOWS.items():
        start, step = now - duration, duration // BUCKETS
        series = [[None, None, None] for _ in range(BUCKETS)]
        averages = [None, None, None]
        queries = [
            ("""SELECT (timestamp - ?) / ? AS bucket, SUM(cpu), SUM(ram), COUNT(*)
                FROM (SELECT timestamp, SUM(cpu_pct) AS cpu, SUM(mem_bytes) AS ram
                      FROM metrics WHERE timestamp >= ? AND timestamp < ?
                      AND container IN (?, ?) GROUP BY timestamp) GROUP BY bucket""",
             (start, step, start, now, name + "-blue", name + "-green"), (0, 1)),
            ("""SELECT (timestamp - ?) / ? AS bucket, SUM(total_bytes), COUNT(*)
                FROM app_disk_metrics WHERE timestamp >= ? AND timestamp < ?
                AND app = ? GROUP BY bucket""",
             (start, step, start, now, name), (2,)),
        ]
        for query, params, columns in queries:
            try:
                rows = db.execute(query, params).fetchall() if db else []
            except sqlite3.Error:
                rows = []
            count = sum(row[-1] for row in rows)
            for column, metric in enumerate(columns, 1):
                for row in rows:
                    series[row[0]][metric] = round(row[column] / row[-1], 2)
                if count:
                    averages[metric] = round(sum(row[column] for row in rows) / count, 2)
        result[window] = {"average": averages, "series": series}
    return result


def traffic_snapshot(db, name, now):
    if db is None:
        return None
    try:
        row = db.execute(
            """SELECT requests_total, req_4xx, req_5xx, timestamp FROM app_visits
               WHERE app = ? AND timestamp BETWEEN ? AND ? ORDER BY timestamp DESC LIMIT 1""",
            (name, now - 900, now),
        ).fetchone()
    except sqlite3.Error:
        return None
    return {"requests": row[0], "client": row[1], "server": row[2], "at": row[3]} if row else None


def operator_snapshot(db, name, now):
    if db is None:
        return None
    try:
        row = db.execute("SELECT checked_at, complete, details FROM operator_state WHERE app=?", (name,)).fetchone()
        if row:
            recent = now - 360 <= row[0] <= now
            return {"at": row[0], "complete": recent and bool(row[1]),
                    "domains": json.loads(row[2]) if recent else []}
    except (sqlite3.Error, ValueError, TypeError):
        return None


def app_records(db, name):
    if db is None:
        return None, None
    try:
        row = db.execute(
            """SELECT status, started_at, finished_at, commit_hash, duration_sec FROM deployments
               WHERE app = ? ORDER BY started_at DESC, id DESC LIMIT 1""", (name,),
        ).fetchone()
    except sqlite3.Error:
        row = None
    deploy = dict(zip(("status", "started", "finished", "commit", "duration"), row)) if row else None
    try:
        row = db.execute(
            """SELECT timestamp, status, critical_count, high_count, git_behind, vulns_json
               FROM app_audits WHERE app = ? ORDER BY timestamp DESC, id DESC LIMIT 1""", (name,),
        ).fetchone()
    except sqlite3.Error:
        row = None
    if not row:
        return deploy, None
    audit = dict(zip(("at", "status", "critical", "high", "behind"), row))
    try:
        entries = json.loads(row[5] or "[]")
    except (TypeError, ValueError):
        entries = []
    audit["cves"] = [
        {key: entry.get(key) for key in ("id", "severity", "package", "installed", "fixed")}
        for entry in entries[:50] if isinstance(entry, dict)
    ] if isinstance(entries, list) else []
    return deploy, audit


def collect_apps(bover, containers, docker_available, db, now, mounted):
    apps = []
    for name, config_path, config in bover.iter_valid_app_configs():
        state = bover.load_app_state(name)
        slot = state.get("active_slot")
        container = bover.validate_container_name_for_app(name, state.get("container"), fallback_slot=slot or "blue")
        redirects = config.get("redirects") or []
        if isinstance(redirects, str):
            redirects = redirects.split(",")
        if not isinstance(redirects, list):
            redirects = []
        domain = config.get("domain")
        domains = [value.strip() for value in [domain, *redirects] if isinstance(value, str) and value.strip()]
        volumes = []
        if config.get("encrypted_volumes"):
            try:
                volumes = [
                    dict(volume, declared=True)
                    for volume in bover.encrypted_volume_states(config, bover.declared_app_volumes(config, config_path.parent))
                ]
            except (AttributeError, ValueError, OSError):
                volumes = [{"source": "Configuración LUKS2", "mapper": "", "ready": False, "declared": True}]
        volume_keys = {(volume["source"], volume["mapper"]) for volume in volumes}
        container_mounts = (containers.get(container) or {}).get("Mounts", [])
        bind_sources = [Path(mount["Source"]) for mount in container_mounts if mount.get("Type") == "bind" and mount.get("Source")]
        for key, volume in (mounted or {}).items():
            path = Path(volume["source"])
            within_app = config_path.parent in path.parents or path == config_path.parent
            backs_bind = path != Path("/") and any(path == bind or path in bind.parents for bind in bind_sources)
            if key not in volume_keys and (within_app or backs_bind):
                volumes.append(volume)
        attempt, audit = app_records(db, name)
        try:
            deployed_at = int(state.get("deployed_at") or 0) or None
        except (ValueError, TypeError):
            deployed_at = None
        apps.append({
            "name": name, "domain": domain if isinstance(domain, str) else "", "domains": sorted(set(domains)),
            "slot": slot, "container": container, "status": container_status(containers.get(container), docker_available),
            "volumes": volumes, "traffic": traffic_snapshot(db, name, now), "history": resource_history(db, name, now),
            "operators": operator_snapshot(db, name, now),
            "deployed": deployed_at, "commit": state.get("commit"), "attempt": attempt, "audit": audit,
            "rollback": isinstance(state.get("previous"), dict),
        })
    return apps


def snapshot(bover):
    now = int(time.time())
    raw_containers = bover.docker_api_get("/containers/json?all=1")
    docker_available = isinstance(raw_containers, list)
    containers = {
        name.lstrip("/"): container
        for container in (raw_containers if docker_available else [])
        for name in container.get("Names", [])
    }
    host = host_resources()
    caddy = caddy_status(containers.get(bover.CADDY_CONTAINER), docker_available)
    crowdsec = crowdsec_status()
    fail2ban = {"status": service_status("fail2ban"), "active": None, "total": None}
    mounted = mounted_luks2()
    try:
        db = sqlite3.connect(bover.DB_PATH.as_uri() + "?mode=ro", uri=True, timeout=2)
    except sqlite3.Error:
        db = None
    with closing(db) if db is not None else nullcontext():
        module = getattr(bover, "bover_maintenance", None)
        maintenance = module.snapshot(db) if db is not None and module else None
        apps = collect_apps(bover, containers, docker_available, db, now, mounted)
    domains = sorted({domain for app in apps for domain in app["domains"]})
    associated = {(volume["source"], volume["mapper"]) for app in apps for volume in app["volumes"]}
    host_volumes = [volume for key, volume in mounted.items() if key not in associated] if mounted is not None else None
    return {"at": now, "host": host, "maintenance": maintenance, "caddy": caddy, "crowdsec": crowdsec, "fail2ban": fail2ban,
            "apps": apps, "domains": domains, "host_volumes": host_volumes}


if __name__ == "__main__":
    sys.path.insert(0, "/usr/local/lib/bover")
    import bover_cli

    print(json.dumps(snapshot(bover_cli), allow_nan=False))
