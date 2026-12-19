"""Read-only, on-demand error probe. Sent over SSH as a standalone script."""

import gzip
import hashlib
import json
import math
import re
import subprocess
import sys
from collections import deque


MAX_EVENTS = 100
METHODS = {"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "CONNECT", "TRACE"}


def route(uri):
    if not isinstance(uri, str) or not uri.startswith("/"):
        return "—"
    parts = []
    for part in re.split(r"[?#]", uri, maxsplit=1)[0].split("/")[1:]:
        if not part:
            continue
        if re.fullmatch(r"[a-zA-Z][a-zA-Z_-]{0,23}|v[0-9]{1,2}", part):
            parts.append(part)
        else:
            parts.append(":id")
        if part.lower() in {"reset", "token", "invite", "verify", "password", "activate", "secret"}:
            parts.append("…")
            break
    return ("/" + "/".join(parts))[:180]


def caddy_log_files(path, since):
    """Include Caddy's retained rotations, oldest first. Ignore unrelated files and symlinks."""
    rotated = {}
    pattern = re.compile(re.escape(path.stem) + r"-\d{4}-\d\d-\d\dT[0-9.-]+(?:-size|-time)?\.log(?:\.gz)?")
    for candidate in path.parent.glob(path.stem + "-*.log*"):
        if (pattern.fullmatch(candidate.name) and not candidate.is_symlink()
                and candidate.is_file() and candidate.stat().st_mtime >= since):
            # During compression both names can be visible. Prefer the completed plain file.
            key = candidate.name.removesuffix(".gz")
            if key not in rotated or candidate.suffix == ".log":
                rotated[key] = candidate
    return [rotated[key] for key in sorted(rotated)] + [path]


def events(path, at):
    recent = deque(maxlen=MAX_EVENTS)
    count = 0
    for source in caddy_log_files(path, at - 86400):
        opener = gzip.open if source.suffix == ".gz" else open
        with opener(source, "rb") as stream:
            for line in stream:
                try:
                    row = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if not isinstance(row, dict):
                    continue
                status, ts, duration = row.get("status"), row.get("ts"), row.get("duration")
                if type(status) is not int or not 500 <= status < 600:
                    continue
                if type(ts) not in (int, float) or not at - 86400 <= ts <= at:
                    continue
                request = row.get("request")
                if not isinstance(request, dict):
                    request = {}
                method = request.get("method")
                count += 1
                recent.append({
                    "id": hashlib.sha256(line).hexdigest()[:24], "ts": ts, "status": status,
                    "method": method if isinstance(method, str) and method in METHODS else "—",
                    "route": route(request.get("uri")),
                    "ms": round(duration * 1000) if type(duration) in (float, int) and 0 <= duration <= 86400 else None,
                })
    return {"events": sorted(recent, key=lambda e: -e["ts"]), "partial": count > MAX_EVENTS}


# Keep diagnostic signatures only. Free-form messages can contain request data or credentials.
SIGNATURE = re.compile(
    r"\b(?:[A-Z][A-Za-z0-9]{0,50}(?:Error|Exception)|panic|fatal|timeout|timed out|"
    r"context deadline exceeded|context canceled|connection (?:refused|reset|closed)|"
    r"broken pipe|permission denied|no space left on device|out of memory|"
    r"deadlock detected|duplicate key|foreign key constraint|invalid memory address|"
    r"SQLSTATE[ :]*[0-9A-Z]{5}|ECONNRESET|ECONNREFUSED|ETIMEDOUT|EOF|error)\b", re.I)


def diagnostics(output, slot):
    lines = []
    for line in output.splitlines():
        stamp, _, message = line.partition(" ")
        if not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?Z", stamp):
            continue
        matches = list(dict.fromkeys(SIGNATURE.findall(message[:4096])))
        if matches:
            lines.append({"time": stamp, "slot": slot, "detail": " · ".join(matches[:5])})
    return lines


def context(app, event, active_container):
    end = math.floor(event["ts"])
    start = end - min(60, math.ceil((event["ms"] or 0) / 1000))
    lines, available = [], []
    for slot in ("blue", "green"):
        container = f"{app}-{slot}"
        if active_container.startswith(container + "-"):
            container = active_container
        cmd = ["timeout", "4", "docker", "logs", "--timestamps", "--tail", "100",
               "--since", str(start - 5), "--until", str(end + 6), "--", container]
        with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT) as proc:
            output = proc.stdout.read(256 * 1024)
            proc.stdout.close()
            if proc.wait() == 0 or len(output) == 256 * 1024:
                available.append(slot)
                lines.extend(diagnostics(output.decode(errors="replace"), slot))
    return {"lines": sorted(lines, key=lambda line: line["time"])[:50], "available": available}


def collect(bover, app, at, event_id):
    bover.validate_app_name(app)
    if not any(name == app for name, _, _ in bover.iter_valid_app_configs()):
        return {"error": "La aplicación ya no está disponible."}
    try:
        result = events(bover.GATEWAY_DIR / "logs" / (app + "-access.log"), at)
    except (OSError, EOFError):
        return {"error": "No se pudo leer el historial de Caddy. Vuelve a abrir el contador para reintentar."}
    if not event_id:
        return result
    for event in result["events"]:
        if event["id"] == event_id:
            state = bover.load_app_state(app)
            active = bover.validate_container_name_for_app(app, state.get("container"),
                                                           fallback_slot=state.get("active_slot") or "blue")
            return context(app, event, active)
    return {"error": "El registro ya no está disponible. Vuelve a abrir el contador."}


if __name__ == "__main__":
    sys.path.insert(0, "/usr/local/lib/bover")
    import bover_cli

    print(json.dumps(collect(bover_cli, sys.argv[1], int(sys.argv[2]), sys.argv[3]), allow_nan=False))
