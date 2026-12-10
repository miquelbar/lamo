"""Bounded read-only CrowdSec investigation queries and dashboard summaries."""

import ipaddress
import json
import os
import re
import selectors
import shlex
import signal
import subprocess
import time
from collections import Counter
from urllib.parse import urlsplit


WINDOWS = {"24h": "24h", "7d": "168h"}
LIMIT = 100
SEPARATOR = "\nLAMO_CROWDSEC_ACTIVE\n"
MAX_SSH_OUTPUT = 4 * 1024 * 1024


class OutputLimitExceeded(ValueError):
    """The node returned more output than the dashboard accepts."""


def ssh_command(config, identity_options, command):
    return [
        "ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
        "-o", "ConnectTimeout=5", "-o", "ClearAllForwardings=yes",
        "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ControlPath=none",
        "-o", "Tunnel=no", "-o", "UpdateHostKeys=no",
        *identity_options(config), "-p", str(config["SSH_PORT"]), "--",
        f"{config['ADMIN_USER']}@{config['SERVER_IP']}", command,
    ]


def run_ssh(command, *, timeout, input_text=None, limit=MAX_SSH_OUTPUT, on_output=None):
    """Drain SSH pipes with a deadline and a bounded response or streaming log tail."""
    data = memoryview(input_text.encode() if input_text is not None else b"")
    deadline = time.monotonic() + timeout
    with subprocess.Popen(command, stdin=subprocess.PIPE if data else subprocess.DEVNULL, start_new_session=True,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process, selectors.DefaultSelector() as streams:
        stdout, stderr = bytearray(), bytearray()
        for stream, output in ((process.stdout, stdout), (process.stderr, stderr)):
            os.set_blocking(stream.fileno(), False)
            streams.register(stream, selectors.EVENT_READ, output)
        if process.stdin:
            os.set_blocking(process.stdin.fileno(), False)
            streams.register(process.stdin, selectors.EVENT_WRITE)
        try:
            while streams.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise subprocess.TimeoutExpired(command, timeout, output=bytes(stdout), stderr=bytes(stderr))
                for key, event in streams.select(remaining):
                    if event == selectors.EVENT_WRITE:
                        try:
                            data = data[os.write(key.fd, data[:65536]):]
                        except BrokenPipeError:
                            data = data[len(data):]
                        if data:
                            continue
                    else:
                        size = 65536 if on_output else min(65536, limit - len(stdout) - len(stderr) + 1)
                        chunk = os.read(key.fd, size)
                        if chunk:
                            key.data.extend(chunk)
                            if on_output:
                                del key.data[:-limit]
                                on_output(chunk)
                            elif len(stdout) + len(stderr) > limit:
                                raise OutputLimitExceeded("SSH output exceeded the dashboard limit")
                            continue
                    streams.unregister(key.fileobj)
                    key.fileobj.close()
            returncode = process.wait(timeout=max(0, deadline - time.monotonic()))
        except BaseException:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()
            raise
    return subprocess.CompletedProcess(command, returncode, stdout.decode(errors="replace"), stderr.decode(errors="replace"))


def objects(value, limit=LIMIT):
    return [item for item in value[:limit] if isinstance(item, dict)] if isinstance(value, list) else []


def text(value, limit=120):
    return "".join(char for char in value[:limit] if char.isprintable()) if isinstance(value, str) else ""


def address(item):
    value = item.get("ip") or item.get("value") or item.get("range")
    try:
        if not isinstance(value, str):
            return ""
        if "/" in value:
            return str(ipaddress.ip_network(value, strict=False))
        return str(ipaddress.ip_address(value))
    except ValueError:
        return ""


def host(value):
    try:
        parsed = urlsplit("//" + text(value, 253).lower()).hostname or ""
    except ValueError:
        return ""
    return parsed.rstrip(".") if re.fullmatch(r"[a-z0-9._:-]+", parsed) else ""


def request_path(value):
    path = text(value, 480).partition("?")[0].partition("#")[0]
    if not path.startswith("/"):
        return ""
    parts = path.split("/")
    for index, part in enumerate(parts):
        previous = parts[index - 1].lower() if index else ""
        if len(part) >= 32 or previous in {"token", "reset", "invite", "verify", "session", "key"}:
            parts[index] = "…"
    return "/".join(parts)[:160]


def alert_context(alert, domains):
    targets = Counter()
    for event in objects(alert.get("events"), 200):
        meta = {item.get("key"): item.get("value") for item in objects(event.get("meta"))
                if isinstance(item.get("key"), str)}
        domain = host(meta.get("target_fqdn"))
        method = text(meta.get("http_verb"), 12)
        response = text(meta.get("http_status"), 3)
        service = text(meta.get("service") or meta.get("log_type"), 30)
        path = request_path(meta.get("http_path"))
        if any((domain, method, response, service, path)):
            targets[domain, method, path, response, service] += 1
    return [
        {"domain": domain, "app": domains.get(domain), "method": method, "path": path,
         "status": status, "service": service, "events": count}
        for (domain, method, path, status, service), count in targets.most_common(5)
    ]


def decisions(alert):
    return [item for item in objects(alert.get("decisions")) if not item.get("simulated")]


def summarize(alerts, active_alerts, domains):
    active = None
    if active_alerts is not None:
        active = {}
        for alert in active_alerts:
            for decision in decisions(alert):
                ip = address(decision)
                if ip and text(decision.get("type")).lower() == "ban":
                    remaining = text(decision.get("duration"), 40)
                    previous = active.get(ip)
                    if previous is None or not previous["remaining"]:
                        active[ip] = {"origin": text(decision.get("origin"), 80), "remaining": remaining}

    seen = []
    top = {}
    for alert in alerts:
        source = alert.get("source")
        if not isinstance(source, dict) or alert.get("simulated"):
            continue
        ip = address(source)
        if not ip:
            continue
        count = alert.get("events_count")
        row = {
            "id": alert.get("id") if type(alert.get("id")) is int else None,
            "ip": ip, "country": text(source.get("cn"), 2), "network": text(source.get("as_name"), 100),
            "scenario": text(alert.get("scenario"), 160),
            "at": text(alert.get("created_at") or alert.get("start_at"), 45),
            "events": count if type(count) is int and 0 <= count <= 2 ** 53 - 1 else None,
            "bans": sum(text(item.get("type")).lower() == "ban" for item in decisions(alert)),
            "targets": alert_context(alert, domains),
        }
        seen.append(row)
        group = top.setdefault(ip, {"ip": ip, "country": row["country"], "network": row["network"],
                                    "alerts": 0, "events": 0, "bans": 0, "last": "",
                                    "active": active.get(ip) if active is not None else None,
                                    "targets": Counter(), "scenarios": Counter()})
        group["alerts"] += 1
        group["events"] += row["events"] or 0
        group["bans"] += row["bans"]
        group["last"] = max(group["last"], row["at"])
        if row["scenario"]:
            group["scenarios"][row["scenario"]] += 1
        group["targets"].update({
            name for target in row["targets"]
            if (name := target["app"] or target["domain"] or target["service"])
        })
    blocked = [row for row in top.values() if row["bans"] or row["active"] is not None]
    blocked.sort(key=lambda row: (row["alerts"], row["events"], row["last"]), reverse=True)
    for row in blocked[:12]:
        for field in ("targets", "scenarios"):
            row[field] = [label for label, _ in row[field].most_common(3)]
    seen.sort(key=lambda row: row["at"], reverse=True)
    return {
        "alerts": seen, "top": blocked[:12], "addresses": len(blocked),
        "active_count": len(active) if active is not None else None,
        "limited": len(alerts) >= LIMIT, "active_limited": active_alerts is not None and len(active_alerts) >= LIMIT,
        "limit": LIMIT,
    }


def decode(output):
    if not output.strip():
        return None
    try:
        value = json.loads(output)
    except (ValueError, RecursionError):
        return None
    return objects(value) if value is None or isinstance(value, list) else None


def collect(config, identity_options, window, domains):
    alerts = shlex.join(["timeout", "5", "sudo", "-n", "cscli", "alerts", "list",
                         "--since", WINDOWS[window], "--limit", str(LIMIT), "-o", "json"])
    active = shlex.join(["timeout", "5", "sudo", "-n", "cscli", "decisions", "list",
                         "--limit", str(LIMIT), "-o", "json"])
    command = alerts + " 2>/dev/null; printf '\\nLAMO_CROWDSEC_ACTIVE\\n'; " + active + " 2>/dev/null"
    try:
        result = run_ssh(ssh_command(config, identity_options, command), timeout=16)
    except OutputLimitExceeded:
        return {"error": "La respuesta de CrowdSec supera el límite del panel."}
    except (OSError, subprocess.SubprocessError):
        return {"error": "La consulta de alertas por SSH no está disponible."}
    raw_alerts, _, raw_active = result.stdout.partition(SEPARATOR)
    records = decode(raw_alerts)
    if records is None:
        return {"error": "CrowdSec no devolvió alertas consultables. Comprueba cscli y el acceso por sudo."}
    return summarize(records, decode(raw_active), domains)


def demo(domains, window):
    domain = next(iter(domains), "demo-api.example.net")
    alerts = []
    for index in range(7 if window == "24h" else 14):
        ip = f"192.0.2.{1 + index % 4}"
        meta = {"target_fqdn": domain, "http_verb": "GET", "http_status": "404",
                "http_path": "/wp-login.php", "service": "http"} if index % 3 else {"service": "ssh"}
        detections = [{"type": "ban", "origin": "crowdsec", "value": ip, "duration": "3h"}] if index % 4 else []
        alerts.append({
            "id": index + 10, "source": {"ip": ip, "cn": "ES", "as_name": "Red de ejemplo"},
            "scenario": "crowdsecurity/http-probing" if index % 3 else "crowdsecurity/ssh-bf",
            "created_at": f"2026-12-09T08:{index:02}:00Z", "events_count": 4 + index,
            "decisions": detections, "events": [{"meta": [{"key": key, "value": value} for key, value in meta.items()]}],
        })
    return summarize(alerts, alerts[:3], domains)
