"""Node maintenance journal. Only persist package metadata, never APT command lines."""
import fcntl
import gzip
import html
import json
import platform
import sys
import socket
import sqlite3
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


def timestamp(value):
    return int(datetime.strptime(value, "%Y-%m-%d %H:%M:%S").timestamp())


def logs(path):
    for suffix in (".2.gz", ".1.gz", ".1", ""):
        source = Path(str(path) + suffix)
        try:
            with (gzip.open if suffix.endswith(".gz") else open)(source, "rt", errors="replace") as stream:
                yield from stream
        except FileNotFoundError:
            if not suffix:
                raise


def packages(root):
    windows = []
    start = None
    origin = "Sin determinar"
    for line in logs(root / "apt/history.log"):
        if line.startswith("Start-Date:"):
            start = timestamp(line.split(": ", 1)[1].strip())
            origin = "Sin determinar"
        elif line.startswith("Commandline:") and line.partition(":")[2].strip().split(" ")[0].endswith("unattended-upgrade"):
            origin = "Automático"
        elif line.startswith("Requested-By:") and origin != "Automático":
            origin = "Solicitado por usuario"
        elif line.startswith("End-Date:") and start is not None:
            windows.append((start, timestamp(line.split(": ", 1)[1].strip()), origin))
            start = None

    pending = {}
    actions = {"install": "Instalación", "upgrade": "Actualización", "remove": "Eliminación", "purge": "Purga"}
    for line in logs(root / "dpkg.log"):
        fields = line.split()
        if len(fields) != 6:
            continue
        day, clock, action, name, old, new = fields
        if action in actions:
            pending[name] = (timestamp(day + " " + clock), action, old, new)
        elif action == "status" and old in pending:
            # status <state> <package> <version>
            package = old
            at, verb, before, after = pending[package]
            if verb in ("install", "upgrade"):
                if name != "installed" or new != after:
                    continue
            elif name != "not-installed" and not (verb == "remove" and name == "config-files"):
                continue
            del pending[package]
            source = next((kind for a, b, kind in reversed(windows) if a <= at <= b), "Sin determinar")
            versions = " → ".join(v for v in (before, after) if v != "<none>")
            yield (at, actions[verb], f"{package} · {versions}", source)


def security_origin(origin):
    """Match distribution security pockets, never vendor names containing 'security'."""
    return ((origin.label or "").lower() == "debian-security"
            or (origin.archive or "").lower().endswith("-security"))


def security_count():
    # Use local indexes only. Missing python-apt or indexes must not look like zero.
    try:
        import apt
        cache = apt.Cache()
        if not any(Path("/var/lib/apt/lists").glob("*Packages*")):
            return None
        return sum(1 for pkg in cache if pkg.is_upgradable and any(
            security_origin(origin) for origin in pkg.candidate.origins))
    except (ImportError, OSError, SystemError, ValueError, RuntimeError, TypeError):
        return None


def apt_result():
    try:
        data = subprocess.check_output(
            ["systemctl", "show", "apt-daily-upgrade.service", "-p", "Result",
             "-p", "ActiveState", "-p", "ExecMainExitTimestampMonotonic"],
            text=True, timeout=5)
        info = dict(line.split("=", 1) for line in data.splitlines())
        if info["ActiveState"] == "failed":
            return "error"
        if info["ActiveState"] == "inactive" and int(info["ExecMainExitTimestampMonotonic"]):
            return "ok" if info["Result"] == "success" else "error"
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        pass
    return None


def scheduled_reboot():
    try:
        meta = dict(line.split("=", 1) for line in Path("/run/systemd/shutdown/scheduled").read_text().splitlines() if "=" in line)
        if meta.get("MODE") == "reboot":
            return int(meta["USEC"]) // 1000000
    except (OSError, KeyError, ValueError):
        pass
    return None


def boot_history():
    try:
        data = subprocess.check_output(["journalctl", "--list-boots", "-o", "json", "--quiet"],
                                       text=True, timeout=5)
        return [(int(row["first_entry"]) // 1000000, "Arranque", "Primer registro", "Journal")
                for row in json.loads(data) if int(row["index"]) < 0]
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        return []


def setup(db):
    db.execute("""CREATE TABLE IF NOT EXISTS maintenance_events(
        at INTEGER, action TEXT, detail TEXT, origin TEXT, UNIQUE(at,action,detail))""")
    db.execute("CREATE TABLE IF NOT EXISTS maintenance_state(id INTEGER PRIMARY KEY, data TEXT)")
    db.execute("CREATE TABLE IF NOT EXISTS maintenance_queue(id INTEGER PRIMARY KEY, message TEXT)")
    row = db.execute("SELECT data FROM maintenance_state WHERE id=1").fetchone()
    return json.loads(row[0]) if row else {}


def snapshot(db, limit=50):
    try:
        row = db.execute("SELECT data FROM maintenance_state WHERE id=1").fetchone()
        if not row:
            return None
        state = json.loads(row[0])
        events = db.execute("SELECT at,action,detail,origin FROM maintenance_events ORDER BY at DESC,rowid DESC LIMIT ?", (limit,))
        return {**state, "events": [dict(zip(("at", "action", "detail", "origin"), r)) for r in events],
                "queued": db.execute("SELECT count(*) FROM maintenance_queue").fetchone()[0]}
    except (sqlite3.Error, ValueError, TypeError):
        return None


def record(db, state, now, events, result, reboot, boot, health, force=False, schedule=None, force_boot=False):
    first = "at" not in state
    host = html.escape(socket.gethostname())

    def add(event):
        return db.execute("INSERT OR IGNORE INTO maintenance_events VALUES (?,?,?,?)", event).rowcount

    def notify(title, body):
        db.execute("INSERT INTO maintenance_queue(message) VALUES (?)",
                   (f"<b>{title}</b> · {host}\n{body}",))

    def incident(key, failed, warning, recovery):
        if failed != state.get(key, False):
            msg = warning if failed else recovery
            add((now, "Fallo" if failed else "Recuperación", msg, "Bover"))
            notify(msg, datetime.fromtimestamp(now, timezone.utc).strftime("%Y-%m-%d %H:%M UTC"))
        state[key] = failed

    if result:
        incident("failed", result == "error", "Falló apt-daily-upgrade", "APT volvió a completarse correctamente")
    incident("missing", events is None, "Historial de paquetes inaccesible", "Historial de paquetes disponible")
    changes = []
    for event in events or []:
        if add(event) and not first and not state.get("baseline_missing"):
            changes.append(event)
    pending = state.get("security")
    previous = state.get("known_security")
    if pending is not None:
        if not first and not changes and previous is not None and pending != previous:
            notify("Parches de seguridad pendientes" if pending else "Sin parches de seguridad pendientes",
                   f"Paquetes según los índices locales de APT · {previous} → {pending}")
        state["known_security"] = pending
    if first:
        state["baseline_missing"] = events is None
    if events is not None:
        state["baseline_missing"] = False
    state["last"] = db.execute("SELECT max(at) FROM maintenance_events WHERE action='Actualización'").fetchone()[0]
    if changes or (reboot and not state.get("reboot") and not first) or force or (
            schedule and schedule != state.get("schedule") and not first):
        lines = [html.escape(f"{action} · {detail} ({origin})"[:200]) for _, action, detail, origin in changes[:10]]
        if len(changes) > 10:
            lines.append(f"Otros {len(changes)-10} cambios en el historial.")
        if state.get("security") is not None:
            lines.append(f"Parches de seguridad pendientes · {state['security']}")
        if schedule:
            lines.append(f"Reinicio programado · {datetime.fromtimestamp(schedule, timezone.utc):%Y-%m-%d %H:%M UTC}")
        else:
            lines.append("Reinicio pendiente" if reboot else "Sin reinicio pendiente")
        notify(f"Mantenimiento del nodo · {len(changes)} cambios", "\n".join(lines))

    boot_id, started, kernel = boot
    changed = boot_id != state.get("boot_id")
    if changed:
        cause = "Reinicio pendiente antes del arranque" if state.get("reboot") else "Causa sin confirmar"
        if state.get("schedule") and abs(started - state["schedule"]) < 600:
            cause = "Coincide con un reinicio programado"
        add((started, "Arranque", kernel, cause))
        state.update(boot_id=boot_id, started=started, kernel=kernel, reason=cause)
    if health is not None and (changed or state.get("degraded") or force_boot):
        online, running, total = health
        ok = online and running == total
        summary = (f"Arranque · {datetime.fromtimestamp(started, timezone.utc):%Y-%m-%d %H:%M:%S} UTC\n"
                   f"Kernel · {html.escape(kernel)}\n{state['reason']}\n"
                   f"Caddy · {'operativo' if online else 'sin respuesta'}\nApps activas · {running}/{total}")
        if changed or force_boot:
            notify("Nodo reiniciado" if ok else "Nodo reiniciado · revisar servicios", summary)
        elif ok:
            notify("Servicios recuperados tras el arranque", summary)
        if (changed and not ok) or (not changed and ok and state.get("degraded")):
            add((now, "Fallo" if not ok else "Recuperación", f"Caddy y aplicaciones · {running}/{total} apps activas", "Arranque"))
        state["degraded"] = not ok
    state.update(at=now, reboot=reboot, schedule=schedule)
    db.execute("INSERT OR REPLACE INTO maintenance_state VALUES (1,?)", (json.dumps(state),))


def flush(db, send):
    for key, message in db.execute("SELECT id,message FROM maintenance_queue ORDER BY id LIMIT 10").fetchall():
        if not send(message):
            break
        db.execute("DELETE FROM maintenance_queue WHERE id=?", (key,))
        db.commit()


def collect(api, boot_event=False, force=False):
    with (api.APPS_DIR / ".maintenance.lock").open("a") as lock, api.get_db() as db:
        fcntl.flock(lock, fcntl.LOCK_EX)
        state = setup(db)
        now = int(time.time())
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        started = int(time.time() - float(Path("/proc/uptime").read_text().split()[0]))
        if not state:
            db.executemany("INSERT OR IGNORE INTO maintenance_events VALUES (?,?,?,?)", boot_history())
            db.commit()
        changed = boot_id != state.get("boot_id")
        check_boot = changed and (boot_event or bool(state) or now - started < 600)
        health = api.boot_health() if check_boot or state.get("degraded") or (boot_event and force) else None
        try:
            # Avoid repeatedly decompressing rotations and inserting the same rows every five minutes.
            signature = [path.stat().st_mtime_ns for path in (Path("/var/log/dpkg.log"), Path("/var/log/apt/history.log"))]
            rescan = signature != state.get("logs") or state.get("missing") or force
            events = list(packages(Path("/var/log"))) if rescan else []
            state["logs"] = signature
        except (OSError, ValueError, EOFError, IndexError) as exc:
            print(f"Cannot read package history: {type(exc).__name__}", file=sys.stderr)
            events = None
        # Rebaseline on a classifier change so correcting an origin cannot imply a patch was installed.
        if state.get("security_source") != "apt-pockets":
            state.pop("known_security", None)
            state.pop("checked", None)
            state["security_source"] = "apt-pockets"
        if now - state.get("checked", 0) >= 3600 or boot_event or force or events:
            state.update(security=security_count(), checked=now)
        schedule = scheduled_reboot()
        reboot = bool(schedule or Path("/run/reboot-required").exists())
        record(db, state, now, events, apt_result(), reboot, (boot_id, started, platform.release()),
               health, force and not boot_event, schedule, boot_event and force)
        db.commit()
        flush(db, api.send_telegram)


def show(data, as_json):
    if as_json:
        print(json.dumps(data))
    elif not data:
        print("Sin muestras de mantenimiento. Comprueba bover-upgrades-notify.timer.")
    else:
        print(f"Kernel {data['kernel']} · Reinicio pendiente: {'sí' if data['reboot'] else 'no'}")
        print(f"Seguridad pendiente: {data.get('security') if data.get('security') is not None else 'desconocida'}"
              f" · Avisos en cola: {data['queued']}")
        for event in data["events"]:
            date = datetime.fromtimestamp(event["at"], timezone.utc)
            print(f"{date:%Y-%m-%d %H:%M:%S} UTC  {event['action']}  {event['detail']}  {event['origin']}")
