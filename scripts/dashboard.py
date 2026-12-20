"""Local HTTP server and background collector for Lamo."""

import json
import math
import re
import secrets
import shlex
import socket
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .dashboard_probe import BUCKETS, WINDOWS
from . import dashboard_operations, dashboard_security, dashboard_snapshot


ROOT = Path(__file__).resolve().parents[1]
ASSETS = {
    "/": (ROOT / "dashboard/index.html", "text/html; charset=utf-8"),
    "/app.js": (ROOT / "dashboard/app.js", "text/javascript; charset=utf-8"),
    "/operations.js": (ROOT / "dashboard/operations.js", "text/javascript; charset=utf-8"),
    "/nodes.js": (ROOT / "dashboard/nodes.js", "text/javascript; charset=utf-8"),
    "/styles.css": (ROOT / "dashboard/styles.css", "text/css; charset=utf-8"),
    "/icon.png": (ROOT / "assets/lamo-favicon-64x64.png", "image/png"),
}


def firewall_metrics(data):
    bouncers = data.get("bouncers", {}) if isinstance(data, dict) else {}
    summary = {"processed": None, "dropped": None, "origins": []}
    if not isinstance(bouncers, dict):
        return summary
    by_origin = {}

    def metric(metrics, name, unit):
        counts = metrics.get(name) if isinstance(metrics, dict) else None
        value = counts.get(unit) if isinstance(counts, dict) else None
        return value if type(value) is int and 0 <= value <= dashboard_snapshot.MAX_NUMBER else None

    def add(fields, key, value):
        if value is not None:
            fields[key] = (fields.get(key) or 0) + value

    for origins in bouncers.values():
        if not isinstance(origins, dict):
            continue
        total = origins.get("")
        processed = metric(total, "processed", "packet")
        global_drops = metric(total, "dropped", "packet")
        drops_by_origin = {
            origin: metric(metrics, "dropped", "packet")
            for origin, metrics in origins.items() if origin
        }
        drops = [value for value in drops_by_origin.values() if value is not None]
        if processed is None and global_drops is None and not drops:
            continue
        add(summary, "processed", processed)
        add(summary, "dropped", global_drops if global_drops is not None else (sum(drops) if drops else None))
        for origin, dropped in drops_by_origin.items():
            active = metric(origins[origin], "active_decisions", "ip")
            if dropped is not None or active is not None:
                origin = dashboard_security.text(origin, 120)
                if not origin:
                    continue
                row = by_origin.setdefault(origin, {"origin": origin, "dropped": None, "active": None})
                add(row, "dropped", dropped)
                add(row, "active", active)
    summary["origins"] = sorted(by_origin.values(), key=lambda row: (-(row["dropped"] or 0), row["origin"]))
    return summary


def fail2ban_counts(output):
    labels = {"active": "Currently banned", "total": "Total banned"}
    counts = {}
    for key, label in labels.items():
        match = re.search(rf"{label}:[ \t]*([0-9]{{1,16}})[ \t]*$", output, re.MULTILINE)
        counts[key] = int(match[1]) if match else None
    return counts


def fetch_node(name, config, identity_options, probe):
    node = {"name": name, "status": "unknown", "apps": None}
    command = dashboard_security.ssh_command(config, identity_options,
        "printf 'LAMO_DASHBOARD_CONNECTED\\n'; sudo -n -u bover python3 -B -; result=$?; "
        "if [ \"$result\" -eq 0 ]; then printf 'LAMO_DASHBOARD_CROWDSEC\\n'; "
        "timeout 3 sudo -n cscli metrics show bouncers -o json 2>/dev/null; "
        "printf '\\nLAMO_DASHBOARD_FAIL2BAN\\n'; "
        "LC_ALL=C timeout 3 sudo -n fail2ban-client status sshd 2>/dev/null | "
        "grep -E 'Currently banned:|Total banned:'; fi; exit \"$result\"",
    )
    try:
        result = dashboard_security.run_ssh(command, input_text=probe, timeout=18)
    except dashboard_security.OutputLimitExceeded:
        return dict(node, status="partial", error="La respuesta SSH supera el límite del panel.")
    except subprocess.TimeoutExpired as exc:
        output = exc.stdout or b""
        connected = b"LAMO_DASHBOARD_CONNECTED\n" in output
        return dict(node, status="partial" if connected else "unreachable",
                    error="La recogida de datos agotó el tiempo." if connected else "SSH agotó el tiempo.")
    except OSError:
        return dict(node, error="No se pudo ejecutar SSH en el Mac.")
    _, marker, payload = result.stdout.partition("LAMO_DASHBOARD_CONNECTED\n")
    if not marker:
        message = "SSH no disponible desde el Mac."
        if "Host key verification failed" in result.stderr or "host key is known" in result.stderr:
            message = "Verifica la clave del servidor con SSH antes de actualizar."
        elif "Permission denied" in result.stderr:
            message = "SSH rechazó la clave. Comprueba el usuario y el agente SSH."
        return dict(node, status="unreachable", error=message)
    if result.returncode == 0:
        probe_output, _, security_output = payload.partition("LAMO_DASHBOARD_CROWDSEC\n")
        crowdsec_output, _, fail2ban_output = security_output.partition("LAMO_DASHBOARD_FAIL2BAN\n")
        try:
            snapshot = dashboard_snapshot.decode(probe_output)
        except (ValueError, RecursionError):
            return dict(node, status="partial", error="El nodo devolvió telemetría inválida.")
        if crowdsec_output.strip():
            try:
                metrics = firewall_metrics(dashboard_snapshot.document(crowdsec_output))
                snapshot["crowdsec"].update({key: value for key, value in metrics.items() if value is not None})
            except (ValueError, RecursionError):
                pass
        snapshot["fail2ban"].update(fail2ban_counts(fail2ban_output))
        return {**snapshot, "name": name, "status": "online"}
    return dict(node, status="partial", error="SSH conectado. Comprueba que Bover esté instalado y que sudo funcione sin contraseña.")


def demo_nodes(size=None):
    now = int(time.time())
    topology = [
        ("vps-east", 24, 53, 61, "healthy", 1824, ("demo-api", "demo-portal", "demo-jobs", "demo-files")),
        ("vps-west", 41, 69, 78, "healthy", 361, ("demo-catalog", "demo-queue", "demo-status")),
        ("vps-north", 16, 44, 49, "healthy", 219, ("demo-reports", "demo-search")),
    ]
    if size is not None:
        topology = [
            (f"vps-{index + 1:03}", *topology[index % len(topology)][1:])
            for index in range(size)
        ]
    nodes = []
    for index, (name, cpu, ram, disk, caddy, dropped, apps) in enumerate(topology):
        sample = []
        for offset, app in enumerate(apps):
            rank = (index % 3) * 4 + offset
            history = {}
            for window_index, window in enumerate(WINDOWS):
                series = []
                for i in range(BUCKETS):
                    surge = 22 * math.exp(-((i - 17) / 2.4) ** 2) if rank == 1 else 0
                    signal = math.sin(i * 0.83 + rank + window_index) + 0.55 * math.sin(i * 1.77 + rank)
                    series.append([
                        round(4 + rank * 1.7 + 2.2 * signal + surge, 2),
                        round((185 + rank * 67 + 13 * signal + surge * 5) * 1024**2),
                        round((1.7 + rank * 0.6 + i * 0.016) * 1024**3),
                    ])
                history[window] = {"series": series, "average": [sum(column) / BUCKETS for column in zip(*series)]}
            domain = f"{app}.example.net"
            sample.append({
                "name": app, "domain": domain, "domains": [domain], "slot": "green" if offset % 2 else "blue",
                "container": f"{app}-" + ("green" if offset % 2 else "blue"),
                "status": "warning" if rank == 1 and index % 12 == 0 else "healthy",
                "history": history,
                "operators": {"at": now, "complete": True, "domains": [
                    {"domain": domain, "total": 2, "blocked": 1, "operators": ["Digi", "Orange"]}
                ]} if rank == 1 and index % 12 == 0 else None,
                "traffic": {"requests": 48740 // (rank + 1), "client": 135 // (rank + 1),
                            "server": 49 if rank == 1 and index % 12 == 0 else 0, "at": now},
                "volumes": [{"source": f"/opt/apps/{app}/data", "mapper": f"{app}-data", "ready": True, "declared": True}]
                if offset < 2 else [],
                "deployed": now - 3600 * (rank + 1), "commit": "b01e24f",
                "attempt": {"status": "SUCCESS", "started": now - 3600 * (rank + 1) - 74, "duration": 74},
                "audit": {"at": now - 1800, "status": "vulnerable" if rank == 1 else "clean",
                          "critical": 1 if rank == 1 else 0, "high": 2 if rank == 1 else 0, "behind": 0,
                          "cves": [
                              {"id": "CVE-2099-0010", "severity": "CRITICAL", "package": "example-core",
                               "installed": "1.2.0", "fixed": "1.2.1"},
                              {"id": "CVE-2099-0020", "severity": "HIGH", "package": "example-lib",
                               "installed": "4.0", "fixed": "4.1"},
                              {"id": "CVE-2099-0020", "severity": "HIGH", "package": "example-tools",
                               "installed": "4.0", "fixed": "4.1"},
                          ] if rank == 1 else []},
            })
        nodes.append({
            "name": name, "status": "online", "at": now, "caddy": caddy, "apps": sample,
            "domains": [app["domain"] for app in sample],
            "maintenance": {
                "at": now, "checked": now - 900, "security": 3 if index % 8 == 1 else 0,
                "queued": 0, "last": now - 7200, "reboot": index % 6 == 1, "failed": index % 13 == 2,
                "started": now - 1459100 + (index % 10) * 91031, "kernel": "6.12-demo",
                "events": [
                    {"at": now - 7200, "action": "Actualización", "detail": "openssl · 3.0.15 → 3.0.16", "origin": "Automático"},
                    {"at": now - 9000, "action": "Instalación", "detail": "curl · 8.12", "origin": "Solicitado por usuario"},
                    {"at": now - 1459100 + (index % 10) * 91031, "action": "Arranque", "detail": "6.12-demo", "origin": "Causa sin confirmar"},
                ],
            },
            "host": {"cpu": cpu, "ram": ram, "disk": disk, "uptime": 1459100 - (index % 10) * 91031, "cores": 4},
            "crowdsec": {"engine": "healthy", "bouncer": "healthy", "dropped": dropped,
                         "processed": dropped * 57, "origins": [
                             {"origin": "CAPI", "dropped": dropped * 4 // 5, "active": 10240},
                             {"origin": "crowdsec", "dropped": dropped - dropped * 4 // 5, "active": 14},
                         ]},
            "fail2ban": {"status": "healthy", "active": index % 4, "total": 12 + index},
            "host_volumes": [],
        })
    offline = {"name": "vps-reserva", "status": "unreachable", "apps": None, "error": "SSH agotó el tiempo."}
    if size is None:
        nodes.append(offline)
    elif size >= 10:
        for index in range(9, size, 20):
            nodes[index] = dict(offline, name=nodes[index]["name"])
    return nodes


class Collector:
    def __init__(self, demo, inventory, identity_options, demo_size=None):
        self.demo = demo
        self.inventory = inventory
        self.identity_options = identity_options
        self.demo_size = demo_size
        self.probe = (ROOT / "scripts/dashboard_probe.py").read_text() if not demo else ""
        self.snapshot = {"demo": demo, "at": None, "nodes": [], "revision": 0}
        self.progress = (0, 0)
        self.error_slots = threading.BoundedSemaphore(2)
        self.security_slots = threading.BoundedSemaphore(2)
        self.wake = threading.Event()
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.busy = False

    def request_refresh(self, *, first_only=False, queue=False):
        with self.lock:
            if (queue or not self.busy) and (not first_only or self.snapshot["revision"] == 0):
                self.wake.set()

    def run(self):
        with ThreadPoolExecutor(max_workers=16) as pool:
            while True:
                self.wake.wait()
                with self.lock:
                    if self.stop.is_set():
                        return
                    self.wake.clear()
                    self.busy = True
                    self.progress = (0, 0)
                try:
                    if self.demo:
                        nodes = demo_nodes(self.demo_size)
                    else:
                        futures = [
                            (pool.submit(fetch_node, name, config, self.identity_options, self.probe), name)
                            for name, config in sorted(self.inventory().items())
                        ]
                        names = dict(futures)
                        nodes = []
                        with self.lock:
                            self.progress = (0, len(futures))
                        for future in as_completed(names):
                            try:
                                nodes.append(future.result())
                            except Exception:
                                nodes.append({"name": names[future], "status": "partial", "apps": None,
                                              "error": "No se pudo procesar la respuesta del nodo."})
                            with self.lock:
                                self.progress = (len(nodes), len(futures))
                        nodes.sort(key=lambda node: node["name"])
                    with self.lock:
                        self.snapshot = dict(self.snapshot, at=int(time.time()), nodes=nodes, error=None,
                                             revision=self.snapshot["revision"] + 1)
                except (OSError, ValueError, KeyError, TypeError):
                    with self.lock:
                        self.snapshot = dict(self.snapshot, error="No se pudo leer el inventario de Lamo.",
                                             revision=self.snapshot["revision"] + 1)
                finally:
                    with self.lock:
                        self.busy = False

    def payload(self, *, status_only=False):
        with self.lock:
            snapshot = {key: value for key, value in self.snapshot.items() if key != "nodes"} if status_only else self.snapshot
            return dict(snapshot, refreshing=self.busy or self.wake.is_set(), progress=self.progress)

    def http_errors(self, name, app, event_id):
        with self.lock:
            nodes = self.snapshot["nodes"]
        traffic = next((item["traffic"] for node in nodes if node["name"] == name
                        for item in node["apps"] or [] if item["name"] == app), None)
        if not traffic or not traffic["server"] or type(traffic["at"]) is not int:
            return {"error": "Sin muestra reciente de errores para esta aplicación."}
        at = traffic["at"]
        if self.demo:
            if event_id:
                if int(event_id, 16) > 4102444800:
                    return {"error": "Registro no disponible."}
                return {"available": ["green"], "lines": [
                    {"time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(int(event_id, 16))),
                     "slot": "green", "detail": "TimeoutError · connection refused"}]}
            return {"events": [
                {"id": f"{at-i*30:024x}", "ts": at-i*30, "method": "GET" if i % 3 else "POST",
                 "route": "/api/orders" if i % 3 else "/api/cart", "status": 502 if i % 3 else 500,
                 "ms": 340 + i * 20} for i in range(1, traffic["server"] + 1)], "partial": False}
        if not self.error_slots.acquire(blocking=False):
            return {"error": "Hay otras consultas en curso. Inténtalo de nuevo en unos segundos."}
        try:
            config = self.inventory()[name]
            command = dashboard_security.ssh_command(config, self.identity_options,
                "sudo -n -u bover python3 -B - " + shlex.join([app, str(at), event_id]))
            result = dashboard_security.run_ssh(command, timeout=18, limit=256 * 1024,
                input_text=(ROOT / "scripts/dashboard_errors.py").read_text())
            if not result.returncode:
                return dashboard_snapshot.error_report(result.stdout, bool(event_id))
        except (OSError, ValueError, KeyError, TypeError, RecursionError, subprocess.TimeoutExpired):
            pass
        finally:
            self.error_slots.release()
        return {"error": "No se pudieron leer los registros. Comprueba SSH y los permisos de Bover."}

    def crowdsec_activity(self, name, window):
        with self.lock:
            nodes = self.snapshot["nodes"]
        node = next((node for node in nodes if node["name"] == name), None)
        if not node or node["status"] != "online":
            return {"error": "Sin conexión con este nodo."}
        if node["crowdsec"]["engine"] == "absent":
            return {"error": "CrowdSec no está instalado en este nodo."}
        domains = {domain.lower().rstrip("."): app["name"] for app in node["apps"] for domain in app["domains"]}
        if self.demo:
            return dashboard_security.demo(domains, window)
        if not self.security_slots.acquire(blocking=False):
            return {"error": "Hay otras consultas de CrowdSec en curso. Vuelve a intentarlo en unos segundos."}
        try:
            config = self.inventory().get(name)
            if not config:
                return {"error": "El nodo ya no está en el inventario."}
            return dashboard_security.collect(config, self.identity_options, window, domains)
        except (OSError, ValueError, KeyError, TypeError):
            return {"error": "No se pudo consultar el nodo en el inventario."}
        finally:
            self.security_slots.release()


class DashboardHandler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(6)
        super().setup()
        self.header_deadline = threading.Timer(6, self.close_stalled_request)
        self.header_deadline.start()

    def close_stalled_request(self):
        try:
            self.connection.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def parse_request(self):
        try:
            return super().parse_request()
        finally:
            self.header_deadline.cancel()

    def finish(self):
        self.header_deadline.cancel()
        super().finish()

    def log_message(self, _format, *_args):
        pass

    def allowed_host(self):
        port = self.server.server_port
        hosts = [f"127.0.0.1:{port}", f"localhost:{port}"]
        if port == 80:
            hosts.extend(("127.0.0.1", "localhost"))
        host = self.headers.get_all("Host", [])
        return len(host) == 1 and host[0] in hosts

    def allowed_api(self):
        origins = self.headers.get_all("Origin", [])
        sites = self.headers.get_all("Sec-Fetch-Site", [])
        if (origins and origins != [f"http://{self.headers.get('Host')}"]) or sites not in ([], ["same-origin"]):
            self.send_error(403)
            return False
        credentials = self.headers.get_all("Authorization", [])
        if len(credentials) != 1 or not secrets.compare_digest(
            credentials[0].encode("latin-1"), self.server.authorization,
        ):
            self.respond(401, "application/json", b'{"error":"authorization_required"}')
            return False
        return True

    def respond(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
        )
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.allowed_host():
            self.send_error(403)
            return
        if self.path.startswith("/api/") and not self.allowed_api():
            return
        if self.path in {"/api/fleet", "/api/status"}:
            self.server.collector.request_refresh(first_only=True)
            data = self.server.collector.payload(status_only=self.path == "/api/status")
            self.respond(200, "application/json", json.dumps(data, allow_nan=False).encode())
        elif self.path.startswith("/api/errors?"):
            query = parse_qs(urlsplit(self.path).query) if self.path.count("&") <= 2 else {}
            name, app, event = (query.get(key, [""])[0] for key in ("node", "app", "event"))
            if (not name or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}", app) or ".." in app
                    or (event and not re.fullmatch(r"[a-f0-9]{24}", event))):
                self.send_error(400)
                return
            self.operation_response(200, self.server.collector.http_errors, name, app, event)
        elif self.path.startswith("/api/crowdsec?"):
            query = parse_qs(urlsplit(self.path).query, max_num_fields=4) if self.path.count("&") < 4 else {}
            name, window = query.get("node", [""])[0], query.get("window", [""])[0]
            if not name or window not in dashboard_security.WINDOWS:
                self.send_error(400)
                return
            data = self.server.collector.crowdsec_activity(name, window)
            self.respond(200, "application/json", json.dumps(data, allow_nan=False).encode())
        elif self.path == "/api/operations":
            self.operation_response(200, self.server.operations.list)
        elif re.fullmatch(r"/api/operations/[a-f0-9]{32}", self.path):
            self.operation_response(200, self.server.operations.detail, self.path.rsplit("/", 1)[1])
        elif self.path in ASSETS:
            path, content_type = ASSETS[self.path]
            self.respond(200, content_type, path.read_bytes())
        else:
            self.send_error(404)

    def do_POST(self):
        if not self.allowed_host() or self.headers.get_all("Origin", []) != [f"http://{self.headers.get('Host')}"]:
            self.send_error(403)
            return
        if not self.allowed_api():
            return
        if (self.path == "/api/refresh" and not self.headers.get_all("Transfer-Encoding")
                and self.headers.get_all("Content-Length", []) in ([], ["0"])):
            self.server.collector.request_refresh()
            self.respond(202, "application/json", b"{}")
        elif self.path in {"/api/operations", "/api/nodes"}:
            sizes = self.headers.get_all("Content-Length", [])
            if (self.headers.get_all("Transfer-Encoding") or self.headers.get_all("Content-Type") != ["application/json"]
                    or len(sizes) != 1 or not re.fullmatch(r"[1-9][0-9]{0,3}", sizes[0]) or int(sizes[0]) > 4096):
                self.operation_response(400, lambda: {"error": "La solicitud debe contener JSON válido."})
                return
            deadline = threading.Timer(6, self.close_stalled_request)
            deadline.start()
            try:
                data = json.loads(self.rfile.read(int(sizes[0])))
            except (ValueError, RecursionError, OSError):
                self.operation_response(400, lambda: {"error": "La solicitud debe contener JSON válido."})
                return
            finally:
                deadline.cancel()
            if self.path == "/api/nodes":
                self.operation_response(200, self.server.enroll, data)
            else:
                self.operation_response(202, self.server.operations.start, data)
        else:
            self.send_error(404)

    def operation_response(self, status, callback, *args):
        try:
            data = callback(*args)
        except dashboard_operations.OperationError as exc:
            status, data = exc.status, {"error": str(exc)}
        self.respond(status, "application/json", json.dumps(data, allow_nan=False).encode())


class DashboardServer(ThreadingHTTPServer):
    def __init__(self, address, collector, token, enrollment=None):
        self.collector = collector
        self.operations = dashboard_operations.Operations(collector)
        self.enrollment = enrollment
        self.authorization = f"Bearer {token}".encode("ascii")
        self.connections = threading.BoundedSemaphore(32)
        super().__init__(address, DashboardHandler)

    def enroll(self, data):
        if self.collector.demo or self.enrollment is None:
            raise dashboard_operations.OperationError("El alta de nodos está desactivada.", 403)
        result = self.enrollment.perform(data)
        if result["status"] == "registered":
            self.collector.request_refresh(queue=True)
        return result

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()


def serve(port, demo, inventory, identity_options, demo_size=None, *, enrollment=None):
    if not 1 <= port <= 65535:
        raise SystemExit("El puerto debe estar entre 1 y 65535.")
    if demo_size is not None and not 1 <= demo_size <= 200:
        raise SystemExit("El número de nodos de la demo debe estar entre 1 y 200.")
    collector = Collector(demo, inventory, identity_options, demo_size)
    token = secrets.token_urlsafe(32)
    try:
        server = DashboardServer(("127.0.0.1", port), collector, token, enrollment)
    except OSError as exc:
        raise SystemExit(f"No se pudo iniciar el panel en el puerto {port}: {exc.strerror}") from exc
    with server:
        threading.Thread(target=collector.run, daemon=True).start()
        print(f"Lamo · http://127.0.0.1:{port}/#access={token}", flush=True)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            collector.stop.set()
            collector.wake.set()
