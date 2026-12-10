"""Authenticated local background jobs for Bover application operations."""

import http.client
import ipaddress
import json
import re
import shlex
import socket
import ssl
import subprocess
import threading
import time
import uuid

from . import dashboard_security


DEPLOY_STEPS = ("connect", "git", "build", "health", "route", "finalize", "public")
STEPS = {
    "prepare": ("connect", "source", "inspect"),
    "create": ("connect", "register", *DEPLOY_STEPS[1:]),
    "deploy": DEPLOY_STEPS,
    "rollback": ("connect", "git", "build", "health", "route", "finalize", "public"),
    "verify": ("connect", "public"),
    "logs": ("connect", "logs"),
}
LOG_LIMIT = 48 * 1024
JOB_LIMIT = 24
RUNNING_LIMIT = 4
PUBLIC_RETRY_DELAYS = (0, 3, 8)
NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,31}")
SERVICE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}")
REPO = re.compile(r"git@github\.com:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\.git")
HOST = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}")
HEALTH_PATH = re.compile(r"/(?!/)[!-~]{0,511}")
CONNECTED = b"LAMO_DASHBOARD_CONNECTED"
STEP = re.compile(rb"LAMO_STEP ([a-z]+) (running|protected|recovering|recovered)")
TLS = ssl.create_default_context()


class OperationError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _field(data, key, pattern):
    value = data.get(key)
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise OperationError(f"Revisa el campo {key}.")
    return value


def _record(output, marker):
    line = next((line for line in reversed(output.splitlines()) if line.startswith(marker)), None)
    if line is None:
        raise ValueError("El nodo no devolvió el resultado esperado. Comprueba la versión de Bover.")
    value = json.loads(line[len(marker):])
    if not isinstance(value, dict):
        raise ValueError("Bover devolvió un resultado inválido.")
    return value


def _public_http(host, path):
    """Check a public HTTPS endpoint with normal certificate and hostname validation."""
    addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    public = list(dict.fromkeys(address[4][0] for address in addresses
                               if ipaddress.ip_address(address[4][0]).is_global
                               and not ipaddress.ip_address(address[4][0]).is_multicast))
    if not public:
        raise ValueError("El DNS aún no devuelve una dirección IP pública.")
    last_error = None
    for address in public[:3]:
        connection = http.client.HTTPSConnection(host, timeout=4, context=TLS)
        try:
            # Pin the resolved address for this request, while retaining the
            # original hostname for SNI, certificate verification and Host.
            with socket.create_connection((address, 443), timeout=4) as raw:
                with TLS.wrap_socket(raw, server_hostname=host) as verified:
                    connection.sock = verified
                    connection.request("GET", path, headers={"User-Agent": "Lamo dashboard", "Connection": "close"})
                    return connection.getresponse().status
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            connection.close()
    raise last_error


class Operations:
    def __init__(self, collector):
        self.collector = collector
        self.lock = threading.Lock()
        self.jobs = {}

    def list(self):
        with self.lock:
            return [self._summary(job) for job in reversed(self.jobs.values())]

    def _summary(self, job):
        return {key: value for key, value in job.items() if key not in {"request", "log", "pending"}}

    def detail(self, job_id):
        with self.lock:
            job = self.jobs.get(job_id)
            if job is None:
                raise OperationError("La ejecución ya no está disponible.", 404)
            return {**self._summary(job), "log": job["log"].decode(errors="replace")}

    def start(self, data):
        if self.collector.demo:
            raise OperationError("Las operaciones están desactivadas en modo demo.", 403)
        if not isinstance(data, dict):
            raise OperationError("Solicitud inválida.")
        with self.lock:
            request = self._request(data)
            node, name, action = (request[key] for key in ("node", "name", "action"))
            active = [job for job in self.jobs.values() if job["status"] == "running"]
            if any(job["node"] == node and job["name"] == name for job in active):
                raise OperationError("Ya hay una operación en curso para esta aplicación.", 409)
            if len(active) >= RUNNING_LIMIT:
                raise OperationError("Hay demasiadas operaciones en curso. Inténtalo en unos segundos.", 409)
            try:
                config = self.collector.inventory().get(node)
            except (OSError, ValueError, KeyError, TypeError):
                raise OperationError("No se pudo leer el inventario.", 503) from None
            if config is None:
                raise OperationError("El nodo ya no está en el inventario.", 404)
            if len(self.jobs) >= JOB_LIMIT:
                oldest = next(key for key, job in self.jobs.items() if job["status"] != "running")
                del self.jobs[oldest]
            job_id = uuid.uuid4().hex
            if action == "create":
                request.setdefault("registration", job_id)
            job = {"id": job_id, "node": node, "name": name, "action": action, "status": "running",
                   "step": "connect", "steps": STEPS[action], "started": int(time.time()),
                   "connected": False, "recovery": None, "prepared": None, "release": None,
                   "error": None, "request": request, "log": b"", "pending": b""}
            self.jobs[job_id] = job
            threading.Thread(target=self._run, args=(job, config), daemon=True).start()
            return self._summary(job)

    def _request(self, data):
        action = data.get("action")
        if action == "retry":
            job = self.jobs.get(_field(data, "operation", re.compile(r"[a-f0-9]{32}")))
            if job is None or job["status"] not in {"failed", "blocked", "warning", "uncertain"}:
                raise OperationError("La ejecución no está disponible para reintentar.", 409)
            if job["status"] == "warning":
                return {"action": "verify", "node": job["node"], "name": job["name"]}
            return dict(job["request"])
        if not isinstance(action, str) or action not in STEPS:
            raise OperationError("Operación desconocida.")
        if action == "create":
            source = self.jobs.get(_field(data, "source", re.compile(r"[a-f0-9]{32}")))
            if not source or source["action"] != "prepare" or source["status"] != "success":
                raise OperationError("Comprueba el repositorio antes de desplegar.", 409)
            domain = _field(data, "domain", HOST)
            port = data.get("port")
            if type(port) is not int or not 1 <= port <= 65535:
                raise OperationError("El puerto debe estar entre 1 y 65535.")
            path = _field(data, "healthcheck", HEALTH_PATH)
            prepared = source["prepared"]
            request = {**source["request"], "action": "create", "domain": domain, "port": port,
                       "healthcheck": path, "builder": prepared["builder"]}
            if prepared["builder"] == "compose":
                service = _field(data, "service", SERVICE)
                if service not in prepared["services"]:
                    raise OperationError("Selecciona un servicio detectado en el archivo Compose.")
                request["service"] = service
            return request
        request = {"action": action, "node": _field(data, "node", re.compile(r"[^\x00-\x1f\x7f]{1,120}")),
                   "name": _field(data, "name", NAME)}
        if action == "prepare":
            request["repo"] = _field(data, "repo", REPO)
            request["branch"] = _field(data, "branch", re.compile(r"[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}"))
        return request

    def _output(self, job, chunk):
        with self.lock:
            job["log"] = (job["log"] + chunk)[-LOG_LIMIT:]
            parts = (job["pending"] + chunk).split(b"\n")
            job["pending"] = parts.pop()[-256:]
            for line in parts:
                if line == CONNECTED:
                    job["connected"] = True
                    if job["action"] == "logs":
                        job["step"] = "logs"
                match = STEP.fullmatch(line)
                if match:
                    step, event = (part.decode() for part in match.groups())
                    if step in job["steps"] and job["steps"].index(step) >= job["steps"].index(job["step"]):
                        job["step"] = step
                        if event != "running":
                            job["recovery"] = {"step": step, "status": event}

    def _run(self, job, config):
        request = job["request"]
        action = job["action"]
        args = ["sudo", "-n", "-u", "bover", "/usr/local/bin/bover", "dashboard-app", action, job["name"]]
        for field in ("repo", "branch", "domain", "port", "healthcheck", "builder", "registration", "service"):
            if field in request:
                args.extend((f"--{field}", str(request[field])))
        command = "printf 'LAMO_DASHBOARD_CONNECTED\\n'; exec " + shlex.join(args)
        result_status = "failed"
        error = None
        try:
            ssh = dashboard_security.ssh_command(config, self.collector.identity_options, command)
            timeout = 130 if action == "prepare" else 25 if action in {"logs", "verify"} else 3600
            result = dashboard_security.run_ssh(ssh, timeout=timeout, limit=LOG_LIMIT,
                                                on_output=lambda chunk: self._output(job, chunk))
            if result.returncode:
                error = self._failure_message(result)
                if job["connected"] and action in {"create", "deploy", "rollback"} and result.returncode in {129, 130, 137, 143, 255}:
                    result_status = "uncertain"
            elif action == "prepare":
                prepared = _record(result.stdout, "LAMO_SOURCE ")
                if prepared.get("status") == "key_required":
                    slug = request["repo"].removeprefix("git@github.com:").removesuffix(".git")
                    key = prepared.get("key")
                    if not isinstance(key, str) or not re.fullmatch(r"ssh-ed25519 [A-Za-z0-9+/=]+(?: [ -~]*)?", key[:300]):
                        raise ValueError("Bover no devolvió una clave pública válida.")
                    error = "Autoriza la clave de despliegue en GitHub y vuelve a comprobar el repositorio."
                    result_status = "blocked"
                    job["prepared"] = {"key": key[:300], "settings_url": f"https://github.com/{slug}/settings/keys"}
                else:
                    if (prepared.get("builder") not in {"dockerfile", "compose"} or type(prepared.get("port")) is not int
                            or not 1 <= prepared["port"] <= 65535 or not isinstance(prepared.get("healthcheck"), str)):
                        raise ValueError("Bover devolvió una configuración inválida.")
                    services = prepared.get("services", [])
                    if (not isinstance(services, list)
                            or not all(isinstance(service, str) and SERVICE.fullmatch(service) for service in services)
                            or (prepared["builder"] == "compose" and not services)):
                        raise ValueError("Bover no devolvió los servicios válidos de Compose.")
                    job["prepared"] = {key: prepared.get(key) for key in ("builder", "port", "healthcheck", "commit")}
                    job["prepared"]["services"] = services
                    result_status = "success"
            elif action == "logs":
                result_status = "success"
            else:
                release = _record(result.stdout, "LAMO_RELEASE ")
                result_status, error = self._verify(job, release)
        except subprocess.TimeoutExpired:
            error = "La conexión SSH agotó el tiempo. Actualiza la flota antes de repetir una operación sobre la app."
            if job["connected"] and action in {"create", "deploy", "rollback"}:
                result_status = "uncertain"
        except (OSError, ValueError, TypeError, KeyError) as exc:
            error = dashboard_security.text(str(exc), 300) or "No se pudo completar la operación."
        finally:
            with self.lock:
                job.update(status=result_status, error=error, finished=int(time.time()))
            if action in {"create", "deploy", "rollback", "verify"}:
                self.collector.request_refresh()

    @staticmethod
    def _failure_message(result):
        lines = (result.stdout + "\n" + result.stderr).splitlines()
        for line in reversed(lines):
            if line.startswith(("ERROR:", "[DEPLOYMENT FAILED]", "fatal:", "ssh:", "sudo:")):
                return dashboard_security.text(line, 320)
            if "already running in another process" in line:
                return "Bover ya tiene un despliegue en curso para esta app."
        if "Host key verification failed" in result.stderr:
            return "La clave SSH del servidor debe estar verificada en este equipo."
        if "Permission denied" in result.stderr:
            return "SSH rechazó la clave. Comprueba el acceso del usuario al nodo."
        return f"Bover terminó con código {result.returncode}. Consulta el registro."

    def _verify(self, job, release):
        host = _field(release, "domain", HOST)
        path = _field(release, "healthcheck", HEALTH_PATH)
        with self.lock:
            job.update(step="public", release={"url": f"https://{host}", "path": path,
                                               "commit": dashboard_security.text(release.get("commit"), 64),
                                               "slot": dashboard_security.text(release.get("slot"), 8),
                                               "http_status": None})
        for delay in PUBLIC_RETRY_DELAYS:
            time.sleep(delay)
            try:
                status = _public_http(host, path)
                with self.lock:
                    job["release"] = {**job["release"], "http_status": status}
                if 200 <= status < 300:
                    return "success", None
                error = f"La comprobación pública recibió HTTP {status} en {path}."
            except socket.gaierror:
                error = "El dominio todavía no resuelve por DNS."
            except ssl.SSLCertVerificationError:
                error = "El certificado TLS todavía no es válido para este dominio."
            except ValueError as exc:
                error = str(exc)
            except (OSError, http.client.HTTPException):
                error = "La URL pública todavía no responde por HTTPS."
            with self.lock:
                job["public_attempt"] = job.get("public_attempt", 0) + 1
        return "warning", error
