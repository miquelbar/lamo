"""Verify SSH access and register a node from the local dashboard."""

import base64
import fcntl
import hashlib
import ipaddress
import os
import re
import subprocess
import tempfile
import threading
from pathlib import Path

from . import dashboard_security
from .dashboard_operations import OperationError


PROBE = (
    "printf 'LAMO_NODE_SSH\\n'; if sudo -n -u bover /usr/local/bin/bover --help >/dev/null 2>&1; "
    "then printf 'LAMO_NODE_BOVER\\n'; fi"
)
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
FINGERPRINT = re.compile(r"SHA256:[A-Za-z0-9+/]{43}")
KEY_TYPE = re.compile(r"(?:ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(?:256|384|521))")


def node_fields(data):
    if not isinstance(data, dict):
        raise OperationError("Solicitud inválida.")
    name = data.get("name")
    host = data.get("host")
    port = data.get("port")
    user = data.get("user")
    runtime = data.get("runtime", "docker")
    supplied = data.get("fingerprint", "")
    if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", name):
        raise OperationError("El nombre admite hasta 32 letras minúsculas, números o guiones.")
    if not isinstance(user, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,31}", user):
        raise OperationError("Indica un usuario SSH válido.")
    if type(port) is not int or not 1 <= port <= 65535:
        raise OperationError("El puerto SSH debe estar entre 1 y 65535.")
    if runtime not in ("docker", "podman"):
        raise OperationError("Selecciona Docker o Podman.")
    if not isinstance(host, str) or not host or len(host) > 253:
        raise OperationError("Indica una IP o un dominio válido.")
    try:
        # OpenSSH's known_hosts endpoint must be unambiguous. Scoped IPv6 uses % in option syntax.
        if "%" in host:
            raise ValueError
        host = str(ipaddress.ip_address(host))
    except ValueError:
        host = host.lower().rstrip(".")
        if not all(DNS_LABEL.fullmatch(label) for label in host.split(".")):
            raise OperationError("Indica una IP o un dominio válido.") from None
    if not isinstance(supplied, str) or (supplied and not FINGERPRINT.fullmatch(supplied)):
        raise OperationError("La huella debe tener el formato SHA256 de OpenSSH.")
    return name, host, port, user, runtime, supplied


class Enrollment:
    def __init__(self, identity_options, register, known_keys, known_hosts=None):
        self.identity_options = identity_options
        self.register = register
        self.known_keys = known_keys
        self.known_hosts = Path(known_hosts) if known_hosts else Path.home() / ".ssh/known_hosts"
        self.slots = threading.BoundedSemaphore(2)

    def perform(self, data):
        if not isinstance(data, dict) or data.get("action") not in ("check", "add"):
            raise OperationError("Operación de alta desconocida.")
        name, host, port, user, runtime, fingerprint = node_fields(data)
        if not self.slots.acquire(blocking=False):
            raise OperationError("Hay otras comprobaciones SSH en curso. Inténtalo en unos segundos.", 409)
        try:
            config = {"SERVER_IP": host, "SSH_PORT": port, "ADMIN_USER": user}
            result, key = self.verify(config, fingerprint)
            if result["status"] != "verified" or data["action"] == "check":
                return result
            try:
                self.register(
                    name, host, port, user, runtime,
                    before_save=(lambda: self.pin(host, port, key)) if key else None,
                )
            except OperationError:
                raise
            except ValueError as exc:
                raise OperationError(str(exc), 409) from None
            except OSError:
                raise OperationError("No se pudo guardar el inventario. Revisa los permisos de nodes.json y vuelve a intentarlo.", 500) from None
            return dict(result, status="registered", name=name)
        except subprocess.TimeoutExpired:
            raise OperationError("SSH agotó el tiempo. Revisa la dirección, el puerto y la conectividad.", 504) from None
        except (OSError, dashboard_security.OutputLimitExceeded):
            raise OperationError("No se pudo completar la comprobación SSH desde este equipo.", 502) from None
        finally:
            self.slots.release()

    def verify(self, config, fingerprint):
        command = dashboard_security.ssh_command(config, self.identity_options, PROBE)
        command[1:1] = ["-o", "CheckHostIP=no", "-o", "VerifyHostKeyDNS=no"]
        result = dashboard_security.run_ssh(command, timeout=9, limit=8192)
        key = None
        if result.returncode and "REMOTE HOST IDENTIFICATION HAS CHANGED" in result.stderr:
            raise OperationError("La clave del servidor cambió. Comprueba el cambio desde la consola del proveedor y actualiza known_hosts.", 409)
        if result.returncode and "host key is known" in result.stderr:
            if not fingerprint:
                return {"status": "fingerprint_required"}, None
            host, port = config["SERVER_IP"], config["SSH_PORT"]
            key = self.scan(host, port, fingerprint)
            with tempfile.NamedTemporaryFile(mode="w", encoding="ascii") as trusted:
                trusted.write(self.host_line(host, port, key))
                trusted.flush()
                command[1:1] = ["-o", f'UserKnownHostsFile="{trusted.name}"', "-o", "GlobalKnownHostsFile=none"]
                result = dashboard_security.run_ssh(command, timeout=9, limit=8192)
        elif fingerprint and not result.returncode:
            # When SSH already trusts this host, honor an explicitly supplied fingerprint too.
            host, port = config["SERVER_IP"], config["SSH_PORT"]
            if not any(self.fingerprint(key_data) == fingerprint for _, key_data in self.known_keys(host, port)):
                raise OperationError("La huella indicada no coincide con la clave guardada en known_hosts.", 409)

        if result.returncode or "LAMO_NODE_SSH" not in result.stdout.splitlines():
            if "Permission denied" in result.stderr:
                raise OperationError("El servidor rechazó la clave SSH. Revisa el usuario y la identidad de tu equipo.", 409)
            raise OperationError("No se pudo verificar el acceso SSH. Comprueba la red, el puerto y la identidad del servidor.", 502)
        return {"status": "verified", "bover": "LAMO_NODE_BOVER" in result.stdout.splitlines()}, key

    @staticmethod
    def fingerprint(encoded):
        try:
            key = base64.b64decode(encoded, validate=True)
        except ValueError:
            return None
        return "SHA256:" + base64.b64encode(hashlib.sha256(key).digest()).decode().rstrip("=")

    def scan(self, host, port, fingerprint):
        result = dashboard_security.run_ssh(
            ["ssh-keyscan", "-T", "4", "-p", str(port), "-t", "ed25519,ecdsa,rsa", "--", host],
            timeout=8, limit=16384,
        )
        for line in result.stdout.splitlines():
            fields = line.split()
            if len(fields) == 3 and KEY_TYPE.fullmatch(fields[1]) and self.fingerprint(fields[2]) == fingerprint:
                return fields[1], fields[2]
        raise OperationError("La huella indicada no coincide con ninguna clave presentada por el servidor.", 409)

    def pin(self, host, port, key):
        try:
            self.known_hosts.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            fd = os.open(self.known_hosts, os.O_APPEND | os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "a", encoding="ascii") as out:
                fcntl.flock(out, fcntl.LOCK_EX)
                current = self.known_keys(host, port)
                if key in current:
                    return
                if current:
                    raise OperationError("La clave se modificó durante el alta. Revisa known_hosts y vuelve a comprobar la conexión.", 409)
                out.write("\n" + self.host_line(host, port, key))
        except OSError:
            raise OperationError("No se pudo guardar la clave verificada. Revisa los permisos de ~/.ssh/known_hosts.", 500) from None

    @staticmethod
    def host_line(host, port, key):
        endpoint = host if port == 22 else f"[{host}]:{port}"
        return f"{endpoint} {key[0]} {key[1]}\n"
