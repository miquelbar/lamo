"""Regression tests for the dashboard's local and remote trust boundaries."""

import http.client
import json
import subprocess
import sys
import threading
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import dashboard, dashboard_nodes, dashboard_operations, dashboard_security, dashboard_snapshot


class DashboardHTTPTests(unittest.TestCase):
    def setUp(self):
        self.collector = Mock()
        self.collector.payload.return_value = {"nodes": []}
        self.collector.crowdsec_activity.return_value = {"alerts": []}
        self.server = dashboard.DashboardServer(("127.0.0.1", 0), self.collector, "fixture-token")
        self.worker = threading.Thread(target=self.server.serve_forever)
        self.worker.start()
        self.addCleanup(self.close_server)
        self.origin = f"http://127.0.0.1:{self.server.server_port}"
        self.auth = {"Authorization": "Bearer fixture-token"}

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join()

    def request(self, method, path, headers=None, body=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            connection.request(method, path, body=body, headers=headers or {})
            response = connection.getresponse()
            return response.status, response.read()
        finally:
            connection.close()

    def test_api_checks_access_before_collection(self):
        paths = ("/api/errors?node=fixture&app=demo", "/api/status", "/api/fleet", "/api/crowdsec?node=fixture&window=24h")
        for path in paths:
            with self.subTest(path=path):
                self.assertEqual(self.request("GET", path)[0], 401)
        self.assertEqual(self.request("POST", "/api/refresh", {"Origin": self.origin})[0], 401)
        self.assertEqual(self.collector.mock_calls, [])

    def test_error_requests(self):
        self.collector.http_errors.return_value = {"events": []}
        for query in ("app=../demo", "app=demo&event=123", "app=demo%3B"):
            self.assertEqual(self.request("GET", "/api/errors?node=fixture&" + query, self.auth)[0], 400)
        self.collector.http_errors.assert_not_called()
        self.assertEqual(self.request("GET", "/api/errors?node=fixture&app=demo", self.auth)[0], 200)
        self.collector.http_errors.assert_called_once_with("fixture", "demo", "")

    def test_authorized_same_origin_requests(self):
        self.assertEqual(self.request("GET", "/api/fleet", self.auth)[0], 200)
        self.collector.request_refresh.assert_called_once_with(first_only=True)
        self.assertEqual(self.request("GET", "/api/crowdsec?node=fixture&window=24h", self.auth)[0], 200)
        self.collector.crowdsec_activity.assert_called_once_with("fixture", "24h")
        self.assertEqual(self.request("POST", "/api/refresh", {**self.auth, "Origin": self.origin})[0], 202)

    def test_refuses_foreign_authority_and_site(self):
        self.assertEqual(self.request("GET", "/api/fleet", {**self.auth, "Host": "example.invalid"})[0], 403)
        self.assertEqual(self.request("GET", "/api/fleet", {**self.auth, "Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.request("POST", "/api/refresh", {**self.auth, "Origin": "http://example.invalid"})[0], 403)
        self.assertEqual(self.collector.mock_calls, [])

    def test_application_operations_require_a_token_and_same_origin(self):
        body = json.dumps({"action": "deploy", "node": "vps-example", "name": "demo-app"})
        path = "/api/operations"
        origin = {"Origin": self.origin, "Content-Type": "application/json"}
        self.assertEqual(self.request("GET", path)[0], 401)
        self.assertEqual(self.request("POST", path, origin, body)[0], 401)
        self.assertEqual(self.request("POST", path, self.auth, body)[0], 403)
        self.collector.demo = True
        self.assertEqual(self.request("POST", path, {**self.auth, **origin}, body)[0], 403)
        self.collector.inventory.assert_not_called()

    def test_node_enrollment_requires_same_origin_authorization_and_live_mode(self):
        body = '{"action":"add"}'
        path = "/api/nodes"
        origin = {"Origin": self.origin, "Content-Type": "application/json"}
        self.server.enrollment = Mock()
        self.assertEqual(self.request("POST", path, origin, body)[0], 401)
        self.assertEqual(self.request("POST", path, self.auth, body)[0], 403)
        self.collector.demo = True
        self.assertEqual(self.request("POST", path, {**self.auth, **origin}, body)[0], 403)
        self.server.enrollment.perform.assert_not_called()
        self.collector.demo = False
        self.server.enrollment.perform.return_value = {"status": "registered"}
        self.assertEqual(self.request("POST", path, {**self.auth, **origin}, body)[0], 200)
        self.server.enrollment.perform.assert_called_once_with({"action": "add"})
        self.collector.request_refresh.assert_called_once_with(queue=True)


class EnrollmentTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.known_hosts = Path(folder.name) / "known_hosts"
        self.register = Mock(side_effect=lambda *args, before_save: before_save() if before_save else None)
        self.enrollment = dashboard_nodes.Enrollment(lambda _: [], self.register, lambda *_: [], self.known_hosts)
        self.request = {"action": "check", "name": "vps-demo", "host": "vps.example.net", "user": "admin", "port": 2245}
        self.unknown = subprocess.CompletedProcess([], 255, "", "No ED25519 host key is known for [vps.example.net]:2245")
        self.connected = subprocess.CompletedProcess([], 0, "LAMO_NODE_SSH\n", "")
        self.key = "dGVzdC1rZXk="
        self.fingerprint = self.enrollment.fingerprint(self.key)
        self.scan = subprocess.CompletedProcess([], 0, f"vps.example.net ssh-ed25519 {self.key}\n", "")

    def test_unknown_key_requires_fingerprint_before_any_write(self):
        with patch.object(dashboard_security, "run_ssh", return_value=self.unknown):
            self.assertEqual(self.enrollment.perform(self.request)["status"], "fingerprint_required")
        with patch.object(dashboard_security, "run_ssh", side_effect=[self.unknown, self.scan]):
            with self.assertRaisesRegex(dashboard_operations.OperationError, "no coincide"):
                self.enrollment.perform(dict(self.request, action="add", fingerprint="SHA256:" + "a" * 43))
        self.register.assert_not_called()
        self.assertFalse(self.known_hosts.exists())

    def test_check_pins_nothing_and_add_reverifies_before_saving(self):
        with patch.object(dashboard_security, "run_ssh", side_effect=[self.unknown, self.scan, self.connected]):
            result = self.enrollment.perform(dict(self.request, fingerprint=self.fingerprint))
        self.assertEqual(result, {"status": "verified", "bover": False})
        self.register.assert_not_called()
        self.assertFalse(self.known_hosts.exists())
        with patch.object(dashboard_security, "run_ssh", side_effect=[self.unknown, self.scan, self.connected]):
            result = self.enrollment.perform(dict(self.request, action="add", fingerprint=self.fingerprint))
        self.assertEqual(result, {"status": "registered", "name": "vps-demo", "bover": False})
        self.assertIn(f"[vps.example.net]:2245 ssh-ed25519 {self.key}", self.known_hosts.read_text())
        self.register.assert_called_once()

    def test_changed_key_cannot_be_overwritten(self):
        changed = subprocess.CompletedProcess([], 255, "", "REMOTE HOST IDENTIFICATION HAS CHANGED")
        with patch.object(dashboard_security, "run_ssh", return_value=changed) as run:
            with self.assertRaisesRegex(dashboard_operations.OperationError, "clave del servidor cambió"):
                self.enrollment.perform(dict(self.request, action="add", fingerprint=self.fingerprint))
        self.register.assert_not_called()
        run.assert_called_once()

    def test_inventory_conflict_does_not_pin_a_new_key(self):
        self.register.side_effect = ValueError("Ya existe un nodo con ese nombre.")
        with patch.object(dashboard_security, "run_ssh", side_effect=[self.unknown, self.scan, self.connected]):
            with self.assertRaisesRegex(dashboard_operations.OperationError, "Ya existe"):
                self.enrollment.perform(dict(self.request, action="add", fingerprint=self.fingerprint))
        self.assertFalse(self.known_hosts.exists())

    def test_invalid_connection_fields_never_reach_ssh(self):
        with patch.object(dashboard_security, "run_ssh") as run:
            for fields in ({"host": "-F"}, {"host": "https://vps.example.net"}, {"user": "a@b"},
                           {"port": True}, {"name": "../demo"}, {"runtime": "shell"}):
                with self.subTest(fields=fields), self.assertRaises(dashboard_operations.OperationError):
                    self.enrollment.perform({**self.request, **fields})
            run.assert_not_called()


class DashboardOperationTests(unittest.TestCase):
    def setUp(self):
        self.collector = Mock(demo=False)
        self.collector.inventory.return_value = {"vps-example": {}}
        self.operations = dashboard_operations.Operations(self.collector)
        self.request = {"action": "deploy", "node": "vps-example", "name": "demo-app"}

    def finish(self, job):
        for _ in range(100):
            details = self.operations.detail(job["id"])
            if details["status"] != "running":
                return details
            time.sleep(0.01)
        self.fail("The dashboard operation did not finish")

    def test_duplicate_deploy_is_refused_and_health_failure_is_recoverable(self):
        ready = threading.Event()
        release = threading.Event()

        def ssh(_command, *, on_output, **_kwargs):
            on_output(b"LAMO_DASHBOARD_CONNECTED\nLAMO_STEP build running\nLAMO_ST")
            on_output(b"EP health running\nLAMO_STEP health protected\n")
            ready.set()
            release.wait(3)
            return subprocess.CompletedProcess([], 1, "[DEPLOYMENT FAILED] Target failed healthcheck", "")

        with (patch.object(dashboard_security, "ssh_command"),
              patch.object(dashboard_security, "run_ssh", side_effect=ssh)):
            job = self.operations.start(self.request)
            try:
                self.assertTrue(ready.wait(2))
                self.assertEqual(self.operations.detail(job["id"])["step"], "health")
                with self.assertRaises(dashboard_operations.OperationError) as error:
                    self.operations.start(self.request)
                self.assertEqual(error.exception.status, 409)
            finally:
                release.set()
            result = self.finish(job)
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["recovery"], {"step": "health", "status": "protected"})
        self.assertIn("failed healthcheck", result["error"])

    def test_public_failure_retries_only_the_url(self):
        release = {"domain": "demo.example.net", "healthcheck": "/health", "commit": "1a2b3c4", "slot": "green"}
        response = subprocess.CompletedProcess([], 0, "LAMO_RELEASE " + json.dumps(release), "")
        with (patch.object(dashboard_security, "ssh_command", return_value=[]),
              patch.object(dashboard_security, "run_ssh", return_value=response) as ssh,
              patch.object(dashboard_operations, "_public_http", side_effect=[503, 503, 503, 200]),
              patch.object(dashboard_operations, "PUBLIC_RETRY_DELAYS", (0, 0, 0))):
            job = self.finish(self.operations.start(self.request))
            self.assertEqual(job["status"], "warning")
            self.assertEqual(job["release"]["url"], "https://demo.example.net")
            again = self.finish(self.operations.start({"action": "retry", "operation": job["id"]}))
        self.assertEqual(again["action"], "verify")
        self.assertEqual(again["status"], "success")
        self.assertEqual(again["release"]["http_status"], 200)
        self.assertEqual(ssh.call_count, 2)

    def test_public_verification_never_connects_to_private_addresses(self):
        with (patch.object(dashboard_operations.socket, "getaddrinfo", return_value=[
            (2, 1, 6, "", ("127.0.0.1", 443)),
            (2, 1, 6, "", ("192.168.1.1", 443)),
        ]), patch.object(dashboard_operations.socket, "create_connection") as connect):
            with self.assertRaisesRegex(ValueError, "dirección IP pública"):
                dashboard_operations._public_http("demo.example.net", "/health")
            connect.assert_not_called()


class DashboardTelemetryTests(unittest.TestCase):
    def test_snapshot_projects_known_fields(self):
        raw = dashboard.demo_nodes()[0]
        raw["extra"] = "unused"
        decoded = dashboard_snapshot.decode(json.dumps(raw))
        self.assertEqual(decoded["domains"], sorted(raw["domains"]))
        self.assertNotIn("extra", decoded)

    def test_bad_snapshot_remains_local_to_the_node(self):
        raw = dashboard.demo_nodes()[0]
        cfg = {"ADMIN_USER": "fixture", "SERVER_IP": "192.0.2.1", "SSH_PORT": 22}

        def fetch(output):
            remote = subprocess.CompletedProcess([], 0, "LAMO_DASHBOARD_CONNECTED\n" + output, "")
            with patch.object(dashboard_security, "run_ssh", return_value=remote):
                return dashboard.fetch_node("fixture", cfg, lambda _: [], "")

        self.assertEqual(fetch(json.dumps(raw))["status"], "online")
        for value in ("invalid cpu reading", float("inf"), float("nan")):
            raw["host"]["cpu"] = value
            self.assertEqual(fetch(json.dumps(raw))["status"], "partial")
        raw["host"]["cpu"] = 20.0
        raw["fail2ban"] = []
        self.assertEqual(fetch(json.dumps(raw))["status"], "partial")

    def test_ssh_output_cap_counts_both_streams(self):
        command = [sys.executable, "-c", "import sys; sys.stdout.write('a'*12); sys.stderr.write('b'*12)"]
        result = dashboard_security.run_ssh(command, timeout=3, limit=24)
        self.assertEqual((len(result.stdout), len(result.stderr)), (12, 12))
        with self.assertRaises(dashboard_security.OutputLimitExceeded):
            dashboard_security.run_ssh(command, timeout=3, limit=23)

    def test_ssh_stdin_and_timeout(self):
        command = [sys.executable, "-c", "import sys; print(sys.stdin.read())"]
        result = dashboard_security.run_ssh(command, input_text="fixture", timeout=3)
        self.assertEqual(result.stdout.strip(), "fixture")
        with self.assertRaises(subprocess.TimeoutExpired):
            dashboard_security.run_ssh([sys.executable, "-c", "import time; time.sleep(2)"], timeout=0.1)

    def test_ssh_disables_inherited_forwarding_and_reuse(self):
        config = {"ADMIN_USER": "fixture", "SERVER_IP": "192.0.2.1", "SSH_PORT": 22}
        command = dashboard_security.ssh_command(config, lambda _: [], "true")
        for option in ("ClearAllForwardings=yes", "ForwardAgent=no", "ForwardX11=no", "ControlPath=none", "Tunnel=no"):
            self.assertIn(option, command)

    def test_crowdsec_decode_enforces_client_side_limit(self):
        body = json.dumps([{"id": index} for index in range(dashboard_security.LIMIT + 10)])
        self.assertEqual(len(dashboard_security.decode(body)), dashboard_security.LIMIT)


if __name__ == "__main__":
    unittest.main()
