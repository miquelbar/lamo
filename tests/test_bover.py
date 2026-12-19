#!/usr/bin/env python3
"""
Unit tests for Bover (Es Bover) Server Cattle Daemon & Runtime Worker.
Tests Caddyfile generation, byte conversions, environment isolation,
and SQLite metrics initialization.
"""

import sys
import io
from contextlib import redirect_stdout
import os
import json
import sqlite3
import stat
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from threading import Event
from unittest.mock import patch, MagicMock

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

# Import bover module
import importlib.util
spec = importlib.util.spec_from_file_location("bover", str(BASE_DIR / "scripts" / "bover-cli.py"))
bover_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bover_mod)


class TestOperatorMonitoring(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.telegram = MagicMock(return_value=True)
        self.config = {"domain": "demo.example.net", "redirects": "www.example.net, DEMO.example.net"}
        self.feed = MagicMock(return_value={bover_mod.ipaddress.ip_address("192.0.2.1")})
        self.resolve = MagicMock(return_value=[(None, None, None, None, ("192.0.2.1", 443))])
        patches = patch.multiple(bover_mod, APPS_DIR=root, DB_PATH=root / "stats.db",
                                 send_telegram=self.telegram, operator_ips=self.feed,
                                 iter_valid_app_configs=lambda: [("demo", None, self.config)],
                                 cloudflare_ranges=lambda now: [bover_mod.ipaddress.ip_network("192.0.2.0/24")])
        patches.start()
        self.addCleanup(patches.stop)
        dns = patch.object(bover_mod.socket, "getaddrinfo", self.resolve)
        dns.start()
        self.addCleanup(dns.stop)
        bover_mod.init_db()
        (root / ".watchdog.json").write_text('{"enabled":true}')

    def test_only_proxy_addresses_trigger_feed_fetch(self):
        self.resolve.return_value = [(None, None, None, None, ("198.51.100.1", 443))]
        self.config["cloudflare_proxy_cidrs"] = ["192.0.2.0/24"]
        bover_mod.sample_operator_blocks(1000)
        self.feed.assert_not_called()
        self.telegram.assert_not_called()
        bover_mod._get_watchdog_config_path().unlink()
        self.resolve.reset_mock()
        bover_mod.sample_operator_blocks(1120)
        self.resolve.assert_not_called()

    def test_combined_alert_partial_data_recovery_and_retry(self):
        self.telegram.side_effect = [False, True, False, True]
        bover_mod.sample_operator_blocks(1000)
        self.assertEqual(self.feed.call_count, 5)
        bover_mod.sample_operator_blocks(1120)
        bover_mod.sample_operator_blocks(1240)
        self.assertEqual(self.telegram.call_count, 2)
        message = self.telegram.call_args.args[0]
        self.assertIn("www.example.net", message)
        self.assertEqual(message.count("demo.example.net"), 1)
        self.assertIn("Movistar", message)
        self.assertNotIn("192.0.2.1", message)
        self.feed.side_effect = lambda key, now: None if key == "digi" else set()
        bover_mod.sample_operator_blocks(1360)
        self.resolve.side_effect = OSError()
        bover_mod.sample_operator_blocks(1480)
        self.assertEqual(self.telegram.call_count, 2)
        self.resolve.side_effect = None
        self.feed.side_effect = lambda key, now: set()
        for stamp in (1600, 1720, 1840):
            bover_mod.sample_operator_blocks(stamp)
        self.assertEqual(self.telegram.call_count, 4)
        self.assertIn("FIN DEL AVISO", self.telegram.call_args.args[0])


class TestOperatorFeeds(unittest.TestCase):
    def test_stale_malformed_and_empty_lists(self):
        headers = {"Last-Modified": "Thu, 01 Jan 1970 00:16:40 GMT"}
        with patch.object(bover_mod, "public_list", return_value=("192.0.2.1\n", headers)) as fetch:
            self.assertEqual(len(bover_mod.operator_ips("digi", 1100)), 1)
            fetch.assert_called_once_with("https://hayahora.futbol/estado/blocked-digi.txt")
            self.assertIsNone(bover_mod.operator_ips("digi", 1800))
            fetch.return_value = ("invalid", headers)
            self.assertIsNone(bover_mod.operator_ips("digi", 1100))
            fetch.return_value = ("", headers)
            self.assertEqual(bover_mod.operator_ips("digi", 1100), set())


class TestHTTPDegradation(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        self.log = root / "gateway/logs/demo-access.log"
        self.log.parent.mkdir(parents=True)
        self.rotated = self.log.with_name("demo-access-2026-01-02T03-04-05.123-size.log.gz")
        (root / "demo").mkdir()
        (root / "demo/app.json").write_text('{"name":"demo","domain":"demo.example.net"}')
        self.config = root / ".watchdog.json"
        self.config.write_text('{"enabled":true}')
        self.telegram = MagicMock(return_value=True)
        patches = patch.multiple(bover_mod, APPS_DIR=root, GATEWAY_DIR=root / "gateway",
                                 DB_PATH=root / "stats.db", send_telegram=self.telegram)
        patches.start()
        self.addCleanup(patches.stop)
        bover_mod.init_db()

    def entry(self, ts, status=503):
        return json.dumps({"ts": ts, "status": status, "request": {"uri": "/private?key=secret"}}) + "\n"

    def test_rotation_threshold_deduplication_and_recovery(self):
        import gzip
        with gzip.open(self.rotated, "wt") as stream:
            stream.write(self.entry(730) + self.entry(790))
        self.log.write_text(self.entry(801, 404) + self.entry(840, 200) + self.entry(1010))
        bover_mod.sample_visits_metrics(1000)
        self.telegram.assert_not_called()
        # The third error occurs between samples. At 1120 only one is still in the last five minutes.
        bover_mod.sample_visits_metrics(1120)
        self.telegram.assert_called_once()
        message = self.telegram.call_args.args[0]
        self.assertIn("3 respuestas 5xx", message)
        self.assertNotIn("secret", message)
        with bover_mod.get_db() as db:
            self.assertEqual(db.execute("SELECT requests_total,req_5xx FROM app_visits WHERE timestamp=1120").fetchone(), (5, 3))
        bover_mod.init_db()
        bover_mod.sample_visits_metrics(1240)
        self.telegram.assert_called_once()
        self.rotated.write_bytes(b"broken")
        bover_mod.sample_visits_metrics(1360)
        self.telegram.assert_called_once()
        self.rotated.unlink()
        bover_mod.sample_visits_metrics(1480)
        bover_mod.sample_visits_metrics(1600)
        self.assertEqual(self.telegram.call_count, 2)
        self.assertIn("FIN DE DEGRADACIÓN", self.telegram.call_args.args[0])
        self.log.write_text(self.entry(1610) * 3)
        bover_mod.sample_visits_metrics(1720)
        self.assertEqual(self.telegram.call_count, 3)

    def test_opt_in_and_retry(self):
        self.log.write_text(self.entry(990) * 3)
        self.config.unlink()
        bover_mod.sample_visits_metrics(1000)
        self.telegram.assert_not_called()
        self.config.write_text('{"enabled":true}')
        self.telegram.side_effect = [False, True, False, True]
        for now in (1001, 1121, 1241, 1361, 1481, 1601):
            bover_mod.sample_visits_metrics(now)
        self.assertEqual(self.telegram.call_count, 4)
        messages = [call.args[0] for call in self.telegram.call_args_list]
        self.assertEqual(messages[0], messages[1])
        self.assertEqual(messages[2], messages[3])
        self.assertIn("FIN DE DEGRADACIÓN", messages[3])

    def test_independent_apps_and_no_historical_replay(self):
        bover_mod.check_http_degradation("demo", [100, 120, 130], 1000)
        self.telegram.assert_not_called()
        for app in ("demo", "store"):
            bover_mod.check_http_degradation(app, [1010, 1020, 1030], 1100)
        self.assertEqual(self.telegram.call_count, 2)
        bover_mod.check_http_degradation("store", [1350], 1400)
        self.assertEqual(self.telegram.call_count, 2)


class TestPortableManagedSecrets(unittest.TestCase):
    def test_backup_requires_a_hybrid_recipient_before_reading_the_secret(self):
        with patch.object(bover_mod, "decrypt_managed_secret") as decrypt:
            with self.assertRaisesRegex(ValueError, "hybrid age recipient"):
                bover_mod.manage_secrets("backup", "demo", "keyring", "age1classic")
        decrypt.assert_not_called()

    def test_backup_only_outputs_age_encryption(self):
        with (patch.object(bover_mod.shutil, "which", return_value="/usr/bin/age"),
              patch.object(bover_mod, "decrypt_managed_secret", return_value=b"synthetic fixture"),
              patch.object(bover_mod.subprocess, "run") as process):
            bover_mod.manage_secrets("backup", "demo", "keyring", "age1pq1qxyzz")
        process.assert_called_once_with(
            ["age", "--encrypt", "--armor", "--recipient", "age1pq1qxyzz"],
            input=b"synthetic fixture", check=True,
        )

    def test_restore_cannot_replace_an_existing_credential(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "store" / "keyring.cred"
            path.parent.mkdir()
            path.write_bytes(b"existing container")
            with (patch.object(bover_mod, "managed_secret_path", return_value=path),
                  patch.object(bover_mod, "load_app_config", return_value={"name": "demo"}),
                  patch.object(bover_mod, "get_or_create_app_user"),
                  patch.object(bover_mod.sys, "stdin", MagicMock()),
                  patch.object(bover_mod.subprocess, "run", return_value=MagicMock(stdout=b"new container")),
                  patch.object(bover_mod, "materialize_managed_secret") as materialize,
                  patch.object(bover_mod.os, "fchown")):
                bover_mod.sys.stdin.buffer.read.return_value = b"synthetic fixture"
                with self.assertRaises(FileExistsError):
                    bover_mod.manage_secrets("restore", "demo", "keyring")
            self.assertEqual(path.read_bytes(), b"existing container")
            self.assertEqual(list(path.parent.iterdir()), [path])
            materialize.assert_not_called()


class TestDeploymentLifecycle(unittest.TestCase):
    def test_interruption_after_reload_restores_previous_route_when_candidate_is_unhealthy(self):
        with tempfile.TemporaryDirectory() as temp:
            apps = Path(temp)
            name = "demo-app"
            routes = apps / "routes"
            routes.mkdir()
            route = routes / f"{name}.caddy"
            original_route = b"previous active route\n"
            route.write_bytes(original_route)
            applied_routes = []

            with (patch.object(bover_mod, "APPS_DIR", apps),
                  patch.object(bover_mod, "CONF_DIR", routes),
                  patch.object(bover_mod, "DB_PATH", apps / "test.db"),
                  patch.object(bover_mod, "DRAIN_SECONDS", 0),
                  patch.object(bover_mod, "get_or_create_app_user", return_value=("app_demo", 2001)),
                  patch.object(bover_mod, "run_healthcheck", side_effect=[True, False, True]),
                  patch.object(bover_mod, "reload_caddy", side_effect=lambda **_: applied_routes.append(route.read_bytes())),
                  patch.object(bover_mod, "run_cmd", return_value=""),
                  patch.object(bover_mod, "enable_app_systemd"),
                  patch.object(bover_mod, "notify_deploy_failed"),
                  patch.object(bover_mod, "notify_deploy_success"),
                  patch.object(bover_mod, "reconcile_app_permissions"),
                  patch.object(bover_mod, "refresh_docker_cache"),
                  redirect_stdout(io.StringIO())):
                bover_mod.save_app_config(name, {"domain": "demo.example.net", "port": 8080})
                bover_mod.save_app_state(name, {"active_slot": "blue", "commit": "1111111"})
                deploy_id = bover_mod.record_deployment_start(
                    name, "2222222", "", "green", "autodeploy", "demo.example.net",
                )
                bover_mod.save_deploy_journal(name, {
                    "phase": "switch_traffic", "current_slot": "blue", "target_slot": "green",
                    "triggered_by": "autodeploy", "commit": "2222222", "deploy_id": deploy_id,
                })
                with patch.object(bover_mod, "save_app_state", side_effect=SystemExit(143)):
                    with self.assertRaises(SystemExit):
                        bover_mod.deploy_app(name, resume=True)
                journal = bover_mod.load_deploy_journal(name)
                self.assertEqual(journal["phase"], "switch_traffic")
                self.assertEqual(bover_mod.load_app_state(name)["active_slot"], "blue")
                self.assertIn(b"demo-app-green:8080", applied_routes[-1])

                self.assertFalse(bover_mod.deploy_app(name, resume=True))
                self.assertEqual(applied_routes[-1], original_route)
                self.assertEqual(bover_mod.load_app_state(name)["active_slot"], "blue")
                self.assertEqual(bover_mod.load_deploy_journal(name)["deploy_id"], deploy_id)

                self.assertTrue(bover_mod.deploy_app(name, resume=True))
                self.assertEqual(bover_mod.load_app_state(name)["active_slot"], "green")
                self.assertIn(b"demo-app-green:8080", applied_routes[-1])
                self.assertEqual(list(routes.iterdir()), [route])
                with bover_mod.get_db() as conn:
                    self.assertEqual(conn.execute("SELECT id, status FROM deployments").fetchall(),
                                     [(deploy_id, "SUCCESS")])

    def test_interrupted_build_resumes_same_attempt_before_checking_health(self):
        with tempfile.TemporaryDirectory() as temp:
            apps = Path(temp)
            name = "demo-app"
            interrupted = True
            builds = 0

            def run(command, **_kwargs):
                nonlocal builds
                if isinstance(command, list) and command[6:8] == ["docker", "build"]:
                    builds += 1
                    if interrupted:
                        raise subprocess.CalledProcessError(143, command)
                return ""

            with (patch.object(bover_mod, "APPS_DIR", apps),
                  patch.object(bover_mod, "CONF_DIR", apps / "routes"),
                  patch.object(bover_mod, "DB_PATH", apps / "test.db"),
                  patch.object(bover_mod, "get_or_create_app_user", return_value=("app_demo", 2001)),
                  patch.object(bover_mod, "run_healthcheck", return_value=True) as health,
                  patch.object(bover_mod, "reload_caddy") as reload,
                  patch.object(bover_mod, "enable_app_systemd"),
                  patch.object(bover_mod, "notify_deploy_success"),
                  patch.object(bover_mod, "reconcile_app_permissions"),
                  patch.object(bover_mod, "refresh_docker_cache"),
                  patch.object(bover_mod, "run_cmd", side_effect=run)):
                bover_mod.save_app_config(name, {"domain": "demo.example.net", "port": 8080})
                (apps / name / "Dockerfile").write_text("FROM alpine\n")

                with redirect_stdout(io.StringIO()):
                    with self.assertRaises(SystemExit) as failure:
                        bover_mod.deploy_app(name, no_pull=True)
                    self.assertEqual(failure.exception.code, 143)
                    journal = bover_mod.load_deploy_journal(name)
                    self.assertEqual(journal["phase"], "build")
                    health.assert_not_called()
                    reload.assert_not_called()

                    interrupted = False
                    self.assertTrue(bover_mod.deploy_app(name, resume=True))

                self.assertEqual(builds, 2)
                health.assert_called_once()
                reload.assert_called_once()
                self.assertIsNone(bover_mod.load_deploy_journal(name))
                with bover_mod.get_db() as conn:
                    self.assertEqual(
                        conn.execute("SELECT id, status FROM deployments").fetchall(),
                        [(journal["deploy_id"], "SUCCESS")],
                    )

    def test_rollback_starts_the_retained_revision_and_keeps_it_active(self):
        with tempfile.TemporaryDirectory() as temp:
            apps = Path(temp)
            name = "demo-app"
            older, newer = "a" * 64, "b" * 64
            with (patch.object(bover_mod, "APPS_DIR", apps),
                  patch.object(bover_mod, "CONF_DIR", apps / "routes"),
                  patch.object(bover_mod, "DRAIN_SECONDS", 0),
                  patch.object(bover_mod, "DB_PATH", apps / "test.db"),
                  patch.object(bover_mod, "get_or_create_app_user", return_value=("app_demo", 2001)),
                  patch.object(bover_mod, "git_sync") as sync,
                  patch.object(bover_mod, "run_healthcheck", return_value=True) as health,
                  patch.object(bover_mod, "reload_caddy", side_effect=[RuntimeError("busy"), None]) as reload,
                  patch.object(bover_mod, "_dashboard_progress", True),
                  patch.object(bover_mod.time, "sleep"),
                  patch.object(bover_mod, "enable_app_systemd"),
                  patch.object(bover_mod, "notify_deploy_success"),
                  patch.object(bover_mod, "reconcile_app_permissions"),
                  patch.object(bover_mod, "refresh_docker_cache"),
                  patch.object(bover_mod, "run_cmd", return_value="") as command,
                  patch.object(bover_mod, "slot_container_ids",
                               side_effect=lambda _name, slot, _main: [older if slot == "blue" else newer])):
                bover_mod.save_app_config(name, {"domain": "demo.example.net", "port": 8080})
                bover_mod.save_app_state(name, {
                    "active_slot": "green", "container": "demo-app-green", "commit": "2222222",
                    "previous": {"slot": "blue", "container": "demo-app-blue", "commit": "1111111",
                                 "containers": [older], "port": 8081, "healthcheck": "/health"},
                })
                with redirect_stdout(io.StringIO()) as output:
                    self.assertTrue(bover_mod.rollback_app(name))
                self.assertIn("LAMO_STEP route recovered", output.getvalue())
                state = bover_mod.load_app_state(name)
                self.assertEqual((state["active_slot"], state["commit"]), ("blue", "1111111"))
                self.assertEqual(state["rollback_from"], "2222222")
                self.assertEqual(state["previous"]["containers"], [newer])
                self.assertIn("demo-app-blue:8081", (apps / "routes" / "demo-app.caddy").read_text())
                sync.assert_not_called()
                health.assert_called_with("demo-app-blue", 8081, "/health", timeout=30)
                self.assertEqual(reload.call_count, 2)
                command.assert_any_call(["docker", "start", "--", older])
                command.assert_any_call(["docker", "stop", "--", newer])
                self.assertFalse(any("build" in call.args[0] for call in command.call_args_list))


class TestAppEnvironment(unittest.TestCase):
    def test_atomically_updates_read_only_existing_environment(self):
        with tempfile.TemporaryDirectory() as temp:
            apps = Path(temp)
            app_dir = apps / "demo"
            app_dir.mkdir()
            env = app_dir / ".env"
            env.write_text("KEEP=original\n")
            env.chmod(0o400)
            with patch.object(bover_mod, "APPS_DIR", apps):
                bover_mod.manage_env("demo", set_vars=["KEY_FILE=/run/secrets/key"])
            self.assertIn("KEEP=original", env.read_text())
            self.assertIn("KEY_FILE=/run/secrets/key", env.read_text())
            self.assertEqual(stat.S_IMODE(env.stat().st_mode), 0o640)
            self.assertEqual(list(app_dir.iterdir()), [env])


class TestAppSourceConfiguration(unittest.TestCase):
    def test_attaching_repository_preserves_runtime_settings(self):
        with tempfile.TemporaryDirectory() as temp:
            apps = Path(temp)
            settings = {
                "name": "demo", "domain": "demo.example", "port": 8090,
                "wildcard_tls": {"provider": "dns"}, "mounted_secrets": [{"name": "keyring"}],
            }
            with patch.object(bover_mod, "APPS_DIR", apps):
                bover_mod.save_app_config("demo", settings)
                with patch.object(bover_mod, "setup_deploy_key_for_repo") as key, patch.object(bover_mod, "run_cmd") as git:
                    bover_mod.update_app_source("demo", "git@github.com:sample/demo.git", "main", "dockerfile", True)
                    key.assert_called_once_with("git@github.com:sample/demo.git", "demo")
                    git.assert_called_once_with("git ls-remote --exit-code git@github.com-demo:sample/demo.git refs/heads/main", capture=True)
                loaded = bover_mod.load_app_config("demo")
            self.assertEqual({key: loaded[key] for key in settings}, settings)
            self.assertEqual(loaded["builder"], "dockerfile")
            self.assertTrue(loaded["auto_deploy"])

    def test_repository_access_failure_leaves_existing_configuration_intact(self):
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(bover_mod, "APPS_DIR", Path(temp)):
                path = bover_mod.save_app_config("demo", {"name": "demo", "auto_deploy": False})
                before = path.read_bytes()
                with patch.object(bover_mod, "setup_deploy_key_for_repo", side_effect=SystemExit(1)):
                    with self.assertRaises(SystemExit):
                        bover_mod.update_app_source("demo", "git@github.com:sample/demo.git", "main", "dockerfile", True)
                self.assertEqual(path.read_bytes(), before)


class TestBoverCaddyGeneration(unittest.TestCase):
    def test_access_logs_can_exclude_credential_paths(self):
        paths = ["/app/sync/*", "/api/company-configs/*"]
        rule = bover_mod.generate_caddy_rule("demo", "demo.example", 8000, "demo-blue", access_log_skip_paths=paths)
        self.assertIn("@skip_sensitive_paths path /app/sync/* /api/company-configs/*", rule)
        self.assertIn("log_skip @skip_sensitive_paths", rule)
        self.assertIn("request>headers>Referer delete", rule)
        with self.assertRaises(ValueError):
            bover_mod.generate_caddy_rule("demo", "demo.example", 8000, "demo-blue", access_log_skip_paths=["/bad\npath"])

    def test_cloudflare_client_header_requires_a_proxy_address_match(self):
        cidrs = ["173.245.48.0/20", "2400:cb00::/32"]
        rule = bover_mod.generate_caddy_rule(
            "demo", "demo.example", 8000, "demo-blue", cloudflare_proxy_cidrs=cidrs)
        self.assertIn("@cloudflare remote_ip " + " ".join(cidrs), rule)
        self.assertIn("handle @cloudflare {", rule)
        self.assertEqual(rule.count("header_up X-Real-IP {http.request.header.CF-Connecting-IP}"), 1)
        self.assertIn("header_up X-Real-IP {remote_host}", rule.split("    handle {", 1)[1])
        with self.assertRaises(ValueError):
            bover_mod.generate_caddy_rule("demo", "demo.example", 8000, "demo-blue",
                                         cloudflare_proxy_cidrs=["173.245.48.0/20\nrespond 200"])

    def test_can_keep_security_headers_set_by_the_application(self):
        rule = bover_mod.generate_caddy_rule(
            "demo", "demo.example", 8000, "demo-blue", preserve_upstream_security_headers=True)
        self.assertIn("import tls-security", rule)
        self.assertNotIn("import security-headers", rule)

    def test_proxy_trust_uses_only_caddy_addresses_without_network_mask(self):
        network = {"Containers": {
            "app": {"Name": "demo-blue", "IPv4Address": "172.18.0.3/16"},
            "proxy": {"Name": bover_mod.CADDY_CONTAINER, "IPv4Address": "172.18.0.2/16", "IPv6Address": "fd00::2/64"},
        }}
        with patch.object(bover_mod, "docker_api_get", return_value=network):
            self.assertEqual(bover_mod.caddy_proxy_ips(), "172.18.0.2,fd00::2")
            network["Containers"]["proxy"]["IPv6Address"] = "invalid Prefix"
            self.assertEqual(bover_mod.caddy_proxy_ips(), "172.18.0.2")

    def test_generate_caddy_rule_structure(self):
        rule = bover_mod.generate_caddy_rule(
            name="demoapp",
            domain="demo.example.com",
            port=8080,
            target_host="demoapp-green"
        )

        # 1. Check domain block
        self.assertIn("demo.example.com {", rule)

        # 2. Check TLS & Security headers imports
        self.assertIn("import tls-security", rule)
        self.assertIn("import security-headers", rule)

        # 3. Check compression & JSON logging
        self.assertIn("encode zstd gzip", rule)
        self.assertIn("output file /var/log/caddy/demoapp-access.log", rule)
        self.assertIn("format json", rule)

        # 4. Check Reverse Proxy upstream & port
        self.assertIn("reverse_proxy demoapp-green:8080 {", rule)

        # 5. Check Server footprint removal headers
        self.assertIn("header_down -Server", rule)
        self.assertIn("header_down -X-Powered-By", rule)

    def test_wildcard_tls_uses_manifest_credential_reference(self):
        tls = {"wildcard": True, "provider": "cloudflare", "secret": "demo-dns"}
        rule = bover_mod.generate_caddy_rule(
            "demo", "example.com", 8080, "demo-blue", wildcard_tls=tls,
        )
        self.assertIn("example.com, *.example.com {", rule)
        self.assertIn("dns cloudflare {env.BOVER_DNS_DEMO_DNS}", rule)
        self.assertNotIn("import tls-security", rule)
        disabled = bover_mod.generate_caddy_rule(
            "demo", "example.com", 8080, "demo-blue",
            wildcard_tls={**tls, "wildcard": False},
        )
        self.assertNotIn("*.example.com", disabled)
        self.assertIn("import tls-security", disabled)

    def test_unprivileged_gateway_acl_uses_scoped_helper_and_enforces_denials(self):
        with patch.object(Path, "read_text", side_effect=PermissionError), \
             patch.object(bover_mod, "run_cmd", return_value='{"shared-dns": ["demo"]}') as helper:
            bover_mod.verify_gateway_secret_scope("demo", "shared-dns")
            helper.assert_called_once_with(
                ["sudo", "-n", "/usr/local/bin/bover-helper", "gateway-acl"], capture=True,
            )
            with self.assertRaisesRegex(ValueError, "not authorized"):
                bover_mod.verify_gateway_secret_scope("other", "shared-dns")
            helper.return_value = '{"shared-dns": null}'
            with self.assertRaisesRegex(ValueError, "not authorized"):
                bover_mod.verify_gateway_secret_scope("demo", "shared-dns")
            helper.side_effect = subprocess.CalledProcessError(1, ["bover-helper"])
            with self.assertRaises(subprocess.CalledProcessError):
                bover_mod.verify_gateway_secret_scope("demo", "demo-dns")

    def test_wildcard_tls_rejects_unsupported_provider_or_path(self):
        tls = {"wildcard": True, "provider": "cloudflare", "secret": "demo-dns"}
        for invalid in (
            {**tls, "provider": "unknown"},
            {**tls, "secret": "../another-secret"},
            {**tls, "secret": None},
        ):
            with self.subTest(config=invalid), self.assertRaises(ValueError):
                bover_mod.caddy_wildcard_config(invalid, "example.com")

    def test_managed_secret_mounts_are_scoped_and_read_only(self):
        self.assertEqual(
            bover_mod.resolve_secret_mounts({"mounted_secrets": ["keyring"]}, Path("/opt/apps/demo")),
            ["/run/bover/credentials/demo/keyring:/run/secrets/keyring:ro"],
        )
        with self.assertRaises(ValueError):
            bover_mod.resolve_secret_mounts({"mounted_secrets": ["../keyring"]}, Path("/opt/apps/demo"))
        with self.assertRaises(ValueError):
            bover_mod.resolve_secret_mounts({"mounted_secrets": ["keyring"]}, Path("/opt/apps/gateway"))

    def test_wildcard_dns_leaves_existing_records_untouched(self):
        manifest = {"domain": "example.com", "wildcard_tls": {
            "provider": "cloudflare", "secret": "demo-dns",
        }}
        zone = {"name": "example.com", "id": "a" * 32}
        record = {"type": "CNAME", "name": "*.example.com", "content": "example.com", "proxied": True}
        with tempfile.TemporaryDirectory() as temp_dir:
            credential = Path(temp_dir) / "token"
            credential.write_bytes(b"a" * 40)
            with patch.object(bover_mod, "load_app_config", return_value=manifest), patch.object(
                bover_mod, "managed_secret_path", return_value=credential,
            ), patch.object(bover_mod, "cloudflare_dns_request", side_effect=[
                [zone], [], record, [zone], [record], [zone], [{**record, "content": "other.example.com"}],
            ]) as request:
                bover_mod.apply_wildcard_dns("demo")
                bover_mod.apply_wildcard_dns("demo")
                with self.assertRaisesRegex(ValueError, "conflicting wildcard"):
                    bover_mod.apply_wildcard_dns("demo")
            writes = [call for call in request.call_args_list if call.args[1] == "POST"]
            self.assertEqual(len(writes), 1)
            self.assertEqual(writes[0].kwargs["payload"], {**record, "ttl": 1})

    def test_generate_caddy_rule_with_redirects(self):
        rule = bover_mod.generate_caddy_rule(
            name="myapp",
            domain="www.example.com",
            port=8080,
            target_host="myapp-blue",
            redirects=["example.com", "app.example.com"]
        )

        self.assertIn("example.com {\n    redir https://www.example.com{uri} permanent", rule)
        self.assertIn("app.example.com {\n    redir https://www.example.com{uri} permanent", rule)
        self.assertIn("www.example.com {", rule)
        self.assertIn("reverse_proxy myapp-blue:8080", rule)

    def test_resolve_app_volumes(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            app_dir = Path(tmp_dir) / "testapp"
            app_dir.mkdir(parents=True)
            (app_dir / "data").mkdir()

            # 1. Default convention: {app_dir}/data:/data
            vols = bover_mod.resolve_app_volumes({}, app_dir)
            self.assertEqual(vols, [f"{app_dir.resolve()}/data:/data"])

            # 2. Custom data_dir
            ext_dir = Path(tmp_dir) / "external_disk"
            vols = bover_mod.resolve_app_volumes({"data_dir": str(ext_dir)}, app_dir)
            self.assertEqual(vols, [f"{ext_dir.resolve()}:/data"])
            self.assertTrue(ext_dir.exists())

            # 3. Explicit volumes list
            vols = bover_mod.resolve_app_volumes({"volumes": ["/mnt/disk/data:/data", "/mnt/disk/media:/media"]}, app_dir)
            self.assertEqual(vols, ["/mnt/disk/data:/data", "/mnt/disk/media:/media"])


class TestEncryptedAppVolumes(unittest.TestCase):
    def config(self, app_dir, **changes):
        source = str(app_dir / "data")
        return {
            "_app_dir": app_dir,
            "volumes": [f"{source}:/data", f"{app_dir}/media:/media"],
            "encrypted_volumes": {source: "demo-data"},
        } | changes

    def test_only_declared_volume_requires_expected_luks2_mount(self):
        app_dir = Path("/opt/apps/demo")
        cfg = self.config(app_dir)
        for actual_name, uuid, ready in [
            ("demo-data", "CRYPT-LUKS2-test-demo-data", True),
            ("other-data", "CRYPT-LUKS2-test-other-data", False),
            ("demo-data", "LVM-test", False),
        ]:
            with self.subTest(actual_name=actual_name, uuid=uuid):
                with (patch.object(bover_mod, "run_cmd", return_value="253:1") as probe,
                      patch.object(Path, "read_text", side_effect=[actual_name, uuid])):
                    if ready:
                        self.assertEqual(bover_mod.resolve_app_volumes(cfg, app_dir), cfg["volumes"])
                    else:
                        with self.assertRaisesRegex(ValueError, "expected LUKS2"):
                            bover_mod.resolve_app_volumes(cfg, app_dir)
                self.assertEqual(probe.call_args.args[0][-1], str(app_dir / "data"))

    def test_mount_probe_requires_one_unique_device(self):
        for output, ready in [
            ("253:1\n253:1", True),
            ("253:1\n253:2", False),
            ("253:1\ninvalid", False),
            ("", False),
        ]:
            with self.subTest(output=output):
                with (patch.object(bover_mod, "run_cmd", return_value=output),
                      patch.object(Path, "read_text", side_effect=["demo-data", "CRYPT-LUKS2-test"]) as sysfs):
                    self.assertEqual(bover_mod.is_luks2_mount("/opt/apps/demo/data", "demo-data"), ready)
                    self.assertEqual(sysfs.call_count, 2 if ready else 0)

    def test_volume_cutover_excludes_other_app_operations(self):
        with tempfile.TemporaryDirectory() as temp:
            apps = Path(temp)
            (apps / "demo").mkdir()
            with patch.object(bover_mod, "APPS_DIR", apps):
                with bover_mod.app_volume_lock("demo", exclusive=True):
                    with self.assertRaisesRegex(ValueError, "operation is in progress"):
                        with bover_mod.app_volume_lock("demo"):
                            self.fail("Shared operation entered during cutover")
                (apps / "demo" / ".bover-volume-maintenance").write_text("fixture")
                with self.assertRaisesRegex(ValueError, "needs operator review"):
                    with bover_mod.app_volume_lock("demo"):
                        self.fail("Interrupted cutover did not block the operation")

    def test_start_stops_before_docker_when_volume_is_unmounted(self):
        app_dir = Path("/opt/apps/demo")
        cfg = self.config(app_dir)
        with (patch.object(bover_mod, "load_app_config", return_value=cfg),
              patch.object(bover_mod, "run_cmd", return_value="") as run):
            with self.assertRaisesRegex(ValueError, "expected LUKS2"):
                bover_mod.start_app("demo")
        run.assert_called_once()
        self.assertIn("findmnt", run.call_args.args[0])

    def test_config_reports_an_unavailable_mount_without_creating_data(self):
        with tempfile.TemporaryDirectory() as temp:
            apps = Path(temp).resolve()
            app_dir = apps / "demo"
            app_dir.mkdir()
            cfg = self.config(app_dir)
            cfg.pop("_app_dir")
            (app_dir / "app.json").write_text(json.dumps(cfg))
            output = io.StringIO()
            with (patch.object(bover_mod, "APPS_DIR", apps),
                  patch.object(bover_mod, "run_cmd", return_value=""),
                  redirect_stdout(output)):
                bover_mod.show_app_config("demo", as_json=True)
            self.assertEqual(json.loads(output.getvalue())["encrypted_volumes"], [
                {"source": str(app_dir / "data"), "mapper": "demo-data", "ready": False},
            ])
            self.assertFalse((app_dir / "data").exists())

    def test_rejects_encryption_for_an_unconfigured_bind_source(self):
        app_dir = Path("/opt/apps/demo")
        cfg = self.config(app_dir, encrypted_volumes={"/mnt/unrelated": "demo-data"})
        with patch.object(bover_mod, "run_cmd") as run:
            with self.assertRaisesRegex(ValueError, "configured bind source"):
                bover_mod.resolve_app_volumes(cfg, app_dir)
        run.assert_not_called()


class TestBoverByteParsingAndFormatting(unittest.TestCase):
    def test_parse_bytes(self):
        self.assertEqual(bover_mod.parse_bytes("1024B"), 1024)
        self.assertEqual(bover_mod.parse_bytes("1KB"), 1000)
        self.assertEqual(bover_mod.parse_bytes("1KiB"), 1024)
        self.assertEqual(bover_mod.parse_bytes("2.5MB"), int(2.5 * 1000 * 1000))
        self.assertEqual(bover_mod.parse_bytes("4GiB"), 4 * 1024 * 1024 * 1024)
        self.assertEqual(bover_mod.parse_bytes("invalid"), 0)

    def test_format_bytes(self):
        self.assertEqual(bover_mod.format_bytes(1024 * 500), "500.0 KB")
        self.assertEqual(bover_mod.format_bytes(1024 * 1024), "1.0 MB")
        self.assertEqual(bover_mod.format_bytes(1024 * 1024 * 1024 * 2), "2.00 GB")

    def test_format_table(self):
        headers = ["APP", "DOMAIN", "STATUS"]
        rows = [["my-app", "app.example.com", "running"]]
        hdr, sep, r_lines = bover_mod.format_table(headers, rows, max_width=80)
        self.assertIn("APP", hdr)
        self.assertIn("my-app", r_lines[0])
        self.assertEqual(len(hdr), len(sep))
        self.assertLessEqual(len(hdr), 80)


class TestBoverStateAndConfig(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.apps_dir = Path(self.test_dir.name) / "apps"
        self.apps_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.apps_dir / "stats.db"

    def tearDown(self):
        self.test_dir.cleanup()

    def test_app_config_and_state_io(self):
        app_name = "testservice"
        app_path = self.apps_dir / app_name
        app_path.mkdir(parents=True, exist_ok=True)

        config_data = {
            "name": app_name,
            "domain": "test.local",
            "port": 3000,
            "auto_deploy": True,
            "keep_versions": 5,
        }
        (app_path / "app.json").write_text(bover_mod.json.dumps(config_data))

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir):
            loaded_cfg = bover_mod.load_app_config(app_name)
            self.assertIsNotNone(loaded_cfg)
            self.assertEqual(loaded_cfg["port"], 3000)
            self.assertEqual(loaded_cfg["keep_versions"], 5)

            # Test state saving and loading
            sample_state = {
                "active_slot": "blue",
                "active_commit": "abc1234",
                "last_deploy": "2026-11-04T07:00:00Z"
            }
            bover_mod.save_app_state(app_name, sample_state)
            loaded_state = bover_mod.load_app_state(app_name)
            self.assertEqual(loaded_state["active_slot"], "blue")
            self.assertEqual(loaded_state["active_commit"], "abc1234")

    def test_add_app_computational_resource_limits(self):
        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "deploy_app"):
            # 1. Default resources
            bover_mod.add_app(
                name="defaultres",
                domain="default.local",
                port=8080
            )
            cfg_default = bover_mod.load_app_config("defaultres")
            self.assertEqual(cfg_default["cpu"], 0.5)
            self.assertEqual(cfg_default["memory"], "512m")

            # 2. Custom resources
            bover_mod.add_app(
                name="customres",
                domain="custom.local",
                port=8080,
                cpu=1.5,
                memory="1g"
            )
            cfg_custom = bover_mod.load_app_config("customres")
            self.assertEqual(cfg_custom["cpu"], 1.5)
            self.assertEqual(cfg_custom["memory"], "1g")

    def test_database_init(self):
        with patch.object(bover_mod, "DB_PATH", self.db_path):
            bover_mod.init_db()
            self.assertTrue(self.db_path.exists())

            # Verify tables were created
            conn = sqlite3.connect(self.db_path)
            cursor = conn.cursor()
            cursor.execute("SELECT name FROM sqlite_master WHERE type='table';")
            tables = [row[0] for row in cursor.fetchall()]
            conn.close()

            self.assertIn("deployments", tables)
            self.assertIn("metrics", tables)
            self.assertIn("app_disk_metrics", tables)
            self.assertIn("app_visits", tables)
            self.assertIn("cron_executions", tables)
            self.assertIn("cron_state", tables)
            self.assertIn("backup_retries", tables)
            self.assertIn("app_audits", tables)

    def test_systemd_units_least_privilege(self):
        with patch("pathlib.Path.write_text") as mock_write, \
             patch.object(bover_mod, "run_cmd"):
            bover_mod.install_systemd_units()

            written_units = [call[0][0] for call in mock_write.call_args_list if isinstance(call[0][0], str)]
            self.assertTrue(len(written_units) > 0)
            for unit_content in written_units:
                if "[Service]" in unit_content:
                    self.assertIn("User=bover", unit_content)
                    self.assertIn("Group=bover", unit_content)
                    self.assertIn("ProtectSystem=strict", unit_content)
                    # Services that invoke scoped sudo helper (bover-backup, bover-autodeploy)
                    # must NOT have NoNewPrivileges=true so kernel allows sudo execution
                    if "bover backup all" in unit_content or "bover autodeploy" in unit_content:
                        self.assertNotIn("NoNewPrivileges=true", unit_content)
                    else:
                        self.assertIn("NoNewPrivileges=true", unit_content)


class TestBoverVaultAndIsolation(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.vault_dir = Path(self.test_dir.name) / ".vault"
        self.vault_dir.mkdir(parents=True, exist_ok=True)
        self.apps_dir = Path(self.test_dir.name) / "apps"
        self.apps_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.test_dir.cleanup()

    def test_vault_encrypt_decrypt_roundtrip(self):
        with patch.object(bover_mod, "VAULT_DIR", self.vault_dir):
            secret_text = "secret_telegram_token_123456:ABC-DEF_xyz"
            encrypted = bover_mod.vault_encrypt(secret_text)
            self.assertNotEqual(secret_text, encrypted)
            self.assertTrue(len(encrypted) > 10)

            decrypted = bover_mod.vault_decrypt(encrypted)
            self.assertEqual(secret_text, decrypted)

    def test_vault_save_and_load_secret(self):
        with patch.object(bover_mod, "VAULT_DIR", self.vault_dir):
            payload = {"bot_token": "987654321:XYZ", "chat_id": "11223344"}
            bover_mod.save_vault_secret("telegram", payload)

            enc_file = self.vault_dir / "telegram.enc"
            self.assertTrue(enc_file.exists())
            self.assertNotIn("987654321:XYZ", enc_file.read_text())

            loaded = bover_mod.load_vault_secret("telegram")
            self.assertEqual(loaded, payload)

    def test_validate_app_name(self):
        # Valid names
        self.assertEqual(bover_mod.validate_app_name("myapp"), "myapp")
        self.assertEqual(bover_mod.validate_app_name("web-service_1"), "web-service_1")
        self.assertEqual(bover_mod.validate_app_name("api.v2"), "api.v2")

        # Invalid names
        with self.assertRaises(ValueError):
            bover_mod.validate_app_name("")
        with self.assertRaises(ValueError):
            bover_mod.validate_app_name("../evil")
        with self.assertRaises(ValueError):
            bover_mod.validate_app_name("app;rm -rf")
        with self.assertRaises(ValueError):
            bover_mod.validate_app_name("app/sub")
        with self.assertRaises(ValueError):
            bover_mod.validate_app_name("-invalid_start")

    def test_get_or_create_app_user_allocation(self):
        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "run_cmd") as mock_cmd:
            username, uid = bover_mod.get_or_create_app_user("my-cool-app")
            self.assertEqual(username, "app_my_cool_app")
            self.assertGreaterEqual(uid, 2001)
            self.assertLessEqual(uid, 2999)
            self.assertTrue(mock_cmd.called)


    def test_send_telegram_custom_alert(self):
        with patch.object(bover_mod, "load_vault_secret", return_value={"bot_token": "token123", "chat_id": "chat456", "enabled": True}), \
             patch("urllib.request.urlopen") as mock_url:
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_url.return_value.__enter__.return_value = mock_resp

            ok = bover_mod.send_telegram("Security alert message")
            self.assertTrue(ok)
            self.assertTrue(mock_url.called)

    def test_run_app_backup_packages_config_env_and_data(self):
        import io
        import tarfile
        import sqlite3

        app_name = "testapp"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        data_dir = app_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)

        # Create dummy database
        db_path = data_dir / "app.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute("CREATE TABLE users (id INT, name TEXT)")
        conn.execute("INSERT INTO users VALUES (1, 'Alice')")
        conn.commit()
        conn.close()

        # Create dummy file
        (data_dir / "file.txt").write_text("hello data")

        # Create app.json (include_shared_env explicitly opted-in here)
        cfg_data = {
            "name": app_name,
            "domain": "test.example.com",
            "port": 8080,
            "include_shared_env": True,
            "volumes": [f"{data_dir}:/data"]
        }
        (app_dir / "app.json").write_text(json.dumps(cfg_data))

        # Create .env
        (app_dir / ".env").write_text("SECRET_KEY=supersecret\nDB_PASS=xyz\n")

        # Create shared .env
        shared_dir = self.apps_dir / "shared"
        shared_dir.mkdir(parents=True, exist_ok=True)
        (shared_dir / ".env").write_text("SHARED_VAR=common\n")

        # Mock S3 upload
        captured_data = []

        def mock_s3_put(endpoint_url, bucket, key, data, access_key, secret_key):
            captured_data.append(data)
            return True, None

        s3_creds = {
            "bucket": "backups-bucket",
            "access_key": "dummy_key",
            "secret_key": "dummy_secret",
            "account_id": "dummy_acc",
        }

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "load_s3_config", return_value=s3_creds), \
             patch.object(bover_mod, "s3_sigv4_put", side_effect=mock_s3_put), \
             patch.object(bover_mod, "notify_backup_result"):
            success, r2_key, file_size, duration = bover_mod.run_app_backup(app_name)
            self.assertTrue(success)
            self.assertIn("testapp/backup_testapp_", r2_key)
            self.assertGreater(file_size, 0)
            self.assertGreaterEqual(duration, 0.0)
            self.assertEqual(len(captured_data), 1)

            # Inspect tar contents
            with tarfile.open(fileobj=io.BytesIO(captured_data[0]), mode="r:gz") as tar:
                names = tar.getnames()
                self.assertIn("app.json", names)
                self.assertIn(".env", names)
                self.assertIn("shared.env", names)
                self.assertIn("backup-metadata.json", names)
                self.assertIn("data/app.db", names)
                self.assertIn("data/file.txt", names)

                # Verify contents
                env_content = tar.extractfile(".env").read().decode()
                self.assertIn("SECRET_KEY=supersecret", env_content)

                app_json_content = tar.extractfile("app.json").read().decode()
                self.assertIn("test.example.com", app_json_content)

                meta_content = tar.extractfile("backup-metadata.json").read().decode()
                meta_json = json.loads(meta_content)
                self.assertEqual(meta_json["app"], "testapp")
                self.assertGreaterEqual(meta_json["backup_version"], 1)
                self.assertTrue(len(meta_json.get("databases", [])) > 0)
                self.assertEqual(meta_json["databases"][0]["filename"], "app.db")
                self.assertEqual(meta_json["databases"][0]["integrity_check"], "ok")

    def test_caddy_status_and_stats(self):
        mock_probe = {
            "alive": True,
            "container_state": "Up 5 hours",
            "ip": "172.20.0.2",
            "responding": True,
            "http_code": 200,
            "latency_ms": 1.5,
            "error": None,
        }
        mock_disk = (1048576, 524288, 1024, 523264)
        mock_domains = ["example.com", "app.example.com"]

        test_db = Path(self.test_dir.name) / "test_caddy.db"
        with patch.object(bover_mod, "probe_caddy_health", return_value=mock_probe), \
             patch.object(bover_mod, "measure_caddy_disk", return_value=mock_disk), \
             patch.object(bover_mod, "get_caddy_routed_domains", return_value=mock_domains), \
             patch.object(bover_mod, "run_cmd", return_value="0.1%|34.2MiB / 512MiB"), \
             patch.object(bover_mod, "DB_PATH", test_db), \
             patch("builtins.print") as mock_print:
            bover_mod.show_caddy_status()
            printed = " ".join([call[0][0] for call in mock_print.call_args_list if call[0] and isinstance(call[0][0], str)])
            self.assertIn("Central Gateway & Reverse Proxy", printed)
            self.assertIn("caddy", printed)
            self.assertIn("example.com", printed)

            # Test direct show_caddy_stats
            bover_mod.show_caddy_stats()

        with patch.object(bover_mod, "show_caddy_status") as mock_show_caddy:
            bover_mod.show_app_status("caddy")
            mock_show_caddy.assert_called_once()

        with patch.object(bover_mod, "show_caddy_stats") as mock_show_caddy_stats:
            bover_mod.show_stats("caddy")
            mock_show_caddy_stats.assert_called_once()

    def test_notify_backup_summary_consolidated(self):
        # 1. Single app should delegate to notify_backup_result
        single_res = [{
            "app": "app1",
            "success": True,
            "destination_key": "r2://bucket/app1/backup.tar.gz",
            "file_size_bytes": 1048576,
            "error": None,
            "duration": 2.5,
        }]
        with patch.object(bover_mod, "notify_backup_result") as mock_single, \
             patch.object(bover_mod, "send_telegram") as mock_tg:
            bover_mod.notify_backup_summary(single_res)
            mock_single.assert_called_once_with(
                app_name="app1",
                success=True,
                destination_key="r2://bucket/app1/backup.tar.gz",
                file_size_bytes=1048576,
                error=None,
                duration=2.5,
            )
            mock_tg.assert_not_called()

        # 2. Multiple apps should consolidate into a single Telegram message
        multi_res = [
            {
                "app": "app1",
                "success": True,
                "destination_key": "r2://bucket/app1/backup.tar.gz",
                "file_size_bytes": 1048576,
                "error": None,
                "duration": 2.0,
            },
            {
                "app": "app2",
                "success": False,
                "destination_key": None,
                "file_size_bytes": 0,
                "error": "Connection reset by peer",
                "duration": 1.5,
            },
        ]
        with patch.object(bover_mod, "run_cmd", return_value="node1"), \
             patch.object(bover_mod, "send_telegram") as mock_tg:
            bover_mod.notify_backup_summary(multi_res)
            mock_tg.assert_called_once()
            msg = mock_tg.call_args[0][0]
            self.assertIn("ES BOVER · COPIAS DE SEGURIDAD", msg)
            self.assertIn("node1", msg)
            self.assertIn("1/2 completadas", msg)
            self.assertIn("app1", msg)
            self.assertIn("app2", msg)
            self.assertIn("Connection reset by peer", msg)

    def test_run_backups_batch_sends_only_one_notification(self):
        s3_creds = {
            "bucket": "backups-bucket",
            "access_key": "key",
            "secret_key": "secret",
            "account_id": "acc",
        }
        with patch.object(bover_mod, "load_s3_config", return_value=s3_creds), \
             patch.object(bover_mod, "run_app_backup") as mock_run_backup, \
             patch.object(bover_mod, "notify_backup_summary") as mock_summary:
            mock_run_backup.side_effect = [
                (True, "app1/backup_app1.tar.gz", 2048, 1.2),
                (True, "app2/backup_app2.tar.gz", 4096, 2.3),
            ]
            results = bover_mod.run_backups_batch(["app1", "app2"])
            self.assertEqual(len(results), 2)
            self.assertEqual(mock_run_backup.call_count, 2)
            mock_run_backup.assert_any_call("app1", notify=False)
            mock_run_backup.assert_any_call("app2", notify=False)
            mock_summary.assert_called_once_with(results)

    def test_deploy_journal_checkpoint_and_resume(self):
        app_dir = self.apps_dir / "resumetest"
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "app.json").write_text(json.dumps({
            "name": "resumetest",
            "domain": "resume.example.com",
            "port": 3000,
        }))
        (app_dir / "Dockerfile").write_text("FROM alpine\n")

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.apps_dir / "resume.db"), \
             patch.object(bover_mod, "CONF_DIR", self.apps_dir / "gateway" / "conf.d"), \
             patch.object(bover_mod, "DRAIN_SECONDS", 0), \
             patch.object(bover_mod, "get_or_create_app_user", return_value=("app-resumetest", 2001)), \
             patch.object(bover_mod, "git_sync") as mock_git, \
             patch.object(bover_mod, "run_healthcheck", return_value=True) as mock_hc, \
             patch.object(bover_mod, "reload_caddy"), \
             patch.object(bover_mod, "enable_app_systemd"), \
             patch.object(bover_mod, "record_deployment_finish", return_value=3.5), \
             patch.object(bover_mod, "notify_deploy_success"), \
             patch.object(bover_mod, "prune_app_versions"), \
             patch.object(bover_mod, "refresh_docker_cache"), \
             patch.object(bover_mod, "run_cmd", return_value="") as mock_cmd:
            # Save a checkpoint journal simulating a reboot right before 'healthcheck'
            bover_mod.save_deploy_journal("resumetest", {
                "app": "resumetest",
                "phase": "healthcheck",
                "no_pull": False,
                "triggered_by": "cli",
                "current_slot": "blue",
                "target_slot": "green",
                "target_container": "resumetest-green",
                "old_container": "resumetest-blue",
                "commit": "abc1234",
                "commit_msg": "feat: test resume",
                "deploy_id": 42,
                "started_at": 1000,
            })
            loaded = bover_mod.load_deploy_journal("resumetest")
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["phase"], "healthcheck")

            ok = bover_mod.deploy_app("resumetest", resume=True)
            self.assertTrue(ok)
            with bover_mod.get_db() as conn:
                self.assertEqual(conn.execute("SELECT COUNT(*) FROM deployment_failure_alerts").fetchone(), (0,))
            # git_sync and docker build must be skipped since checkpoint was already at 'healthcheck'
            mock_git.assert_not_called()
            executed_cmds = [c[0][0] for c in mock_cmd.call_args_list]
            self.assertFalse(any("docker build" in cmd for cmd in executed_cmds))
            mock_hc.assert_called_once()
            # Journal must be cleared upon completion and active_slot updated to 'green'
            self.assertIsNone(bover_mod.load_deploy_journal("resumetest"))
            state = bover_mod.load_app_state("resumetest")
            self.assertEqual(state["active_slot"], "green")
            self.assertEqual(state["commit"], "abc1234")

    def test_failed_traffic_switch_alerts_once_and_resumes_same_deployment(self):
        app_dir = self.apps_dir / "demo"
        app_dir.mkdir()
        (app_dir / "app.json").write_text(json.dumps({
            "name": "demo", "domain": "demo.example.com", "port": 3000,
        }))
        conf_dir = self.apps_dir / "conf.d"
        conf_dir.mkdir()
        caddy_file = conf_dir / "demo.caddy"
        caddy_file.write_text("existing green route")

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.apps_dir / "deploy.db"), \
             patch.object(bover_mod, "CONF_DIR", conf_dir), \
             patch.object(bover_mod, "DRAIN_SECONDS", 0), \
             patch.object(bover_mod, "get_or_create_app_user", return_value=("app_demo", 2001)), \
             patch.object(bover_mod, "run_healthcheck", return_value=True), \
             patch.object(bover_mod, "enable_app_systemd"), \
             patch.object(bover_mod, "reconcile_app_permissions"), \
             patch.object(bover_mod, "prune_app_versions"), \
             patch.object(bover_mod, "refresh_docker_cache"), \
             patch.object(bover_mod, "run_cmd", return_value="node"), \
             patch.object(bover_mod, "send_telegram", return_value=True) as telegram:
            bover_mod.save_app_state("demo", {"active_slot": "green", "commit": "1111111"})
            deploy_id = bover_mod.record_deployment_start(
                "demo", "2222222", "", "blue", "autodeploy", "demo.example.com",
            )
            bover_mod.save_deploy_journal("demo", {
                "phase": "switch_traffic", "triggered_by": "autodeploy", "commit": "2222222",
                "current_slot": "green", "target_slot": "blue", "deploy_id": deploy_id,
            })
            with patch.object(bover_mod, "generate_caddy_rule", side_effect=PermissionError("ACL")):
                self.assertFalse(bover_mod.deploy_app("demo", resume=True))

            with patch.object(bover_mod, "reload_caddy", side_effect=RuntimeError("reload rejected")) as reload:
                self.assertFalse(bover_mod.deploy_app("demo", resume=True))
                reload.assert_called_once_with(strict=True)

            telegram.assert_called_once()
            self.assertIn("Falló el cambio de tráfico en Caddy", telegram.call_args.args[0])
            self.assertIn("green", telegram.call_args.args[0])
            self.assertEqual(caddy_file.read_text(), "existing green route")
            self.assertEqual(bover_mod.load_app_state("demo")["commit"], "1111111")
            self.assertEqual(bover_mod.load_deploy_journal("demo")["deploy_id"], deploy_id)
            with bover_mod.get_db() as conn:
                self.assertEqual(conn.execute("SELECT id, status FROM deployments").fetchall(), [(deploy_id, "FAILED")])

            with patch.object(bover_mod, "reload_caddy"):
                self.assertTrue(bover_mod.deploy_app("demo", resume=True))
            self.assertIn("DESPLIEGUE EXITOSO", telegram.call_args.args[0])
            self.assertEqual(telegram.call_count, 2)
            self.assertEqual(bover_mod.load_app_state("demo")["commit"], "2222222")
            self.assertIsNone(bover_mod.load_deploy_journal("demo"))
            with bover_mod.get_db() as conn:
                self.assertEqual(conn.execute("SELECT id, status FROM deployments").fetchall(), [(deploy_id, "SUCCESS")])

    def test_sqlite_database_integrity_inspection(self):
        # 1. Test healthy database
        db_file = self.apps_dir / "healthy.db"
        conn = sqlite3.connect(str(db_file))
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT);")
        conn.execute("CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, amount REAL);")
        conn.execute("INSERT INTO users VALUES (1, 'Alice'), (2, 'Bob');")
        conn.execute("INSERT INTO orders VALUES (10, 1, 99.5);")
        conn.commit()
        conn.close()

        report = bover_mod.inspect_sqlite_database(db_file)
        self.assertTrue(report["valid"])
        self.assertEqual(report["integrity_check"], "ok")
        self.assertEqual(report["total_tables"], 2)
        self.assertEqual(report["total_records"], 3)
        self.assertEqual(report["tables"]["users"], 2)
        self.assertEqual(report["tables"]["orders"], 1)

        # 2. Test corrupted database
        corrupt_file = self.apps_dir / "corrupted.db"
        corrupt_file.write_bytes(b"NOT A SQLITE DATABASE CORRUPTED DATA" * 10)
        corrupt_report = bover_mod.inspect_sqlite_database(corrupt_file)
        self.assertFalse(corrupt_report["valid"])
        self.assertNotEqual(corrupt_report["integrity_check"], "ok")

        # 3. Test non-existent database
        missing_report = bover_mod.inspect_sqlite_database(self.apps_dir / "missing.db")
        self.assertFalse(missing_report["valid"])
        self.assertEqual(missing_report["integrity_check"], "empty_or_missing")

    def test_verify_backup_archive_valid_and_invalid(self):
        import tarfile

        app_name = "sampleapp"
        staging = self.apps_dir / "staging_test"
        staging.mkdir(parents=True, exist_ok=True)
        data_staging = staging / "data"
        data_staging.mkdir(parents=True, exist_ok=True)

        # Write valid db
        conn = sqlite3.connect(str(data_staging / "app.db"))
        conn.execute("CREATE TABLE items (id INT, title TEXT);")
        conn.execute("INSERT INTO items VALUES (1, 'Widget');")
        conn.commit()
        conn.close()

        (staging / "app.json").write_text(json.dumps({"name": app_name, "domain": "sample.com", "port": 8000}))
        (staging / ".env").write_text("API_KEY=12345\n")
        (staging / "backup-metadata.json").write_text(json.dumps({"app": app_name, "backup_version": 2}))

        valid_tar = self.apps_dir / "valid_backup.tar.gz"
        with tarfile.open(valid_tar, "w:gz") as tar:
            for item in staging.iterdir():
                tar.add(item, arcname=item.name)

        ok, res = bover_mod.verify_backup_archive(valid_tar, app_name=app_name)
        self.assertTrue(ok)
        self.assertTrue(res["valid"])
        self.assertEqual(len(res["db_reports"]), 1)
        self.assertEqual(res["db_reports"][0]["filename"], "app.db")
        self.assertEqual(res["db_reports"][0]["integrity_check"], "ok")
        self.assertEqual(res["db_reports"][0]["tables"]["items"], 1)

        # Corrupt archive
        corrupt_tar = self.apps_dir / "corrupted_backup.tar.gz"
        corrupt_tar.write_bytes(b"garbage bytes that cannot decompress with gzip")
        corrupt_ok, corrupt_res = bover_mod.verify_backup_archive(corrupt_tar, app_name=app_name)
        self.assertFalse(corrupt_ok)
        self.assertIn("error", corrupt_res)

    def test_s3_sigv4_get_and_list_mocked(self):
        xml_response = b"""<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
    <Name>test-bucket</Name>
    <Contents>
        <Key>myapp/backup_myapp_2026-11-09_05-00-00.tar.gz</Key>
        <LastModified>2026-11-09T05:00:00.000Z</LastModified>
        <Size>12345</Size>
    </Contents>
</ListBucketResult>"""

        class MockResponse:
            def __init__(self, data, status=200):
                self.data = data
                self.status = status
            def read(self):
                return self.data
            def __enter__(self):
                return self
            def __exit__(self, *args):
                pass

        with patch.object(bover_mod, "_s3_open", return_value=MockResponse(xml_response)):
            ok, objs = bover_mod.s3_sigv4_list(
                endpoint_url="https://test_acc.r2.cloudflarestorage.com",
                bucket="test-bucket",
                prefix="myapp/",
                access_key="test_access",
                secret_key="test_secret"
            )
            self.assertTrue(ok)
            self.assertEqual(len(objs), 1)
            self.assertEqual(objs[0]["key"], "myapp/backup_myapp_2026-11-09_05-00-00.tar.gz")
            self.assertEqual(objs[0]["size"], 12345)

        with patch.object(bover_mod, "_s3_open", return_value=MockResponse(b"GZIP_TAR_MOCK_DATA")):
            ok, data = bover_mod.s3_sigv4_get(
                endpoint_url="https://test_acc.r2.cloudflarestorage.com",
                bucket="test-bucket",
                key="myapp/backup_myapp_2026-11-09_05-00-00.tar.gz",
                access_key="test_access",
                secret_key="test_secret"
            )
            self.assertTrue(ok)
            self.assertEqual(data, b"GZIP_TAR_MOCK_DATA")

    def test_rotate_local_backups_retention_window(self):
        from datetime import datetime, timezone, timedelta
        app_name = "testapp"
        backups_dir = self.apps_dir / "backups" / app_name
        backups_dir.mkdir(parents=True, exist_ok=True)

        now = datetime.now(timezone.utc)
        f_recent = backups_dir / f"backup_{app_name}_{(now - timedelta(days=1)).strftime('%Y-%m-%d_%H-%M-%S')}.tar.gz"
        f_within = backups_dir / f"backup_{app_name}_{(now - timedelta(days=3)).strftime('%Y-%m-%d_%H-%M-%S')}.tar.gz"
        f_old1 = backups_dir / f"backup_{app_name}_{(now - timedelta(days=10)).strftime('%Y-%m-%d_%H-%M-%S')}.tar.gz"
        f_old2 = backups_dir / f"backup_{app_name}_{(now - timedelta(days=30)).strftime('%Y-%m-%d_%H-%M-%S')}.tar.gz"

        for f in (f_recent, f_within, f_old1, f_old2):
            f.write_bytes(b"dummy backup data")

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir):
            pruned, freed = bover_mod.rotate_local_backups(app_name, keep_days=5)
            self.assertEqual(pruned, 2)
            self.assertGreater(freed, 0)
            self.assertTrue(f_recent.exists())
            self.assertTrue(f_within.exists())
            self.assertFalse(f_old1.exists())
            self.assertFalse(f_old2.exists())

            # Test safety: if all remaining backups are old, newest is still preserved
            pruned2, _ = bover_mod.rotate_local_backups(app_name, keep_days=0)
            self.assertEqual(pruned2, 1)
            self.assertTrue(f_recent.exists())
            self.assertFalse(f_within.exists())


class TestBoverCronScheduler(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.apps_dir = Path(self.test_dir.name) / "apps"
        self.apps_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.apps_dir / "stats.db"

    def tearDown(self):
        self.test_dir.cleanup()

    def test_cron_schedule_validation_and_matching(self):
        from datetime import datetime
        # Valid macros and 5-field expressions
        self.assertEqual(bover_mod.normalize_cron_schedule("@daily"), "0 0 * * *")
        self.assertEqual(bover_mod.normalize_cron_schedule("@every 15m"), "*/15 * * * *")
        self.assertEqual(bover_mod.normalize_cron_schedule("@every 2h"), "0 */2 * * *")
        self.assertEqual(bover_mod.validate_cron_schedule("30 3 * * mon-fri"), "30 3 * * mon-fri")

        # 2026-11-06 is a Friday (weekday=4, cron_dow=5)
        dt_fri_0330 = datetime(2026, 11, 6, 3, 30)
        dt_fri_0331 = datetime(2026, 11, 6, 3, 31)
        dt_sun_0330 = datetime(2026, 11, 8, 3, 30)

        self.assertTrue(bover_mod.cron_matches_dt("30 3 * * mon-fri", dt_fri_0330))
        self.assertFalse(bover_mod.cron_matches_dt("30 3 * * mon-fri", dt_fri_0331))
        self.assertFalse(bover_mod.cron_matches_dt("30 3 * * mon-fri", dt_sun_0330))
        self.assertTrue(bover_mod.cron_matches_dt("30 3 * * sun", dt_sun_0330))
        self.assertTrue(bover_mod.cron_matches_dt("30 3 * * 7", dt_sun_0330))

        # Invalid expressions must raise ValueError
        with self.assertRaises(ValueError):
            bover_mod.validate_cron_schedule("invalid cron")
        with self.assertRaises(ValueError):
            bover_mod.validate_cron_schedule("65 0 * * *")
        with self.assertRaises(ValueError):
            bover_mod.validate_cron_schedule("0 25 * * *")

    def test_cron_crud_and_repo_sync(self):
        app_name = "cronapp"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "cron.example.com",
            "port": 8080,
        }))

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.db_path):
            # Add cron via CLI helper
            bover_mod.cron_add(
                app_name=app_name,
                job_id="cleanup-tokens",
                schedule="0 3 * * *",
                command="python manage.py cleartokens",
                mode="exec",
                timeout=120,
                notify="on_failure",
                description="Clean expired tokens",
            )
            cfg = bover_mod.load_app_config(app_name)
            crons = bover_mod.get_app_crons(cfg)
            self.assertEqual(len(crons), 1)
            self.assertEqual(crons[0]["id"], "cleanup-tokens")
            self.assertEqual(crons[0]["mode"], "exec")
            self.assertTrue(crons[0]["enabled"])

            # Disable & re-enable
            bover_mod.cron_toggle(app_name, "cleanup-tokens", enabled=False)
            self.assertFalse(bover_mod.get_app_crons(bover_mod.load_app_config(app_name))[0]["enabled"])
            bover_mod.cron_toggle(app_name, "cleanup-tokens", enabled=True)
            self.assertTrue(bover_mod.get_app_crons(bover_mod.load_app_config(app_name))[0]["enabled"])

            # Declarative repo sync via crons.json merges with existing CLI crons
            (app_dir / "crons.json").write_text(json.dumps([
                {
                    "id": "generate-report",
                    "schedule": "@hourly",
                    "command": "python manage.py report",
                    "mode": "run",
                }
            ]))
            bover_mod.sync_repo_crons(app_name, app_dir)
            crons_merged = bover_mod.get_app_crons(bover_mod.load_app_config(app_name))
            self.assertEqual(len(crons_merged), 2)
            ids = {c["id"] for c in crons_merged}
            self.assertEqual(ids, {"cleanup-tokens", "generate-report"})

            # Remove cron
            bover_mod.cron_remove(app_name, "cleanup-tokens")
            crons_after = bover_mod.get_app_crons(bover_mod.load_app_config(app_name))
            self.assertEqual(len(crons_after), 1)
            self.assertEqual(crons_after[0]["id"], "generate-report")

    def test_execute_cron_job_exec_and_run_modes_with_audit_log_and_telegram(self):
        app_name = "workerapp"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "data").mkdir(parents=True, exist_ok=True)
        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "worker.example.com",
            "port": 8000,
            "cpu": 0.5,
            "memory": "512m",
        }))

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch.object(bover_mod, "get_or_create_app_user", return_value=("app_workerapp", 2010)), \
             patch.object(bover_mod, "_resolve_active_container_for_cron", return_value="workerapp-blue"), \
             patch.object(bover_mod, "run_cmd", return_value="OK"), \
             patch.object(bover_mod, "send_telegram") as mock_tg:
            bover_mod.save_app_state(app_name, {"active_slot": "blue", "container": "workerapp-blue"})

            # 1. Successful 'exec' mode job (notify='on_failure' -> no Telegram alert)
            mock_proc_ok = MagicMock(returncode=0, stdout="Cleaned 42 rows\n")
            with patch("subprocess.run", return_value=mock_proc_ok) as mock_sub:
                res_ok = bover_mod.execute_cron_job(app_name, {
                    "id": "db-vacuum",
                    "schedule": "0 4 * * *",
                    "command": "python vacuum.py",
                    "mode": "exec",
                    "notify": "on_failure",
                }, triggered_by="manual")

                self.assertEqual(res_ok["status"], "SUCCESS")
                self.assertEqual(res_ok["exit_code"], 0)
                self.assertEqual(res_ok["output"], "Cleaned 42 rows")
                self.assertGreaterEqual(res_ok["duration_sec"], 0.0)
                called_argv = mock_sub.call_args[0][0]
                self.assertEqual(called_argv[:5], ["docker", "exec", "-u", "2010:2010", "workerapp-blue"])
                mock_tg.assert_not_called()

            # 2. Failed 'run' (ephemeral isolated container) mode job -> triggers Telegram alert
            mock_proc_fail = MagicMock(returncode=2, stdout="Fatal error: DB locked\n")
            with patch("subprocess.run", return_value=mock_proc_fail) as mock_sub2:
                res_fail = bover_mod.execute_cron_job(app_name, {
                    "id": "heavy-export",
                    "schedule": "0 5 * * *",
                    "command": "python export.py",
                    "mode": "run",
                    "notify": "on_failure",
                }, triggered_by="schedule")

                self.assertEqual(res_fail["status"], "FAILED")
                self.assertEqual(res_fail["exit_code"], 2)
                called_argv2 = mock_sub2.call_args[0][0]
                self.assertEqual(called_argv2[:3], ["docker", "run", "--rm"])
                self.assertIn("workerapp:blue", called_argv2)
                mock_tg.assert_called_once()
                self.assertIn("FALLO EN CRON", mock_tg.call_args[0][0])
                self.assertIn("heavy-export", mock_tg.call_args[0][0])

            # 3. Verify both executions are persisted in SQLite cron_executions
            conn = sqlite3.connect(self.db_path)
            conn.row_factory = sqlite3.Row
            rows = conn.execute("SELECT * FROM cron_executions WHERE app = ? ORDER BY id ASC", (app_name,)).fetchall()
            conn.close()
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["job_id"], "db-vacuum")
            self.assertEqual(rows[0]["status"], "SUCCESS")
            self.assertEqual(rows[1]["job_id"], "heavy-export")
            self.assertEqual(rows[1]["status"], "FAILED")
            self.assertEqual(rows[1]["exit_code"], 2)

    def test_cron_tick_catchup_and_idempotency(self):
        from datetime import datetime
        app_name = "tickapp"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "tick.example.com",
            "port": 8080,
            "crons": [
                {
                    "id": "hourly-sync",
                    "schedule": "0 * * * *",
                    "command": "echo sync",
                    "mode": "exec",
                }
            ]
        }))

        # Timestamp at exactly 10:00:00 local time
        t_1000 = int(datetime(2026, 11, 7, 10, 0, 5).timestamp())
        # Timestamp at 10:03:00 local time (simulating delayed timer after 11:00:00)
        t_1058 = int(datetime(2026, 11, 7, 10, 58, 0).timestamp())
        t_1103 = int(datetime(2026, 11, 7, 11, 3, 12).timestamp())

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch.object(bover_mod, "execute_cron_job", return_value={"run_id": 1, "status": "SUCCESS"}) as mock_exec:
            # 1. Tick at 10:00 runs once
            res1 = bover_mod.cron_tick(now_ts=t_1000)
            self.assertEqual(len(res1), 1)
            self.assertEqual(mock_exec.call_count, 1)

            # 2. Second tick within the same minute (10:00:45) does NOT double-execute
            res_dup = bover_mod.cron_tick(now_ts=t_1000 + 40)
            self.assertEqual(len(res_dup), 0)
            self.assertEqual(mock_exec.call_count, 1)

            # 3. Tick at 10:58 (not matching 0 * * * *) updates last_slot_ts without executing
            res2 = bover_mod.cron_tick(now_ts=t_1058)
            self.assertEqual(len(res2), 0)

            # 4. If server was busy at 11:00, 11:01, 11:02 and next tick happens at 11:03,
            # catch-up detects missed 11:00 slot and executes it with triggered_by='catchup'!
            res3 = bover_mod.cron_tick(now_ts=t_1103)
            self.assertEqual(len(res3), 1)
            self.assertEqual(mock_exec.call_count, 2)
            self.assertEqual(mock_exec.call_args[0][2], "catchup")


class TestGatewayMaintenanceLock(unittest.TestCase):
    def test_gateway_maintenance_waits_for_deploys_and_recovery(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(bover_mod, "APPS_DIR", Path(tmp)):
            with bover_mod.gateway_lock() as first, bover_mod.gateway_lock() as second:
                self.assertTrue(first and second)
                with bover_mod.gateway_lock(exclusive=True) as maintenance:
                    self.assertFalse(maintenance)

            bover_mod.save_deploy_journal("demo-api", {"phase": "switch_traffic"})
            with bover_mod.gateway_lock(exclusive=True) as maintenance:
                self.assertFalse(maintenance)

            bover_mod.clear_deploy_journal("demo-api")
            with bover_mod.gateway_lock(exclusive=True) as maintenance:
                self.assertTrue(maintenance)

    def test_auto_deploy_retries_and_manual_deploy_waits(self):
        waiting = Event()
        real_flock = bover_mod.fcntl.flock

        def watch_flock(fd, mode):
            if mode == bover_mod.fcntl.LOCK_SH:
                waiting.set()
            return real_flock(fd, mode)

        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(bover_mod, "APPS_DIR", Path(tmp)), \
             patch.object(bover_mod.fcntl, "flock", side_effect=watch_flock), \
             patch.object(bover_mod, "_deploy_app", return_value=True) as deploy, \
             ThreadPoolExecutor(max_workers=1) as pool:
            with bover_mod.gateway_lock(exclusive=True) as maintenance:
                self.assertTrue(maintenance)
                self.assertIsNone(bover_mod.deploy_app("demo-api", triggered_by="autodeploy"))
                manual = pool.submit(bover_mod.deploy_app, "demo-app", resume=True)
                self.assertTrue(waiting.wait(timeout=3))
                deploy.assert_not_called()

            self.assertTrue(manual.result(timeout=3))
            deploy.assert_called_once_with("demo-app", False, "cli", True, None)
            self.assertTrue(bover_mod.deploy_app("demo-api", triggered_by="autodeploy"))
            deploy.assert_called_with("demo-api", False, "autodeploy", False, None)


class TestGitSyncDeployment(unittest.TestCase):
    def test_dependency_window_uses_local_time_in_winter_and_summer(self):
        window = {"timezone": "Europe/Madrid", "start": "03:00", "end": "04:00"}
        for timestamp, expected in (
            ("2026-11-29T01:59:59+00:00", False), ("2026-11-29T02:00:00+00:00", True),
            ("2026-11-29T03:00:00+00:00", False), ("2026-07-01T01:30:00+00:00", True),
        ):
            with self.subTest(timestamp=timestamp):
                self.assertEqual(bover_mod.dependency_window_open(window, datetime.fromisoformat(timestamp)), expected)

    def test_pending_dependency_trailer_blocks_a_following_manual_push(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            checkout = root / "checkout"
            upstream.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "production"], cwd=upstream, check=True)
            subprocess.run(["git", "config", "user.name", "Example"], cwd=upstream, check=True)
            subprocess.run(["git", "config", "user.email", "example@example.com"], cwd=upstream, check=True)

            def commit(*args):
                subprocess.run(["git", "commit", "-q", "--allow-empty", *args], cwd=upstream, check=True)
                return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True).strip()

            deployed = commit("-m", "Already deployed")
            subprocess.run(["git", "clone", "-q", str(upstream), str(checkout)], check=True)
            manual = commit("-m", "Manual code change")
            dependency = commit("-m", "Update dependency", "-m", "Bover-Deploy: dependencies")
            mixed = commit("-m", "Another manual change")
            legacy = commit("--author", f"dependabot[bot] <{bover_mod.DEPENDABOT_EMAIL}>", "-m", "Update another dependency")
            with patch.object(bover_mod, "dependency_window_open", return_value=False):
                self.assertTrue(bover_mod.dependency_deploy_allowed(checkout, {}, deployed[:7], manual))
                self.assertFalse(bover_mod.dependency_deploy_allowed(checkout, {}, deployed[:7], mixed))
                self.assertTrue(bover_mod.dependency_deploy_allowed(checkout, {}, dependency[:7], mixed))
                self.assertFalse(bover_mod.dependency_deploy_allowed(checkout, {}, mixed[:7], legacy))
            selected, _ = bover_mod.git_sync(checkout, branch="production", revision=manual)
            self.assertEqual(selected, manual[:7])

    def test_ci_failure_alerts_retry_and_deduplicate_with_pr_and_run_links(self):
        failure = "refs/tags/bover-ci-failure/validation/125/1/42"
        refs = {failure: "1234567", "refs/tags/bover-ci-failure/invalid/126/1/0": "1234567"}
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(bover_mod, "DB_PATH", Path(tmp) / "test.db"), \
             patch.object(bover_mod, "send_telegram", side_effect=[False, True]) as telegram:
            for _ in range(3):
                bover_mod.notify_ci_failures("demo", "git@github.com-demo:owner/repo.git", refs)
            self.assertEqual(telegram.call_count, 2)
            message = telegram.call_args.args[0]
            self.assertIn("https://github.com/owner/repo/pull/42", message)
            self.assertIn("https://github.com/owner/repo/actions/runs/125", message)

    def test_autodeploy_polls_ci_alerts_even_when_the_deployed_commit_matches(self):
        branch = "refs/heads/production"
        failure = "refs/tags/bover-ci-failure/production/125/1/0"
        config = {
            "name": "demo", "repo": "git@github.com:owner/repo.git", "branch": "production",
            "auto_deploy": True, "ci_failure_alerts": True,
        }
        with tempfile.TemporaryDirectory() as tmp:
            app_dir = Path(tmp) / "demo"
            app_dir.mkdir(parents=True, exist_ok=True)
            config_path = app_dir / "app.json"
            config_path.write_text(json.dumps(config))
            with patch.object(bover_mod, "APPS_DIR", Path(tmp)), \
                 patch.object(bover_mod, "get_all_app_configs", return_value=[config_path]), \
                 patch.object(bover_mod, "load_deploy_journal", return_value=None), \
                 patch.object(bover_mod, "load_app_state", return_value={"commit": "1234567"}), \
                 patch.object(bover_mod, "run_cmd", return_value=f"1234567\t{branch}\n7654321\t{failure}") as run, \
                 patch.object(bover_mod, "notify_ci_failures") as notify, \
                 patch.object(bover_mod, "deploy_app") as deploy:
                bover_mod.check_autodeploy()
            self.assertIn("refs/tags/bover-ci-failure/*", run.call_args.args[0])
            notify.assert_called_once_with("demo", config["repo"], {branch: "1234567", failure: "7654321"})
            deploy.assert_not_called()

    def test_automatic_failure_alerts_distinguish_phases_and_reset_after_success(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(bover_mod, "DB_PATH", Path(tmp) / "test.db"), \
             patch.object(bover_mod, "run_cmd", return_value="node"), \
             patch.object(bover_mod, "send_telegram", return_value=True) as telegram:
            with bover_mod.get_db() as db:
                db.execute("CREATE TABLE git_sync_alerts (app TEXT PRIMARY KEY, commit_hash TEXT, error_message TEXT)")
                db.execute("INSERT INTO git_sync_alerts VALUES ('demo', '2222222', 'same failure')")
            deploy_id = bover_mod.record_deployment_start("demo", "2222222", "", "blue", "autodeploy", "demo.example")
            args = ("demo", "blue", "green", "2222222", "same failure")

            bover_mod.notify_deploy_failed(*args, "autodeploy", phase="git_sync")
            telegram.assert_not_called()
            for phase in ("build", "healthcheck", "build", "healthcheck"):
                bover_mod.notify_deploy_failed(*args, "autodeploy", phase=phase)
            self.assertEqual(telegram.call_count, 2)
            self.assertIn("construcción", telegram.call_args_list[0].args[0])
            self.assertIn("Healthcheck fallido", telegram.call_args_list[1].args[0])

            bover_mod.notify_deploy_failed(*args, "cli", phase="build")
            self.assertEqual(telegram.call_count, 3)
            bover_mod.record_deployment_finish(deploy_id, "SUCCESS")
            bover_mod.notify_deploy_success("demo", "blue", "2222222", "", "demo.example", 1, "autodeploy")
            self.assertIn("DESPLIEGUE EXITOSO", telegram.call_args.args[0])
            bover_mod.notify_deploy_failed(*args, "autodeploy", phase="build")
            self.assertEqual(telegram.call_count, 5)

    def test_git_permission_recovery_is_attempted_once_and_only_for_local_permissions(self):
        for stderr, retries in (
            ("error: insufficient permission for adding an object to repository database .git/objects", 1),
            ("error: unable to unlink old 'web/src/view.tsx': Permission denied", 1),
            ("remote: error: unable to unlink old 'web/src/view.tsx': Permission denied", 0),
            ("git@github.com: Permission denied (publickey).", 0),
        ):
            with self.subTest(stderr=stderr), tempfile.TemporaryDirectory() as tmp:
                checkout = Path(tmp)
                (checkout / ".git").mkdir()
                error = subprocess.CalledProcessError(128, "git fetch origin", stderr=stderr)
                with patch.object(bover_mod, "run_cmd", side_effect=[None, error] * (1 + retries)) as command, \
                     patch.object(bover_mod, "_repair_git_permissions", return_value=True) as repair:
                    with self.assertRaises(subprocess.CalledProcessError):
                        bover_mod.git_sync(checkout)
                    self.assertEqual(repair.call_count, retries)
                    self.assertEqual(command.call_count, 2 * (1 + retries))

    def test_git_failure_is_audited_and_alert_is_retried_then_deduplicated(self):
        with tempfile.TemporaryDirectory() as tmp, \
             patch.object(bover_mod, "APPS_DIR", Path(tmp)), \
             patch.object(bover_mod, "DB_PATH", Path(tmp) / "test.db"), \
             patch.object(bover_mod, "get_or_create_app_user", return_value=("app_demo", 2001)), \
             patch.object(bover_mod, "git_sync", side_effect=subprocess.CalledProcessError(128, "git fetch origin")), \
             patch.object(bover_mod, "run_cmd", return_value="node") as command, \
             patch.object(bover_mod, "send_telegram", side_effect=[False, True, True]) as telegram:
            app_dir = Path(tmp) / "demo"
            app_dir.mkdir()
            (app_dir / "app.json").write_text(json.dumps({"name": "demo", "domain": "demo.example", "port": 80}))
            bover_mod.save_app_state("demo", {"active_slot": "green", "commit": "1111111"})

            for commit in ("2222222", "2222222", "2222222", "3333333"):
                self.assertFalse(bover_mod.deploy_app("demo", triggered_by="autodeploy", requested_commit=commit))

            with bover_mod.get_db() as db:
                attempts = db.execute(
                    "SELECT commit_hash, slot, status, error_message FROM deployments ORDER BY id"
                ).fetchall()
            self.assertEqual([row[:3] for row in attempts], [
                ("2222222", "blue", "FAILED"),
                ("2222222", "blue", "FAILED"),
                ("2222222", "blue", "FAILED"),
                ("3333333", "blue", "FAILED"),
            ])
            self.assertTrue(all(row[3].startswith("git_sync:") and "git fetch" in row[3] for row in attempts))
            self.assertEqual(telegram.call_count, 3)
            self.assertIn("antes de construir", telegram.call_args_list[0].args[0])
            self.assertIn("3333333", telegram.call_args_list[-1].args[0])
            self.assertTrue(all(call.args == ("hostname",) for call in command.call_args_list))
            self.assertEqual(bover_mod.load_app_state("demo")["commit"], "1111111")
            self.assertIsNone(bover_mod.load_deploy_journal("demo"))

    def test_git_sync_configures_existing_and_new_checkouts_for_shared_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            upstream = root / "upstream"
            upstream.mkdir()
            subprocess.run(["git", "init", "-q", "-b", "main"], cwd=upstream, check=True)
            subprocess.run([
                "git", "-c", "user.name=Bover Test", "-c", "user.email=bover@example.test",
                "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Initial",
            ], cwd=upstream, check=True)

            checkout = root / "demo"
            checkout.mkdir()
            first_commit, _ = bover_mod.git_sync(checkout, str(upstream), "main")
            self.assertTrue((checkout / ".git" / "objects").stat().st_mode & stat.S_IWGRP)
            subprocess.run(["git", "config", "--unset", "core.sharedRepository"], cwd=checkout, check=True)
            second_commit, _ = bover_mod.git_sync(checkout, str(upstream), "main")
            self.assertEqual(first_commit, second_commit)
            config = subprocess.check_output(["git", "config", "--get", "core.sharedRepository"], cwd=checkout, text=True)
            self.assertEqual(config.strip(), "group")

    def test_git_sync_handles_new_sha256_and_recovers_an_empty_sha1_checkout(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            upstream = root / "upstream"
            subprocess.run(["git", "init", "-q", "--object-format=sha256", "-b", "main", str(upstream)], check=True)
            subprocess.run([
                "git", "-c", "user.name=Bover Test", "-c", "user.email=bover@example.test",
                "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-qm", "Initial",
            ], cwd=upstream, check=True)
            for name in ("new", "incomplete"):
                with self.subTest(checkout=name):
                    checkout = root / name
                    checkout.mkdir()
                    (checkout / "existing-runtime-file").write_text("keep")
                    if name == "incomplete":
                        subprocess.run(["git", "init", "-q", "--object-format=sha1"], cwd=checkout, check=True)
                        subprocess.run(["git", "remote", "add", "origin", str(upstream)], cwd=checkout, check=True)
                    commit, _ = bover_mod.git_sync(checkout, str(upstream), "main")
                    source = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=upstream, text=True).strip()
                    self.assertTrue(source.startswith(commit))
                    self.assertEqual((checkout / "existing-runtime-file").read_text(), "keep")



class TestBoverPermissionAndIsolationRegression(unittest.TestCase):
    """
    Regression test suite specifically verifying that file permissions,
    systemd privilege boundaries, container group memberships, and SQLite
    WAL/SHM accessibility cannot regress.
    """
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.apps_dir = Path(self.test_dir.name) / "apps"
        self.apps_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.apps_dir / ".state.db"

    def tearDown(self):
        self.test_dir.cleanup()

    def test_systemd_units_sudo_privilege_boundary_regression(self):
        """
        Verify that bover-backup.service and bover-autodeploy.service do NOT contain
        NoNewPrivileges=true, allowing them to invoke the scoped bover-helper via sudo,
        while strictly sandboxed units without sudo DO retain NoNewPrivileges=true.
        """
        calls = []

        def track_write(path_obj, content):
            calls.append((str(path_obj), content))

        with patch("pathlib.Path.write_text", track_write), \
             patch.object(bover_mod, "run_cmd"):
            bover_mod.install_systemd_units()

        units_dict = {path: content for path, content in calls}

        # 1. Backup service: must run 'bover backup all' as bover:bover without NoNewPrivileges
        bk_service = units_dict.get("/etc/systemd/system/bover-backup.service")
        self.assertIsNotNone(bk_service, "bover-backup.service must be generated")
        self.assertIn("ExecStart=/usr/local/bin/bover backup all", bk_service)
        self.assertIn("User=bover", bk_service)
        self.assertIn("Group=bover", bk_service)
        self.assertIn("ProtectSystem=strict", bk_service)
        self.assertNotIn("NoNewPrivileges=true", bk_service,
                         "bover-backup.service must NOT have NoNewPrivileges=true so sudo can run bover-helper")

        # 2. Autodeploy service: must run 'bover autodeploy' without NoNewPrivileges
        ad_service = units_dict.get("/etc/systemd/system/bover-autodeploy.service")
        self.assertIsNotNone(ad_service, "bover-autodeploy.service must be generated")
        self.assertIn("ExecStart=/usr/local/bin/bover autodeploy", ad_service)
        self.assertIn("User=bover", ad_service)
        self.assertIn("Group=bover", ad_service)
        self.assertIn("ProtectSystem=strict", ad_service)
        self.assertNotIn("NoNewPrivileges=true", ad_service,
                         "bover-autodeploy.service must NOT have NoNewPrivileges=true so sudo can run bover-helper")

        # 3. Units that do not need sudo MUST retain NoNewPrivileges=true
        gw_service = units_dict.get("/etc/systemd/system/bover-gateway.service")
        self.assertIsNotNone(gw_service)
        self.assertIn("NoNewPrivileges=true", gw_service)

        cron_service = units_dict.get("/etc/systemd/system/bover-cron.service")
        self.assertIsNotNone(cron_service)
        self.assertIn("NoNewPrivileges=true", cron_service)

    def test_dockerfile_deploy_injects_group_add_bover_regression(self):
        """
        Verify that deploying a Dockerfile-based app injects --group-add {bover_gid}
        into 'docker run', ensuring container user (app_<name>) has group write to bover files.
        """
        app_name = "demoappreg"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        data_dir = app_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "Dockerfile").write_text("FROM alpine\n")
        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "demoappreg.test",
            "port": 8000,
            "type": "dockerfile",
            "volumes": [f"{data_dir}:/app/data"]
        }))

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch.object(bover_mod, "CONF_DIR", self.apps_dir / "gateway" / "conf.d"), \
             patch.object(bover_mod, "DRAIN_SECONDS", 0), \
             patch.object(bover_mod, "get_bover_gid", return_value=987), \
             patch.object(bover_mod, "get_or_create_app_user", return_value=(f"app_{app_name}", 2194)), \
             patch.object(bover_mod, "git_sync"), \
             patch.object(bover_mod, "run_healthcheck", return_value=True), \
             patch.object(bover_mod, "reload_caddy"), \
             patch.object(bover_mod, "enable_app_systemd"), \
             patch.object(bover_mod, "record_deployment_finish", return_value=1.0), \
             patch.object(bover_mod, "notify_deploy_success"), \
             patch.object(bover_mod, "prune_app_versions"), \
             patch.object(bover_mod, "refresh_docker_cache"), \
             patch.object(bover_mod, "reconcile_app_permissions") as mock_reconcile, \
             patch.object(bover_mod, "run_cmd", return_value="") as mock_cmd:

            ok = bover_mod.deploy_app(app_name, no_pull=True)
            self.assertTrue(ok)

            # Find the 'docker run' command (executed safely as argv list, shell=False)
            docker_runs = [
                c[0][0] for c in mock_cmd.call_args_list
                if isinstance(c[0][0], list) and c[0][0][:2] == ["docker", "run"]
            ]
            self.assertTrue(len(docker_runs) > 0, "docker run must have been executed as argv list")
            run_cmd_str = " ".join(docker_runs[0])

            # Assert essential security and permission parameters:
            self.assertIn("--user 2194:2194", run_cmd_str,
                          "docker run must enforce dedicated app user UID:GID")
            self.assertIn("--security-opt no-new-privileges:true", run_cmd_str)

            # Assert permissions were reconciled on completion
            mock_reconcile.assert_called_with(app_name)

    def test_docker_compose_deploy_isolates_app_user_without_bover_group_regression(self):
        """
        Verify that deploying a Docker Compose app generates a hardened override
        enforcing dedicated app UID:GID, privileged: false, isolated app network,
        and NO shared bover group_add (preventing cross-tenant disclosure).
        """
        app_name = "composereg"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "docker-compose.yml").write_text("""
services:
  web:
    image: nginx:alpine
""")
        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "compose.test",
            "port": 80
        }))

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch.object(bover_mod, "CONF_DIR", self.apps_dir / "gateway" / "conf.d"), \
             patch.object(bover_mod, "DRAIN_SECONDS", 0), \
             patch.object(bover_mod, "get_bover_gid", return_value=987), \
             patch.object(bover_mod, "get_or_create_app_user", return_value=(f"app_{app_name}", 2050)), \
             patch.object(bover_mod, "git_sync"), \
             patch.object(bover_mod, "run_healthcheck", return_value=True), \
             patch.object(bover_mod, "reload_caddy"), \
             patch.object(bover_mod, "enable_app_systemd"), \
             patch.object(bover_mod, "record_deployment_finish", return_value=1.0), \
             patch.object(bover_mod, "notify_deploy_success"), \
             patch.object(bover_mod, "prune_app_versions"), \
             patch.object(bover_mod, "refresh_docker_cache"), \
             patch.object(bover_mod, "reconcile_app_permissions"), \
             patch.object(bover_mod, "run_cmd", return_value=""):

            ok = bover_mod.deploy_app(app_name, no_pull=True)
            self.assertTrue(ok)

            override_file = app_dir / ".lamo-override-blue.yml"
            self.assertTrue(override_file.exists())
            content = override_file.read_text()
            self.assertNotIn("group_add:", content, "docker-compose override must NOT inject shared bover group_add")
            self.assertIn('user: "2050:2050"', content)
            self.assertIn("privileged: false", content)
            self.assertIn("bover-net-composereg", content)

    def test_reconcile_app_permissions_regression(self):
        """
        Verify reconcile_app_permissions calls bover-helper chown-app with sudo -n
        when running as non-root, handles success and failure cleanly.
        """
        with patch.object(bover_mod, "APPS_DIR", Path("/opt/apps")), \
             patch("pathlib.Path.exists", return_value=True), \
             patch.object(bover_mod, "run_cmd", return_value="OK: Ownership refreshed on '/opt/apps/mytest'.") as mock_cmd:
            ok = bover_mod.reconcile_app_permissions("mytest")
            self.assertTrue(ok)
            called_cmd = mock_cmd.call_args[0][0]
            self.assertIsInstance(called_cmd, list)
            self.assertEqual(called_cmd[-3:], ["/usr/local/bin/bover-helper", "chown-app", "mytest"])

        # Failure case: returns False without raising
        with patch.object(bover_mod, "APPS_DIR", Path("/opt/apps")), \
             patch("pathlib.Path.exists", return_value=True), \
             patch.object(bover_mod, "run_cmd", return_value="ERROR: sudo failed"):
            ok_fail = bover_mod.reconcile_app_permissions("mytest")
            self.assertFalse(ok_fail)

    def test_bover_helper_script_permissions_contract_regression(self):
        """
        Verify that bover-helper.sh enforces strict per-app isolation:
        - Rejects reserved infrastructure names
        - Creates app users with private groups (NEVER -G bover)
        - Uses symlink-safe chown -h and find ! -type l
        - Protects control-plane files under bover:bover (0640)
        - Uses POSIX ACLs (setfacl) on /data and exposes scoped systemctl & migrate-isolation
        """
        helper_path = BASE_DIR / "scripts" / "bover-helper.sh"
        self.assertTrue(helper_path.exists())
        content = helper_path.read_text()

        # Reserved names blocked
        self.assertIn("gateway|shared|backups", content)

        # Private user group only (NEVER add app_* to shared 'bover' group)
        self.assertIn("useradd -r -U", content)
        self.assertNotIn('-G bover "${APP_USER}"', content)
        self.assertNotIn('usermod -a -G bover "${APP_USER}"', content)

        # Symlink & hardlink safe data permissions + POSIX ACLs for bover
        self.assertIn('chmod 2770 "${data_dir}"', content)
        self.assertIn("-xdev -type d ! -type l", content)
        self.assertIn("-xdev -type f ! -type l -links 1", content)
        self.assertIn("setfacl -R -P -m u:bover:rwX", content)

        # Control-plane metadata owned by bover:bover (0640)
        self.assertIn('chown -h bover:bover "${APP_DIR}"', content)
        self.assertIn('chmod 0640 "${f}"', content)
        self.assertIn('.*lock*', content)
        self.assertIn('.*state*', content)
        self.assertIn('.bover*', content)

        # Scoped systemctl and zero-downtime tenant migration verbs
        self.assertIn('if [[ "${ACTION}" == "systemctl" ]]; then', content)
        self.assertIn("migrate-isolation)", content)
        self.assertIn('gpasswd -d "${APP_USER}" bover', content)

    def test_backup_wal_reconciles_permissions_in_all_phases_regression(self):
        """
        Verify that run_app_backup executes reconcile_app_permissions:
        1. Before snapshot
        2. Immediately after database snapshot
        3. In the finally: block (even on error)
        """
        app_name = "waltest"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        data_dir = app_dir / "data"
        data_dir.mkdir(parents=True, exist_ok=True)

        # Create simulated WAL database and companions
        db_file = data_dir / "appdata.db"
        conn = sqlite3.connect(str(db_file))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("CREATE TABLE records (id INT, note TEXT);")
        conn.execute("INSERT INTO records VALUES (1, 'active shift');")
        conn.commit()
        conn.close()

        (data_dir / "appdata.db-wal").write_bytes(b"wal data")
        (data_dir / "appdata.db-shm").write_bytes(b"shm data")

        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "wal.test",
            "port": 8000,
            "volumes": [f"{data_dir}:/data"]
        }))

        s3_creds = {
            "bucket": "test-bucket",
            "access_key": "k",
            "secret_key": "s",
            "account_id": "acc"
        }

        reconcile_calls = []

        def track_reconcile(name):
            reconcile_calls.append(name)
            return True

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "load_s3_config", return_value=s3_creds), \
             patch.object(bover_mod, "s3_sigv4_put", return_value=(True, None)), \
             patch.object(bover_mod, "reconcile_app_permissions", side_effect=track_reconcile):

            ok, _, _, _ = bover_mod.run_app_backup(app_name, notify=False)
            self.assertTrue(ok)
            # Must be called at least 3 times (initial prep, post-sqlite backup, and finally block)
            self.assertGreaterEqual(len(reconcile_calls), 3)

        # Test failure scenario: reconcile must STILL run in finally: block if upload fails
        fail_reconcile_calls = []
        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "load_s3_config", return_value=s3_creds), \
             patch.object(bover_mod, "s3_sigv4_put", side_effect=RuntimeError("S3 connection dropped")), \
             patch.object(bover_mod, "reconcile_app_permissions", side_effect=lambda n: fail_reconcile_calls.append(n)):

            with self.assertRaises(RuntimeError):
                bover_mod.run_app_backup(app_name, notify=False)

            self.assertGreaterEqual(len(fail_reconcile_calls), 2,
                                    "reconcile_app_permissions must execute in finally: even on unexpected failure")

    def test_cron_job_ephemeral_run_enforces_isolated_user_and_network_regression(self):
        """
        Verify that execute_cron_job in 'run' mode runs as dedicated app UID:GID
        on the per-app isolated network without injecting --group-add bover.
        """
        app_name = "cronapp"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "cron.test",
            "port": 8000
        }))

        job = {
            "id": "nightly-cleanup",
            "command": "python manage.py purge",
            "schedule": "0 2 * * *",
            "mode": "run"
        }

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch.object(bover_mod, "get_bover_gid", return_value=987), \
             patch.object(bover_mod, "get_or_create_app_user", return_value=("app_cronapp", 2099)), \
             patch.object(bover_mod, "run_cmd", return_value="OK"), \
             patch("subprocess.run") as mock_run:

            import subprocess
            mock_run.return_value = subprocess.CompletedProcess(args=[], returncode=0, stdout="done")

            res = bover_mod.execute_cron_job(app_name, job)
            self.assertEqual(res["status"], "SUCCESS")

            called_args = mock_run.call_args[0][0]
            self.assertNotIn("--group-add", called_args)
            self.assertIn("--user", called_args)
            self.assertEqual(called_args[called_args.index("--user") + 1], "2099:2099")
            self.assertIn("--network", called_args)
            self.assertEqual(called_args[called_args.index("--network") + 1], "bover-net-cronapp")

    def test_backup_retries_flow_success(self):
        """Test enqueuing a backup retry and recovering upon successful retry."""
        with patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch.object(bover_mod, "send_telegram") as mock_tg, \
             patch.object(bover_mod, "run_app_backup", return_value=(True, "testapp/bk.tar.gz", 1024, 0.5)):

            now = 1700000000
            # Enqueue initial retry
            ret = bover_mod.enqueue_backup_retry("testapp", "R2 connection timeout", attempt=1, delay_seconds=3600, now_ts=now)
            self.assertEqual(ret["app"], "testapp")
            self.assertEqual(ret["attempt"], 1)
            self.assertEqual(ret["next_retry_ts"], now + 3600)

            # Check before due time (30 mins later)
            results = bover_mod.process_backup_retries(now_ts=now + 1800)
            self.assertEqual(len(results), 0)

            # Check at due time (60 mins later)
            results = bover_mod.process_backup_retries(now_ts=now + 3600)
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0]["status"], "success")

            # Verify in DB
            with bover_mod.get_db() as conn:
                row = conn.execute("SELECT status FROM backup_retries WHERE app = 'testapp'").fetchone()
                self.assertEqual(row[0], "success")

            mock_tg.assert_called_once()
            self.assertIn("COPIA DE SEGURIDAD RECUPERADA", mock_tg.call_args[0][0])

    def test_backup_retries_repeated_failure_until_abandoned(self):
        """Test that retries increment up to 3 attempts and are marked abandoned with critical alert."""
        with patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch.object(bover_mod, "send_telegram") as mock_tg, \
             patch.object(bover_mod, "run_app_backup", return_value=(False, "Persistent S3 Error", 0, 1.0)):

            now = 1700000000
            bover_mod.enqueue_backup_retry("failapp", "First Failure", attempt=1, delay_seconds=3600, now_ts=now)

            # Attempt 1 -> 2 (at 1h)
            res1 = bover_mod.process_backup_retries(now_ts=now + 3600)
            self.assertEqual(res1[0]["status"], "retrying")
            self.assertEqual(res1[0]["attempt"], 2)

            # Attempt 2 -> 3 (at 2h)
            res2 = bover_mod.process_backup_retries(now_ts=now + 7200)
            self.assertEqual(res2[0]["status"], "retrying")
            self.assertEqual(res2[0]["attempt"], 3)

            # Attempt 3 -> abandoned (at 3h)
            res3 = bover_mod.process_backup_retries(now_ts=now + 10800)
            self.assertEqual(res3[0]["status"], "abandoned")

            with bover_mod.get_db() as conn:
                row = conn.execute("SELECT status, attempt FROM backup_retries WHERE app = 'failapp'").fetchone()
                self.assertEqual(row[0], "abandoned")

            # Last telegram call should be critical abandonment alert
            last_msg = mock_tg.call_args[0][0]
            self.assertIn("ALERTA CRÍTICA: COPIA DE SEGURIDAD ABANDONADA", last_msg)

    def test_audit_app_trivy_and_git(self):
        """Test application CVE auditor with mocked Trivy scanner output."""
        app_name = "vulnapp"
        app_dir = self.apps_dir / app_name
        app_dir.mkdir(parents=True, exist_ok=True)
        (app_dir / "app.json").write_text(json.dumps({
            "name": app_name,
            "domain": "vuln.test",
            "port": 3000
        }))

        trivy_mock_output = json.dumps({
            "Results": [{
                "Target": "vulnapp:latest",
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "CVE-2026-9999",
                        "PkgName": "runc",
                        "InstalledVersion": "1.1.11",
                        "FixedVersion": "1.1.12",
                        "Severity": "CRITICAL",
                        "Title": "Container escape vulnerability"
                    },
                    {
                        "VulnerabilityID": "CVE-2026-8888",
                        "PkgName": "openssl",
                        "InstalledVersion": "3.0.11",
                        "FixedVersion": "3.0.13",
                        "Severity": "HIGH",
                        "Title": "TLS memory leak"
                    }
                ]
            }]
        })

        with patch.object(bover_mod, "APPS_DIR", self.apps_dir), \
             patch.object(bover_mod, "DB_PATH", self.db_path), \
             patch("shutil.which", return_value="/usr/local/bin/trivy"), \
             patch.object(bover_mod, "run_cmd", return_value=trivy_mock_output), \
             patch.object(bover_mod, "send_telegram") as mock_tg:

            res = bover_mod.audit_app(app_name)
            self.assertEqual(res["critical_count"], 1)
            self.assertEqual(res["high_count"], 1)
            self.assertEqual(len(res["cves"]), 2)

            # Test notification summary
            bover_mod.notify_audit_summary([res])
            mock_tg.assert_called_once()
            msg = mock_tg.call_args[0][0]
            self.assertIn("CVE-2026-9999", msg)
            self.assertIn("CRITICAL", msg)
            self.assertIn("lamo app deploy vulnapp", msg)

    def test_system_notify_upgrades(self):
        """Test system upgrade notification when reboot is required."""
        with patch.object(bover_mod, "run_cmd", return_value="worker-1"), \
             patch("pathlib.Path.exists", side_effect=lambda: True), \
             patch("pathlib.Path.read_text", return_value="linux-image-6.1.0-26-amd64\nlibc6"), \
             patch.object(bover_mod, "send_telegram") as mock_tg:

            bover_mod.cmd_system_notify_upgrades()
            mock_tg.assert_called_once()
            msg = mock_tg.call_args[0][0]
            self.assertIn("ACTUALIZACIÓN DE SEGURIDAD DEL SERVIDOR", msg)
            self.assertIn("04:00 UTC", msg)

    def test_system_notify_upgrades_parses_latest_run_and_deduplicates(self):
        """Test parsing real Debian unattended-upgrades logs, ignoring old runs and deduplicating."""
        sample_log = "\n".join([
            "2026-11-23 06:44:59,623 INFO Starting unattended upgrades script",
            "2026-11-23 06:45:12,408 INFO Packages that will be upgraded: openssl linux-image-amd64 sudo",
            "2026-11-23 06:46:35,601 INFO All upgrades installed",
            "2026-11-23 06:46:39,042 INFO Packages that were successfully auto-removed: linux-image-6.12.115+deb13.1-amd64",
            "2026-11-23 06:46:39,413 WARNING Found /var/run/reboot-required, rebooting",
            '2026-11-23 06:46:39,425 WARNING Shutdown msg: b"Reboot scheduled for Tue 2026-11-24 04:00:00 CET, use \'shutdown -c\' to cancel."',
        ])
        parsed = bover_mod._parse_latest_unattended_upgrade_run(sample_log)
        self.assertEqual(parsed["run_ts"], "2026-11-23 06:44:59")
        self.assertEqual(parsed["upgraded_pkgs"], ["openssl", "linux-image-amd64", "sudo"])
        self.assertEqual(parsed["removed_pkgs"], ["linux-image-6.12.115+deb13.1-amd64"])
        self.assertTrue(parsed["reboot_triggered"])
        self.assertEqual(parsed["reboot_scheduled"], "Tue 2026-11-24 04:00:00 CET")

        # If a newer run had zero packages, latest run must NOT report previous day's packages
        noop_log = sample_log + "\n" + "\n".join([
            "2026-11-24 06:50:18,071 INFO Starting unattended upgrades script",
            "2026-11-24 06:50:19,190 INFO No packages found that can be upgraded unattended and no pending auto-removals",
        ])
        parsed_noop = bover_mod._parse_latest_unattended_upgrade_run(noop_log)
        self.assertEqual(parsed_noop["upgraded_pkgs"], [])
        self.assertFalse(parsed_noop["reboot_triggered"])

        # Verify deduplication via .system_notify_state.json
        fake_apps = Path(self.test_dir.name) / "apps_upgrade_state"
        fake_apps.mkdir(parents=True, exist_ok=True)
        real_exists = Path.exists
        real_read_text = Path.read_text

        def fake_exists(p):
            s = str(p)
            if s == "/var/run/reboot-required":
                return True
            if s == "/var/run/reboot-required.pkgs":
                return True
            if s == "/var/log/unattended-upgrades/unattended-upgrades.log":
                return True
            return real_exists(p)

        def fake_read_text(p, *a, **kw):
            s = str(p)
            if s == "/var/run/reboot-required.pkgs":
                return "linux-image-amd64\n"
            if s == "/var/log/unattended-upgrades/unattended-upgrades.log":
                return sample_log
            return real_read_text(p, *a, **kw)

        with patch.object(bover_mod, "APPS_DIR", fake_apps), \
             patch.object(bover_mod, "run_cmd", return_value="node-1"), \
             patch("pathlib.Path.exists", fake_exists), \
             patch("pathlib.Path.read_text", fake_read_text), \
             patch.object(bover_mod, "send_telegram") as mock_tg:
            bover_mod.cmd_system_notify_upgrades()
            self.assertEqual(mock_tg.call_count, 1)
            msg = mock_tg.call_args[0][0]
            self.assertIn("openssl, linux-image-amd64, sudo", msg)
            self.assertIn("Tue 2026-11-24 04:00:00 CET", msg)

            # Second call for same run must be deduplicated
            bover_mod.cmd_system_notify_upgrades()
            self.assertEqual(mock_tg.call_count, 1)

            # Force flag overrides deduplication
            bover_mod.cmd_system_notify_upgrades(force=True)
            self.assertEqual(mock_tg.call_count, 2)

    def test_system_notify_boot_and_deduplication(self):
        """Test boot/reboot Telegram notification with real Caddy/app health shapes and boot_id deduplication."""
        fake_apps = Path(self.test_dir.name) / "apps_boot_state"
        fake_apps.mkdir(parents=True, exist_ok=True)
        app1_cfg = fake_apps / "demo-web" / "app.json"
        app2_cfg = fake_apps / "demo-api" / "app.json"
        app1_cfg.parent.mkdir(parents=True, exist_ok=True)
        app2_cfg.parent.mkdir(parents=True, exist_ok=True)
        app1_cfg.write_text(json.dumps({"name": "demo-web"}))
        app2_cfg.write_text(json.dumps({"name": "demo-api"}))

        real_exists = Path.exists
        real_read_text = Path.read_text

        def fake_exists(p):
            if str(p) in ("/proc/sys/kernel/random/boot_id", "/etc/os-release"):
                return True
            return real_exists(p)

        def fake_read_text(p, *a, **kw):
            if str(p) == "/proc/sys/kernel/random/boot_id":
                return "boot-uuid-12345\n"
            if str(p) == "/etc/os-release":
                return 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\n'
            return real_read_text(p, *a, **kw)

        def fake_run_cmd(cmd, **kwargs):
            if cmd == "hostname":
                return "node-1"
            if cmd == "uname -r":
                return "6.12.118+deb13-amd64"
            if cmd == "uptime -s":
                return "2026-12-01 04:00:15"
            return ""

        with patch.object(bover_mod, "APPS_DIR", fake_apps), \
             patch.object(bover_mod, "run_cmd", side_effect=fake_run_cmd), \
             patch.object(bover_mod, "refresh_docker_cache"), \
             patch.object(bover_mod, "_detect_recent_unattended_reboot", return_value=(True, ["linux-image-amd64", "libc6"])), \
             patch.object(bover_mod, "probe_caddy_health", return_value={"alive": True, "responding": True, "container_state": "Up 1 minute"}), \
             patch.object(bover_mod, "get_all_app_configs", return_value=[app1_cfg, app2_cfg]), \
             patch.object(bover_mod, "load_app_state", side_effect=[{"active_slot": "blue"}, {"active_slot": "green"}]), \
             patch.object(bover_mod, "_inspect_container_fast", return_value={"state": "running", "status_str": "Up 1 minute", "health": "", "ip": "172.18.0.2"}), \
             patch("pathlib.Path.exists", fake_exists), \
             patch("pathlib.Path.read_text", fake_read_text), \
             patch.object(bover_mod, "send_telegram") as mock_tg:
            bover_mod.cmd_system_notify_boot()
            self.assertEqual(mock_tg.call_count, 1)
            msg = mock_tg.call_args[0][0]
            self.assertIn("SERVIDOR REINICIADO Y OPERATIVO", msg)
            self.assertIn("node-1", msg)
            self.assertIn("🟢 Online", msg)
            self.assertIn("2/2", msg)
            self.assertIn("6.12.118+deb13-amd64", msg)
            self.assertIn("unattended-upgrades", msg)
            self.assertIn("linux-image-amd64, libc6", msg)

            # Same boot_id must not re-send
            bover_mod.cmd_system_notify_boot()
            self.assertEqual(mock_tg.call_count, 1)

            # Force re-sends
            bover_mod.cmd_system_notify_boot(force=True)
            self.assertEqual(mock_tg.call_count, 2)

    def test_install_systemd_units_includes_upgrade_and_boot_hooks(self):
        """Verify systemd installation hooks apt-daily-upgrade OnSuccess and boot notifier."""
        calls = []

        def track_write(path_obj, content):
            calls.append((str(path_obj), content))

        with patch("pathlib.Path.write_text", track_write), \
             patch.object(bover_mod, "run_cmd") as mock_run:
            bover_mod.install_systemd_units()

        units = {p: c for p, c in calls}
        self.assertIn("/etc/systemd/system/bover-upgrades-notify.service", units)
        self.assertIn("ExecStart=/usr/local/bin/bover system notify-upgrades", units["/etc/systemd/system/bover-upgrades-notify.service"])
        self.assertIn("/etc/systemd/system/apt-daily-upgrade.service.d/bover-notify.conf", units)
        self.assertIn("OnSuccess=bover-upgrades-notify.service", units["/etc/systemd/system/apt-daily-upgrade.service.d/bover-notify.conf"])
        self.assertIn("/etc/systemd/system/bover-boot-notify.service", units)
        self.assertIn("ExecStart=/usr/local/bin/bover system notify-boot --wait 10", units["/etc/systemd/system/bover-boot-notify.service"])
        self.assertIn("/etc/systemd/system/bover-watchdog.service", units)
        self.assertIn("ExecStart=/usr/local/bin/bover watchdog check", units["/etc/systemd/system/bover-watchdog.service"])
        self.assertIn("/etc/systemd/system/bover-watchdog.timer", units)

        self.assertIn("/var/run/docker.sock", units["/etc/systemd/system/bover-audit.service"])
        self.assertIn("bover-secrets.service", units["/etc/systemd/system/bover-gateway.service"])
        self.assertIn("bover-secrets.service", units["/etc/systemd/system/bover-app@.service"])

        ran_cmds = [" ".join(c[0][0]) if isinstance(c[0][0], list) else str(c[0][0]) for c in mock_run.call_args_list]
        self.assertFalse(any("usermod -aG adm bover" in c for c in ran_cmds))
        self.assertTrue(any("systemctl enable bover-boot-notify.service" in c for c in ran_cmds))
        self.assertTrue(any("systemctl enable --now bover-watchdog.timer" in c for c in ran_cmds))

    def test_watchdog_disabled_by_default_and_deduplicates_alerts(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            apps_dir = Path(tmpdir) / "apps"
            app_dir = apps_dir / "demoapp"
            app_dir.mkdir(parents=True)
            (app_dir / "app.json").write_text(json.dumps({
                "name": "demoapp",
                "domain": "demoapp.example",
                "healthcheck": "/api/health",
            }))
            db_path = apps_dir / "stats.db"

            with patch.object(bover_mod, "APPS_DIR", apps_dir), \
                 patch.object(bover_mod, "DB_PATH", db_path), \
                 patch.object(bover_mod, "run_cmd", return_value="running"), \
                 patch.object(bover_mod, "_probe_watchdog_url") as mock_probe, \
                 patch.object(bover_mod, "send_telegram", return_value=True) as mock_tg:
                # Disabled by default: no-op
                ok, res = bover_mod.run_watchdog_check()
                self.assertTrue(ok)
                self.assertEqual(res, [])
                mock_probe.assert_not_called()

                # Enable watchdog
                bover_mod.set_watchdog_enabled(True)
                self.assertTrue(bover_mod.load_watchdog_config()["enabled"])

                # 1st failure -> DEGRADED, no Telegram alert yet (threshold=2)
                mock_probe.return_value = (False, None, "timed out")
                ok1, res1 = bover_mod.run_watchdog_check(now=1000)
                self.assertFalse(ok1)
                self.assertEqual(res1[0]["status"], "DEGRADED")
                mock_tg.assert_not_called()

                # 2nd consecutive failure -> DOWN, sends 1 Telegram alert
                ok2, res2 = bover_mod.run_watchdog_check(now=1300)
                self.assertFalse(ok2)
                self.assertEqual(res2[0]["status"], "DOWN")
                self.assertEqual(mock_tg.call_count, 1)
                self.assertIn("SERVICIO CAÍDO", mock_tg.call_args[0][0])

                # 3rd consecutive failure -> still DOWN, deduplicated (no 2nd alert)
                ok3, _ = bover_mod.run_watchdog_check(now=1600)
                self.assertFalse(ok3)
                self.assertEqual(mock_tg.call_count, 1)

                # Recovery -> UP, sends recovery Telegram alert with downtime duration
                mock_probe.return_value = (True, 200, "")
                ok4, res4 = bover_mod.run_watchdog_check(now=2200)
                self.assertTrue(ok4)
                self.assertEqual(res4[0]["status"], "UP")
                self.assertEqual(mock_tg.call_count, 2)
                self.assertIn("SERVICIO RECUPERADO", mock_tg.call_args[0][0])
                self.assertIn("20m", mock_tg.call_args[0][0])

    def test_probe_watchdog_url_uses_urllib_and_handles_http_codes(self):
        class _FakeResp:
            status = 200
            def __enter__(self):
                return self
            def __exit__(self, *args):
                return False

        fake_public_dns = [(bover_mod.socket.AF_INET, bover_mod.socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

        class _FakeOpener:
            def __init__(self, result=None, exc=None):
                self._result = result
                self._exc = exc
            def open(self, req, timeout=10):
                if self._exc:
                    raise self._exc
                return self._result

        with patch.object(bover_mod.socket, "getaddrinfo", return_value=fake_public_dns), \
             patch.object(bover_mod.urllib.request, "build_opener", return_value=_FakeOpener(result=_FakeResp())):
            ok, code, err = bover_mod._probe_watchdog_url("https://demoapp.example/api/health", health_path="/api/health", retries=0)
            self.assertTrue(ok)
            self.assertEqual(code, 200)
            self.assertEqual(err, "")

        err_502 = bover_mod.urllib.error.HTTPError("https://demoapp.example/api/health", 502, "Bad Gateway", {}, None)
        with patch.object(bover_mod.socket, "getaddrinfo", return_value=fake_public_dns), \
             patch.object(bover_mod.urllib.request, "build_opener", return_value=_FakeOpener(exc=err_502)):
            ok, code, err = bover_mod._probe_watchdog_url("https://demoapp.example/api/health", health_path="/api/health", retries=0)
            self.assertFalse(ok)
            self.assertEqual(code, 502)
            self.assertIn("502", err)

        # SSRF regression: private/loopback/metadata IPs and cross-host redirects must be rejected
        ok_ip, _, err_ip = bover_mod._probe_watchdog_url("https://127.0.0.1/admin", retries=0)
        self.assertFalse(ok_ip)
        self.assertIn("FQDN", err_ip)
        fake_priv_dns = [(bover_mod.socket.AF_INET, bover_mod.socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
        with patch.object(bover_mod.socket, "getaddrinfo", return_value=fake_priv_dns):
            ok_priv, _, err_priv = bover_mod._probe_watchdog_url("https://meta.example/", retries=0)
            self.assertFalse(ok_priv)
            self.assertIn("non-public", err_priv)

    def test_milestone2_security_regressions(self):
        # 1. Reserved infrastructure names rejected for apps, allowed for gateway secrets
        for reserved in ("gateway", "shared", "backups"):
            with self.assertRaises(ValueError):
                bover_mod.validate_app_name(reserved)
        self.assertEqual(bover_mod.managed_secret_path("gateway", "cf-token").parent.name, "gateway")

        # 2. Cross-tenant manifest name spoofing blocked in iter_valid_app_configs
        with tempfile.TemporaryDirectory() as tmp:
            apps = Path(tmp)
            (apps / "appa").mkdir()
            (apps / "appb").mkdir()
            (apps / "appa" / "app.json").write_text(json.dumps({"name": "appb", "domain": "a.example.com", "port": 8000}))
            (apps / "appb" / "app.json").write_text(json.dumps({"name": "appb", "domain": "b.example.com", "port": 8000}))
            with patch.object(bover_mod, "APPS_DIR", apps):
                valid = [name for name, _, _ in bover_mod.iter_valid_app_configs()]
                self.assertEqual(valid, ["appb"])

        # 3. Cross-container selector blocked
        self.assertEqual(bover_mod.validate_container_name_for_app("appa", "caddy-gateway"), "appa-blue")
        self.assertEqual(bover_mod.validate_container_name_for_app("appa", "appb-green"), "appa-blue")
        self.assertEqual(bover_mod.validate_container_name_for_app("appa", "appa-green"), "appa-green")

        # 4. Sensitive host & cross-app volume mounts blocked
        with tempfile.TemporaryDirectory() as tmp:
            apps = Path(tmp)
            app_dir = apps / "appa"
            (app_dir / "data").mkdir(parents=True)
            with patch.object(bover_mod, "APPS_DIR", apps):
                for bad_vol in ("/etc/shadow:/mnt:ro", "/var/run/docker.sock:/var/run/docker.sock", f"{apps}/appb/data:/mnt", "foo\n  privileged: true:/x"):
                    with self.assertRaises(ValueError):
                        bover_mod.validate_volume_spec(bad_vol, app_dir)
                self.assertEqual(bover_mod.validate_volume_spec(f"{app_dir}/data:/data", app_dir), f"{app_dir}/data:/data")
                self.assertEqual(
                    bover_mod.validate_volume_spec("/usr/share/zoneinfo:/usr/share/zoneinfo:ro", app_dir),
                    "/usr/share/zoneinfo:/usr/share/zoneinfo:ro",
                )
                with self.assertRaises(ValueError):
                    bover_mod.validate_volume_spec("/usr/share/zoneinfo:/usr/share/zoneinfo", app_dir)
                with self.assertRaises(ValueError):
                    bover_mod.validate_volume_spec("/usr/bin:/host-bin:ro", app_dir)

        # 5. Materialize secrets continues past orphaned scope without crashing boot
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "store"
            (store / "deletedapp").mkdir(parents=True)
            (store / "gateway").mkdir(parents=True)
            (store / "deletedapp" / "api.cred").write_bytes(b"enc1")
            (store / "gateway" / "cf.cred").write_bytes(b"enc2")
            seen = []

            def fake_mat(scope, name):
                seen.append((scope, name))
                if scope == "deletedapp":
                    raise KeyError("missing user")

            with patch.object(bover_mod, "MANAGED_SECRET_STORE", store), \
                 patch.object(bover_mod, "materialize_managed_secret", side_effect=fake_mat):
                bover_mod.manage_secrets("materialize")
            self.assertEqual(seen, [("deletedapp", "api"), ("gateway", "cf")])

    def test_milestone3_gateway_compose_and_network_regressions(self):
        # 1. Caddyfile directive injection blocked in domain and redirects
        for bad_dom in ("evil.com {\n  respond {env.BOVER_DNS_X}\n}\n#", "a.com;b.com", "evil.com {env.SECRET}"):
            with self.assertRaises(ValueError):
                bover_mod.generate_caddy_rule("demo", bad_dom, 8000, "demo-blue")
            with self.assertRaises(ValueError):
                bover_mod.generate_caddy_rule("demo", "demo.example.com", 8000, "demo-blue", redirects=[bad_dom])

        # 2. Direct clients get spoofable CF-Connecting-IP stripped
        rule_direct = bover_mod.generate_caddy_rule("demo", "demo.example.com", 8000, "demo-blue")
        self.assertIn("header_up -CF-Connecting-IP", rule_direct)
        self.assertIn("header_up X-Forwarded-For {remote_host}", rule_direct)

        # 3. Gateway DNS secret ACL blocks cross-app secret selection
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "store"
            apps = Path(tmp) / "apps"
            (apps / "appa").mkdir(parents=True)
            (apps / "appb").mkdir(parents=True)
            with patch.object(bover_mod, "MANAGED_SECRET_STORE", store), \
                 patch.object(bover_mod, "APPS_DIR", apps):
                with self.assertRaises(ValueError):
                    bover_mod.verify_gateway_secret_scope("appa", "appb-dns")
                bover_mod.verify_gateway_secret_scope("appa", "appa-dns")

        # 4. Multi-service Compose validation preserves sidecars (app + redis) but blocks privileged/host-escape
        with tempfile.TemporaryDirectory() as tmp:
            apps = Path(tmp)
            app_dir = apps / "myapp"
            app_dir.mkdir(parents=True)
            safe_compose = app_dir / "docker-compose.yml"
            safe_compose.write_text(
                "services:\n"
                "  web:\n"
                "    image: app:latest\n"
                "  redis:\n"
                "    image: redis:7-alpine\n"
                "    volumes:\n"
                "      - redis_data:/data\n"
            )
            with patch.object(bover_mod, "APPS_DIR", apps), \
                 patch.object(bover_mod, "run_cmd", side_effect=RuntimeError("no docker")):
                svcs = bover_mod.validate_and_enumerate_compose_services(safe_compose, app_dir, {})
                self.assertEqual(svcs, ["web", "redis"])

            evil_compose = app_dir / "docker-compose-evil.yml"
            evil_compose.write_text(
                "services:\n"
                "  web:\n"
                "    image: app:latest\n"
                "  sidecar:\n"
                "    image: alpine\n"
                "    privileged: true\n"
            )
            with patch.object(bover_mod, "APPS_DIR", apps), \
                 patch.object(bover_mod, "run_cmd", side_effect=RuntimeError("no docker")):
                with self.assertRaises(ValueError):
                    bover_mod.validate_and_enumerate_compose_services(evil_compose, app_dir, {})

        # 5. Per-app isolated network naming
        self.assertEqual(bover_mod.get_app_network_name("myapp"), "bover-net-myapp")

    def test_milestone4_vault_s3_and_backup_security_regressions(self):
        import tarfile

        # 1. vault_encrypt / vault_decrypt use env:BOVER_VAULT_PASS (never pass:<key> in argv)
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / ".vault"
            with patch.object(bover_mod, "VAULT_DIR", vault), \
                 patch.object(bover_mod, "S3_CONFIG_FILE", vault / "s3.json"):
                # Dual-read legacy plaintext s3.json fallback
                vault.mkdir(parents=True)
                (vault / "s3.json").write_text(json.dumps({
                    "account_id": "acc1", "access_key": "ak", "secret_key": "sk", "bucket": "bk"
                }))
                loaded = bover_mod.load_s3_config()
                self.assertEqual(loaded["bucket"], "bk")
                # Migrate plaintext s3.json -> encrypted s3.enc
                self.assertTrue(bover_mod.migrate_plaintext_s3_vault())
                self.assertFalse((vault / "s3.json").exists())
                self.assertTrue((vault / "s3.enc").exists())
                loaded_enc = bover_mod.load_s3_config()
                self.assertEqual(loaded_enc["secret_key"], "sk")

        # 2. S3 SigV4 blocks plaintext http:// non-loopback endpoints & 3xx redirects, and encodes keys
        ok_http, err_http = bover_mod.s3_sigv4_get("http://evil.example.com", "bk", "a/b.tar.gz", "ak", "sk")
        self.assertFalse(ok_http)
        self.assertIn("HTTPS required", err_http)

        handler = bover_mod._S3NoRedirectHandler()
        with self.assertRaises(bover_mod.urllib.error.URLError):
            handler.redirect_request(None, None, 302, "Found", {}, "https://attacker.example/leak")

        captured_urls = []
        class _FakeS3Resp:
            status = 200
            def read(self, n=-1): return b"OK"
            def __enter__(self): return self
            def __exit__(self, *a): return False
        def _cap_open(req, timeout=120):
            captured_urls.append(req.full_url)
            return _FakeS3Resp()
        with patch.object(bover_mod, "_s3_open", side_effect=_cap_open):
            ok_enc, _ = bover_mod.s3_sigv4_get("https://acc.r2.cloudflarestorage.com", "my-bucket", "app/a?b#c.tar.gz", "ak", "sk")
            self.assertTrue(ok_enc)
            self.assertIn("%3Fb%23c.tar.gz", captured_urls[0])

        # 3. verify_backup_archive rejects symlinks in tar archives AND decrypts .tar.gz.enc transparently
        with tempfile.TemporaryDirectory() as tmp:
            tmp_p = Path(tmp)
            sym_tar = tmp_p / "evil.tar.gz"
            with tarfile.open(sym_tar, "w:gz") as tar:
                ti = tarfile.TarInfo("data/escape")
                ti.type = tarfile.SYMTYPE
                ti.linkname = "/etc/passwd"
                tar.addfile(ti)
            ok_sym, res_sym = bover_mod.verify_backup_archive(sym_tar)
            self.assertFalse(ok_sym)
            self.assertIn("Disallowed special archive member", res_sym["error"])

            # Encrypted .tar.gz.enc roundtrip verification
            good_tar = tmp_p / "good.tar.gz"
            app_json = tmp_p / "app.json"
            app_json.write_text(json.dumps({"name": "demo"}))
            with tarfile.open(good_tar, "w:gz") as tar:
                tar.add(app_json, arcname="app.json")
            enc_tar = tmp_p / "good.tar.gz.enc"
            with patch.object(bover_mod, "VAULT_DIR", tmp_p / ".vault"):
                bover_mod.vault_encrypt_file(good_tar, enc_tar)
                ok_dec, res_dec = bover_mod.verify_backup_archive(enc_tar)
                self.assertTrue(ok_dec)
                self.assertTrue(res_dec["encrypted"])
                self.assertTrue(res_dec["app_json_valid"])

        # 4. run_app_backup skips symlinks in /data and excludes shared.env by default
        with tempfile.TemporaryDirectory() as tmp:
            apps = Path(tmp) / "apps"
            app_dir = apps / "symapp"
            data_dir = app_dir / "data"
            data_dir.mkdir(parents=True)
            secret_file = apps / ".vault" / "secret.txt"
            secret_file.parent.mkdir(parents=True)
            secret_file.write_text("TOP_SECRET_VAULT")
            (data_dir / "leak.txt").symlink_to(secret_file)
            (data_dir / "normal.txt").write_text("normal")
            (app_dir / "app.json").write_text(json.dumps({"name": "symapp", "domain": "s.example.com", "port": 8080}))
            (apps / "shared").mkdir()
            (apps / "shared" / ".env").write_text("SHARED_SECRET=do_not_leak\n")
            uploaded = []
            with patch.object(bover_mod, "APPS_DIR", apps), \
                 patch.object(bover_mod, "load_s3_config", return_value={"bucket": "b", "access_key": "a", "secret_key": "s", "account_id": "id"}), \
                 patch.object(bover_mod, "s3_sigv4_put", side_effect=lambda **kw: (uploaded.append(kw["data"]), (True, "OK"))[1]), \
                 patch.object(bover_mod, "reconcile_app_permissions"):
                ok_bk, _, _, _ = bover_mod.run_app_backup("symapp", notify=False)
                self.assertTrue(ok_bk)
                import io
                with tarfile.open(fileobj=io.BytesIO(uploaded[0]), mode="r:gz") as tar:
                    names = tar.getnames()
                    self.assertIn("data/normal.txt", names)
                    self.assertNotIn("data/leak.txt", names)
                    self.assertNotIn("shared.env", names)

        # 5. run_backups_batch isolates uncaught per-app exceptions so sibling apps still run
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(bover_mod, "DB_PATH", Path(tmp) / "stats.db"), \
                 patch.object(bover_mod, "load_s3_config", return_value={"bucket": "b"}), \
                 patch.object(bover_mod, "run_app_backup", side_effect=[RuntimeError("corrupt db"), (True, "app2/ok.tar.gz", 100, 0.5)]), \
                 patch.object(bover_mod, "notify_backup_summary") as mock_summary:
                res = bover_mod.run_backups_batch(["app1", "app2"], is_automated=True)
                self.assertEqual(len(res), 2)
                self.assertFalse(res[0]["success"])
                self.assertTrue(res[1]["success"])
                mock_summary.assert_called_once()

    def test_milestone5_host_scripts_and_harden_node_contract(self):
        """Verify security invariants across hardened host provisioning and migration scripts."""
        scripts_dir = BASE_DIR / "scripts"

        # 02-harden-ssh.sh: PermitUserRC no, PAM alert instead of /etc/ssh/sshrc
        s02 = (scripts_dir / "02-harden-ssh.sh").read_text()
        self.assertIn("PermitUserRC no", s02)
        self.assertIn("pam_exec.so seteuid", s02)
        self.assertIn("PAM_TYPE", s02)
        self.assertIn("_PID=${PPID}", s02)
        self.assertIn("runuser -u bover", s02)

        # 03-harden-system.sh: no adm group for bover, no 0666 log, Trivy SHA-256 verification
        s03 = (scripts_dir / "03-harden-system.sh").read_text()
        self.assertNotIn("usermod -aG adm bover", s03)
        self.assertNotIn("chmod 0666", s03)
        self.assertNotIn("chmod 666", s03)
        self.assertIn("sha256sum ", s03)
        self.assertIn('EXPECTED_SHA}" == "${ACTUAL_SHA}"', s03)
        self.assertIn("runuser -u bover", s03)
        self.assertIn("log_user_command", s03)

        # 06-custom-prompt-motd.sh: never source /opt/apps/.docker-summary.env, preserve PROMPT_COMMAND
        s06 = (scripts_dir / "06-custom-prompt-motd.sh").read_text()
        self.assertNotIn(". /opt/apps/.docker-summary.env", s06)
        self.assertNotIn("source /opt/apps/.docker-summary.env", s06)
        self.assertIn('PROMPT_COMMAND="${PROMPT_COMMAND:+${PROMPT_COMMAND}; }set_bash_prompt"', s06)

        # 08-setup-app-user-and-docker-hardening.sh: no wildcard sudoers, no global safe.directory *, atomic daemon.json
        s08 = (scripts_dir / "08-setup-app-user-and-docker-hardening.sh").read_text()
        s08_active = "\n".join(line for line in s08.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("bover-app@*", s08_active)
        self.assertNotIn("/bin/systemctl", s08_active)
        self.assertNotIn('safe.directory "*"', s08_active)
        self.assertNotIn("safe.directory '*'", s08_active)
        self.assertIn("visudo -cf", s08)
        self.assertIn("99-lamo-hardening.conf", s08)

        # 09-cis-hardening.sh: PermitUserRC no, Podman hardening parity
        s09 = (scripts_dir / "09-cis-hardening.sh").read_text()
        self.assertIn("PermitUserRC no", s09)
        self.assertIn("99-lamo-hardening.conf", s09)

        # 12-setup-crowdsec.sh: signed-by APT keyring (no curl | bash), ssh.socket, env bouncer key
        s12 = (scripts_dir / "12-setup-crowdsec.sh").read_text()
        s12_active = "\n".join(line for line in s12.splitlines() if not line.lstrip().startswith("#"))
        self.assertNotIn("| sudo bash", s12_active)
        self.assertNotIn("| bash", s12_active)
        self.assertIn("signed-by=/etc/apt/keyrings/crowdsec.gpg", s12_active)
        self.assertIn("ssh.socket", s12)
        self.assertIn("lamo-private-whitelist.yaml", s12)
        self.assertIn('os.environ.get("NEW_BOUNCER_KEY"', s12)

        # harden-node.sh: exists, executable, supports DRY_RUN=1 and all migration steps
        harden_path = scripts_dir / "harden-node.sh"
        self.assertTrue(harden_path.exists())
        harden = harden_path.read_text()
        self.assertIn("DRY_RUN", harden)
        self.assertIn("migrate-isolation", harden)
        self.assertIn("visudo -cf", harden)
        self.assertIn("99-lamo-hardening.conf", harden)
        self.assertIn("PermitUserRC no", harden)


if __name__ == "__main__":
    unittest.main()
