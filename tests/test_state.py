#!/usr/bin/env python3
"""
Unit tests for State & Idempotency Engine (state.py).
Tests SHA-256 step hash calculation, step status resolution, and pipeline filtering.
"""

import sys
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

# Import state module
import importlib.util
spec = importlib.util.spec_from_file_location("state", str(BASE_DIR / "scripts" / "state.py"))
state_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(state_mod)


class TestStateEngine(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.scripts_dir = Path(self.test_dir.name) / "scripts"
        self.scripts_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        self.test_dir.cleanup()

    def test_calculate_local_hash(self):
        script_file = self.scripts_dir / "sample.sh"
        script_file.write_text("#!/bin/bash\necho 'hello world'\n")

        step_def = {
            "id": "step-test",
            "script": "sample.sh",
        }

        with patch.object(state_mod, "SCRIPTS_DIR", self.scripts_dir):
            h1 = state_mod.calculate_local_hash(step_def)
            self.assertEqual(len(h1), 12)  # 12-char hex prefix

            # Changing content must change hash
            script_file.write_text("#!/bin/bash\necho 'different'\n")
            h2 = state_mod.calculate_local_hash(step_def)
            self.assertNotEqual(h1, h2)

    def test_get_step_status(self):
        step = {"id": "step-test"}

        # 1. Status when no remote record exists -> PENDING
        status = state_mod.get_step_status(step, "abc123456789", None)
        self.assertEqual(status, "PENDING")

        # 2. Status when remote record matches local hash -> COMPLETED
        record_matching = {"status": "COMPLETED", "hash": "abc123456789"}
        status = state_mod.get_step_status(step, "abc123456789", record_matching)
        self.assertEqual(status, "COMPLETED")

        # 3. Status when remote record has different hash -> CHANGED
        record_different = {"status": "COMPLETED", "hash": "oldhash12345"}
        status = state_mod.get_step_status(step, "abc123456789", record_different)
        self.assertEqual(status, "CHANGED")

        # 4. Status when remote record is auto-detected without hash -> COMPLETED (detected)
        record_detected = {"status": "COMPLETED", "detected": True}
        status = state_mod.get_step_status(step, "abc123456789", record_detected)
        self.assertEqual(status, "COMPLETED (detected)")

    def test_get_step_status_detects_arg_changes(self):
        step = {"id": "step-ssh", "args": ["SSH_PORT", "ADMIN_USER"]}
        cfg_old = {"SSH_PORT": "2245", "ADMIN_USER": "testadmin"}
        cfg_new = {"SSH_PORT": "61420", "ADMIN_USER": "testadmin"}

        record_with_args = {
            "status": "COMPLETED",
            "hash": "abc123456789",
            "args": {"SSH_PORT": "2245", "ADMIN_USER": "testadmin"},
        }
        self.assertEqual(
            state_mod.get_step_status(step, "abc123456789", record_with_args, cfg=cfg_old),
            "COMPLETED",
        )
        self.assertEqual(
            state_mod.get_step_status(step, "abc123456789", record_with_args, cfg=cfg_new),
            "CHANGED",
        )
        # Legacy record without 'args' stays COMPLETED when script hash matches
        legacy_record = {"status": "COMPLETED", "hash": "abc123456789"}
        self.assertEqual(
            state_mod.get_step_status(step, "abc123456789", legacy_record, cfg=cfg_new),
            "COMPLETED",
        )

    def test_is_step_completed(self):
        self.assertTrue(state_mod.is_step_completed("COMPLETED"))
        self.assertTrue(state_mod.is_step_completed("COMPLETED (detected)"))
        self.assertFalse(state_mod.is_step_completed("PENDING"))
        self.assertFalse(state_mod.is_step_completed("CHANGED"))
        self.assertFalse(state_mod.is_step_completed("FAILED"))

    def test_load_config_with_environment_overrides(self):
        with patch.dict(os.environ, {
            "SERVER_IP": "10.20.30.40",
            "ADMIN_USER": "customadmin",
            "SSH_PORT": "3345",
            "NODE_NAME": "worker-x",
            "USER_AUDIT_RETENTION_DAYS": "10",
            "JOURNALD_MAX_USE_MB": "200",
            "DOCKER_LOG_MAX_SIZE": "15m",
            "DOCKER_LOG_MAX_FILES": "4",
            "CONTAINER_RUNTIME": "podman",
        }):
            cfg = state_mod.load_config()
            self.assertEqual(cfg["SERVER_IP"], "10.20.30.40")
            self.assertEqual(cfg["ADMIN_USER"], "customadmin")
            self.assertEqual(cfg["SSH_PORT"], "3345")
            self.assertEqual(cfg["NODE_NAME"], "worker-x")
            self.assertEqual(cfg["USER_AUDIT_RETENTION_DAYS"], "10")
            self.assertEqual(cfg["JOURNALD_MAX_USE_MB"], "200")
            self.assertEqual(cfg["DOCKER_LOG_MAX_SIZE"], "15m")
            self.assertEqual(cfg["DOCKER_LOG_MAX_FILES"], "4")
            self.assertEqual(cfg["CONTAINER_RUNTIME"], "podman")

    def test_step_definitions_include_logging_args(self):
        steps_by_id = {s["id"]: s for s in state_mod.ALL_STEPS}
        self.assertIn("step-docker", steps_by_id)
        self.assertEqual(
            steps_by_id["step-docker"]["args"],
            ["ADMIN_USER", "CONTAINER_RUNTIME"]
        )
        self.assertIn("step-system", steps_by_id)
        self.assertEqual(
            steps_by_id["step-system"]["args"],
            ["SSH_PORT", "USER_AUDIT_RETENTION_DAYS", "JOURNALD_MAX_USE_MB"]
        )
        self.assertIn("step-app-user", steps_by_id)
        self.assertEqual(
            steps_by_id["step-app-user"]["args"],
            ["ADMIN_USER", "DOCKER_LOG_MAX_SIZE", "DOCKER_LOG_MAX_FILES"]
        )
        self.assertIn("step-crowdsec", steps_by_id)
        self.assertEqual(steps_by_id["step-crowdsec"]["script"], "12-setup-crowdsec.sh")
        self.assertEqual(steps_by_id["step-crowdsec"]["args"], ["SSH_PORT"])
        crowdsec_script = BASE_DIR / "scripts" / "12-setup-crowdsec.sh"
        self.assertTrue(crowdsec_script.exists())

    def test_crowdsec_script_does_not_flush_docker_nftables(self):
        script_text = (BASE_DIR / "scripts" / "12-setup-crowdsec.sh").read_text()
        active_lines = "\n".join(
            line for line in script_text.splitlines()
            if not line.lstrip().startswith("#")
        )
        # Starting/enabling nftables.service runs Debian's default `flush ruleset`,
        # wiping Docker's iptables-nft NAT/DNAT rules and breaking container DNS/Caddy.
        self.assertNotRegex(active_lines, r"systemctl\s+(enable|start|restart|reload)[^\n]*\bnftables\b")
        self.assertNotIn("flush ruleset", active_lines)

    def test_ssh_identity_opts(self):
        priv_file = Path(self.test_dir.name) / "id_ed25519"
        priv_file.write_text("dummy")
        opts = state_mod._ssh_identity_opts({"SSH_KEY": f"{priv_file}.pub"})
        self.assertIn(f"-i {priv_file}", opts)
        self.assertIn("IdentitiesOnly=yes", opts)
        self.assertEqual(state_mod._ssh_identity_opts({}), "")

    def test_check_dependencies(self):
        step_with_deps = {
            "id": "step-gateway",
            "depends_on": ["step-docker", "step-app-user"],
        }

        # Missing dependency
        remote_incomplete = {
            "step-docker": {"status": "COMPLETED"},
        }
        ok, err = state_mod.check_dependencies(step_with_deps, remote_incomplete)
        self.assertFalse(ok)
        self.assertIn("step-app-user", err)

        # Incomplete dependency status
        remote_pending = {
            "step-docker": {"status": "COMPLETED"},
            "step-app-user": {"status": "PENDING"},
        }
        ok, err = state_mod.check_dependencies(step_with_deps, remote_pending)
        self.assertFalse(ok)
        self.assertIn("PENDING", err)

        # All dependencies completed
        remote_ready = {
            "step-docker": {"status": "COMPLETED"},
            "step-app-user": {"status": "COMPLETED (detected)"},
        }
        ok, err = state_mod.check_dependencies(step_with_deps, remote_ready)
        self.assertTrue(ok)
        self.assertEqual(err, "")

    def test_evaluate_e2e_report_healthy_node(self):
        remote_report = {
            "services": {
                "docker_installed": True,
                "docker_active": True,
                "fail2ban_installed": True,
                "fail2ban_active": True,
                "crowdsec_installed": True,
                "crowdsec_active": True,
                "crowdsec_bouncer_installed": True,
                "crowdsec_bouncer_active": True,
                "nftables_enabled": False,
                "nftables_active": False,
                "nftables_flushes_ruleset": True,
            },
            "ip_forward": "1",
            "docker_nat": {
                "userland_proxy": False,
                "postrouting_masquerade": True,
                "caddy_running": True,
                "caddy_dnat_80": True,
                "caddy_dnat_443": True,
            },
            "crowdsec_nft": {"ok": True, "tables": ["table ip nat", "table ip crowdsec"], "has_crowdsec_ip": True},
            "container_dns": {"ok": True, "image": "alpine:latest", "error": ""},
            "apps": [{"name": "demo-api", "domain": "demo-api.example.net", "healthcheck": "/api/health", "active_slot": "green", "container_running": True}],
        }
        probes = [{"url": "https://demo-api.example.net/api/health", "ok": True, "status_code": 200, "error": ""}]
        passed, checks = state_mod.evaluate_e2e_report(remote_report, external_probes=probes)
        self.assertTrue(passed)
        self.assertTrue(all(c["status"] == "PASS" for c in checks))

    def test_evaluate_e2e_report_detects_nftables_flush_outage(self):
        # Exact signature of the 2026-12-01 outage when nftables.service flushed Docker NAT
        remote_report = {
            "services": {
                "docker_installed": True,
                "docker_active": True,
                "fail2ban_installed": True,
                "fail2ban_active": True,
                "crowdsec_installed": True,
                "crowdsec_active": True,
                "crowdsec_bouncer_installed": True,
                "crowdsec_bouncer_active": True,
                "nftables_enabled": True,
                "nftables_active": True,
                "nftables_flushes_ruleset": True,
            },
            "ip_forward": "1",
            "docker_nat": {
                "userland_proxy": False,
                "postrouting_masquerade": False,
                "caddy_running": True,
                "caddy_dnat_80": False,
                "caddy_dnat_443": False,
            },
            "crowdsec_nft": {"ok": True, "tables": ["table ip crowdsec"], "has_crowdsec_ip": True},
            "container_dns": {"ok": False, "image": "alpine:latest", "error": "connection timed out"},
            "apps": [{"name": "demo-api", "domain": "demo-api.example.net", "healthcheck": "/api/health", "active_slot": "blue", "container_running": True}],
        }
        probes = [{"url": "https://demo-api.example.net/api/health", "ok": False, "status_code": None, "error": "timed out"}]
        passed, checks = state_mod.evaluate_e2e_report(remote_report, external_probes=probes)
        self.assertFalse(passed)
        failed_names = {c["name"] for c in checks if c["status"] == "FAIL"}
        self.assertIn("nftables flush-ruleset hazard", failed_names)
        self.assertIn("Docker NAT MASQUERADE", failed_names)
        self.assertIn("Caddy Gateway DNAT (80/443)", failed_names)
        self.assertIn("Container DNS egress (build path)", failed_names)
        self.assertIn("External HTTPS E2E (https://demo-api.example.net/api/health)", failed_names)

    def test_execute_step_blocks_completion_when_e2e_gate_fails(self):
        script_file = self.scripts_dir / "12-setup-crowdsec.sh"
        script_file.write_text("#!/bin/bash\necho ok\n")
        step = {
            "id": "step-crowdsec",
            "script": "12-setup-crowdsec.sh",
            "args": ["SSH_PORT"],
            "bootstrap": False,
            "depends_on": [],
        }
        cfg = {"SERVER_IP": "192.0.2.10", "ADMIN_USER": "admin", "SSH_PORT": "2245"}

        with patch.object(state_mod, "SCRIPTS_DIR", self.scripts_dir), \
             patch.object(state_mod, "ssh_run", return_value=(True, "", "")), \
             patch.object(state_mod, "scp_upload", return_value=True), \
             patch.object(state_mod, "verify_node_e2e", return_value=(False, [])) as mock_verify, \
             patch.object(state_mod, "update_remote_state") as mock_update:
            ok = state_mod.execute_step(step, cfg, force=True, remote_state={}, verify=True)
            self.assertFalse(ok)
            mock_verify.assert_called_once()
            mock_update.assert_not_called()

    def test_execute_step_records_completion_when_e2e_gate_passes(self):
        script_file = self.scripts_dir / "12-setup-crowdsec.sh"
        script_file.write_text("#!/bin/bash\necho ok\n")
        step = {
            "id": "step-crowdsec",
            "script": "12-setup-crowdsec.sh",
            "args": ["SSH_PORT"],
            "bootstrap": False,
            "depends_on": [],
        }
        cfg = {"SERVER_IP": "192.0.2.10", "ADMIN_USER": "admin", "SSH_PORT": "2245"}

        with patch.object(state_mod, "SCRIPTS_DIR", self.scripts_dir), \
             patch.object(state_mod, "ssh_run", return_value=(True, "", "")), \
             patch.object(state_mod, "scp_upload", return_value=True), \
             patch.object(state_mod, "verify_node_e2e", return_value=(True, [])) as mock_verify, \
             patch.object(state_mod, "update_remote_state") as mock_update:
            ok = state_mod.execute_step(step, cfg, force=True, remote_state={}, verify=True)
            self.assertTrue(ok)
            mock_verify.assert_called_once()
            mock_update.assert_called_once()

    def test_ssh_run_and_scp_upload_use_shell_false(self):
        cfg = {
            "SERVER_IP": "192.0.2.10",
            "ADMIN_USER": "admin",
            "SSH_PORT": "2245",
        }
        fake_res = unittest.mock.MagicMock(returncode=0, stdout="ok", stderr="")
        with patch.object(state_mod.subprocess, "run", return_value=fake_res) as mock_run:
            ok, out, _ = state_mod.ssh_run("echo $(whoami)", cfg)
            self.assertTrue(ok)
            self.assertEqual(out, "ok")
            args, kwargs = mock_run.call_args
            self.assertIsInstance(args[0], list)
            self.assertFalse(kwargs.get("shell", False))
            self.assertEqual(args[0][-1], "echo $(whoami)")

        with patch.object(state_mod.subprocess, "run", return_value=fake_res) as mock_run:
            ok = state_mod.scp_upload("/tmp/a.sh", "/tmp/dest/", cfg)
            self.assertTrue(ok)
            args, kwargs = mock_run.call_args
            self.assertIsInstance(args[0], list)
            self.assertFalse(kwargs.get("shell", False))

    def test_execute_step_uses_private_randomized_staging_and_quotes_args(self):
        script_file = self.scripts_dir / "11-setup-swap-and-memory.sh"
        script_file.write_text("#!/bin/bash\necho ok\n")
        step = {
            "id": "step-swap",
            "script": "11-setup-swap-and-memory.sh",
            "args": ["SWAP_SIZE_GB"],
            "bootstrap": False,
            "depends_on": [],
        }
        cfg = {
            "SERVER_IP": "192.0.2.10",
            "ADMIN_USER": "admin",
            "SSH_PORT": "2245",
            "SWAP_SIZE_GB": "2; id",
        }
        seen_cmds = []

        def fake_ssh(cmd, *a, **kw):
            seen_cmds.append(cmd)
            return True, "", ""

        with patch.object(state_mod, "SCRIPTS_DIR", self.scripts_dir), \
             patch.object(state_mod, "ssh_run", side_effect=fake_ssh), \
             patch.object(state_mod, "scp_upload", return_value=True) as mock_scp, \
             patch.object(state_mod, "update_remote_state"):
            ok = state_mod.execute_step(step, cfg, force=True, remote_state={}, verify=False)
            self.assertTrue(ok)
            self.assertTrue(any("mkdir -m 0700 -- /tmp/lamo-provision-" in c for c in seen_cmds))
            self.assertFalse(any("/tmp/provision-scripts" in c for c in seen_cmds))
            self.assertTrue(any("'2; id'" in c for c in seen_cmds))
            self.assertIn("/tmp/lamo-provision-", mock_scp.call_args[0][1])

    def test_probe_external_https_blocks_ssrf_targets_and_unsafe_redirects(self):
        for bad_host in ("127.0.0.1", "169.254.169.254", "example.com:8080", "user@example.com", "localhost"):
            res = state_mod.probe_external_https(bad_host, "/")
            self.assertFalse(res["ok"])
            self.assertTrue(res["error"])

        handler = state_mod._SameHostHTTPSRedirectHandler("app.example.com")
        req = state_mod.urllib.request.Request("https://app.example.com/")
        # Cross-host redirect blocked
        with self.assertRaises(state_mod.urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://127.0.0.1/secret")
        # HTTPS->HTTP downgrade blocked
        with self.assertRaises(state_mod.urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://app.example.com/")

    def test_remote_e2e_probe_has_no_shell_true_and_supports_podman(self):
        self.assertNotIn("shell=True", state_mod._REMOTE_E2E_PROBE)
        self.assertIn("VALID_SLOTS", state_mod._REMOTE_E2E_PROBE)
        podman_report = {
            "services": {
                "docker_installed": False,
                "docker_active": False,
                "podman_installed": True,
                "podman_active": True,
            },
            "podman_hardening": {"caddy_running": True, "containers_conf_hardened": True},
            "container_dns": {"ok": True, "image": "docker.io/library/alpine:latest", "error": ""},
            "apps": [],
        }
        passed, checks = state_mod.evaluate_e2e_report(podman_report)
        self.assertTrue(passed)
        names = {c["name"] for c in checks}
        self.assertIn("podman.socket", names)
        self.assertIn("Podman containers.conf hardening", names)


if __name__ == "__main__":
    unittest.main()
