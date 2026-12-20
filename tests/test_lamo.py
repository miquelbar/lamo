#!/usr/bin/env python3
"""
Unit tests for Lamo (L'Amo) Multi-Server Orchestrator CLI.
Tests configuration parsing, multi-server node registry, active node resolution,
and argument parser routing.
"""

import sys
import os
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch, MagicMock

# Add project root to sys.path
BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

# Import functions from lamo script
import importlib.util
from importlib.machinery import SourceFileLoader

loader = SourceFileLoader("lamo", str(BASE_DIR / "lamo"))
spec = importlib.util.spec_from_loader("lamo", loader)
lamo_mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lamo_mod)


class TestPortableCredentialCLI(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.archive = Path(self.temp.name) / "backup.age"
        self.cfg = {}
        registry = patch.object(lamo_mod, "get_nodes_registry", return_value={})
        node = patch.object(lamo_mod, "resolve_active_node", return_value=(self.cfg, {}))
        self.addCleanup(registry.stop)
        self.addCleanup(node.stop)
        registry.start()
        node.start()

    def test_backup_rejects_plaintext_response(self):
        args = SimpleNamespace(node_action="secret", secret_action="backup", scope="demo",
                               name="keyring", output=str(self.archive), recipient="age1pq1fixture")
        with patch.object(lamo_mod, "run_ssh", return_value="plaintext fixture"):
            with self.assertRaisesRegex(SystemExit, "armored age archive"):
                lamo_mod.cmd_node_action({}, args)
        self.assertFalse(self.archive.exists())

    def test_restore_does_not_send_partial_output_from_failed_decryption(self):
        self.archive.write_text("invalid fixture")
        args = SimpleNamespace(node_action="secret", secret_action="restore", scope="demo",
                               name="keyring", archive=str(self.archive), identity="/offline/key")
        with (patch.object(lamo_mod.shutil, "which", return_value="/usr/bin/age"),
              patch.object(lamo_mod.subprocess, "run", return_value=MagicMock(returncode=1, stdout=b"partial")),
              patch.object(lamo_mod, "run_ssh") as ssh):
            with self.assertRaisesRegex(SystemExit, "Backup authentication failed"):
                lamo_mod.cmd_node_action({}, args)
        ssh.assert_not_called()


class TestLamoConfigAndNodes(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.test_path = Path(self.test_dir.name)
        self.config_file = self.test_path / "config.env"
        self.nodes_file = self.test_path / "nodes.json"

        # Create sample config.env
        self.config_content = """
SERVER_IP="192.168.1.100"
ADMIN_USER="testadmin"
SSH_PORT="2245"
SERVER_HOSTNAME="node-alpha"
BOOTSTRAP_USER="root"
BOOTSTRAP_PORT="22"
SWAP_SIZE_GB="2"
"""
        self.config_file.write_text(self.config_content.strip())

    def tearDown(self):
        self.test_dir.cleanup()

    def test_dashboard_enrollment_preserves_inventory_on_conflict(self):
        primary = lamo_mod.node_record("vps-demo", "vps.example.net", 2245, "admin", "root", 22, "docker", "")
        duplicate = {**primary, "name": "another-node"}
        with patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            lamo_mod.store_node({}, primary)
            before_save = MagicMock()
            with self.assertRaisesRegex(ValueError, "servidor y puerto"):
                lamo_mod.store_node({}, duplicate, before_save=before_save)
            before_save.assert_not_called()
            self.assertEqual(lamo_mod.get_nodes_registry({}), {"default": "vps-demo", "nodes": {"vps-demo": primary}})

    def test_dashboard_enrollment_does_not_replace_a_damaged_inventory(self):
        self.nodes_file.write_text("invalid json")
        record = lamo_mod.node_record("vps-demo", "vps.example.net", 2245, "admin", "root", 22, "docker", "")
        with patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            with self.assertRaisesRegex(ValueError, "No se pudo leer el inventario"):
                lamo_mod.store_node({}, record)
        self.assertEqual(self.nodes_file.read_text(), "invalid json")

    def test_load_base_config(self):
        with patch.object(lamo_mod, "CONFIG_PATH", self.config_file):
            cfg = lamo_mod.load_base_config()
            self.assertEqual(cfg["SERVER_IP"], "192.168.1.100")
            self.assertEqual(cfg["ADMIN_USER"], "testadmin")
            self.assertEqual(cfg["SSH_PORT"], "2245")
            self.assertEqual(cfg["SERVER_HOSTNAME"], "node-alpha")

    def test_load_base_config_without_server_ip_when_nodes_exist(self):
        empty_cfg_file = self.test_path / "empty_config.env"
        empty_cfg_file.write_text("ADMIN_USER=test\n")

        nodes_data = {
            "default": "my-node",
            "nodes": {
                "my-node": {"host": "1.2.3.4", "port": 2245, "user": "admin"}
            }
        }
        self.nodes_file.write_text(json.dumps(nodes_data))

        with patch.object(lamo_mod, "CONFIG_PATH", empty_cfg_file), \
             patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            cfg = lamo_mod.load_base_config()
            self.assertEqual(cfg["ADMIN_USER"], "test")

    def test_nodes_registry_auto_initialization(self):
        with patch.object(lamo_mod, "CONFIG_PATH", self.config_file), \
             patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            cfg = lamo_mod.load_base_config()
            reg = lamo_mod.get_nodes_registry(cfg)

            self.assertTrue(self.nodes_file.exists())
            self.assertEqual(reg["default"], "node-alpha")
            self.assertIn("node-alpha", reg["nodes"])
            node_data = reg["nodes"]["node-alpha"]
            self.assertEqual(node_data["host"], "192.168.1.100")
            self.assertEqual(node_data["port"], 2245)
            self.assertEqual(node_data["user"], "testadmin")

    def test_resolve_active_node_default_and_explicit(self):
        with patch.object(lamo_mod, "CONFIG_PATH", self.config_file), \
             patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            base_cfg = lamo_mod.load_base_config()
            reg = lamo_mod.get_nodes_registry(base_cfg)

            # Add second node
            reg["nodes"]["node-beta"] = {
                "name": "node-beta",
                "host": "192.168.1.101",
                "port": 2245,
                "user": "betaadmin",
                "hostname": "node-beta",
            }
            lamo_mod.save_nodes_registry(reg)

            # Resolve default
            resolved_default, _ = lamo_mod.resolve_active_node(base_cfg, target_node_name=None)
            self.assertEqual(resolved_default["NODE_NAME"], "node-alpha")
            self.assertEqual(resolved_default["SERVER_IP"], "192.168.1.100")

            # Resolve explicit node-beta
            resolved_beta, _ = lamo_mod.resolve_active_node(base_cfg, target_node_name="node-beta")
            self.assertEqual(resolved_beta["NODE_NAME"], "node-beta")
            self.assertEqual(resolved_beta["SERVER_IP"], "192.168.1.101")
            self.assertEqual(resolved_beta["ADMIN_USER"], "betaadmin")

    def test_logging_and_retention_defaults_and_node_overrides(self):
        with patch.object(lamo_mod, "CONFIG_PATH", self.config_file), \
             patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            base_cfg = lamo_mod.load_base_config()
            # Check baseline defaults
            self.assertEqual(base_cfg.get("USER_AUDIT_RETENTION_DAYS"), "7")
            self.assertEqual(base_cfg.get("JOURNALD_MAX_USE_MB"), "150")
            self.assertEqual(base_cfg.get("DOCKER_LOG_MAX_SIZE"), "10m")
            self.assertEqual(base_cfg.get("DOCKER_LOG_MAX_FILES"), "3")

            reg = lamo_mod.get_nodes_registry(base_cfg)
            reg["nodes"]["node-custom-logs"] = {
                "name": "node-custom-logs",
                "host": "192.168.1.102",
                "port": 2245,
                "user": "customadmin",
                "audit_retention_days": 14,
                "journald_max_use_mb": 250,
                "docker_log_max_size": "20m",
                "docker_log_max_files": "5",
                "container_runtime": "podman",
            }
            lamo_mod.save_nodes_registry(reg)

            resolved, _ = lamo_mod.resolve_active_node(base_cfg, "node-custom-logs")
            self.assertEqual(resolved["USER_AUDIT_RETENTION_DAYS"], "14")
            self.assertEqual(resolved["JOURNALD_MAX_USE_MB"], "250")
            self.assertEqual(resolved["DOCKER_LOG_MAX_SIZE"], "20m")
            self.assertEqual(resolved["DOCKER_LOG_MAX_FILES"], "5")
            self.assertEqual(resolved["CONTAINER_RUNTIME"], "podman")

            node_env = lamo_mod.get_node_env(resolved)
            self.assertEqual(node_env["USER_AUDIT_RETENTION_DAYS"], "14")
            self.assertEqual(node_env["JOURNALD_MAX_USE_MB"], "250")
            self.assertEqual(node_env["DOCKER_LOG_MAX_SIZE"], "20m")
            self.assertEqual(node_env["DOCKER_LOG_MAX_FILES"], "5")
            self.assertEqual(node_env["CONTAINER_RUNTIME"], "podman")

    def test_node_add_and_remove(self):
        with patch.object(lamo_mod, "CONFIG_PATH", self.config_file), \
             patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            base_cfg = lamo_mod.load_base_config()
            reg = lamo_mod.get_nodes_registry(base_cfg)

            # Add node
            args_add = MagicMock(
                node_action="add",
                target_name="worker-1",
                host="10.0.0.5",
                port=2245,
                user="deploy",
                notes="Worker 1",
                audit_retention_days=10,
                journald_max_use_mb=200,
                docker_log_max_size="15m",
                docker_log_max_files="4",
                runtime="podman",
            )
            lamo_mod.cmd_node_action(base_cfg, args_add)

            # Verify it's in registry
            reg_updated = lamo_mod.get_nodes_registry(base_cfg)
            self.assertIn("worker-1", reg_updated["nodes"])
            self.assertEqual(reg_updated["nodes"]["worker-1"]["host"], "10.0.0.5")
            self.assertEqual(reg_updated["nodes"]["worker-1"]["audit_retention_days"], 10)
            self.assertEqual(reg_updated["nodes"]["worker-1"]["journald_max_use_mb"], 200)
            self.assertEqual(reg_updated["nodes"]["worker-1"]["docker_log_max_size"], "15m")
            self.assertEqual(reg_updated["nodes"]["worker-1"]["docker_log_max_files"], "4")
            self.assertEqual(reg_updated["nodes"]["worker-1"]["container_runtime"], "podman")

            # Switch default node
            args_use = MagicMock(node_action="use", target_name="worker-1")
            lamo_mod.cmd_node_action(base_cfg, args_use)
            reg_switched = lamo_mod.get_nodes_registry(base_cfg)
            self.assertEqual(reg_switched["default"], "worker-1")

            # Remove original node
            args_rm = MagicMock(node_action="remove", target_name="node-alpha")
            lamo_mod.cmd_node_action(base_cfg, args_rm)
            reg_after_rm = lamo_mod.get_nodes_registry(base_cfg)
            self.assertNotIn("node-alpha", reg_after_rm["nodes"])
            self.assertEqual(reg_after_rm["default"], "worker-1")

    def test_ssh_mux_opts_per_node(self):
        cfg_alpha = {"NODE_NAME": "alpha", "SERVER_IP": "10.0.0.1", "SSH_PORT": "2245"}
        cfg_beta = {"NODE_NAME": "beta", "SERVER_IP": "10.0.0.2", "SSH_PORT": "2245"}

        opts_alpha = lamo_mod.get_ssh_mux_opts(cfg_alpha)
        opts_beta = lamo_mod.get_ssh_mux_opts(cfg_beta)

        # Ensure different socket paths for different nodes
        path_alpha = [opts_alpha[i+1] for i, opt in enumerate(opts_alpha) if opt == "-o" and "ControlPath=" in opts_alpha[i+1]][0]
        path_beta = [opts_beta[i+1] for i, opt in enumerate(opts_beta) if opt == "-o" and "ControlPath=" in opts_beta[i+1]][0]

        self.assertIn("alpha.sock", path_alpha)
        self.assertIn("beta.sock", path_beta)
        self.assertNotEqual(path_alpha, path_beta)

    def test_validate_ssh_port(self):
        self.assertEqual(lamo_mod.validate_ssh_port(61420), 61420)
        self.assertEqual(lamo_mod.validate_ssh_port("61420"), 61420)
        for bad in (0, -5, 65536, "notaport"):
            with self.assertRaises(ValueError):
                lamo_mod.validate_ssh_port(bad)

    def test_update_config_env_var_preserves_comments(self):
        self.config_file.write_text('# Header comment\nSERVER_IP="1.2.3.4"\nSSH_PORT="2245"\nADMIN_USER="testadmin"\n')
        with patch.object(lamo_mod, "CONFIG_PATH", self.config_file):
            self.assertTrue(lamo_mod.update_config_env_var("SSH_PORT", "61420"))
            self.assertTrue(lamo_mod.update_config_env_var("NEW_KEY", "hello"))
        text = self.config_file.read_text()
        self.assertIn("# Header comment", text)
        self.assertIn('SSH_PORT="61420"', text)
        self.assertNotIn('SSH_PORT="2245"', text)
        self.assertIn('ADMIN_USER="testadmin"', text)
        self.assertIn('NEW_KEY="hello"', text)

    def test_node_settings_local_only_updates_nodes_and_config_env(self):
        with patch.object(lamo_mod, "CONFIG_PATH", self.config_file), \
             patch.object(lamo_mod, "NODES_CONFIG_PATH", self.nodes_file):
            base_cfg = lamo_mod.load_base_config()
            lamo_mod.get_nodes_registry(base_cfg)

            args = MagicMock(
                node_action="settings",
                target_name=None,
                target_node=None,
                ssh_port=61420,
                ssh_key=None,
                replace_keys=False,
                host=None,
                user=None,
                bootstrap_user=None,
                bootstrap_port=None,
                runtime=None,
                notes=None,
                audit_retention_days=None,
                journald_max_use_mb=None,
                docker_log_max_size=None,
                docker_log_max_files=None,
                local_only=True,
            )
            lamo_mod.cmd_node_settings(base_cfg, args)

            reg = lamo_mod.get_nodes_registry(base_cfg)
            self.assertEqual(reg["nodes"]["node-alpha"]["port"], 61420)
            self.assertIn('SSH_PORT="61420"', self.config_file.read_text())

    def test_migrate_node_ssh_port_success_and_rollback(self):
        cfg = {
            "NODE_NAME": "node-alpha",
            "SERVER_IP": "192.0.2.10",
            "ADMIN_USER": "testadmin",
            "SSH_PORT": "2245",
        }
        ok_proc = MagicMock(returncode=0, stdout="", stderr="")

        # 1. Success path: old ok -> phase1 -> new ok -> phase3 -> new ok -> sync state
        with patch.object(lamo_mod, "close_ssh_mux"), \
             patch.object(lamo_mod, "probe_ssh_port", side_effect=[True, True, True]), \
             patch.object(lamo_mod, "_run_remote_sudo_script", return_value=ok_proc) as mock_sudo:
            self.assertTrue(lamo_mod.migrate_node_ssh_port(cfg, 61420))
            # Phase 1 (dual port), Phase 3 (single port + f2b), and state sync
            self.assertEqual(mock_sudo.call_count, 3)
            self.assertIn("PORTS=(2245 61420)", mock_sudo.call_args_list[0][0][3])
            self.assertIn("UPDATE_F2B=0", mock_sudo.call_args_list[0][0][3])
            self.assertIn("PORTS=(61420)", mock_sudo.call_args_list[1][0][3])
            self.assertIn("UPDATE_F2B=1", mock_sudo.call_args_list[1][0][3])

        # 2. Rollback path: old ok -> phase1 -> new port blocked (3 retries) -> rollback to old port
        with patch.object(lamo_mod, "close_ssh_mux"), \
             patch.object(lamo_mod, "time") as mock_time, \
             patch.object(lamo_mod, "probe_ssh_port", side_effect=[True, False, False, False]), \
             patch.object(lamo_mod, "_run_remote_sudo_script", return_value=ok_proc) as mock_sudo:
            self.assertFalse(lamo_mod.migrate_node_ssh_port(cfg, 61420))
            self.assertEqual(mock_sudo.call_count, 2)
            # Second call is rollback to 2245 only
            self.assertEqual(mock_sudo.call_args_list[1][0][2], 2245)
            self.assertIn("PORTS=(2245)", mock_sudo.call_args_list[1][0][3])
            mock_time.sleep.assert_called()

    def test_resolve_ssh_key_paths_and_migrate_ssh_key(self):
        priv_file = self.test_path / "id_ed25519"
        pub_file = self.test_path / "id_ed25519.pub"
        priv_file.write_text("PRIVATE KEY CONTENT\n")
        pub_file.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyMaterial user@host\n")

        p1, pub1 = lamo_mod.resolve_ssh_key_paths(str(priv_file))
        p2, pub2 = lamo_mod.resolve_ssh_key_paths(str(pub_file))
        self.assertEqual((p1, pub1), (priv_file, pub_file))
        self.assertEqual((p2, pub2), (priv_file, pub_file))

        id_opts = lamo_mod.get_ssh_identity_opts({"SSH_KEY": str(pub_file)})
        self.assertEqual(id_opts, ["-i", str(priv_file), "-o", "IdentitiesOnly=yes"])
        self.assertEqual(lamo_mod.get_ssh_identity_opts({}), [])

        cfg = {
            "NODE_NAME": "node-alpha",
            "SERVER_IP": "192.0.2.10",
            "ADMIN_USER": "testadmin",
            "SSH_PORT": "61420",
        }
        ok_proc = MagicMock(returncode=0, stdout="", stderr="")
        with patch.object(lamo_mod, "close_ssh_mux"), \
             patch.object(lamo_mod, "probe_ssh_port", return_value=True) as mock_probe, \
             patch.object(lamo_mod, "_run_remote_sudo_script", return_value=ok_proc) as mock_sudo:
            self.assertTrue(lamo_mod.migrate_node_ssh_key(cfg, str(priv_file), replace_existing=True))
            self.assertEqual(mock_sudo.call_count, 2)  # append + exclusive replace
            self.assertEqual(mock_probe.call_count, 2)  # verify after append + verify after replace
            self.assertEqual(mock_probe.call_args[1]["identity_file"], str(priv_file))

    def test_migrate_hybrid_ssh_key_alongside_existing_keys(self):
        private_key = self.test_path / "id_mldsa44_ed25519"
        private_key.write_text("PRIVATE KEY CONTENT\n")
        public_key = "ssh-mldsa44-ed25519 AAAATestKeyMaterial user@host"
        private_key.with_suffix(".pub").write_text(public_key + "\n")
        cfg = {"SERVER_IP": "192.0.2.10", "ADMIN_USER": "testadmin", "SSH_PORT": "61420"}

        with patch.object(lamo_mod, "close_ssh_mux"), \
             patch.object(lamo_mod, "probe_ssh_port", return_value=True) as mock_probe, \
             patch.object(lamo_mod, "_run_remote_sudo_script", return_value=MagicMock(returncode=0)) as mock_sudo:
            self.assertTrue(lamo_mod.migrate_node_ssh_key(cfg, str(private_key)))
            mock_sudo.assert_called_once()
            self.assertIn(public_key, mock_sudo.call_args.args[3])
            mock_probe.assert_called_once()
            self.assertEqual(mock_probe.call_args.kwargs["identity_file"], str(private_key))


class TestLamoArgparse(unittest.TestCase):
    def test_parser_subcommands(self):
        # Verify parser creation and routing without exit
        with patch("sys.argv", ["lamo", "node", "list"]):
            base_cfg = {
                "SERVER_IP": "127.0.0.1",
                "ADMIN_USER": "test",
                "SSH_PORT": "22",
                "SERVER_HOSTNAME": "test",
            }
            with patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
                 patch.object(lamo_mod, "cmd_list_nodes") as mock_list:
                lamo_mod.main()
                mock_list.assert_called_once_with(base_cfg)

    def test_parser_node_flag(self):
        with patch("sys.argv", ["lamo", "-n", "server2", "app", "list"]):
            base_cfg = {
                "SERVER_IP": "127.0.0.1",
                "ADMIN_USER": "test",
                "SSH_PORT": "22",
                "SERVER_HOSTNAME": "test",
            }
            resolved_cfg = dict(base_cfg)
            resolved_cfg["NODE_NAME"] = "server2"
            resolved_cfg["SERVER_IP"] = "10.0.0.2"

            with patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
                 patch.object(lamo_mod, "resolve_active_node", return_value=(resolved_cfg, {})) as mock_res, \
                 patch.object(lamo_mod, "run_ssh") as mock_ssh:
                lamo_mod.main()
                mock_res.assert_called_once_with(base_cfg, "server2")
                mock_ssh.assert_called_once_with(resolved_cfg, "sudo -u bover bover list")

    def test_backup_routing(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "22",
            "SERVER_HOSTNAME": "test",
        }
        test_cases = [
            (["lamo", "app", "backup", "config"], "sudo -u bover bover backup config", True),
            (["lamo", "app", "backup", "all"], "sudo -u bover bover backup all", False),
            (["lamo", "app", "backup", "myapp"], "sudo -u bover bover backup run myapp", False),
            (["lamo", "app", "backup", "run", "myapp"], "sudo -u bover bover backup run myapp", False),
            (["lamo", "app", "backup", "myapp", "app2"], "sudo -u bover bover backup run myapp app2", False),
            (["lamo", "app", "backup", "run", "myapp", "app2"], "sudo -u bover bover backup run myapp app2", False),
            (["lamo", "app", "backup", "list"], "sudo -u bover bover backup list", False),
            (["lamo", "app", "backup", "list", "myapp"], "sudo -u bover bover backup list myapp", False),
            (["lamo", "app", "backup", "verify", "myapp"], "sudo -u bover bover backup verify myapp", False),
            (["lamo", "app", "backup", "verify", "myapp", "--key", "myapp/test.tar.gz"], "sudo -u bover bover backup verify myapp --key myapp/test.tar.gz", False),
            (["lamo", "app", "backup", "retries"], "sudo -u bover bover backup retries", False),
        ]
        for argv, expected_cmd, is_interactive in test_cases:
            with patch("sys.argv", argv), \
                 patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
                 patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
                 patch.object(lamo_mod, "run_ssh") as mock_ssh:
                lamo_mod.main()
                if is_interactive:
                    mock_ssh.assert_called_once_with(base_cfg, expected_cmd, interactive=True)
                else:
                    mock_ssh.assert_called_once_with(base_cfg, expected_cmd)

    def test_node_namespace_routing(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "22",
            "SERVER_HOSTNAME": "test",
        }
        with patch("sys.argv", ["lamo", "node", "list"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "cmd_list_nodes") as mock_list:
                lamo_mod.main()
                mock_list.assert_called_once_with(base_cfg)

    def test_volume_plan_is_unprivileged_and_apply_uses_a_terminal(self):
        cfg = {"NODE_NAME": "test"}
        for values, command, interactive in [
            (["migrate", "demo", "--size-gib", "5"],
             "sudo -u bover bover volume migrate demo --target /data --size-gib 5", False),
            (["migrate", "demo", "--size-gib", "5", "--apply"],
             "sudo -n /usr/local/bin/bover volume migrate demo --target /data --size-gib 5 --apply", True),
            (["adopt", "demo", "--image", "/var/lib/volumes/demo.luks", "--mapper", "demo-data"],
             "sudo -u bover bover volume adopt demo --target /data --image /var/lib/volumes/demo.luks"
             " --mapper demo-data", False),
            (["adopt", "demo", "--image", "/var/lib/volumes/demo.luks", "--mapper", "demo-data",
              "--recovery-key-file", "/root/recovery key", "--apply"],
             "sudo -n /usr/local/bin/bover volume adopt demo --target /data --image /var/lib/volumes/demo.luks"
             " --mapper demo-data --recovery-key-file '/root/recovery key' --apply", True),
            (["grow", "demo", "--size-gib", "12"],
             "sudo -u bover bover volume grow demo --target /data --size-gib 12", False),
            (["grow", "demo", "--size-gib", "12", "--apply"],
             "sudo -n /usr/local/bin/bover volume grow demo --target /data --size-gib 12 --apply", False),
        ]:
            with (patch("sys.argv", ["lamo", "app", "volume", *values]),
                  patch.object(lamo_mod, "load_base_config", return_value=cfg),
                  patch.object(lamo_mod, "resolve_active_node", return_value=(cfg, {})),
                  patch.object(lamo_mod, "run_ssh", return_value=0) as remote):
                lamo_mod.main()
                remote.assert_called_once_with(cfg, command, interactive=interactive)

    def test_app_namespace_routing(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "22",
            "SERVER_HOSTNAME": "test",
        }
        # 1. app list routes to cmd_list_apps_multi
        with patch("sys.argv", ["lamo", "app", "list"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "cmd_list_apps_multi") as mock_list_apps:
            lamo_mod.main()
            mock_list_apps.assert_called_once_with(base_cfg, None)

        # 2. app status <name> routes to bover status <name>
        with patch("sys.argv", ["lamo", "app", "status", "testapp"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            lamo_mod.main()
            mock_ssh.assert_called_once_with(base_cfg, "sudo -u bover bover status testapp")

        # 3. app stats <name> routes to bover stats <name>
        with patch("sys.argv", ["lamo", "app", "stats", "testapp"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            lamo_mod.main()
            mock_ssh.assert_called_once_with(base_cfg, "sudo -u bover bover stats testapp")

        # 4. app config <name> routes to bover config <name>
        with patch("sys.argv", ["lamo", "app", "config", "testapp"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            lamo_mod.main()
            mock_ssh.assert_called_once_with(base_cfg, "sudo -u bover bover config testapp")

        # 5. app audit routes to bover audit
        with patch("sys.argv", ["lamo", "app", "audit", "testapp"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            lamo_mod.main()
            mock_ssh.assert_called_once_with(base_cfg, "sudo -u bover bover audit testapp")

    def test_node_maintenance_routing(self):
        with patch("sys.argv", ["lamo", "node", "maintenance", "demo", "--json"]), \
             patch.object(lamo_mod, "load_base_config", return_value={}), \
             patch.object(lamo_mod, "get_nodes_registry", return_value={}), \
             patch.object(lamo_mod, "resolve_active_node", return_value=({}, {})) as resolve, \
             patch.object(lamo_mod, "run_ssh", return_value=0) as ssh, self.assertRaises(SystemExit):
            lamo_mod.main()
        resolve.assert_called_once_with({}, "demo")
        ssh.assert_called_once_with({}, "sudo -u bover bover system history --json")

    def test_node_stats_and_apps_routing(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "22",
            "SERVER_HOSTNAME": "test",
        }
        # 1. node stats routes to bover node-stats
        with patch("sys.argv", ["lamo", "node", "stats"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            try:
                lamo_mod.main()
            except SystemExit:
                pass
            mock_ssh.assert_called_once_with(base_cfg, "sudo -u bover bover node-stats")

        # 2. node apps <target> routes to cmd_list_apps_multi
        with patch("sys.argv", ["lamo", "node", "apps", "worker-1"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "cmd_list_apps_multi") as mock_list_apps:
            lamo_mod.main()
            mock_list_apps.assert_called_once_with(base_cfg, target_node_name="worker-1")

        # 3. node caddy status routes to bover caddy status
        with patch("sys.argv", ["lamo", "node", "caddy", "status"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            lamo_mod.main()
            mock_ssh.assert_called_once_with(base_cfg, "sudo -u bover bover caddy status")

        # 4. node caddy stats routes to bover caddy stats
        with patch("sys.argv", ["lamo", "node", "caddy", "stats"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            lamo_mod.main()
            mock_ssh.assert_called_once_with(base_cfg, "sudo -u bover bover caddy stats")

    def test_top_level_setup_and_first_vps_onboarding(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            cfg_path = tmp_path / "config.env"
            nodes_path = tmp_path / "nodes.json"
            with patch.object(lamo_mod, "CONFIG_PATH", cfg_path), \
                 patch.object(lamo_mod, "NODES_CONFIG_PATH", nodes_path), \
                 patch("builtins.input", side_effect=["203.0.113.10", "first-node", "admin", "2245", "root", "22", "docker"]), \
                 patch.object(lamo_mod, "cmd_setup") as mock_setup, \
                 patch("sys.argv", ["lamo", "setup"]):
                lamo_mod.main()
                mock_setup.assert_called_once()
                called_cfg = mock_setup.call_args[0][0]
                self.assertEqual(called_cfg["SERVER_IP"], "203.0.113.10")
                self.assertEqual(called_cfg["NODE_NAME"], "first-node")
                self.assertEqual(called_cfg["ADMIN_USER"], "admin")
                self.assertEqual(called_cfg["SSH_PORT"], "2245")
                self.assertTrue(nodes_path.exists())
                self.assertTrue(cfg_path.exists())

    def test_cron_routing(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "22",
            "SERVER_HOSTNAME": "test",
        }
        test_cases = [
            (["lamo", "app", "cron", "list"], "sudo -u bover bover cron list"),
            (["lamo", "app", "cron", "list", "myapp"], "sudo -u bover bover cron list myapp"),
            (["lamo", "app", "crons", "list", "myapp"], "sudo -u bover bover cron list myapp"),
            (
                ["lamo", "app", "cron", "add", "myapp", "nightly-job", "0 3 * * *", "python manage.py cleanup", "--mode", "run", "--timeout", "600"],
                "sudo -u bover bover cron add myapp nightly-job '0 3 * * *' 'python manage.py cleanup' --mode run --timeout 600 --notify on_failure",
            ),
            (["lamo", "app", "cron", "run", "myapp", "nightly-job"], "sudo -u bover bover cron run myapp nightly-job"),
            (["lamo", "app", "cron", "history", "myapp", "--job", "nightly-job", "-n", "10"], "sudo -u bover bover cron history myapp --job nightly-job -n 10"),
            (["lamo", "app", "cron", "show", "12"], "sudo -u bover bover cron show 12"),
            (["lamo", "app", "cron", "disable", "myapp", "nightly-job"], "sudo -u bover bover cron disable myapp nightly-job"),
            (["lamo", "app", "cron", "enable", "myapp", "nightly-job"], "sudo -u bover bover cron enable myapp nightly-job"),
            (["lamo", "app", "cron", "remove", "myapp", "nightly-job"], "sudo -u bover bover cron remove myapp nightly-job"),
        ]
        for argv, expected_cmd in test_cases:
            with patch("sys.argv", argv), \
                 patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
                 patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
                 patch.object(lamo_mod, "run_ssh") as mock_ssh:
                lamo_mod.main()
                mock_ssh.assert_called_once_with(base_cfg, expected_cmd)

    def test_settings_subcommand_routing(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "2245",
            "SERVER_HOSTNAME": "test",
        }
        for argv in (
            ["lamo", "settings", "--ssh-port", "61420", "--local-only"],
            ["lamo", "node", "settings", "--ssh-port", "61420", "--local-only"],
            ["lamo", "node", "config", "--port", "61420", "--local-only"],
        ):
            with patch("sys.argv", argv), \
                 patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
                 patch.object(lamo_mod, "cmd_node_settings") as mock_settings:
                lamo_mod.main()
                mock_settings.assert_called_once()
                passed_args = mock_settings.call_args[0][1]
                self.assertEqual(passed_args.ssh_port, 61420)
                self.assertTrue(passed_args.local_only)

    def test_node_verify_cli_dispatches_and_propagates_exit_code(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "2245",
            "SERVER_HOSTNAME": "test",
        }
        for argv, rc in (
            (["lamo", "node", "verify"], 0),
            (["lamo", "node", "check"], 1),
        ):
            with patch("sys.argv", argv), \
                 patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
                 patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
                 patch.object(lamo_mod, "cmd_verify", return_value=rc) as mock_verify:
                with self.assertRaises(SystemExit) as cm:
                    lamo_mod.main()
                self.assertEqual(cm.exception.code, rc)
                mock_verify.assert_called_once_with(base_cfg)

    def test_node_settings_uptime_monitor_toggle_and_live_sync(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            nodes_file = tmp / "nodes.json"
            config_file = tmp / "config.env"
            nodes_file.write_text(json.dumps({
                "default": "node-alpha",
                "nodes": {
                    "node-alpha": {
                        "name": "node-alpha",
                        "host": "192.0.2.10",
                        "port": 2245,
                        "user": "testadmin",
                    }
                },
            }))
            config_file.write_text('SERVER_IP="192.0.2.10"\nSSH_PORT="2245"\nADMIN_USER="testadmin"\n')

            with patch.object(lamo_mod, "get_active_nodes_path", return_value=nodes_file), \
                 patch.object(lamo_mod, "get_active_config_path", return_value=config_file), \
                 patch.object(lamo_mod, "run_ssh") as mock_ssh:
                with patch("sys.argv", ["lamo", "node", "settings", "--uptime-monitor", "on"]):
                    lamo_mod.main()
                mock_ssh.assert_called_once()
                self.assertEqual(mock_ssh.call_args[0][1], "sudo -u bover bover watchdog enable")
                saved_nodes = json.loads(nodes_file.read_text())
                self.assertTrue(saved_nodes["nodes"]["node-alpha"]["uptime_monitor"])
                self.assertIn('UPTIME_MONITOR="true"', config_file.read_text())

                mock_ssh.reset_mock()
                with patch("sys.argv", ["lamo", "node", "settings", "--uptime-monitor", "off"]):
                    lamo_mod.main()
                mock_ssh.assert_called_once()
                self.assertEqual(mock_ssh.call_args[0][1], "sudo -u bover bover watchdog disable")
                saved_nodes = json.loads(nodes_file.read_text())
                self.assertFalse(saved_nodes["nodes"]["node-alpha"]["uptime_monitor"])
                self.assertIn('UPTIME_MONITOR="false"', config_file.read_text())

    def test_app_add_quotes_repo_domain_branch(self):
        base_cfg = {
            "SERVER_IP": "127.0.0.1",
            "ADMIN_USER": "test",
            "SSH_PORT": "2245",
            "SERVER_HOSTNAME": "test",
        }
        argv = [
            "lamo", "app", "add", "https://github.com/org/repo;id",
            "--domain", "evil.example.com;id",
            "--branch", "main$(touch /tmp/x)",
        ]
        with patch("sys.argv", argv), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh:
            lamo_mod.main()
            cmd = mock_ssh.call_args[0][1]
            self.assertIn("'https://github.com/org/repo;id'", cmd)
            self.assertIn("'evil.example.com;id'", cmd)
            self.assertIn("'main$(touch /tmp/x)'", cmd)

    def test_validate_app_name_rejects_reserved_names(self):
        for reserved in ("gateway", "shared", "backups", "Gateway"):
            with self.assertRaises(SystemExit):
                lamo_mod.validate_app_name(reserved)
        self.assertEqual(lamo_mod.validate_app_name("my-app_1"), "my-app_1")

    def test_update_config_env_var_rejects_newlines_and_escapes_quotes(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_file = Path(tmpdir) / "config.env"
            cfg_file.write_text('ADMIN_USER="admin"\n')
            with patch.object(lamo_mod, "CONFIG_PATH", cfg_file):
                with self.assertRaises(ValueError):
                    lamo_mod.update_config_env_var("ADMIN_USER", "admin\nEVIL=1")
                lamo_mod.update_config_env_var("NOTES", 'a"b$c')
                self.assertIn('NOTES="a\\"b\\$c"', cfg_file.read_text())

    def test_migrate_ssh_key_rejects_multiline_pubkey(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            priv = tmp / "id_ed25519"
            pub = tmp / "id_ed25519.pub"
            priv.write_text("PRIV\n")
            pub.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITest user@host\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExtra evil@host\n")
            cfg = {"SERVER_IP": "192.0.2.10", "ADMIN_USER": "testadmin", "SSH_PORT": "2245"}
            self.assertFalse(lamo_mod.migrate_node_ssh_key(cfg, str(priv)))

    def test_docs_index_has_csp_and_no_unverified_goatcounter(self):
        html = (BASE_DIR / "docs" / "index.html").read_text()
        self.assertIn("Content-Security-Policy", html)
        self.assertNotIn("gc.zgo.at/count.js", html)
        self.assertIn("https://miquelbar.goatcounter.com/count?p=/lamo/", html)

    def test_node_harden_routing_and_dry_run(self):
        base_cfg = {
            "SERVER_IP": "192.0.2.10",
            "ADMIN_USER": "testadmin",
            "SSH_PORT": "2245",
            "SERVER_HOSTNAME": "test",
        }
        with patch("sys.argv", ["lamo", "node", "harden", "--dry-run"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})), \
             patch.object(lamo_mod, "cmd_harden_node") as mock_harden:
            lamo_mod.main()
            mock_harden.assert_called_once_with(base_cfg, dry_run=True)

        with patch("sys.argv", ["lamo", "node", "harden", "prod-1"]), \
             patch.object(lamo_mod, "load_base_config", return_value=base_cfg), \
             patch.object(lamo_mod, "resolve_active_node", return_value=(base_cfg, {})) as mock_res, \
             patch.object(lamo_mod, "cmd_harden_node") as mock_harden:
            lamo_mod.main()
            mock_res.assert_called_once_with(base_cfg, "prod-1")
            mock_harden.assert_called_once_with(base_cfg, dry_run=False)

    def test_cmd_harden_node_uses_private_staging_and_dry_run_flag(self):
        cfg = {
            "NODE_NAME": "node-alpha",
            "SERVER_IP": "192.0.2.10",
            "ADMIN_USER": "testadmin",
            "SSH_PORT": "2245",
        }
        with patch.object(lamo_mod, "get_ssh_mux_opts", return_value=[]), \
             patch.object(lamo_mod, "get_ssh_identity_opts", return_value=[]), \
             patch.object(lamo_mod, "run_ssh") as mock_ssh, \
             patch("subprocess.run") as mock_scp:
            lamo_mod.cmd_harden_node(cfg, dry_run=True)
            mock_scp.assert_called_once()
            self.assertEqual(mock_scp.call_args[0][0][0], "scp")
            self.assertEqual(mock_ssh.call_count, 3)
            prep_cmd = mock_ssh.call_args_list[0][0][1]
            exec_cmd = mock_ssh.call_args_list[1][0][1]
            cleanup_cmd = mock_ssh.call_args_list[2][0][1]
            self.assertIn("mkdir -m 0700 -- /tmp/lamo-harden-", prep_cmd)
            self.assertIn("harden-node.sh testadmin 1", exec_cmd)
            self.assertIn("rm -rf -- /tmp/lamo-harden-", cleanup_cmd)


if __name__ == "__main__":
    unittest.main()
