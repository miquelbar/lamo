import gzip
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import bover_maintenance as maintenance
from scripts.dashboard_snapshot import maintenance as decode


class Maintenance(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.state = maintenance.setup(self.db)
        self.boot = ("demo", 10, "6.12-demo")
        self.send = Mock(return_value=True)
        self.now = 20

    def sample(self, events=(), result="ok", reboot=False, health=None):
        self.now += 1
        maintenance.record(self.db, self.state, self.now, events, result, reboot, self.boot, health)
        self.db.commit()
        self.state = maintenance.setup(self.db)
        maintenance.flush(self.db, self.send)

    def test_confirmed_changes_rotations_and_retries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root/"apt").mkdir()
            (root/"apt/history.log").write_text(
                "Start-Date: 2026-03-01  10:00:00\nCommandline: /usr/bin/unattended-upgrade --debug\n"
                "End-Date: 2026-03-01  10:01:00\n")
            with gzip.open(root/"dpkg.log.1.gz", "wt") as stream:
                stream.write("2026-03-01 10:00:05 upgrade curl:amd64 1 2\n")
            (root/"dpkg.log").write_text(
                "2026-03-01 10:00:10 status installed curl:amd64 2\n"
                "2026-03-01 10:00:11 install demo:amd64 <none> 1\n"
                "2026-03-01 10:00:12 status unpacked demo:amd64 1\n"
                "2026-03-01 10:02:11 remove old:amd64 1 <none>\n"
                "2026-03-01 10:02:12 status config-files old:amd64 1\n")
            events = list(maintenance.packages(root))
        self.assertEqual(len(events), 2)
        self.assertEqual(events[0][1:], ("Actualización", "curl:amd64 · 1 → 2", "Automático"))
        self.sample(events[:1])
        self.send.assert_not_called()
        self.send.return_value = False
        self.sample(events, reboot=True)
        self.assertEqual(maintenance.snapshot(self.db)["queued"], 1)
        self.send.return_value = True
        self.sample(events, reboot=True)
        self.sample(events, reboot=True)
        self.assertEqual(self.send.call_count, 2)
        self.assertEqual(self.send.call_args_list[0], self.send.call_args_list[1])
        self.assertIn("Eliminación", self.send.call_args.args[0])
        self.assertNotIn("curl", self.send.call_args.args[0])
        data = decode(maintenance.snapshot(self.db))
        self.assertEqual(data["last"], events[0][0])
        self.assertEqual(data["queued"], 0)
        self.assertNotIn("boot_id", data)
        self.assertNotIn("--debug", json.dumps(data))

    def test_incidents_survive_restarts_and_unknown_result(self):
        self.sample()
        for result in ("error", "error", None, "ok", "ok"):
            self.sample(result=result)
        self.assertEqual(self.send.call_count, 2)
        self.assertIn("Falló", self.send.call_args_list[0].args[0])
        self.assertIn("volvió", self.send.call_args.args[0])
        self.assertFalse(self.state["failed"])

    def test_inaccessible_logs_do_not_block_boot_or_trigger_history_flood(self):
        self.sample(None, health=(False, 1, 2))
        self.sample(None, health=(False, 1, 2))
        self.assertEqual(self.send.call_count, 2)
        self.assertIn("revisar servicios", self.send.call_args.args[0])
        self.sample([(1, "Instalación", "demo · 1", "Automático")], health=(True, 2, 2))
        self.sample(health=(True, 2, 2))
        self.assertEqual(self.send.call_count, 4)
        self.assertIn("Servicios recuperados", self.send.call_args.args[0])
        self.boot = ("demo2", 23, "6.13-demo")
        self.sample(health=(True, 2, 2))
        self.sample(health=(True, 2, 2))
        self.assertEqual(self.send.call_count, 5)
        self.assertIn("6.13-demo", self.send.call_args.args[0])
        self.assertIn("Causa sin confirmar", self.send.call_args.args[0])

    def test_legacy_and_limits(self):
        self.assertIsNone(maintenance.snapshot(self.db))
        self.assertIsNone(decode(None))
        self.sample([(i, "Instalación", "demo", "Automático") for i in range(80)])
        self.assertEqual(len(decode(maintenance.snapshot(self.db))["events"]), 50)
        self.assertEqual(len(maintenance.snapshot(self.db, -1)["events"]), 81)

    @patch("subprocess.check_output")
    def test_apt_result(self, run):
        run.return_value = "ActiveState=failed\nResult=exit-code\n"
        self.assertEqual(maintenance.apt_result(), "error")
        run.return_value = "ActiveState=inactive\nExecMainExitTimestampMonotonic=0\nResult=success\n"
        self.assertIsNone(maintenance.apt_result())

    def test_security_count_unknown_is_not_recovery(self):
        for count in (0, 3, 3, None, 3, 0, 0):
            self.state["security"] = count
            self.sample()
        self.assertEqual(self.send.call_count, 2)
        self.assertIn("0 → 3", self.send.call_args_list[0].args[0])
        self.assertIn("3 → 0", self.send.call_args.args[0])

    def test_schedule_and_boot_do_not_claim_an_unproven_cause(self):
        self.sample()
        maintenance.record(self.db, self.state, 22, [], "ok", True, self.boot, None, schedule=100)
        maintenance.flush(self.db, self.send)
        self.assertIn("Reinicio programado", self.send.call_args.args[0])
        self.boot = ("demo3", 110, "demo")
        self.sample(health=(True, 1, 1))
        self.assertIn("Coincide con un reinicio programado", self.send.call_args.args[0])

    def test_security_origin_distinguishes_vendor_names_from_pockets(self):
        for label, archive, expected in [
            ("Debian-Security", "stable-security", True), ("Ubuntu", "noble-security", True),
            ("github.io/aquasecurity", "", False), ("Debian", "stable-updates", False),
            ("Security Tools", "stable", False),
        ]:
            with self.subTest(label=label):
                self.assertEqual(maintenance.security_origin(Mock(label=label, archive=archive)), expected)
