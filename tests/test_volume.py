import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import contextmanager, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from scripts import bover_volume


class TestVolumeWorkflow(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.app = Path(temporary.name).resolve()
        self.data = self.app / "data"
        self.cfg = {"name": "sample", "_app_dir": self.app, "port": 8090}
        self.bover = Mock()
        self.bover.declared_app_volumes.return_value = []
        self.bover.validate_app_name.side_effect = lambda name: name
        self.bover.load_app_config.return_value = self.cfg

    def test_create_resolves_implicit_data_bind(self):
        source, mapper, binds = bover_volume.volume_plan(self.bover, self.cfg, "/data", 4, migrating=False)
        self.assertEqual(source, self.data)
        self.assertRegex(mapper, r"^bover-sample-[a-f0-9]{10}$")
        self.assertEqual(binds, [f"{self.data}:/data"])

    def test_create_with_existing_data_requires_migrate(self):
        self.data.mkdir()
        (self.data / "example.txt").touch()
        with self.assertRaisesRegex(ValueError, "Use volume migrate"):
            bover_volume.volume_plan(self.bover, self.cfg, "/data", 4, migrating=False)

    def test_plan_never_invokes_node_tools_or_requests_credentials(self):
        self.data.mkdir()
        args = SimpleNamespace(app="sample", volume_action="migrate",
                               target="/data", size_gib=4, apply=False)
        with patch.object(bover_volume.getpass, "getpass") as prompt, redirect_stdout(io.StringIO()) as output:
            bover_volume.manage(self.bover, args)
        self.assertIn("Plan only", output.getvalue())
        self.bover.run_cmd.assert_not_called()
        prompt.assert_not_called()

    def test_adopt_plan_never_touches_node(self):
        args = SimpleNamespace(app="sample", volume_action="adopt", target="/data",
                               image="/var/lib/volumes/sample.luks", mapper="sample-data", apply=False)
        with redirect_stdout(io.StringIO()) as output:
            bover_volume.manage(self.bover, args)
        self.assertIn("Plan only", output.getvalue())
        self.bover.run_cmd.assert_not_called()
        self.bover.app_volume_lock.assert_not_called()

    def test_adopt_rejects_wrong_mapper_before_key_enrollment(self):
        args = SimpleNamespace(image="/var/lib/volumes/sample.luks", mapper="other-data")
        self.bover.is_luks2_mount.return_value = False
        with patch.object(bover_volume, "private_file"), patch.object(bover_volume, "add_boot_key") as enroll:
            with self.assertRaisesRegex(ValueError, "must already be mounted"):
                bover_volume.adopt_volume(self.bover, self.cfg, self.data, [], args)
        enroll.assert_not_called()

    def test_adopt_wrong_recovery_key_leaves_no_boot_files(self):
        args = SimpleNamespace(image="/var/lib/volumes/sample.luks", mapper="sample-data", recovery_key_file=None)
        config = self.app / "config"
        with (
            patch.object(bover_volume, "VOLUME_CONFIG", config),
            patch.object(bover_volume, "private_file"),
            patch.object(bover_volume, "private_directory", side_effect=lambda path: path.mkdir()),
            patch.object(bover_volume, "verify_image_mount"),
            patch.object(bover_volume, "verify_closed_bind"),
            patch.object(bover_volume, "bind_users"),
            patch.object(bover_volume.sys.stdin, "isatty", return_value=True),
            patch.object(bover_volume.getpass, "getpass", return_value="wrong passphrase"),
            patch.object(bover_volume, "unlock_test", side_effect=ValueError("Invalid passphrase")),
        ):
            with self.assertRaisesRegex(ValueError, "Invalid passphrase"):
                bover_volume.adopt_volume(self.bover, self.cfg, self.data, [], args)
        self.assertEqual(list(config.iterdir()), [])
        self.bover.run_cmd.assert_not_called()

    def test_rejects_external_and_symlinked_source(self):
        self.data.symlink_to(self.app.parent)
        self.bover.declared_app_volumes.return_value = [f"{self.data}:/data"]
        with self.assertRaisesRegex(ValueError, "without symlinks"):
            bover_volume.volume_plan(self.bover, self.cfg, "/data", 4, migrating=False)

    def test_destination_mount_is_checked_inside_the_container(self):
        container = {
            "State": {"Running": True, "Pid": 123},
            "Mounts": [{"Source": str(self.data), "Destination": "/app data", "Type": "bind"}],
        }
        with patch.object(Path, "read_text", return_value="42 30 253:7 / /app\\040data rw - ext4 /dev/mapper/example rw\n"):
            self.assertTrue(bover_volume.container_bind_uses_device(container, self.data, "253:7"))
            self.assertFalse(bover_volume.container_bind_uses_device(container, self.data, "253:8"))

    def test_rejects_other_container_using_the_bind(self):
        self.bover.run_cmd.side_effect = [
            "container-id",
            json.dumps([{
                "Name": "/another-blue", "Config": {"User": "2042"},
                "Mounts": [{"Source": str(self.data), "Type": "bind"}],
            }]),
        ]
        with self.assertRaisesRegex(ValueError, "outside this app"):
            bover_volume.bind_users(self.bover, "sample", self.data)

    def test_rejects_copy_that_differs_after_rsync(self):
        self.bover.run_cmd.side_effect = ["", ">fcs....... file"]
        with self.assertRaisesRegex(RuntimeError, "did not match"):
            bover_volume.copy_data(self.bover, self.data, self.app / "staging")


    def test_growth_refuses_shrink_or_insufficient_host_space_without_mutating(self):
        image = self.app / "sample.luks"
        image.write_bytes(b"synthetic volume")
        (self.app / "sample-data.conf").write_text(f"IMAGE={image}\nMAPPER=sample-data\nMOUNT_POINT={self.data}\n")
        self.bover.run_cmd.return_value = "ext4"
        with (
            patch.object(bover_volume, "VOLUME_CONFIG", self.app),
            patch.object(bover_volume, "private_file"),
            patch.object(bover_volume, "verify_image_mount", return_value=Path("/dev/loop9")),
            patch.object(bover_volume.shutil, "disk_usage", return_value=SimpleNamespace(free=bover_volume.GIB)),
            patch.object(bover_volume.subprocess, "check_output") as decrypt,
        ):
            with self.assertRaisesRegex(ValueError, "Shrinking"):
                bover_volume.grow_volume(self.bover, self.data, "sample-data", 1)
            with self.assertRaisesRegex(ValueError, "Not enough free space"):
                bover_volume.grow_volume(self.bover, self.data, "sample-data", 2 * bover_volume.GIB)
        decrypt.assert_not_called()
        self.assertEqual(image.read_bytes(), b"synthetic volume")
        self.assertTrue(all(call.args[0][0] == "findmnt" for call in self.bover.run_cmd.call_args_list))

    def test_storage_alert_retries_failed_delivery_and_deduplicates_transitions(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.execute("CREATE TABLE storage_alerts (path TEXT PRIMARY KEY, level INTEGER, notified INTEGER)")

        @contextmanager
        def connection():
            with db:
                yield db

        self.bover.get_db = connection
        self.bover.send_telegram.side_effect = [False, True, True, True]
        with patch.object(bover_volume, "storage_targets", return_value=[(self.data, "App & volume")]):
            for percent in (70, 80, 81, 82, 95, 79, 74, 73):
                with patch.object(bover_volume, "filesystem_usage", return_value=(percent, 1000)):
                    bover_volume.sample_storage_pressure(self.bover)
        alerts = [call.args[0] for call in self.bover.send_telegram.call_args_list]
        self.assertEqual([msg.split(" on ")[0] for msg in alerts],
                         ["Disk space warning", "Disk space warning", "Disk space critical", "Disk space recovered"])
        self.assertTrue(all("App &amp; volume" in msg for msg in alerts))
