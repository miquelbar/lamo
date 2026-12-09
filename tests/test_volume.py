import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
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
