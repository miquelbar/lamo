import contextlib
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from scripts import bover_backup as backup


def app_config():
    return {"auto_backup": True, "backup": {
        "sources": [{"target": "/data", "sqlite": ["main.sqlite"], "dirs": ["blobs"]}],
        "intraday": {"enabled": True},
        "daily": {"enabled": True},
    }}


class BackupConfigurationTests(unittest.TestCase):
    def test_default_opt_out_and_v1_compatibility(self):
        self.assertTrue(backup.legacy_scheduled({"auto_backup": True}))
        self.assertFalse(backup.legacy_scheduled(app_config()))
        self.assertFalse(backup.scheduled(app_config()))
        self.assertFalse(backup.legacy_scheduled({"backup": None, "auto_backup": True}))
        for invalid in ("../escape", "/absolute", "a//b", "a/../b", ".bover-backup-v2-unowned"):
            cfg = app_config()
            cfg["backup"]["sources"][0]["sqlite"] = [invalid]
            with self.subTest(path=invalid), self.assertRaises(ValueError):
                backup.configuration(cfg)

    def test_disabled_timer_and_retry_do_not_publish(self):
        with tempfile.TemporaryDirectory() as directory:
            api = SimpleNamespace(APPS_DIR=Path(directory), load_app_config=lambda _: app_config(),
                                  validate_app_name=lambda _: None)
            with patch.object(backup, "publish") as publish:
                backup.run(api, "demo", "daily", automated=True)
                backup.run(api, "demo", "daily", automated=True, retry=True)
            publish.assert_not_called()

    def test_enable_disable_and_reconcile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = app_config()
            api = SimpleNamespace(load_app_config=lambda _: cfg, VAULT_DIR=root,
                                  save_app_config=Mock(), _atomic_write_text=lambda p, v, **_: p.write_text(v))
            cfg["encrypted_volumes"] = {str(root): "demo"}
            configs = lambda: [("demo", root / "app.json", cfg)]
            volumes = lambda *_: [f"{root}:/data"]
            with patch.object(backup.subprocess, "run") as systemctl, patch.object(backup, "check_activation"):
                backup.reconcile(configs, api._atomic_write_text, volumes, root)
                systemctl.assert_not_called()
                backup.set_enabled(api, "demo", True)
                backup.reconcile(configs, api._atomic_write_text, volumes, root)
                timer = root / "bover-backup-v2-demo-intraday.timer"
                self.assertIn("OnCalendar=*-*-* *:00/30:00 UTC", timer.read_text())
                self.assertTrue(cfg["backup"]["enabled"])
                self.assertFalse(cfg["auto_backup"])
                backup.set_enabled(api, "demo", False)
                backup.reconcile(configs, api._atomic_write_text, volumes, root)
                self.assertFalse(timer.exists())
                systemctl.assert_any_call(["systemctl", "disable", "--now", timer.name], check=True, timeout=30)
                self.assertFalse(cfg["backup"]["enabled"])
                self.assertTrue(cfg["backup"]["daily"]["enabled"])

    def test_named_bucket_or_shared_default_and_no_fallback_if_missing(self):
        default = {"account_id": "test", "bucket": "shared", "access_key": "test", "secret_key": "test"}
        named = {**default, "bucket": "archive", "jurisdiction": "eu"}
        api = SimpleNamespace(_validate_s3_endpoint=lambda _: (None, None, None),
                              load_s3_config=Mock(return_value=default),
                              load_vault_secret=Mock(return_value=named))
        cfg = app_config()
        cfg["backup"]["age_recipient"] = "age1test"
        cfg["backup"]["intraday"]["interval_minutes"] = 20
        self.assertIn("00/20", backup.configuration(cfg)[2]["intraday"][2])
        self.assertEqual(backup.encryption(api, cfg)[0]["bucket"], "shared")
        cfg["backup"]["destination"] = "archive"
        api.load_s3_config.reset_mock()
        remote, _ = backup.encryption(api, cfg)
        self.assertEqual(remote["bucket"], "archive")
        self.assertEqual(remote["endpoint_url"], "https://test.eu.r2.cloudflarestorage.com")
        api.load_vault_secret.assert_called_once_with("s3-backup-archive")
        api.load_s3_config.assert_not_called()
        api.load_vault_secret.return_value = None
        with self.assertRaisesRegex(ValueError, "Configure backup destination archive"):
            backup.encryption(api, cfg)
        cfg["backup"]["destination"] = "../archive"
        with self.assertRaises(ValueError):
            backup.configuration(cfg)

    def test_lock_excludes_independent_open(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with backup.lock(root):
                with self.assertRaises(TimeoutError), backup.lock(root, timeout=0):
                    self.fail("Lock acquired twice")
            with backup.lock(root, timeout=0):
                pass


@unittest.skipUnless(all(shutil.which(command) for command in ("age", "age-keygen", "zstd")),
                     "age and zstd are needed for backup integration")
class BackupRoundTripTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.volume = self.root / "volume"
        self.volume.mkdir()
        (self.volume / "blobs").mkdir()
        (self.volume / "blobs" / "sample.txt").write_text("sample")
        self.identity = self.root / "identity.txt"
        subprocess.run(["age-keygen", "-o", str(self.identity)], check=True, capture_output=True)
        recipient = subprocess.check_output(["age-keygen", "-y", str(self.identity)], text=True).strip()
        self.cfg = app_config()
        self.cfg["_app_dir"] = self.root
        self.cfg["encrypted_volumes"] = {str(self.volume): "demo"}
        self.store = {}
        self.api = SimpleNamespace(
            _validate_s3_endpoint=lambda _: (None, None, None),
            load_s3_config=lambda: {"account_id": "test", "bucket": "demo", "age_recipient": recipient,
                                    "access_key": "test", "secret_key": "test", "jurisdiction": "eu"},
            declared_app_volumes=lambda *_: [f"{self.volume}:/data"],
            encrypted_volume_states=lambda *_: [{"source": str(self.volume), "mapper": "demo", "ready": True}],
            is_luks2_mount=lambda *_: True,
            _sha256_file=lambda path: hashlib.sha256(path.read_bytes()).hexdigest(),
            s3_sigv4_put=self.put, s3_sigv4_get=self.get,
            s3_sigv4_list=lambda **_: (True, [{"key": key} for key in self.store]),
        )
        with contextlib.closing(sqlite3.connect(self.volume / "main.sqlite")) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("CREATE TABLE payload (name TEXT)")
            db.execute("INSERT INTO payload VALUES ('sample')")
            db.commit()

    def put(self, key, data, **options):
        self.assertEqual(options["endpoint_url"], "https://test.eu.r2.cloudflarestorage.com")
        self.assertTrue(data.read_bytes().startswith(b"age-encryption.org"))
        self.store[key] = data.read_bytes()
        return True, ""

    def get(self, key, destination, limit, **_):
        if key not in self.store or len(self.store[key]) > limit:
            return False, "Missing or oversized object"
        destination.write(self.store[key])
        return True, ""

    def test_sqlite_wal_daily_and_intraday_recover_without_node(self):
        stop = threading.Event()
        wrote = threading.Event()
        errors = []

        def writer():
            try:
                with contextlib.closing(sqlite3.connect(self.volume / "main.sqlite")) as db:
                    while not stop.is_set():
                        with db:
                            db.execute("INSERT INTO payload VALUES ('concurrent')")
                        wrote.set()
                        stop.wait(0.01)
            except Exception as exc:
                errors.append(exc)
                wrote.set()

        thread = threading.Thread(target=writer)
        thread.start()
        try:
            self.assertTrue(wrote.wait(5))
            for tier in backup.TIERS:
                key, _ = backup.publish(self.api, "demo", self.cfg, tier)
                self.assertEqual(key, list(self.store)[-1])
                target = self.root / tier
                backup.restore(self.api, {}, "demo", tier, key, self.identity, target)
                with contextlib.closing(sqlite3.connect(target / "data/main.sqlite")) as db:
                    self.assertGreaterEqual(db.execute("SELECT COUNT(*) FROM payload").fetchone()[0], 2)
                attachment = target / "data/blobs/sample.txt"
                self.assertEqual(attachment.is_file(), tier == "daily")
                if attachment.is_file():
                    self.assertEqual(attachment.read_text(), "sample")
                self.assertFalse(list(self.volume.glob(backup.WORK_PREFIX + "*")))
        finally:
            stop.set()
            thread.join()
        self.assertEqual(errors, [])

    def test_app_recipient_overrides_node_default_for_both_tiers(self):
        app_identity = self.root / "app-identity.txt"
        subprocess.run(["age-keygen", "-o", str(app_identity)], check=True, capture_output=True)
        self.cfg["backup"]["age_recipient"] = subprocess.check_output(
            ["age-keygen", "-y", str(app_identity)], text=True,
        ).strip()
        for tier in backup.TIERS:
            key, _ = backup.publish(self.api, "demo", self.cfg, tier)
            output = self.root / f"{tier}-correct"
            backup.restore(self.api, {}, "demo", tier, key, app_identity, output)
            self.assertTrue((output / "data/main.sqlite").is_file())
            with self.assertRaises(subprocess.CalledProcessError):
                backup.restore(self.api, {}, "demo", tier, key, self.identity, self.root / f"{tier}-wrong")
            prefix = key.removesuffix("manifest.json.age")
            for object_key, payload in self.store.items():
                if object_key.startswith(prefix):
                    bad = subprocess.run(["age", "-d", "-i", str(self.identity)], input=payload, capture_output=True)
                    self.assertNotEqual(bad.returncode, 0)
                    subprocess.run(["age", "-d", "-i", str(app_identity)], input=payload,
                                   stdout=subprocess.DEVNULL, check=True)

    @unittest.skipUnless(os.environ.get("LAMO_TEST_LUKS_MOUNT"), "requires disposable LUKS2 mount")
    def test_real_luks_and_application_age_round_trip(self):
        mount = Path(os.environ["LAMO_TEST_LUKS_MOUNT"])
        mapper = os.environ["LAMO_TEST_LUKS_MAPPER"]
        self.volume.rename(self.root / "fixture")
        shutil.copytree(self.root / "fixture", mount, dirs_exist_ok=True)
        self.volume = mount
        self.cfg["encrypted_volumes"] = {str(mount): mapper}
        api_path = Path(__file__).resolve().parents[1] / "scripts" / "bover-cli.py"
        spec = importlib.util.spec_from_file_location("bover_luks_fixture", api_path)
        real = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(real)
        self.api.is_luks2_mount = real.is_luks2_mount
        self.api.encrypted_volume_states = real.encrypted_volume_states
        self.assertTrue(real.is_luks2_mount(str(mount), mapper))
        self.assertFalse(real.is_luks2_mount(str(mount.parent), mapper))
        self.assertFalse(real.is_luks2_mount(str(mount), "wrong-mapper"))
        default = self.api.load_s3_config()
        self.api.load_s3_config = Mock(side_effect=AssertionError("Unexpected shared bucket"))
        self.api.load_vault_secret = Mock(return_value={**default, "bucket": "demo-archive"})
        self.cfg["backup"]["destination"] = "archive"
        original_put = self.api.s3_sigv4_put

        def verify_stage(key, data, **options):
            self.assertTrue(data.resolve().is_relative_to(mount))
            self.assertEqual(options["bucket"], "demo-archive")
            return original_put(key, data, **options)

        self.api.s3_sigv4_put = verify_stage
        self.test_app_recipient_overrides_node_default_for_both_tiers()
        self.assertEqual(self.api.load_vault_secret.call_count, 2)
        self.api.load_vault_secret.assert_called_with("s3-backup-archive")
        self.assertFalse(list(mount.glob(backup.WORK_PREFIX + "*")))

    def test_partial_upload_and_unmounted_volume(self):
        def fail_manifest(key, **kwargs):
            if key.endswith("manifest.json.age"):
                return False, "simulated outage"
            return self.put(key, **kwargs)

        with patch.object(self.api, "s3_sigv4_put", side_effect=fail_manifest):
            with self.assertRaisesRegex(RuntimeError, "simulated outage"):
                backup.publish(self.api, "demo", self.cfg, "daily")
        self.assertTrue(self.store)
        self.assertEqual(backup.manifest_keys(self.api, {}, "demo", "daily"), [])
        self.assertFalse(list(self.volume.glob(backup.WORK_PREFIX + "*")))
        with patch.object(self.api, "is_luks2_mount", return_value=False):
            with self.assertRaisesRegex(ValueError, "volume changed"):
                backup.publish(self.api, "demo", self.cfg, "daily")
        self.assertFalse(list(self.volume.glob(backup.WORK_PREFIX + "*")))

    def test_link_and_corruption_are_rejected(self):
        link = self.volume / "blobs/unsafe"
        link.symlink_to(self.identity)
        with self.assertRaises(OSError):
            backup.publish(self.api, "demo", self.cfg, "daily")
        link.unlink()
        key, _ = backup.publish(self.api, "demo", self.cfg, "intraday")
        artifact = next(name for name in self.store
                        if name.startswith(key.removesuffix("manifest.json.age")) and name.endswith(".sqlite.zst.age"))
        self.store[artifact] = b"x" + self.store[artifact][1:]
        output = self.root / "bad"
        with self.assertRaisesRegex(ValueError, "checksum"):
            backup.restore(self.api, {}, "demo", "intraday", key, self.identity, output)
        self.assertFalse(output.exists())
