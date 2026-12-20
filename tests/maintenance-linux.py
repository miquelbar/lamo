"""Run after git-permission-recovery.sh inside a disposable Linux container."""
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, "/opt/apps")
import bover_cli as bover

maintenance = bover.bover_maintenance
with tempfile.TemporaryDirectory() as work:
    bover.APPS_DIR = Path(work)
    bover.DB_PATH = Path(work) / "stats.db"
    with patch.object(bover, "send_telegram", return_value=False), patch.object(bover, "boot_health", return_value=(True, 1, 1)):
        maintenance.collect(bover)
        maintenance.collect(bover)
        with bover.get_db() as db:
            data = maintenance.snapshot(db, -1)
            assert not data["missing"]
            assert data["security"] is not None
            assert any(row["action"] == "Instalación" and row["detail"].startswith("sudo:") for row in data["events"])
            assert sum(row["action"] == "Arranque" for row in data["events"]) == 1
            print("Maintenance verified", len(data["events"]), "events")
