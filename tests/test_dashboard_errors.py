import gzip
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import dashboard, dashboard_errors as errors, dashboard_snapshot


class ErrorProbeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "logs" / "demo-access.log"
        self.path.parent.mkdir()
        self.bover = Mock(GATEWAY_DIR=self.path.parent.parent)
        self.bover.validate_container_name_for_app.return_value = "demo-green"
        self.bover.iter_valid_app_configs.return_value = [("demo", None, {})]

    def entry(self, ts=99999, status=503):
        return json.dumps({"ts": ts, "status": status, "duration": 0.123,
                           "request": {"method": "PUT", "uri": "/api/orders/123?token=private",
                                       "headers": {"Cookie": ["private"]}}}) + "\n"

    def test_window_and_privacy(self):
        self.path.write_text("invalid\nnull\n" + self.entry(1) + self.entry(100001) +
                             self.entry(status=404) + self.entry())
        result = errors.collect(self.bover, "demo", 100000, "")
        self.assertNotIn("private", json.dumps(result))
        self.assertEqual(dashboard_snapshot.error_report(json.dumps(result), False), result)
        event, = result["events"]
        self.assertEqual((event["route"], event["ms"]), ("/api/orders/:id", 123))
        self.assertEqual(errors.route("/reset/private"), "/reset/…")
        self.assertEqual(errors.route("/user/a%40example.net"), "/user/:id")
        with patch.object(errors, "context") as context:
            errors.collect(self.bover, "demo", 100000, event["id"])
            context.assert_called_once_with("demo", event, "demo-green")
            self.path.write_text("")
            self.assertIn("error", errors.collect(self.bover, "demo", 100000, event["id"]))
            context.assert_called_once()

    def test_bounded_tail(self):
        self.path.write_text("".join(self.entry(i) for i in range(99000, 99200)))
        data = errors.events(self.path, 100000)
        self.assertTrue(data["partial"])
        self.assertEqual(len(data["events"]), 100)
        self.assertEqual(data["events"][0]["ts"], 99199)

    def test_rotated_errors_remain_available_after_16_mib(self):
        rotated = self.path.with_name("demo-access-2026-01-02T03-04-05.123-size.log.gz")
        with gzip.open(rotated, "wt") as stream:
            stream.write(self.entry() * 3)
            stream.write((" " * 4096 + "\n") * 4096)
        self.path.write_text(self.entry(status=200))
        data = errors.events(self.path, 100000)
        self.assertEqual(len(data["events"]), 3)
        self.assertFalse(data["partial"])

    def test_diagnostics_do_not_forward_free_text(self):
        lines = errors.diagnostics("2026-01-02T03:04:05.123Z TimeoutError: token=private user@example.net\n"
                                   "2026-01-02T03:04:06Z Authorization: Bearer private", "green")
        self.assertEqual(lines, [{"time": "2026-01-02T03:04:05.123Z", "slot": "green", "detail": "TimeoutError"}])

    def test_demo_requires_matching_node_and_app(self):
        collector = dashboard.Collector(True, None, None)
        collector.snapshot["nodes"] = dashboard.demo_nodes(100)
        self.assertIn("error", collector.http_errors("vps-001", "missing", ""))
        result = collector.http_errors("vps-001", "demo-portal", "")
        self.assertEqual(len(result["events"]), 49)
        self.assertTrue(collector.http_errors("vps-001", "demo-portal", result["events"][0]["id"])["lines"])
