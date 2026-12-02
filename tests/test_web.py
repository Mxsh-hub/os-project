"""
Unit and integration tests for netmon.web (NetMonService, HTTP API endpoints, web dashboard).
"""

import json
import threading
import time
import unittest
import urllib.request
import urllib.error
from http.server import HTTPServer

from netmon.config import NetMonConfig
from netmon.mock_proc import MockLinuxProc
from netmon.web import NetMonService, NetMonHTTPHandler, find_available_port


class TestWebBackend(unittest.TestCase):
    """Tests for NetMonService background processing and state serialization."""

    def setUp(self):
        self.mock_proc = MockLinuxProc()
        self.config = NetMonConfig(
            proc_path=self.mock_proc.proc_path,
            sys_path=self.mock_proc.sys_path,
            interval=0.5,
            threshold_bytes_sec=10 * 1024 * 1024,
        )
        self.service = NetMonService(self.config)

    def tearDown(self):
        self.service.stop()
        self.mock_proc.cleanup()

    def test_service_initialization(self):
        self.assertIsNotNone(self.service.latest_snapshot)
        self.assertGreater(len(self.service.history), 0)
        self.assertEqual(self.service.config.threshold_bytes_sec, 10 * 1024 * 1024)

    def test_get_status_data_structure(self):
        data = self.service.get_status_data()
        self.assertIn("snapshot", data)
        self.assertIn("history", data)
        self.assertIn("recent_alerts", data)
        self.assertIn("thresholds", data)
        self.assertIn("config", data)
        self.assertIn("active_breaches", data)

        snap = data["snapshot"]
        self.assertIn("aggregate", snap)
        self.assertIn("availability", snap)
        self.assertIn("interfaces", snap)
        self.assertIn("eth0", snap["interfaces"])
        self.assertTrue(snap["interfaces"]["eth0"]["is_up"])

    def test_update_config_thresholds(self):
        self.service.update_config({
            "threshold": "25MB/s",
            "rx_threshold": "15MB/s",
            "tx_threshold": "10MB/s",
            "quota": "50GB",
            "interval": 2.0,
            "target_interface": "eth0",
            "include_loopback": True,
        })

        self.assertEqual(self.service.alerter.thresholds.total_rate_bytes_sec, 25 * 1024 * 1024)
        self.assertEqual(self.service.alerter.thresholds.rx_rate_bytes_sec, 15 * 1024 * 1024)
        self.assertEqual(self.service.alerter.thresholds.tx_rate_bytes_sec, 10 * 1024 * 1024)
        self.assertEqual(self.service.alerter.thresholds.cumulative_bytes, 50 * 1024 * 1024 * 1024)
        self.assertEqual(self.service.config.interval, 2.0)
        self.assertEqual(self.service.monitor.target_interface, "eth0")
        self.assertTrue(self.service.monitor.include_loopback)

    def test_trigger_simulation_and_alerts(self):
        # Configure lower threshold so burst triggers an alert
        self.service.update_config({"threshold": "1MB/s"})
        self.service.trigger_simulation(ticks=3)
        self.assertEqual(self.service.simulate_burst_ticks, 3)

        # Tick service to process burst
        self.service.tick_once()

        data = self.service.get_status_data()
        self.assertGreater(len(data["recent_alerts"]), 0)
        top_alert = data["recent_alerts"][0]
        self.assertIn("severity", top_alert)

    def test_clear_alerts(self):
        self.service.trigger_simulation(ticks=2)
        self.service.tick_once()
        self.assertGreater(len(self.service.recent_alerts), 0)

        self.service.clear_alerts()
        self.assertEqual(len(self.service.recent_alerts), 0)

    def test_reset_session(self):
        self.service.tick_once()
        self.service.reset_session()
        self.assertIsNotNone(self.service.latest_snapshot)
        self.assertEqual(len(self.service.history), 1)


class TestWebHTTPHandler(unittest.TestCase):
    """Integration tests running an actual HTTPServer and testing HTTP GET/POST endpoints."""

    @classmethod
    def setUpClass(cls):
        cls.mock_proc = MockLinuxProc()
        cls.config = NetMonConfig(
            proc_path=cls.mock_proc.proc_path,
            sys_path=cls.mock_proc.sys_path,
            interval=0.5,
            threshold_bytes_sec=10 * 1024 * 1024,
        )
        cls.service = NetMonService(cls.config)
        cls.port = find_available_port("127.0.0.1", 18880)

        NetMonHTTPHandler.service = cls.service
        cls.server = HTTPServer(("127.0.0.1", cls.port), NetMonHTTPHandler)
        cls.server_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.server_thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.service.stop()
        cls.mock_proc.cleanup()

    def test_get_html_dashboard(self):
        req = urllib.request.Request(f"{self.base_url}/")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get_content_type(), "text/html")
            content = resp.read().decode("utf-8")
            self.assertIn("NetMon // Linux Network Monitor", content)
            self.assertIn("chartCanvas", content)
            self.assertIn("alertBanner", content)
            self.assertIn("Download Speed (RX)", content)

    def test_get_status_api(self):
        req = urllib.request.Request(f"{self.base_url}/api/status")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get_content_type(), "application/json")
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("snapshot", data)
            self.assertIn("aggregate", data["snapshot"])
            self.assertIn("availability", data["snapshot"])
            self.assertIn("interfaces", data["snapshot"])
            self.assertIn("thresholds", data)

    def test_get_history_api(self):
        req = urllib.request.Request(f"{self.base_url}/api/history")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("history", data)
            self.assertIsInstance(data["history"], list)

    def test_get_export_api(self):
        req = urllib.request.Request(f"{self.base_url}/api/export")
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("attachment", resp.headers.get("Content-Disposition", ""))
            data = json.loads(resp.read().decode("utf-8"))
            self.assertIn("snapshot", data)

    def test_post_config_api(self):
        payload = json.dumps({"threshold": "15MB/s", "interval": 1.5}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/config",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(res_data["status"], "ok")

        # Verify applied threshold
        self.assertEqual(self.service.alerter.thresholds.total_rate_bytes_sec, 15 * 1024 * 1024)
        self.assertEqual(self.service.config.interval, 1.5)

    def test_post_config_invalid_values_resilience(self):
        payload = json.dumps({"threshold": "not_a_valid_number", "interval": "invalid"}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/config",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(res_data["status"], "ok")

    def test_post_simulate_api(self):
        req = urllib.request.Request(
            f"{self.base_url}/api/simulate",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(res_data["status"], "ok")
            self.assertGreater(self.service.simulate_burst_ticks, 0)

    def test_post_alerts_clear_api(self):
        req = urllib.request.Request(
            f"{self.base_url}/api/alerts/clear",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(res_data["status"], "ok")

    def test_post_reset_session_api(self):
        req = urllib.request.Request(
            f"{self.base_url}/api/reset_session",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertEqual(res_data["status"], "ok")

    def test_post_config_empty_string_does_not_wipe_threshold(self):
        # Initial threshold was 15MB/s from previous test
        curr_thresh = self.service.alerter.thresholds.total_rate_bytes_sec
        self.assertIsNotNone(curr_thresh)
        payload = json.dumps({"threshold": "", "interval": 1.0}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/config",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)

        # Threshold must NOT be wiped to None by empty string
        self.assertEqual(self.service.alerter.thresholds.total_rate_bytes_sec, curr_thresh)

    def test_post_config_explicit_none_disables_threshold(self):
        payload = json.dumps({"threshold": "none"}).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/config",
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)

        self.assertIsNone(self.service.alerter.thresholds.total_rate_bytes_sec)

        # Restore threshold
        restore = json.dumps({"threshold": "10MB/s"}).encode("utf-8")
        req2 = urllib.request.Request(
            f"{self.base_url}/api/config",
            data=restore,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req2) as resp:
            self.assertEqual(resp.status, 200)

    def test_post_pause_api(self):
        self.assertFalse(self.service.is_paused)
        req = urllib.request.Request(
            f"{self.base_url}/api/pause",
            data=json.dumps({"paused": True}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(res_data["is_paused"])
        self.assertTrue(self.service.is_paused)

        # Toggle back
        req_unpause = urllib.request.Request(
            f"{self.base_url}/api/pause",
            data=b"{}",
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req_unpause) as resp:
            self.assertEqual(resp.status, 200)
            res_data = json.loads(resp.read().decode("utf-8"))
            self.assertFalse(res_data["is_paused"])
        self.assertFalse(self.service.is_paused)

    def test_options_cors(self):
        req = urllib.request.Request(
            f"{self.base_url}/api/status",
            method="OPTIONS",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.headers.get("Access-Control-Allow-Origin"), "*")

    def test_404_not_found(self):
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(f"{self.base_url}/nonexistent_route")
        self.assertEqual(ctx.exception.code, 404)


if __name__ == "__main__":
    unittest.main()
