"""
Unit tests for netmon.alerter (threshold breaches, cooldowns, recovery events, logging).
"""

import os
import tempfile
import unittest
from netmon.alerter import NetworkAlerter, AlertThresholds, AlertEvent


class TestAlerter(unittest.TestCase):

    def setUp(self):
        self.tmp_dir = tempfile.mkdtemp()
        self.log_path = os.path.join(self.tmp_dir, "test_alerts.log")
        self.thresholds = AlertThresholds(
            total_rate_bytes_sec=1024 * 1024,      # 1 MB/s
            rx_rate_bytes_sec=512 * 1024,          # 512 KB/s
            tx_rate_bytes_sec=256 * 1024,          # 256 KB/s
            cumulative_bytes=10 * 1024 * 1024,     # 10 MB
            error_rate_sec=2.0,                    # 2 err/s
            cooldown_seconds=5.0,
            hysteresis_percent=20.0,               # 20% drop to recover
        )
        self.alerter = NetworkAlerter(
            thresholds=self.thresholds,
            log_file=self.log_path,
            enable_desktop_notify=False,
            enable_bell=False,
        )

    def tearDown(self):
        if os.path.isfile(self.log_path):
            os.remove(self.log_path)
        if os.path.isdir(self.tmp_dir):
            os.rmdir(self.tmp_dir)

    def test_total_rate_threshold_triggers_alert(self):
        # 1.5 MB/s total rate (exceeds 1 MB/s threshold)
        events = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=800 * 1024,
            tx_bytes_sec=700 * 1024,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=0,
            cumulative_tx_bytes=0,
            now=100.0,
        )
        self.assertGreaterEqual(len(events), 1)
        alert_metrics = [e.metric_name for e in events]
        self.assertIn("Total Throughput", alert_metrics)
        self.assertIn("Download (RX) Rate", alert_metrics)
        self.assertIn("Upload (TX) Rate", alert_metrics)

        # Check log file was written
        self.assertTrue(os.path.isfile(self.log_path))
        with open(self.log_path, "r", encoding="utf-8") as f:
            content = f.read()
        self.assertIn("[WARNING] Interface [eth0] Total Throughput exceeded threshold", content)

    def test_cooldown_debounces_subsequent_checks(self):
        # First trigger at t=100.0
        events1 = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=2 * 1024 * 1024,
            tx_bytes_sec=0,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=0,
            cumulative_tx_bytes=0,
            now=100.0,
        )
        self.assertGreaterEqual(len(events1), 1)

        # Next check 1 second later (t=101.0, within 5s cooldown) -> no new alert
        events2 = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=2 * 1024 * 1024,
            tx_bytes_sec=0,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=0,
            cumulative_tx_bytes=0,
            now=101.0,
        )
        self.assertEqual(len(events2), 0)

        # After cooldown expired (t=106.0) -> fires reminder alert
        events3 = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=2 * 1024 * 1024,
            tx_bytes_sec=0,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=0,
            cumulative_tx_bytes=0,
            now=106.0,
        )
        self.assertGreaterEqual(len(events3), 1)

    def test_recovery_event_on_traffic_drop(self):
        # 1. Trigger breach
        self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=2 * 1024 * 1024,
            tx_bytes_sec=0,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=0,
            cumulative_tx_bytes=0,
            now=100.0,
        )

        # 2. Traffic drops well below recovery threshold (1 MB/s * 0.8 = 0.8 MB/s)
        rec_events = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=100 * 1024,  # 100 KB/s
            tx_bytes_sec=0,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=0,
            cumulative_tx_bytes=0,
            now=102.0,
        )
        recovery_alerts = [e for e in rec_events if e.is_recovery]
        self.assertGreaterEqual(len(recovery_alerts), 1)
        self.assertEqual(recovery_alerts[0].severity, "INFO")
        self.assertIn("returned to normal", recovery_alerts[0].message)

    def test_cumulative_data_quota_alert(self):
        events = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=100,
            tx_bytes_sec=100,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=6 * 1024 * 1024,
            cumulative_tx_bytes=5 * 1024 * 1024,  # Sum = 11 MB > 10 MB quota
            now=100.0,
        )
        quota_events = [e for e in events if "Cumulative Data Usage" in e.metric_name]
        self.assertEqual(len(quota_events), 1)
        self.assertEqual(quota_events[0].unit, "MB")
        self.assertIn("11.00 MB >= 10.00 MB", quota_events[0].message)

        # Quota alert should not repeatedly re-trigger on subsequent cooldowns
        events_subsequent = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=100,
            tx_bytes_sec=100,
            rx_errs_sec=0.0,
            tx_errs_sec=0.0,
            cumulative_rx_bytes=6 * 1024 * 1024,
            cumulative_tx_bytes=5 * 1024 * 1024,
            now=115.0,  # Past cooldown
        )
        self.assertEqual(len([e for e in events_subsequent if "Cumulative" in e.metric_name]), 0)

    def test_packet_rate_threshold_alert(self):
        self.alerter.thresholds.packet_rate_sec = 1000.0
        events = self.alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=100,
            tx_bytes_sec=100,
            rx_packets_sec=600.0,
            tx_packets_sec=500.0,  # Sum = 1100 pkts/s > 1000
            now=100.0,
        )
        pkt_events = [e for e in events if "Packet Rate" in e.metric_name]
        self.assertEqual(len(pkt_events), 1)
        self.assertEqual(pkt_events[0].unit, "pkts/s")
        self.assertIn("1100.0 pkts/s >= 1000.0 pkts/s", pkt_events[0].message)

    def test_gigabyte_quota_unit_formatting(self):
        gb_alerter = NetworkAlerter(
            thresholds=AlertThresholds(cumulative_bytes=5 * 1024 * 1024 * 1024),  # 5 GB
            log_file=None,
            enable_desktop_notify=False,
            enable_bell=False,
        )
        events = gb_alerter.check_thresholds(
            interface="eth0",
            rx_bytes_sec=0,
            tx_bytes_sec=0,
            cumulative_rx_bytes=3 * 1024 * 1024 * 1024,
            cumulative_tx_bytes=3 * 1024 * 1024 * 1024,  # 6 GB > 5 GB
            now=100.0,
        )
        quota_events = [e for e in events if "Cumulative Data Usage" in e.metric_name]
        self.assertEqual(len(quota_events), 1)
        self.assertEqual(quota_events[0].unit, "GB")
        self.assertIn("6.00 GB >= 5.00 GB", quota_events[0].message)


if __name__ == "__main__":
    unittest.main()
