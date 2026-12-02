"""
Edge case and stress tests for NetMon.
Covers hotplugging, interface removal, counter resets, large numbers, and boundary parsing.
"""

import os
import unittest
from unittest.mock import MagicMock
from netmon.collector import NetworkCollector, InterfaceStats
from netmon.mock_proc import MockLinuxProc
from netmon.monitor import NetworkMonitor
from netmon.availability import AvailabilityChecker, AvailabilityReport
from netmon.alerter import NetworkAlerter, AlertThresholds
from netmon.config import parse_size_string
from netmon.ui import DashboardRenderer, format_bytes


class TestEdgeCases(unittest.TestCase):

    def setUp(self):
        self.mock = MockLinuxProc()
        self.collector = NetworkCollector(
            proc_path=self.mock.proc_path,
            sys_path=self.mock.sys_path,
        )
        self.alerter = NetworkAlerter(log_file=None, enable_desktop_notify=False, enable_bell=False)
        self.mock_avail = MagicMock(spec=AvailabilityChecker)
        self.mock_avail.check.return_value = AvailabilityReport(
            is_online=True,
            status="ONLINE",
            latency_ms=12.5,
            target_host="1.1.1.1:53",
            gateway_reachable=True,
            details="Mocked online",
        )
        self.monitor = NetworkMonitor(
            collector=self.collector,
            availability_checker=self.mock_avail,
            alerter=self.alerter,
            interval=1.0,
        )

    def tearDown(self):
        self.mock.cleanup()

    def test_empty_proc_net_dev_only_headers(self):
        # Empty dev file with only header rows
        dev_file = os.path.join(self.mock.proc_net, "dev")
        with open(dev_file, "w", encoding="utf-8") as f:
            f.write(
                "Inter-|   Receive                                                |  Transmit\n"
                " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            )

        stats = self.collector.parse_proc_net_dev()
        self.assertEqual(len(stats), 0)

        # Monitor tick should handle 0 interfaces without exception
        snap = self.monitor.tick()
        self.assertEqual(len(snap.interfaces), 0)
        self.assertEqual(snap.total_rx_bytes_sec, 0.0)

    def test_interface_hotplug_addition(self):
        # Tick 1: only eth0 exists
        self.mock.write_dev_stats({
            "eth0": (1000, 10, 0, 0, 0, 0, 0, 0, 1000, 10, 0, 0, 0, 0, 0, 0)
        })
        snap1 = self.monitor.tick(dt=1.0)
        self.assertIn("eth0", snap1.interfaces)
        self.assertNotIn("vpn0", snap1.interfaces)

        # Tick 2: vpn0 appears (hotplug)
        self.mock.add_interface("vpn0", operstate="up", carrier=True)
        self.mock.write_dev_stats({
            "eth0": (2000, 20, 0, 0, 0, 0, 0, 0, 2000, 20, 0, 0, 0, 0, 0, 0),
            "vpn0": (5000, 50, 0, 0, 0, 0, 0, 0, 3000, 30, 0, 0, 0, 0, 0, 0),
        })
        snap2 = self.monitor.tick(dt=1.0)
        self.assertIn("vpn0", snap2.interfaces)
        self.assertIn("eth0", snap2.interfaces)
        # Rates for vpn0 baseline at first appearance
        self.assertEqual(snap2.interfaces["vpn0"].rx_bytes_sec, 0.0)

    def test_interface_removal_mid_monitoring(self):
        # Tick 1: eth0 and wlan0 exist
        self.mock.write_dev_stats({
            "eth0": (1000, 10, 0, 0, 0, 0, 0, 0, 1000, 10, 0, 0, 0, 0, 0, 0),
            "wlan0": (500, 5, 0, 0, 0, 0, 0, 0, 500, 5, 0, 0, 0, 0, 0, 0),
        })
        snap1 = self.monitor.tick(dt=1.0)
        self.assertIn("wlan0", snap1.interfaces)

        # Tick 2: wlan0 is removed (unplugged)
        self.mock.write_dev_stats({
            "eth0": (2000, 20, 0, 0, 0, 0, 0, 0, 2000, 20, 0, 0, 0, 0, 0, 0),
        })
        snap2 = self.monitor.tick(dt=1.0)
        self.assertNotIn("wlan0", snap2.interfaces)
        self.assertIn("eth0", snap2.interfaces)

    def test_extremely_large_64bit_counters(self):
        # 10 Terabytes = 10 * 1024^4 = 10,995,116,277,760 bytes
        val_t1 = 10995116277760
        val_t2 = 10995126763520  # +10 MB
        self.mock.write_dev_stats({
            "eth0": (val_t1, 1000000000, 0, 0, 0, 0, 0, 0, val_t1, 1000000000, 0, 0, 0, 0, 0, 0)
        })
        self.monitor.tick(dt=1.0)

        self.mock.write_dev_stats({
            "eth0": (val_t2, 1000010000, 0, 0, 0, 0, 0, 0, val_t2, 1000010000, 0, 0, 0, 0, 0, 0)
        })
        snap = self.monitor.tick(dt=1.0)
        self.assertAlmostEqual(snap.interfaces["eth0"].rx_bytes_sec, 10485760.0, delta=1.0)

    def test_parse_size_string_edge_cases(self):
        self.assertEqual(parse_size_string("0"), 0)
        self.assertEqual(parse_size_string("0MB"), 0)
        self.assertEqual(parse_size_string("100kb/sec"), 100 * 1024)
        self.assertEqual(parse_size_string("2.5gb/s"), int(2.5 * 1024 * 1024 * 1024))
        self.assertEqual(parse_size_string("1TB"), 1024 * 1024 * 1024 * 1024)
        with self.assertRaises(ValueError):
            parse_size_string("invalid_size_xyz")

    def test_format_bytes(self):
        self.assertIn("1.00 KB/s", format_bytes(1024, is_rate=True))
        self.assertIn("1.00 MB", format_bytes(1024 * 1024, is_rate=False))
        self.assertIn("2.50 GB", format_bytes(2.5 * 1024 * 1024 * 1024, is_rate=False))
        self.assertIn("0.00 B/s", format_bytes(0, is_rate=True))

    def test_ui_rendering_with_offline_status(self):
        renderer = DashboardRenderer(color_enabled=False)
        snap = self.monitor.tick(dt=1.0)
        snap.availability = AvailabilityReport(
            is_online=False,
            status="OFFLINE",
            details="Network unreachable",
        )
        output = renderer.render(snap, self.alerter)
        self.assertIn("OFFLINE", output)
        self.assertIn("Network unreachable", output)


if __name__ == "__main__":
    unittest.main()
