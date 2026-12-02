"""
Unit tests for netmon.monitor (rates, delta computations, active interface tracking, counter wrap).
"""

import time
import unittest
from unittest.mock import MagicMock
from netmon.collector import InterfaceStats, NetworkCollector
from netmon.availability import AvailabilityChecker, AvailabilityReport
from netmon.alerter import NetworkAlerter
from netmon.monitor import NetworkMonitor, NetworkSnapshot


class TestMonitor(unittest.TestCase):

    def setUp(self):
        self.mock_collector = MagicMock(spec=NetworkCollector)
        self.mock_avail = MagicMock(spec=AvailabilityChecker)
        self.mock_avail.check.return_value = AvailabilityReport(
            is_online=True,
            status="ONLINE",
            latency_ms=10.0,
        )
        self.alerter = NetworkAlerter(log_file=None, enable_desktop_notify=False, enable_bell=False)

        self.monitor = NetworkMonitor(
            collector=self.mock_collector,
            availability_checker=self.mock_avail,
            alerter=self.alerter,
            interval=1.0,
        )

    def test_delta_rate_calculation(self):
        # Tick 1: Baseline stats
        t1_stats = {
            "eth0": InterfaceStats(
                name="eth0",
                rx_bytes=1000000,
                tx_bytes=500000,
                rx_packets=1000,
                tx_packets=500,
                operstate="up",
                carrier=True,
                flags=0x1,
            )
        }
        self.mock_collector.collect.return_value = t1_stats
        snap1 = self.monitor.tick()

        # Rates should be 0 on initial baseline tick
        self.assertEqual(snap1.interfaces["eth0"].rx_bytes_sec, 0.0)

        # Tick 2: 1 second later, 100,000 bytes RX, 50,000 bytes TX
        t2_stats = {
            "eth0": InterfaceStats(
                name="eth0",
                rx_bytes=1100000,
                tx_bytes=550000,
                rx_packets=1100,
                tx_packets=550,
                operstate="up",
                carrier=True,
                flags=0x1,
            )
        }
        self.mock_collector.collect.return_value = t2_stats
        snap2 = self.monitor.tick(dt=1.0)

        # Check calculated rates
        eth0 = snap2.interfaces["eth0"]
        self.assertEqual(eth0.rx_bytes_sec, 100000.0)
        self.assertEqual(eth0.tx_bytes_sec, 50000.0)
        self.assertEqual(eth0.session_rx_bytes, 100000)
        self.assertEqual(eth0.session_tx_bytes, 50000)

    def test_active_and_inactive_interface_detection(self):
        stats = {
            "eth0": InterfaceStats(name="eth0", operstate="up", carrier=True, flags=0x1),
            "eth1": InterfaceStats(name="eth1", operstate="down", carrier=False, flags=0x0),
        }
        self.mock_collector.collect.return_value = stats
        snap = self.monitor.tick()

        self.assertIn("eth0", snap.active_interfaces)
        self.assertIn("eth1", snap.inactive_interfaces)

    def test_32_bit_counter_wrap_handling(self):
        # Test counter wrap: previous = 4,294,960,000, current = 10,000
        prev_val = 4294960000
        curr_val = 10000
        # Expected diff = (10000 + 4294967296) - 4294960000 = 17296
        rate = self.monitor._calc_delta(curr_val, prev_val, dt=1.0)
        self.assertEqual(rate, 17296.0)

    def test_cumulative_session_wrap_monotonicity(self):
        # Starts near 4.29 GB (close to 2^32 = 4294967296)
        wrap_stats_1 = {
            "eth0": InterfaceStats(name="eth0", rx_bytes=4290000000, tx_bytes=0, operstate="up")
        }
        self.mock_collector.collect.return_value = wrap_stats_1
        self.monitor.tick(dt=1.0)

        # Tick 2: 2MB transferred
        wrap_stats_2 = {
            "eth0": InterfaceStats(name="eth0", rx_bytes=4292000000, tx_bytes=0, operstate="up")
        }
        self.mock_collector.collect.return_value = wrap_stats_2
        snap2 = self.monitor.tick(dt=1.0)
        self.assertEqual(snap2.interfaces["eth0"].session_rx_bytes, 2000000)

        # Tick 3: 32-bit counter rolls over to 1,000,000
        # Expected incremental delta = (1000000 + 4294967296) - 4292000000 = 3967296
        # Cumulative session = 2000000 + 3967296 = 5967296
        wrap_stats_3 = {
            "eth0": InterfaceStats(name="eth0", rx_bytes=1000000, tx_bytes=0, operstate="up")
        }
        self.mock_collector.collect.return_value = wrap_stats_3
        snap3 = self.monitor.tick(dt=1.0)
        self.assertEqual(snap3.interfaces["eth0"].session_rx_bytes, 5967296)
        self.assertAlmostEqual(snap3.interfaces["eth0"].rx_bytes_sec, 3967296.0, delta=1.0)

    def test_no_duplicate_all_interfaces_alert(self):
        # When eth0 breaches threshold, ALL_INTERFACES should not produce a duplicate alert
        self.alerter.thresholds.total_rate_bytes_sec = 1024 * 1024  # 1 MB/s
        t1_stats = {
            "eth0": InterfaceStats(name="eth0", rx_bytes=1000, tx_bytes=0, operstate="up"),
            "eth1": InterfaceStats(name="eth1", rx_bytes=500, tx_bytes=0, operstate="up"),
        }
        self.mock_collector.collect.return_value = t1_stats
        self.monitor.tick(dt=1.0)

        t2_stats = {
            "eth0": InterfaceStats(name="eth0", rx_bytes=1000 + 2 * 1024 * 1024, tx_bytes=0, operstate="up"),
            "eth1": InterfaceStats(name="eth1", rx_bytes=500, tx_bytes=0, operstate="up"),
        }
        self.mock_collector.collect.return_value = t2_stats
        snap = self.monitor.tick(dt=1.0)

        alert_ifaces = [a.interface for a in snap.alerts if not a.is_recovery]
        self.assertIn("eth0", alert_ifaces)
        self.assertNotIn("ALL_INTERFACES", alert_ifaces)

    def test_target_interface_filter(self):
        stats = {
            "eth0": InterfaceStats(name="eth0", rx_bytes=100, tx_bytes=100, operstate="up"),
            "eth1": InterfaceStats(name="eth1", rx_bytes=200, tx_bytes=200, operstate="up"),
        }
        self.mock_collector.collect.return_value = stats
        mon_single = NetworkMonitor(
            collector=self.mock_collector,
            availability_checker=self.mock_avail,
            alerter=self.alerter,
            target_interface="eth0",
        )
        snap = mon_single.tick()
        self.assertEqual(list(snap.interfaces.keys()), ["eth0"])


if __name__ == "__main__":
    unittest.main()
