"""
Unit tests for netmon.availability (reachability, gateway probing, state evaluation).
"""

import socket
import unittest
from unittest.mock import MagicMock, patch
from netmon.availability import AvailabilityChecker, AvailabilityReport


class TestAvailability(unittest.TestCase):

    def setUp(self):
        self.checker = AvailabilityChecker(
            probe_targets=[("1.1.1.1", 53), ("8.8.8.8", 53)],
            timeout=0.5,
        )

    @patch("netmon.availability.socket.socket")
    def test_probe_host_success(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_socket_cls.return_value = mock_sock
        mock_sock.connect.return_value = None  # Success

        ok, latency = self.checker.probe_host("1.1.1.1", 53)
        self.assertTrue(ok)
        self.assertIsNotNone(latency)
        self.assertGreaterEqual(latency, 0.0)
        mock_sock.close.assert_called_once()

    @patch("netmon.availability.socket.socket")
    def test_probe_host_failure(self, mock_socket_cls):
        mock_sock = MagicMock()
        mock_socket_cls.return_value = mock_sock
        mock_sock.connect.side_effect = socket.timeout("timed out")

        ok, latency = self.checker.probe_host("1.1.1.1", 53)
        self.assertFalse(ok)
        self.assertIsNone(latency)

    def test_check_online_state(self):
        with patch.object(self.checker, "probe_host", return_value=(True, 15.2)):
            report = self.checker.check(gateway_ip="192.168.1.1")
            self.assertTrue(report.is_online)
            self.assertEqual(report.status, "ONLINE")
            self.assertEqual(report.latency_ms, 15.2)
            self.assertTrue(report.gateway_reachable)
            self.assertIn("1.1.1.1:53", report.target_host)

    def test_check_degraded_state(self):
        # External probes fail, but gateway succeeds
        def mock_probe(host, port, timeout=None):
            if host == "192.168.1.1":
                return True, 2.0
            return False, None

        with patch.object(self.checker, "probe_host", side_effect=mock_probe):
            report = self.checker.check(gateway_ip="192.168.1.1")
            self.assertFalse(report.is_online)
            self.assertEqual(report.status, "DEGRADED")
            self.assertTrue(report.gateway_reachable)

    @patch("netmon.availability.subprocess.run")
    def test_check_offline_state(self, mock_ping):
        mock_ping.return_value = MagicMock(returncode=1)
        # Both external and gateway fail
        with patch.object(self.checker, "probe_host", return_value=(False, None)):
            report = self.checker.check(gateway_ip="192.168.1.1")
            self.assertFalse(report.is_online)
            self.assertEqual(report.status, "OFFLINE")
            self.assertFalse(report.gateway_reachable)

    def test_check_degraded_with_arp_resolution(self):
        # External probes fail, but ARP entry confirms gateway link layer is active
        arp_table = {"192.168.1.1": {"mac": "52:54:00:12:34:56", "complete": True}}
        with patch.object(self.checker, "probe_host", return_value=(False, None)):
            report = self.checker.check(gateway_ip="192.168.1.1", arp_table=arp_table)
            self.assertFalse(report.is_online)
            self.assertEqual(report.status, "DEGRADED")
            self.assertTrue(report.gateway_reachable)


if __name__ == "__main__":
    unittest.main()
