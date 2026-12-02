"""
Unit tests for netmon.collector (parsing Linux /proc/net/dev, sysfs, and route).
"""

import os
import tempfile
import unittest
from netmon.collector import NetworkCollector, InterfaceStats
from netmon.mock_proc import MockLinuxProc


class TestCollector(unittest.TestCase):

    def setUp(self):
        self.mock = MockLinuxProc()
        self.collector = NetworkCollector(
            proc_path=self.mock.proc_path,
            sys_path=self.mock.sys_path,
        )

    def tearDown(self):
        self.mock.cleanup()

    def test_parse_proc_net_dev_basic(self):
        stats = self.collector.parse_proc_net_dev()
        self.assertIn("lo", stats)
        self.assertIn("eth0", stats)
        self.assertIn("wlan0", stats)

        eth0 = stats["eth0"]
        self.assertEqual(eth0.rx_bytes, 52428800)
        self.assertEqual(eth0.tx_bytes, 26214400)
        self.assertEqual(eth0.rx_packets, 45000)
        self.assertEqual(eth0.tx_packets, 22000)
        self.assertEqual(eth0.rx_errs, 0)
        self.assertEqual(eth0.tx_drop, 0)

    def test_enrich_from_sysfs(self):
        stats = self.collector.collect()
        eth0 = stats["eth0"]
        self.assertEqual(eth0.operstate, "up")
        self.assertTrue(eth0.carrier)
        self.assertEqual(eth0.mac_address, "52:54:00:12:34:56")
        self.assertEqual(eth0.mtu, 1500)
        self.assertEqual(eth0.speed_mbps, 1000)
        self.assertTrue(eth0.is_up)
        self.assertFalse(eth0.is_loopback)

        wlan0 = stats["wlan0"]
        self.assertEqual(wlan0.operstate, "down")
        self.assertFalse(wlan0.carrier)
        self.assertFalse(wlan0.is_up)

        lo = stats["lo"]
        self.assertTrue(lo.is_loopback)

    def test_parse_irregular_whitespace_and_attached_colon(self):
        # Create a custom /proc/net/dev with irregular spacing
        custom_content = (
            "Inter-|   Receive                                                |  Transmit\n"
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n"
            "enp3s0:1000 10 0 0 0 0 0 0 2000 20 0 0 0 0 0 0\n"
            "  wlp2s0:   5000   50   1   2   0   0   0   0   8000   80   0   0   0   0   0   0\n"
        )
        dev_file = os.path.join(self.mock.proc_net, "dev")
        with open(dev_file, "w", encoding="utf-8") as f:
            f.write(custom_content)

        stats = self.collector.parse_proc_net_dev()
        self.assertIn("enp3s0", stats)
        self.assertIn("wlp2s0", stats)
        self.assertEqual(stats["enp3s0"].rx_bytes, 1000)
        self.assertEqual(stats["enp3s0"].tx_bytes, 2000)
        self.assertEqual(stats["wlp2s0"].rx_bytes, 5000)
        self.assertEqual(stats["wlp2s0"].rx_errs, 1)
        self.assertEqual(stats["wlp2s0"].rx_drop, 2)

    def test_get_default_gateway(self):
        gw = self.collector.get_default_gateway()
        self.assertIsNotNone(gw)
        iface, gw_ip = gw
        self.assertEqual(iface, "eth0")
        self.assertEqual(gw_ip, "192.168.1.1")

    def test_ipv6_default_gateway_fallback(self):
        # Remove IPv4 route file to test IPv6 fallback
        route_v4 = os.path.join(self.mock.proc_net, "route")
        if os.path.isfile(route_v4):
            os.remove(route_v4)

        gw = self.collector.get_default_gateway()
        self.assertIsNotNone(gw)
        iface, gw_ip = gw
        self.assertEqual(iface, "eth0")
        self.assertIn("fe80::1", gw_ip)

    def test_get_arp_table(self):
        arp = self.collector.get_arp_table()
        self.assertIn("192.168.1.1", arp)
        self.assertEqual(arp["192.168.1.1"]["mac"], "52:54:00:12:34:56")
        self.assertTrue(arp["192.168.1.1"]["complete"])
        self.assertEqual(arp["192.168.1.1"]["device"], "eth0")

    def test_missing_dev_file_raises_not_found(self):
        empty_col = NetworkCollector(proc_path="/nonexistent_proc_xyz_123")
        with self.assertRaises(FileNotFoundError):
            empty_col.parse_proc_net_dev()


if __name__ == "__main__":
    unittest.main()
