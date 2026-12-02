"""
Unit tests for netmon.config (string size parsing, CLI args, config file loading).
"""

import json
import os
import tempfile
import unittest
from netmon.config import parse_size_string, parse_config, load_config_file


class TestConfig(unittest.TestCase):

    def test_parse_size_string(self):
        self.assertEqual(parse_size_string("1024"), 1024)
        self.assertEqual(parse_size_string("1KB"), 1024)
        self.assertEqual(parse_size_string("1MB"), 1024 * 1024)
        self.assertEqual(parse_size_string("5MB/s"), 5 * 1024 * 1024)
        self.assertEqual(parse_size_string("2GB"), 2 * 1024 * 1024 * 1024)
        self.assertEqual(parse_size_string("1.5MB"), int(1.5 * 1024 * 1024))
        self.assertIsNone(parse_size_string(None))
        self.assertIsNone(parse_size_string(""))

    def test_cli_argument_parsing(self):
        cfg = parse_config([
            "-i", "2.5",
            "-t", "20MB/s",
            "--rx-threshold", "5MB/s",
            "-d", "eth0",
            "-m", "stream",
            "--count", "10",
            "--packets-threshold", "2500",
            "--error-threshold", "10.0",
            "--cooldown", "20.0",
        ])
        self.assertEqual(cfg.interval, 2.5)
        self.assertEqual(cfg.threshold_bytes_sec, 20 * 1024 * 1024)
        self.assertEqual(cfg.rx_threshold_bytes_sec, 5 * 1024 * 1024)
        self.assertEqual(cfg.target_interface, "eth0")
        self.assertEqual(cfg.display_mode, "stream")
        self.assertEqual(cfg.count, 10)
        self.assertEqual(cfg.packet_threshold_sec, 2500.0)
        self.assertEqual(cfg.error_threshold_sec, 10.0)
        self.assertEqual(cfg.cooldown_seconds, 20.0)

    def test_mode_json_with_once_flag(self):
        cfg = parse_config(["-m", "json", "--once"])
        self.assertEqual(cfg.display_mode, "json")
        self.assertEqual(cfg.count, 1)

    def test_disable_threshold_flag(self):
        cfg = parse_config(["-t", "none"])
        self.assertIsNone(cfg.threshold_bytes_sec)

        cfg_off = parse_config(["-t", "off"])
        self.assertIsNone(cfg_off.threshold_bytes_sec)

    def test_web_and_gui_flags(self):
        cfg_web = parse_config(["--web", "--port", "9090", "--host", "0.0.0.0", "--no-browser"])
        self.assertTrue(cfg_web.web)
        self.assertEqual(cfg_web.display_mode, "web")
        self.assertEqual(cfg_web.web_port, 9090)
        self.assertEqual(cfg_web.web_host, "0.0.0.0")
        self.assertFalse(cfg_web.open_browser)

        cfg_gui = parse_config(["-g"])
        self.assertTrue(cfg_gui.gui)
        self.assertEqual(cfg_gui.display_mode, "gui")

        cfg_mode_web = parse_config(["-m", "web"])
        self.assertTrue(cfg_mode_web.web)
        self.assertEqual(cfg_mode_web.display_mode, "web")

    def test_json_config_file_loading(self):
        tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=".json")
        try:
            config_data = {
                "interval": 3.0,
                "threshold": "15MB/s",
                "interface": "wlan0",
                "mode": "json"
            }
            json.dump(config_data, tmp)
            tmp.close()

            cfg = parse_config(["-c", tmp.name])
            self.assertEqual(cfg.interval, 3.0)
            self.assertEqual(cfg.threshold_bytes_sec, 15 * 1024 * 1024)
            self.assertEqual(cfg.target_interface, "wlan0")
            self.assertEqual(cfg.display_mode, "json")
        finally:
            if os.path.isfile(tmp.name):
                os.remove(tmp.name)


if __name__ == "__main__":
    unittest.main()
