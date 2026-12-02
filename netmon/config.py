"""
config.py - Configuration management and CLI argument parsing for NetMon.
Supports human-readable threshold strings (e.g., '10MB/s', '500KB', '2GB').
"""

import argparse
import json
import os
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


def parse_size_string(val_str: Optional[str]) -> Optional[int]:
    """
    Parses human-friendly size strings into integer bytes.
    Examples: '10MB', '500KB', '1.5GB', '10MB/s', '1048576'
    """
    if val_str is None:
        return None
    s = str(val_str).strip().upper()
    if not s:
        return None

    # Strip /s or /SEC if present
    s = re.sub(r"/S(EC)?$", "", s)
    if s in ["NONE", "OFF", "DISABLE", "DISABLED"]:
        return None

    match = re.match(r"^([0-9.]+)\s*([KMGT]?B?)$", s)
    if not match:
        try:
            return int(float(s))
        except ValueError:
            raise ValueError(f"Invalid size specification: '{val_str}'")

    num_part = float(match.group(1))
    unit_part = match.group(2)

    multipliers = {
        "": 1,
        "B": 1,
        "K": 1024,
        "KB": 1024,
        "M": 1024 * 1024,
        "MB": 1024 * 1024,
        "G": 1024 * 1024 * 1024,
        "GB": 1024 * 1024 * 1024,
        "T": 1024 * 1024 * 1024 * 1024,
        "TB": 1024 * 1024 * 1024 * 1024,
    }

    mult = multipliers.get(unit_part, 1)
    return int(num_part * mult)


@dataclass
class NetMonConfig:
    interval: float = 1.0
    threshold_bytes_sec: Optional[float] = 10 * 1024 * 1024  # 10 MB/s default
    rx_threshold_bytes_sec: Optional[float] = None
    tx_threshold_bytes_sec: Optional[float] = None
    quota_bytes: Optional[int] = None
    packet_threshold_sec: Optional[float] = None
    error_threshold_sec: Optional[float] = 5.0
    cooldown_seconds: float = 10.0
    alert_log_file: Optional[str] = "netmon_alerts.log"
    target_interface: Optional[str] = None
    include_loopback: bool = False
    display_mode: str = "dashboard"  # "dashboard", "stream", "json", "once", "web", "gui"
    no_color: bool = False
    enable_desktop_notify: bool = True
    enable_bell: bool = False
    proc_path: str = "/proc"
    sys_path: str = "/sys/class/net"
    count: int = 0  # 0 = infinite
    config_file: Optional[str] = None
    web: bool = False
    web_port: int = 8080
    web_host: str = "127.0.0.1"
    open_browser: bool = True
    gui: bool = False


def load_config_file(filepath: str) -> dict:
    """Loads configuration options from a JSON file."""
    if not os.path.isfile(filepath):
        return {}
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def build_arg_parser() -> argparse.ArgumentParser:
    """Constructs the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="netmon",
        description="Linux Network Interface & System Activity Monitor with Threshold Alerting",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  netmon                                 # Launch interactive live dashboard
  netmon -i 2.0                          # Update every 2 seconds
  netmon -t 5MB/s                        # Alert if activity exceeds 5 MB/s
  netmon --rx-threshold 2MB/s            # Alert on RX exceeding 2 MB/s
  netmon -d eth0                         # Monitor only interface 'eth0'
  netmon --mode stream                   # Continuous single-line logs
  netmon --mode json --count 1           # Output single JSON snapshot
  netmon --config config.json            # Load settings from configuration file
        """,
    )

    parser.add_argument(
        "-i", "--interval",
        type=float,
        default=None,
        help="Polling interval in seconds (default: 1.0)",
    )
    parser.add_argument(
        "-t", "--threshold",
        type=str,
        default=None,
        help="Bandwidth alert threshold (e.g. 5MB/s, 100KB/s, 1GB/s; default: 10MB/s)",
    )
    parser.add_argument(
        "--rx-threshold",
        type=str,
        default=None,
        help="Download (RX) rate alert threshold (e.g. 5MB/s)",
    )
    parser.add_argument(
        "--tx-threshold",
        type=str,
        default=None,
        help="Upload (TX) rate alert threshold (e.g. 2MB/s)",
    )
    parser.add_argument(
        "--quota",
        type=str,
        default=None,
        help="Cumulative data usage threshold (e.g. 5GB)",
    )
    parser.add_argument(
        "--packets-threshold",
        type=float,
        default=None,
        help="Packet rate alert threshold in packets/sec (e.g. 5000)",
    )
    parser.add_argument(
        "--error-threshold",
        type=float,
        default=None,
        help="Packet error rate alert threshold in errors/sec (default: 5.0)",
    )
    parser.add_argument(
        "--cooldown",
        type=float,
        default=None,
        help="Alert debouncing cooldown in seconds (default: 10.0)",
    )
    parser.add_argument(
        "-d", "--interface",
        type=str,
        default=None,
        help="Specific network interface to monitor (default: all)",
    )
    parser.add_argument(
        "-l", "--include-loopback",
        action="store_true",
        help="Include loopback (lo) interface in monitoring",
    )
    parser.add_argument(
        "-m", "--mode",
        choices=["dashboard", "stream", "json", "once", "web", "gui"],
        default=None,
        help="Display output mode: dashboard (default), stream, json, once, web, or gui",
    )
    parser.add_argument(
        "-w", "--web",
        action="store_true",
        help="Launch interactive web frontend application in browser",
    )
    parser.add_argument(
        "-g", "--gui",
        action="store_true",
        help="Launch native desktop GUI application",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=8080,
        help="TCP port for web frontend server (default: 8080)",
    )
    parser.add_argument(
        "--host",
        type=str,
        default="127.0.0.1",
        help="Host interface for web frontend server (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--no-browser",
        action="store_true",
        help="Do not automatically open default web browser",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Equivalent to --mode once: print a single snapshot and exit",
    )
    parser.add_argument(
        "-n", "--count",
        type=int,
        default=0,
        help="Number of polling iterations before exiting (0 = infinite)",
    )
    parser.add_argument(
        "--alert-log",
        type=str,
        default=None,
        help="File path to append threshold alerts (default: netmon_alerts.log)",
    )
    parser.add_argument(
        "--no-notify",
        action="store_true",
        help="Disable desktop popups via notify-send",
    )
    parser.add_argument(
        "--bell",
        action="store_true",
        help="Sound terminal bell (\\a) on threshold alert",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI colors in terminal output",
    )
    parser.add_argument(
        "-c", "--config",
        type=str,
        default=None,
        help="Path to JSON configuration file",
    )
    parser.add_argument(
        "--proc-path",
        type=str,
        default=None,
        help="Path to /proc filesystem (default: /proc)",
    )
    parser.add_argument(
        "--sys-path",
        type=str,
        default=None,
        help="Path to /sys/class/net directory (default: /sys/class/net)",
    )

    return parser


def parse_config(args: Optional[List[str]] = None) -> NetMonConfig:
    """Parses CLI arguments merged with JSON configuration file."""
    parser = build_arg_parser()
    opts = parser.parse_args(args)

    cfg = NetMonConfig()

    # Load file if provided
    file_data = {}
    if opts.config and os.path.isfile(opts.config):
        file_data = load_config_file(opts.config)
        cfg.config_file = opts.config

    # Apply file data first
    if "interval" in file_data:
        cfg.interval = float(file_data["interval"])
    if "threshold" in file_data:
        cfg.threshold_bytes_sec = parse_size_string(file_data["threshold"])
    if "rx_threshold" in file_data:
        cfg.rx_threshold_bytes_sec = parse_size_string(file_data["rx_threshold"])
    if "tx_threshold" in file_data:
        cfg.tx_threshold_bytes_sec = parse_size_string(file_data["tx_threshold"])
    if "quota" in file_data:
        cfg.quota_bytes = parse_size_string(file_data["quota"])
    if "alert_log" in file_data:
        cfg.alert_log_file = file_data["alert_log"]
    if "interface" in file_data:
        cfg.target_interface = file_data["interface"]
    if "mode" in file_data:
        cfg.display_mode = file_data["mode"]
        if file_data["mode"] == "web":
            cfg.web = True
        elif file_data["mode"] == "gui":
            cfg.gui = True
    if "web" in file_data:
        cfg.web = bool(file_data["web"])
        if cfg.web:
            cfg.display_mode = "web"
    if "port" in file_data:
        cfg.web_port = int(file_data["port"])
    if "host" in file_data:
        cfg.web_host = str(file_data["host"])
    if "proc_path" in file_data:
        cfg.proc_path = file_data["proc_path"]
    if "sys_path" in file_data:
        cfg.sys_path = file_data["sys_path"]

    # CLI arguments override configuration file if specified
    if opts.interval is not None:
        cfg.interval = opts.interval
    if opts.threshold is not None:
        cfg.threshold_bytes_sec = parse_size_string(opts.threshold)
    if opts.rx_threshold is not None:
        cfg.rx_threshold_bytes_sec = parse_size_string(opts.rx_threshold)
    if opts.tx_threshold is not None:
        cfg.tx_threshold_bytes_sec = parse_size_string(opts.tx_threshold)
    if opts.quota is not None:
        cfg.quota_bytes = parse_size_string(opts.quota)
    if opts.packets_threshold is not None:
        cfg.packet_threshold_sec = opts.packets_threshold
    if opts.error_threshold is not None:
        cfg.error_threshold_sec = opts.error_threshold
    if opts.cooldown is not None:
        cfg.cooldown_seconds = max(0.1, opts.cooldown)

    if opts.interface is not None:
        cfg.target_interface = opts.interface
    if opts.include_loopback:
        cfg.include_loopback = True

    if opts.mode is not None:
        cfg.display_mode = opts.mode
        if opts.mode == "web":
            cfg.web = True
        elif opts.mode == "gui":
            cfg.gui = True
    elif opts.once:
        cfg.display_mode = "once"

    if opts.web:
        cfg.web = True
        cfg.display_mode = "web"
    if opts.gui:
        cfg.gui = True
        cfg.display_mode = "gui"
    if opts.port is not None:
        cfg.web_port = opts.port
    if opts.host is not None:
        cfg.web_host = opts.host
    if opts.no_browser:
        cfg.open_browser = False

    if opts.once:
        cfg.count = 1
    elif opts.count > 0:
        cfg.count = opts.count
    if opts.alert_log is not None:
        cfg.alert_log_file = opts.alert_log

    if opts.no_notify:
        cfg.enable_desktop_notify = False
    if opts.bell:
        cfg.enable_bell = True
    if opts.no_color:
        cfg.no_color = True

    if opts.proc_path is not None:
        cfg.proc_path = opts.proc_path
    if opts.sys_path is not None:
        cfg.sys_path = opts.sys_path

    return cfg
