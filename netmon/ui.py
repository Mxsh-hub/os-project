"""
ui.py - Terminal formatting and dashboard visualization for Linux Network Monitor.
Supports ANSI styled dashboard, single-line streaming mode, and JSON exports.
"""

import json
import os
import sys
import time
from typing import Dict, List, Optional
from .monitor import NetworkSnapshot, InterfaceDelta
from .alerter import NetworkAlerter, AlertEvent


def format_bytes(num_bytes: float, is_rate: bool = False) -> str:
    """Formats bytes into human-readable B, KB, MB, GB, TB units."""
    suffix = "/s" if is_rate else ""
    val = float(num_bytes)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(val) < 1024.0 or unit == "TB":
            return f"{val:6.2f} {unit}{suffix}"
        val /= 1024.0
    return f"{val:6.2f} PB{suffix}"


class TerminalColors:
    """ANSI color codes with automatic terminal detection."""

    def __init__(self, enabled: bool = True):
        self.enabled = enabled and hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
        # On Windows 10+, enable VT100 mode if possible
        if self.enabled and sys.platform == "win32":
            try:
                import ctypes
                kernel32 = ctypes.windll.kernel32
                kernel32.SetConsoleMode(kernel32.GetStdHandle(-11), 7)
            except Exception:
                pass

    def _c(self, code: str) -> str:
        return code if self.enabled else ""

    @property
    def RESET(self) -> str: return self._c("\033[0m")
    @property
    def BOLD(self) -> str: return self._c("\033[1m")
    @property
    def DIM(self) -> str: return self._c("\033[2m")
    @property
    def RED(self) -> str: return self._c("\033[31m")
    @property
    def GREEN(self) -> str: return self._c("\033[32m")
    @property
    def YELLOW(self) -> str: return self._c("\033[33m")
    @property
    def BLUE(self) -> str: return self._c("\033[34m")
    @property
    def MAGENTA(self) -> str: return self._c("\033[35m")
    @property
    def CYAN(self) -> str: return self._c("\033[36m")
    @property
    def WHITE(self) -> str: return self._c("\033[37m")
    @property
    def BOLD_RED(self) -> str: return self._c("\033[1;31m")
    @property
    def BOLD_GREEN(self) -> str: return self._c("\033[1;32m")
    @property
    def BOLD_YELLOW(self) -> str: return self._c("\033[1;33m")
    @property
    def BOLD_CYAN(self) -> str: return self._c("\033[1;36m")
    @property
    def BOLD_WHITE(self) -> str: return self._c("\033[1;37m")
    @property
    def BG_RED(self) -> str: return self._c("\033[41m\033[37m\033[1m")
    @property
    def BG_YELLOW(self) -> str: return self._c("\033[43m\033[30m\033[1m")


class DashboardRenderer:
    """Renders the live terminal dashboard and summary reports."""

    def __init__(self, color_enabled: bool = True):
        self.colors = TerminalColors(enabled=color_enabled)

    def clear_screen(self) -> None:
        """Clears terminal screen and resets cursor position."""
        if hasattr(sys.stdout, "isatty") and sys.stdout.isatty():
            sys.stdout.write("\033[2J\033[H")
            sys.stdout.flush()

    def render(self, snapshot: NetworkSnapshot, alerter: Optional[NetworkAlerter] = None) -> str:
        """Generates the full visual dashboard as a string."""
        c = self.colors
        width = 86
        sep = c.CYAN + "=" * width + c.RESET
        thin_sep = c.CYAN + "-" * width + c.RESET

        out = []
        out.append(sep)
        # Header
        time_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(snapshot.timestamp))
        header_title = f" LINUX NETWORK MONITOR v1.0 - SYSTEM ACTIVITY & HEALTH "
        header_pad = (width - len(header_title)) // 2
        out.append(f"{c.BOLD_CYAN}{' ' * header_pad}{header_title}{c.RESET}")
        uptime_fmt = f"Running: {int(snapshot.elapsed_seconds)}s | Timestamp: {time_str}"
        out.append(f"{c.DIM}{uptime_fmt.center(width)}{c.RESET}")
        out.append(sep)

        # 1. Network Availability Banner
        avail = snapshot.availability
        if avail.status == "ONLINE":
            avail_color = c.BOLD_GREEN
            status_symbol = "●"
        elif avail.status == "DEGRADED":
            avail_color = c.BOLD_YELLOW
            status_symbol = "▲"
        else:
            avail_color = c.BOLD_RED
            status_symbol = "✖"

        latency_str = f"({avail.latency_ms:.1f} ms)" if avail.latency_ms is not None else ""
        gw_status = f"Gateway: {avail.gateway_ip or 'None'} ({'Reachable' if avail.gateway_reachable else 'Unreachable'})"
        avail_line = (
            f" Network Availability: {avail_color}{status_symbol} {avail.status}{c.RESET} "
            f"{latency_str} | {gw_status}"
        )
        out.append(avail_line)
        if avail.details:
            out.append(f" Details: {c.DIM}{avail.details}{c.RESET}")
        out.append(thin_sep)

        # 2. Global Traffic Throughput Summary
        rx_rate_str = format_bytes(snapshot.total_rx_bytes_sec, is_rate=True)
        tx_rate_str = format_bytes(snapshot.total_tx_bytes_sec, is_rate=True)
        total_rate_str = format_bytes(snapshot.total_rate_bytes_sec, is_rate=True)

        session_rx_str = format_bytes(snapshot.total_session_rx_bytes)
        session_tx_str = format_bytes(snapshot.total_session_tx_bytes)
        session_total_str = format_bytes(snapshot.total_session_bytes)

        out.append(f" {c.BOLD}CURRENT AGGREGATE ACTIVITY:{c.RESET}")
        out.append(
            f"   Download (RX): {c.BOLD_GREEN}{rx_rate_str:>13}{c.RESET}  |  "
            f"Upload (TX): {c.BOLD_CYAN}{tx_rate_str:>13}{c.RESET}  |  "
            f"Total Bandwidth: {c.BOLD_WHITE}{total_rate_str:>13}{c.RESET}"
        )
        out.append(
            f"   Session RX:    {session_rx_str:>13}  |  "
            f"Session TX:  {session_tx_str:>13}  |  "
            f"Session Transferred: {session_total_str:>13}"
        )
        out.append(
            f"   Active Interfaces: {c.BOLD_GREEN}{len(snapshot.active_interfaces)}{c.RESET} "
            f"({', '.join(snapshot.active_interfaces) if snapshot.active_interfaces else 'None'}) | "
            f"Inactive: {len(snapshot.inactive_interfaces)}"
        )
        out.append(thin_sep)

        # 3. Interfaces Table
        out.append(f" {c.BOLD}INTERFACE MONITORING DETAILS:{c.RESET}")
        table_hdr = (
            f" {'Interface':<12} {'State':<7} {'IP Address':<15} "
            f"{'RX Rate':<12} {'TX Rate':<12} {'Session RX':<11} {'Session TX':<11}"
        )
        out.append(f"{c.DIM}{table_hdr}{c.RESET}")

        for iface_name, iface in snapshot.interfaces.items():
            state_color = c.BOLD_GREEN if iface.is_up else c.RED
            state_str = "UP" if iface.is_up else "DOWN"
            ip_str = iface.ip_addresses[0] if iface.ip_addresses else "-"
            rx_r = format_bytes(iface.rx_bytes_sec, is_rate=True).strip()
            tx_r = format_bytes(iface.tx_bytes_sec, is_rate=True).strip()
            tot_rx = format_bytes(iface.session_rx_bytes).strip()
            tot_tx = format_bytes(iface.session_tx_bytes).strip()

            row = (
                f" {iface_name:<12} {state_color}{state_str:<7}{c.RESET} {ip_str:<15} "
                f"{rx_r:<12} {tx_r:<12} {tot_rx:<11} {tot_tx:<11}"
            )
            out.append(row)

            # Extra info row if MAC / MTU / Speed / Packets / Errors exist
            extras = []
            if iface.mac_address:
                extras.append(f"MAC: {iface.mac_address}")
            if iface.mtu:
                extras.append(f"MTU: {iface.mtu}")
            if iface.speed_mbps:
                extras.append(f"Speed: {iface.speed_mbps}Mbps")
            if iface.rx_packets_sec > 0 or iface.tx_packets_sec > 0:
                extras.append(f"Pkts: {int(iface.rx_packets_sec)}/s RX, {int(iface.tx_packets_sec)}/s TX")
            if iface.rx_errs_sec > 0 or iface.tx_errs_sec > 0:
                extras.append(f"Errors: {iface.rx_errs_sec:.1f}/s RX, {iface.tx_errs_sec:.1f}/s TX")
            if extras:
                out.append(f"   {c.DIM}└── {', '.join(extras)}{c.RESET}")

        out.append(thin_sep)

        # 4. Alerts Section
        out.append(f" {c.BOLD}SYSTEM ALERTS & THRESHOLD BREACHES:{c.RESET}")
        recent = alerter.recent_alerts[-4:] if alerter else []
        if recent:
            for alert in reversed(recent):
                if alert.is_recovery:
                    badge = f"{c.BOLD_GREEN}[NORMAL]{c.RESET}"
                elif alert.severity == "CRITICAL":
                    badge = f"{c.BG_RED} CRITICAL {c.RESET}"
                else:
                    badge = f"{c.BG_YELLOW} WARNING {c.RESET}"

                t_str = alert.formatted_time()
                out.append(f"   {badge} {c.DIM}{t_str}{c.RESET} {alert.message}")
        else:
            thresh_desc = ""
            if alerter and alerter.thresholds.total_rate_bytes_sec:
                t_str = format_bytes(alerter.thresholds.total_rate_bytes_sec, is_rate=True).strip()
                thresh_desc = f" (Threshold: {t_str})"
            out.append(f"   {c.GREEN}✓ No threshold breaches detected{thresh_desc}. All activity within normal bounds.{c.RESET}")

        out.append(sep)
        return "\n".join(out)

    def render_stream_line(self, snapshot: NetworkSnapshot) -> str:
        """Returns a single line summary suitable for logging or streaming output."""
        time_str = time.strftime("%H:%M:%S", time.localtime(snapshot.timestamp))
        rx_r = format_bytes(snapshot.total_rx_bytes_sec, is_rate=True).strip()
        tx_r = format_bytes(snapshot.total_tx_bytes_sec, is_rate=True).strip()
        avail = snapshot.availability.status
        act_cnt = len(snapshot.active_interfaces)
        alert_flag = f" [ALERT: {len(snapshot.alerts)}]" if snapshot.alerts else ""
        return (
            f"[{time_str}] Status: {avail:<7} | Active: {act_cnt} ifaces | "
            f"RX: {rx_r:>11} | TX: {tx_r:>11}{alert_flag}"
        )

    def to_json(self, snapshot: NetworkSnapshot) -> str:
        """Serializes snapshot to JSON."""
        data = {
            "timestamp": snapshot.timestamp,
            "elapsed_seconds": snapshot.elapsed_seconds,
            "availability": {
                "is_online": snapshot.availability.is_online,
                "status": snapshot.availability.status,
                "latency_ms": snapshot.availability.latency_ms,
                "target_host": snapshot.availability.target_host,
                "gateway_ip": snapshot.availability.gateway_ip,
                "gateway_reachable": snapshot.availability.gateway_reachable,
                "details": snapshot.availability.details,
            },
            "aggregate": {
                "rx_bytes_sec": snapshot.total_rx_bytes_sec,
                "tx_bytes_sec": snapshot.total_tx_bytes_sec,
                "total_bytes_sec": snapshot.total_rate_bytes_sec,
                "session_rx_bytes": snapshot.total_session_rx_bytes,
                "session_tx_bytes": snapshot.total_session_tx_bytes,
                "session_total_bytes": snapshot.total_session_bytes,
                "active_interfaces": snapshot.active_interfaces,
                "inactive_interfaces": snapshot.inactive_interfaces,
            },
            "interfaces": {
                name: {
                    "rx_bytes_sec": iface.rx_bytes_sec,
                    "tx_bytes_sec": iface.tx_bytes_sec,
                    "rx_packets_sec": iface.rx_packets_sec,
                    "tx_packets_sec": iface.tx_packets_sec,
                    "rx_errs_sec": iface.rx_errs_sec,
                    "tx_errs_sec": iface.tx_errs_sec,
                    "session_rx_bytes": iface.session_rx_bytes,
                    "session_tx_bytes": iface.session_tx_bytes,
                    "kernel_rx_bytes": iface.kernel_rx_bytes,
                    "kernel_tx_bytes": iface.kernel_tx_bytes,
                    "operstate": iface.operstate,
                    "carrier": iface.carrier,
                    "mac_address": iface.mac_address,
                    "mtu": iface.mtu,
                    "speed_mbps": iface.speed_mbps,
                    "ip_addresses": iface.ip_addresses,
                    "is_up": iface.is_up,
                }
                for name, iface in snapshot.interfaces.items()
            },
            "alerts": [
                {
                    "timestamp": a.timestamp,
                    "interface": a.interface,
                    "metric": a.metric_name,
                    "current": a.current_value,
                    "threshold": a.threshold_value,
                    "unit": a.unit,
                    "severity": a.severity,
                    "message": a.message,
                    "is_recovery": a.is_recovery,
                }
                for a in snapshot.alerts
            ],
        }
        return json.dumps(data, indent=2)
