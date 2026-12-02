"""
alerter.py - Detects threshold breaches and generates alerts with debouncing,
logging, terminal alerts, and desktop notifications.
"""

import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional


def format_bytes(num_bytes: float, is_rate: bool = False) -> str:
    """Formats bytes into human-readable B, KB, MB, GB, TB units."""
    suffix = "/s" if is_rate else ""
    val = float(num_bytes)
    for unit in ["B", "KB", "MB", "GB", "TB"]:
        if abs(val) < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}{suffix}"
        val /= 1024.0
    return f"{val:.2f} PB{suffix}"


@dataclass
class AlertEvent:
    timestamp: float
    interface: str
    metric_name: str
    current_value: float
    threshold_value: float
    unit: str
    severity: str  # "WARNING", "CRITICAL", "INFO"
    message: str
    is_recovery: bool = False

    def formatted_time(self) -> str:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))

    def to_log_line(self) -> str:
        tag = "[RECOVERY]" if self.is_recovery else f"[{self.severity}]"
        return f"{self.formatted_time()} {tag} {self.message}"


@dataclass
class AlertThresholds:
    """
    Threshold definitions for network activity monitoring.
    Values in bytes/second or total bytes.
    """
    # Rate thresholds (bytes/second)
    total_rate_bytes_sec: Optional[float] = 10 * 1024 * 1024   # Default 10 MB/s
    rx_rate_bytes_sec: Optional[float] = None
    tx_rate_bytes_sec: Optional[float] = None

    # Cumulative data thresholds (total bytes monitored)
    cumulative_bytes: Optional[int] = None                     # e.g. 10 GB limit

    # Error thresholds (errors/second)
    error_rate_sec: Optional[float] = 5.0                      # > 5 errors/s triggers alert

    # Packet rate thresholds (packets/second)
    packet_rate_sec: Optional[float] = None

    # Alert debouncing / cooldown
    cooldown_seconds: float = 15.0
    hysteresis_percent: float = 15.0                           # Traffic must drop by 15% below threshold to recover


class NetworkAlerter:
    """
    Monitors metrics against thresholds, maintains breach state,
    and dispatches alerts.
    """

    def __init__(
        self,
        thresholds: Optional[AlertThresholds] = None,
        log_file: Optional[str] = "netmon_alerts.log",
        enable_desktop_notify: bool = True,
        enable_bell: bool = False,
    ):
        self.thresholds = thresholds or AlertThresholds()
        self.log_file = log_file
        self.enable_desktop_notify = enable_desktop_notify
        self.enable_bell = enable_bell

        # State tracking: (interface, metric_key) -> { "is_alerting": bool, "last_alert_time": float }
        self._states: Dict[str, Dict] = {}
        # History of recent alerts
        self.recent_alerts: List[AlertEvent] = []
        self.max_history = 100

        # Custom alert subscribers / callbacks
        self._subscribers: List[Callable[[AlertEvent], None]] = []

    def subscribe(self, callback: Callable[[AlertEvent], None]) -> None:
        """Register a callback for alert events."""
        self._subscribers.append(callback)

    def _get_state_key(self, interface: str, metric: str) -> str:
        return f"{interface}::{metric}"

    def check_thresholds(
        self,
        interface: str,
        rx_bytes_sec: float,
        tx_bytes_sec: float,
        rx_errs_sec: float = 0.0,
        tx_errs_sec: float = 0.0,
        cumulative_rx_bytes: int = 0,
        cumulative_tx_bytes: int = 0,
        rx_packets_sec: float = 0.0,
        tx_packets_sec: float = 0.0,
        now: Optional[float] = None,
    ) -> List[AlertEvent]:
        """
        Evaluates current interface metrics against configured thresholds.
        Returns newly triggered or recovered AlertEvent objects.
        """
        current_time = now if now is not None else time.time()
        events: List[AlertEvent] = []
        total_rate = rx_bytes_sec + tx_bytes_sec
        total_errs = rx_errs_sec + tx_errs_sec
        total_pkts = rx_packets_sec + tx_packets_sec
        total_cumulative = cumulative_rx_bytes + cumulative_tx_bytes

        # 1. Total Rate Check
        if self.thresholds.total_rate_bytes_sec is not None:
            ev = self._evaluate_metric(
                interface=interface,
                metric_key="total_rate",
                metric_name="Total Throughput",
                current_val=total_rate,
                threshold=self.thresholds.total_rate_bytes_sec,
                is_bytes=True,
                is_rate=True,
                now=current_time,
                severity="WARNING" if total_rate < self.thresholds.total_rate_bytes_sec * 2 else "CRITICAL",
            )
            if ev:
                events.append(ev)

        # 2. RX Rate Check
        if self.thresholds.rx_rate_bytes_sec is not None:
            ev = self._evaluate_metric(
                interface=interface,
                metric_key="rx_rate",
                metric_name="Download (RX) Rate",
                current_val=rx_bytes_sec,
                threshold=self.thresholds.rx_rate_bytes_sec,
                is_bytes=True,
                is_rate=True,
                now=current_time,
                severity="WARNING",
            )
            if ev:
                events.append(ev)

        # 3. TX Rate Check
        if self.thresholds.tx_rate_bytes_sec is not None:
            ev = self._evaluate_metric(
                interface=interface,
                metric_key="tx_rate",
                metric_name="Upload (TX) Rate",
                current_val=tx_bytes_sec,
                threshold=self.thresholds.tx_rate_bytes_sec,
                is_bytes=True,
                is_rate=True,
                now=current_time,
                severity="WARNING",
            )
            if ev:
                events.append(ev)

        # 4. Error Rate Check
        if self.thresholds.error_rate_sec is not None and self.thresholds.error_rate_sec > 0:
            ev = self._evaluate_metric(
                interface=interface,
                metric_key="error_rate",
                metric_name="Network Errors",
                current_val=total_errs,
                threshold=self.thresholds.error_rate_sec,
                is_bytes=False,
                is_rate=False,
                custom_unit="err/s",
                now=current_time,
                severity="CRITICAL",
            )
            if ev:
                events.append(ev)

        # 5. Packet Rate Check
        if self.thresholds.packet_rate_sec is not None and self.thresholds.packet_rate_sec > 0:
            ev = self._evaluate_metric(
                interface=interface,
                metric_key="packet_rate",
                metric_name="Packet Rate",
                current_val=total_pkts,
                threshold=self.thresholds.packet_rate_sec,
                is_bytes=False,
                is_rate=False,
                custom_unit="pkts/s",
                now=current_time,
                severity="WARNING" if total_pkts < self.thresholds.packet_rate_sec * 2 else "CRITICAL",
            )
            if ev:
                events.append(ev)

        # 6. Cumulative Data Quota Check
        if self.thresholds.cumulative_bytes is not None:
            ev = self._evaluate_metric(
                interface=interface,
                metric_key="cumulative_data",
                metric_name="Cumulative Data Usage",
                current_val=float(total_cumulative),
                threshold=float(self.thresholds.cumulative_bytes),
                is_bytes=True,
                is_rate=False,
                is_quota=True,
                now=current_time,
                severity="WARNING",
            )
            if ev:
                events.append(ev)

        for event in events:
            self._dispatch_alert(event)

        return events

    def _evaluate_metric(
        self,
        interface: str,
        metric_key: str,
        metric_name: str,
        current_val: float,
        threshold: float,
        is_bytes: bool = True,
        is_rate: bool = True,
        custom_unit: str = "",
        is_quota: bool = False,
        now: float = 0.0,
        severity: str = "WARNING",
    ) -> Optional[AlertEvent]:
        key = self._get_state_key(interface, metric_key)
        state = self._states.setdefault(key, {"is_alerting": False, "last_alert_time": 0.0})

        recovery_threshold = threshold * (1.0 - (self.thresholds.hysteresis_percent / 100.0))

        if is_bytes:
            curr_str = format_bytes(current_val, is_rate=is_rate).strip()
            thresh_str = format_bytes(threshold, is_rate=is_rate).strip()
            unit = thresh_str.split()[-1]
            try:
                curr_fmt = float(curr_str.split()[0])
            except ValueError:
                curr_fmt = current_val
            try:
                thresh_fmt = float(thresh_str.split()[0])
            except ValueError:
                thresh_fmt = threshold
        else:
            unit = custom_unit
            curr_fmt = round(current_val, 2)
            thresh_fmt = round(threshold, 2)
            curr_str = f"{curr_fmt} {unit}"
            thresh_str = f"{thresh_fmt} {unit}"

        if current_val >= threshold:
            # Threshold breached
            state["interface"] = interface
            state["metric_name"] = metric_name
            state["current_str"] = curr_str
            state["threshold_str"] = thresh_str
            state["severity"] = severity
            state["message"] = (
                f"Interface [{interface}] {metric_name} exceeded threshold: "
                f"{curr_str} >= {thresh_str}"
            )
            should_alert = False
            if not state["is_alerting"]:
                # First breach
                should_alert = True
                state["is_alerting"] = True
                state["last_alert_time"] = now
            elif not is_quota and (now - state["last_alert_time"]) >= self.thresholds.cooldown_seconds:
                # Sustained breach after cooldown (for rates, not monotonic quotas)
                should_alert = True
                state["last_alert_time"] = now

            if should_alert:
                msg = (
                    f"Interface [{interface}] {metric_name} exceeded threshold: "
                    f"{curr_str} >= {thresh_str}"
                )
                return AlertEvent(
                    timestamp=now,
                    interface=interface,
                    metric_name=metric_name,
                    current_value=curr_fmt,
                    threshold_value=thresh_fmt,
                    unit=unit,
                    severity=severity,
                    message=msg,
                    is_recovery=False,
                )

        elif state["is_alerting"] and current_val < recovery_threshold:
            # Value dropped below recovery threshold -> generate recovery event
            state["is_alerting"] = False
            state["last_alert_time"] = now
            msg = (
                f"Interface [{interface}] {metric_name} returned to normal: "
                f"{curr_str} (Threshold: {thresh_str})"
            )
            return AlertEvent(
                timestamp=now,
                interface=interface,
                metric_name=metric_name,
                current_value=curr_fmt,
                threshold_value=thresh_fmt,
                unit=unit,
                severity="INFO",
                message=msg,
                is_recovery=True,
            )

        return None

    def get_active_breaches(self) -> List[Dict]:
        """Returns list of all metrics currently in breach."""
        breaches = []
        for key, state in self._states.items():
            if state.get("is_alerting"):
                iface = state.get("interface") or key.split("::")[0]
                metric = state.get("metric_name") or key.split("::")[-1]
                breaches.append({
                    "interface": iface,
                    "metric": metric,
                    "message": state.get("message", f"Interface [{iface}] {metric} exceeded threshold"),
                    "severity": state.get("severity", "WARNING"),
                    "last_alert_time": state.get("last_alert_time", 0.0),
                    "current": state.get("current_str", ""),
                    "threshold": state.get("threshold_str", ""),
                })
        return breaches

    def clear_active_breaches(self) -> None:
        """Clears all active alerting states."""
        for state in self._states.values():
            state["is_alerting"] = False

    def _dispatch_alert(self, event: AlertEvent) -> None:
        """Sends alert to history, log file, desktop notification, and subscribers."""
        self.recent_alerts.append(event)
        if len(self.recent_alerts) > self.max_history:
            self.recent_alerts.pop(0)

        # 1. Log to file
        if self.log_file:
            try:
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(event.to_log_line() + "\n")
            except OSError:
                pass

        # 2. Bell if enabled
        if self.enable_bell and not event.is_recovery:
            try:
                sys.stdout.write("\a")
                sys.stdout.flush()
            except Exception:
                pass

        # 3. Linux Desktop Notification via notify-send
        if self.enable_desktop_notify and not event.is_recovery:
            self._send_desktop_notification(event)

        # 4. Notify subscribers
        for sub in self._subscribers:
            try:
                sub(event)
            except Exception:
                pass

    def _send_desktop_notification(self, event: AlertEvent) -> None:
        """Triggers desktop notification on Linux via notify-send if installed."""
        if sys.platform.startswith("linux") and shutil.which("notify-send"):
            urgency = "critical" if event.severity == "CRITICAL" else "normal"
            title = f"NetMon Alert: {event.interface}"
            try:
                subprocess.Popen(
                    ["notify-send", "-u", urgency, "-t", "5000", title, event.message],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            except Exception:
                pass
