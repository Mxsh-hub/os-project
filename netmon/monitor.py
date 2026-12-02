"""
monitor.py - Core periodic monitoring engine.
Calculates throughput deltas, aggregates data usage, tracks active interfaces,
probes network availability, and invokes alerting.
"""

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from .collector import InterfaceStats, NetworkCollector
from .availability import AvailabilityChecker, AvailabilityReport
from .alerter import AlertEvent, NetworkAlerter


@dataclass
class InterfaceDelta:
    name: str
    rx_bytes_sec: float = 0.0
    tx_bytes_sec: float = 0.0
    rx_packets_sec: float = 0.0
    tx_packets_sec: float = 0.0
    rx_errs_sec: float = 0.0
    tx_errs_sec: float = 0.0

    # Cumulative bytes monitored during this session
    session_rx_bytes: int = 0
    session_tx_bytes: int = 0

    # Kernel lifetime totals from /proc/net/dev
    kernel_rx_bytes: int = 0
    kernel_tx_bytes: int = 0

    operstate: str = "unknown"
    carrier: Optional[bool] = None
    mac_address: Optional[str] = None
    mtu: Optional[int] = None
    speed_mbps: Optional[int] = None
    ip_addresses: List[str] = field(default_factory=list)
    is_up: bool = False
    is_loopback: bool = False

    @property
    def total_bytes_sec(self) -> float:
        return self.rx_bytes_sec + self.tx_bytes_sec

    @property
    def session_total_bytes(self) -> int:
        return self.session_rx_bytes + self.session_tx_bytes


@dataclass
class NetworkSnapshot:
    timestamp: float
    elapsed_seconds: float
    interfaces: Dict[str, InterfaceDelta]
    total_rx_bytes_sec: float
    total_tx_bytes_sec: float
    total_session_rx_bytes: int
    total_session_tx_bytes: int
    active_interfaces: List[str]
    inactive_interfaces: List[str]
    availability: AvailabilityReport
    alerts: List[AlertEvent] = field(default_factory=list)

    @property
    def total_rate_bytes_sec(self) -> float:
        return self.total_rx_bytes_sec + self.total_tx_bytes_sec

    @property
    def total_session_bytes(self) -> int:
        return self.total_session_rx_bytes + self.total_session_tx_bytes


class NetworkMonitor:
    """
    Periodically polls Linux network interfaces, calculates rates,
    monitors network availability, and triggers threshold alerts.
    """

    WRAP_32_BIT = 4294967296  # 2^32

    def __init__(
        self,
        collector: Optional[NetworkCollector] = None,
        availability_checker: Optional[AvailabilityChecker] = None,
        alerter: Optional[NetworkAlerter] = None,
        interval: float = 1.0,
        availability_check_interval: float = 5.0,
        target_interface: Optional[str] = None,
        include_loopback: bool = False,
    ):
        self.collector = collector or NetworkCollector()
        self.availability_checker = availability_checker or AvailabilityChecker()
        self.alerter = alerter or NetworkAlerter()
        self.interval = max(0.1, interval)
        self.availability_check_interval = max(1.0, availability_check_interval)
        self.target_interface = target_interface
        self.include_loopback = include_loopback

        self._prev_stats: Dict[str, InterfaceStats] = {}
        self._prev_time: Optional[float] = None
        self._initial_stats: Dict[str, InterfaceStats] = {}
        self._cumulative_rx: Dict[str, int] = {}
        self._cumulative_tx: Dict[str, int] = {}
        self._start_time = time.time()

        self._last_availability_time = 0.0
        self._cached_availability = AvailabilityReport(
            is_online=False,
            status="INITIALIZING",
            details="Performing initial network probe...",
        )

        self._running = False

    def _calc_delta_bytes(self, curr: int, prev: int) -> int:
        """
        Computes byte difference between polling intervals,
        correctly handling 32-bit counter rollover or interface driver resets.
        """
        diff = curr - prev
        if diff < 0:
            if prev <= self.WRAP_32_BIT:
                diff = (curr + self.WRAP_32_BIT) - prev
            else:
                diff = curr
        return max(0, diff)

    def _calc_delta(self, curr: int, prev: int, dt: float) -> float:
        """
        Computes metric rate per second, accounting for 32-bit counter wrap.
        """
        if dt <= 0.0001:
            return 0.0
        diff = self._calc_delta_bytes(curr, prev)
        return max(0.0, float(diff) / dt)

    def tick(self, now: Optional[float] = None, dt: Optional[float] = None) -> NetworkSnapshot:
        """
        Performs a single polling cycle. Calculates throughput deltas,
        refreshes network reachability, and evaluates alert thresholds.
        """
        current_time = now if now is not None else time.time()
        perf_now = time.perf_counter()

        # 1. Collect interface stats
        curr_stats = self.collector.collect()

        # 2. Filter interface if requested
        if self.target_interface:
            if self.target_interface in curr_stats:
                curr_stats = {self.target_interface: curr_stats[self.target_interface]}
            else:
                # Interface not found yet (might be down or hotplugged)
                curr_stats = {}

        if not self.include_loopback and not self.target_interface:
            curr_stats = {k: v for k, v in curr_stats.items() if not v.is_loopback}

        # Record initial baseline for cumulative session counting
        for iface, stats in curr_stats.items():
            if iface not in self._initial_stats:
                self._initial_stats[iface] = stats

        # 3. Calculate dt
        if dt is not None:
            effective_dt = max(0.0001, dt)
        elif self._prev_time is not None:
            effective_dt = max(0.0001, perf_now - self._prev_time)
        else:
            effective_dt = self.interval
        self._prev_time = perf_now

        # 4. Check network availability periodically
        if (current_time - self._last_availability_time) >= self.availability_check_interval or self._last_availability_time == 0.0:
            gw = self.collector.get_default_gateway()
            gw_ip = gw[1] if gw else None
            arp_table = self.collector.get_arp_table()
            self._cached_availability = self.availability_checker.check(gateway_ip=gw_ip, arp_table=arp_table)
            self._last_availability_time = current_time

        # 5. Compute deltas & session metrics per interface
        delta_map: Dict[str, InterfaceDelta] = {}
        all_alerts: List[AlertEvent] = []

        total_rx_sec = 0.0
        total_tx_sec = 0.0
        total_session_rx = 0
        total_session_tx = 0
        active_ifaces: List[str] = []
        inactive_ifaces: List[str] = []

        for iface_name, curr in curr_stats.items():
            prev = self._prev_stats.get(iface_name, curr)
            base = self._initial_stats.get(iface_name, curr)

            rx_rate = self._calc_delta(curr.rx_bytes, prev.rx_bytes, effective_dt)
            tx_rate = self._calc_delta(curr.tx_bytes, prev.tx_bytes, effective_dt)
            rx_pkts_rate = self._calc_delta(curr.rx_packets, prev.rx_packets, effective_dt)
            tx_pkts_rate = self._calc_delta(curr.tx_packets, prev.tx_packets, effective_dt)
            rx_errs_rate = self._calc_delta(curr.rx_errs, prev.rx_errs, effective_dt)
            tx_errs_rate = self._calc_delta(curr.tx_errs, prev.tx_errs, effective_dt)

            # Accumulate session cumulative data (resilient to 32-bit wrap and driver resets)
            if iface_name in self._prev_stats:
                diff_rx = self._calc_delta_bytes(curr.rx_bytes, prev.rx_bytes)
                diff_tx = self._calc_delta_bytes(curr.tx_bytes, prev.tx_bytes)
                self._cumulative_rx[iface_name] = self._cumulative_rx.get(iface_name, 0) + diff_rx
                self._cumulative_tx[iface_name] = self._cumulative_tx.get(iface_name, 0) + diff_tx
            else:
                self._cumulative_rx.setdefault(iface_name, 0)
                self._cumulative_tx.setdefault(iface_name, 0)

            session_rx = self._cumulative_rx[iface_name]
            session_tx = self._cumulative_tx[iface_name]

            delta = InterfaceDelta(
                name=iface_name,
                rx_bytes_sec=rx_rate,
                tx_bytes_sec=tx_rate,
                rx_packets_sec=rx_pkts_rate,
                tx_packets_sec=tx_pkts_rate,
                rx_errs_sec=rx_errs_rate,
                tx_errs_sec=tx_errs_rate,
                session_rx_bytes=session_rx,
                session_tx_bytes=session_tx,
                kernel_rx_bytes=curr.rx_bytes,
                kernel_tx_bytes=curr.tx_bytes,
                operstate=curr.operstate,
                carrier=curr.carrier,
                mac_address=curr.mac_address,
                mtu=curr.mtu,
                speed_mbps=curr.speed_mbps,
                ip_addresses=curr.ip_addresses,
                is_up=curr.is_up,
                is_loopback=curr.is_loopback,
            )
            delta_map[iface_name] = delta

            total_rx_sec += rx_rate
            total_tx_sec += tx_rate
            total_session_rx += session_rx
            total_session_tx += session_tx

            if curr.is_up:
                active_ifaces.append(iface_name)
            else:
                inactive_ifaces.append(iface_name)

            # Check thresholds for this interface
            if self.alerter:
                alerts = self.alerter.check_thresholds(
                    interface=iface_name,
                    rx_bytes_sec=rx_rate,
                    tx_bytes_sec=tx_rate,
                    rx_errs_sec=rx_errs_rate,
                    tx_errs_sec=tx_errs_rate,
                    cumulative_rx_bytes=session_rx,
                    cumulative_tx_bytes=session_tx,
                    rx_packets_sec=rx_pkts_rate,
                    tx_packets_sec=tx_pkts_rate,
                    now=current_time,
                )
                all_alerts.extend(alerts)

        # Check aggregate threshold across all interfaces if multiple exist
        if len(delta_map) > 1 and self.alerter and not self.target_interface:
            single_breached = any(
                a.interface != "ALL_INTERFACES" and not a.is_recovery
                for a in all_alerts
            )
            if not single_breached:
                agg_alerts = self.alerter.check_thresholds(
                    interface="ALL_INTERFACES",
                    rx_bytes_sec=total_rx_sec,
                    tx_bytes_sec=total_tx_sec,
                    rx_errs_sec=0.0,
                    tx_errs_sec=0.0,
                    cumulative_rx_bytes=total_session_rx,
                    cumulative_tx_bytes=total_session_tx,
                    now=current_time,
                )
                all_alerts.extend(agg_alerts)

        self._prev_stats = curr_stats

        return NetworkSnapshot(
            timestamp=current_time,
            elapsed_seconds=current_time - self._start_time,
            interfaces=delta_map,
            total_rx_bytes_sec=total_rx_sec,
            total_tx_bytes_sec=total_tx_sec,
            total_session_rx_bytes=total_session_rx,
            total_session_tx_bytes=total_session_tx,
            active_interfaces=active_ifaces,
            inactive_interfaces=inactive_ifaces,
            availability=self._cached_availability,
            alerts=all_alerts,
        )

    def stop(self) -> None:
        """Signals the monitor loop to terminate."""
        self._running = False
