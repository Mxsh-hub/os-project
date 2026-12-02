"""
availability.py - Checks network availability, gateway reachability, and Internet connectivity.
"""

import shutil
import socket
import subprocess
import sys
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class AvailabilityReport:
    is_online: bool
    status: str  # "ONLINE", "DEGRADED", "OFFLINE"
    latency_ms: Optional[float] = None
    target_host: Optional[str] = None
    gateway_ip: Optional[str] = None
    gateway_reachable: bool = False
    details: str = ""
    timestamp: float = field(default_factory=time.time)


class AvailabilityChecker:
    """
    Probes network availability by testing connectivity to default gateway
    and public Internet endpoints (e.g., DNS root/public resolvers on port 53).
    Does not require root or CAP_NET_RAW privileges.
    """

    DEFAULT_PROBE_TARGETS = [
        ("1.1.1.1", 53),      # Cloudflare DNS
        ("8.8.8.8", 53),      # Google DNS
        ("9.9.9.9", 53),      # Quad9 DNS
        ("208.67.222.222", 53) # OpenDNS
    ]

    def __init__(self, probe_targets: Optional[List[Tuple[str, int]]] = None, timeout: float = 1.0):
        self.probe_targets = probe_targets or list(self.DEFAULT_PROBE_TARGETS)
        self.timeout = timeout

    def probe_host(self, host: str, port: int, timeout: Optional[float] = None) -> Tuple[bool, Optional[float]]:
        """
        Attempts a TCP handshake with the target host and port.
        Returns (success: bool, latency_ms: Optional[float]).
        """
        effective_timeout = timeout if timeout is not None else self.timeout
        start = time.perf_counter()
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(effective_timeout)
            sock.connect((host, port))
            latency = (time.perf_counter() - start) * 1000.0
            return True, round(latency, 2)
        except (socket.timeout, OSError):
            return False, None
        finally:
            if sock:
                try:
                    sock.close()
                except Exception:
                    pass

    def probe_gateway(
        self,
        gateway_ip: str,
        timeout: Optional[float] = None,
        arp_ok: bool = False,
        internet_ok: bool = False,
    ) -> bool:
        """
        Checks if the default gateway is responsive.
        Evaluates via:
        1. Confirmed Internet transit (if external probe succeeded via this gateway).
        2. ARP table resolution.
        3. ICMP ping echo.
        4. TCP handshakes on common gateway service ports (53, 80, 443).
        """
        if not gateway_ip:
            return False

        # If Internet connectivity was successfully established through this gateway
        if internet_ok:
            return True

        # If kernel ARP table confirmed active link-layer entry
        if arp_ok:
            return True

        # Try fast ICMP ping
        try:
            if sys.platform.startswith("win32"):
                cmd = ["ping", "-n", "1", "-w", str(int((timeout or 0.5) * 1000)), gateway_ip]
            else:
                cmd = ["ping", "-c", "1", "-W", str(max(1, int(timeout or 1.0))), gateway_ip]
            res = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=(timeout or 0.8) + 0.2,
            )
            if res.returncode == 0:
                return True
        except Exception:
            pass

        # Fallback to TCP connection attempts
        for port in [53, 80, 443]:
            ok, _ = self.probe_host(gateway_ip, port, timeout=timeout or 0.3)
            if ok:
                return True
        return False

    def check(
        self,
        gateway_ip: Optional[str] = None,
        arp_table: Optional[Dict[str, dict]] = None,
    ) -> AvailabilityReport:
        """
        Evaluates overall network availability.
        1. Attempts to reach external probe targets.
        2. If external fails, tests default gateway.
        3. Assigns status: ONLINE, DEGRADED, or OFFLINE.
        """
        now = time.time()
        best_latency: Optional[float] = None
        reached_target: Optional[str] = None

        # Check external connectivity
        for host, port in self.probe_targets:
            success, latency = self.probe_host(host, port, self.timeout)
            if success and latency is not None:
                best_latency = latency
                reached_target = f"{host}:{port}"
                break

        # Check gateway if provided
        gateway_ok = False
        if gateway_ip:
            arp_ok = False
            if arp_table and gateway_ip in arp_table:
                arp_ok = arp_table[gateway_ip].get("complete", False)
            gateway_ok = self.probe_gateway(
                gateway_ip,
                arp_ok=arp_ok,
                internet_ok=(reached_target is not None),
            )

        if reached_target is not None:
            status = "ONLINE"
            details = f"Reachable via {reached_target} (latency {best_latency:.1f}ms)"
            return AvailabilityReport(
                is_online=True,
                status=status,
                latency_ms=best_latency,
                target_host=reached_target,
                gateway_ip=gateway_ip,
                gateway_reachable=gateway_ok,
                details=details,
                timestamp=now,
            )
        elif gateway_ok:
            status = "DEGRADED"
            details = f"Gateway ({gateway_ip}) reachable, but Internet unreachable"
            return AvailabilityReport(
                is_online=False,
                status=status,
                latency_ms=None,
                target_host=None,
                gateway_ip=gateway_ip,
                gateway_reachable=True,
                details=details,
                timestamp=now,
            )
        else:
            status = "OFFLINE"
            details = "No route or external connectivity"
            return AvailabilityReport(
                is_online=False,
                status=status,
                latency_ms=None,
                target_host=None,
                gateway_ip=gateway_ip,
                gateway_reachable=False,
                details=details,
                timestamp=now,
            )
