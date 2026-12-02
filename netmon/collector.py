"""
collector.py - Gathers network interface statistics from Linux kernel filesystems.
Primarily parses /proc/net/dev, /sys/class/net, and /proc/net/route.
"""

import os
import sys
import socket
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple


@dataclass
class InterfaceStats:
    name: str
    rx_bytes: int = 0
    rx_packets: int = 0
    rx_errs: int = 0
    rx_drop: int = 0
    rx_fifo: int = 0
    rx_frame: int = 0
    rx_compressed: int = 0
    rx_multicast: int = 0

    tx_bytes: int = 0
    tx_packets: int = 0
    tx_errs: int = 0
    tx_drop: int = 0
    tx_fifo: int = 0
    tx_colls: int = 0
    tx_carrier: int = 0
    tx_compressed: int = 0

    operstate: str = "unknown"
    carrier: Optional[bool] = None
    mac_address: Optional[str] = None
    mtu: Optional[int] = None
    speed_mbps: Optional[int] = None
    ip_addresses: List[str] = field(default_factory=list)
    flags: int = 0

    @property
    def is_up(self) -> bool:
        """
        Determines whether the interface is actively up.
        Checks operstate ('up') or IFF_UP flag (0x1).
        """
        if self.operstate.lower() == "up":
            return True
        if self.flags & 0x1:  # IFF_UP
            return True
        # If carrier is explicitly active and not down
        if self.carrier is True and self.operstate.lower() != "down":
            return True
        return False

    @property
    def is_loopback(self) -> bool:
        """Returns True if the interface is loopback."""
        return self.name == "lo" or (self.flags & 0x8 != 0)  # IFF_LOOPBACK


class NetworkCollector:
    """
    Collects interface metrics and status from the Linux kernel.
    Accepts custom proc_path and sys_path for testing or non-standard mountpoints.
    """

    def __init__(self, proc_path: str = "/proc", sys_path: str = "/sys/class/net"):
        self.proc_path = proc_path
        self.sys_path = sys_path

    def is_linux_proc_available(self) -> bool:
        """Checks if /proc/net/dev is accessible."""
        dev_file = os.path.join(self.proc_path, "net", "dev")
        return os.path.isfile(dev_file) and os.access(dev_file, os.R_OK)

    def parse_proc_net_dev(self) -> Dict[str, InterfaceStats]:
        """
        Parses /proc/net/dev and returns a dictionary of interface statistics.
        Format of /proc/net/dev:
        Inter-|   Receive                                                |  Transmit
         face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
            lo: 1234567   123    0    0    0     0          0         0  1234567   123    0    0    0     0       0          0
        """
        dev_file = os.path.join(self.proc_path, "net", "dev")
        if not os.path.isfile(dev_file):
            raise FileNotFoundError(f"Kernel file not found: {dev_file}")

        stats_map: Dict[str, InterfaceStats] = {}

        with open(dev_file, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()

        # Lines 0 and 1 are header lines
        for line in lines[2:]:
            line = line.strip()
            if not line or ":" not in line:
                continue

            iface_part, data_part = line.split(":", 1)
            iface_name = iface_part.strip()
            values = data_part.split()

            if len(values) < 16:
                # Handle truncated or legacy line
                values = values + ["0"] * (16 - len(values))

            try:
                nums = [int(v) for v in values[:16]]
            except ValueError:
                continue

            stats = InterfaceStats(
                name=iface_name,
                rx_bytes=nums[0],
                rx_packets=nums[1],
                rx_errs=nums[2],
                rx_drop=nums[3],
                rx_fifo=nums[4],
                rx_frame=nums[5],
                rx_compressed=nums[6],
                rx_multicast=nums[7],
                tx_bytes=nums[8],
                tx_packets=nums[9],
                tx_errs=nums[10],
                tx_drop=nums[11],
                tx_fifo=nums[12],
                tx_colls=nums[13],
                tx_carrier=nums[14],
                tx_compressed=nums[15],
            )
            stats_map[iface_name] = stats

        return stats_map

    def enrich_from_sysfs(self, stats_map: Dict[str, InterfaceStats]) -> None:
        """
        Enriches interface statistics with operational state, carrier, MAC address,
        MTU, flags, and speed from /sys/class/net/<iface>.
        """
        for iface_name, stats in stats_map.items():
            iface_dir = os.path.join(self.sys_path, iface_name)
            if not os.path.isdir(iface_dir):
                continue

            # Read operstate ('up', 'down', 'unknown', 'dormant', etc.)
            operstate_file = os.path.join(iface_dir, "operstate")
            if os.path.isfile(operstate_file):
                try:
                    with open(operstate_file, "r", encoding="utf-8") as f:
                        stats.operstate = f.read().strip()
                except OSError:
                    pass

            # Read carrier (1 or 0)
            carrier_file = os.path.join(iface_dir, "carrier")
            if os.path.isfile(carrier_file):
                try:
                    with open(carrier_file, "r", encoding="utf-8") as f:
                        val = f.read().strip()
                        stats.carrier = (val == "1")
                except OSError:
                    stats.carrier = False

            # Read MAC address
            addr_file = os.path.join(iface_dir, "address")
            if os.path.isfile(addr_file):
                try:
                    with open(addr_file, "r", encoding="utf-8") as f:
                        addr = f.read().strip()
                        if addr and addr != "00:00:00:00:00:00":
                            stats.mac_address = addr
                except OSError:
                    pass

            # Read MTU
            mtu_file = os.path.join(iface_dir, "mtu")
            if os.path.isfile(mtu_file):
                try:
                    with open(mtu_file, "r", encoding="utf-8") as f:
                        stats.mtu = int(f.read().strip())
                except (OSError, ValueError):
                    pass

            # Read flags
            flags_file = os.path.join(iface_dir, "flags")
            if os.path.isfile(flags_file):
                try:
                    with open(flags_file, "r", encoding="utf-8") as f:
                        stats.flags = int(f.read().strip(), 16)
                except (OSError, ValueError):
                    pass

            # Read speed (Mbps)
            speed_file = os.path.join(iface_dir, "speed")
            if os.path.isfile(speed_file):
                try:
                    with open(speed_file, "r", encoding="utf-8") as f:
                        speed = int(f.read().strip())
                        if speed > 0:
                            stats.speed_mbps = speed
                except (OSError, ValueError):
                    pass

            # Populate IP addresses
            stats.ip_addresses = self._get_interface_ips(iface_name)

    def _get_interface_ips(self, iface_name: str) -> List[str]:
        """
        Retrieves IP addresses for the given interface using ioctl on Linux,
        simulated sysfs files, or fallback sockets.
        """
        ips = []
        # Check simulated sysfs ip_address file (for mock proc and test environments)
        ip_file = os.path.join(self.sys_path, iface_name, "ip_address")
        if os.path.isfile(ip_file):
            try:
                with open(ip_file, "r", encoding="utf-8") as f:
                    for line in f:
                        addr = line.strip()
                        if addr and addr not in ips:
                            ips.append(addr)
            except OSError:
                pass
        if ips:
            return ips

        if sys.platform.startswith("linux"):
            try:
                import fcntl
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    # SIOCGIFADDR = 0x8915
                    ifreq = struct.pack("256s", iface_name[:15].encode("utf-8"))
                    res = fcntl.ioctl(s.fileno(), 0x8915, ifreq)
                    ip = socket.inet_ntoa(res[20:24])
                    if ip and ip != "0.0.0.0":
                        ips.append(ip)
                finally:
                    s.close()
            except Exception:
                pass

        return ips

    def collect(self) -> Dict[str, InterfaceStats]:
        """
        High-level collection method: parses /proc/net/dev and enriches with /sys/class/net.
        """
        stats_map = self.parse_proc_net_dev()
        self.enrich_from_sysfs(stats_map)
        return stats_map

    def get_default_gateway(self) -> Optional[Tuple[str, str]]:
        """
        Parses /proc/net/route (IPv4) or /proc/net/ipv6_route (IPv6 fallback)
        to find the default gateway.
        Returns tuple (interface_name, gateway_ip) or None if no default route exists.
        """
        # 1. Try IPv4 /proc/net/route
        route_file = os.path.join(self.proc_path, "net", "route")
        if os.path.isfile(route_file):
            try:
                with open(route_file, "r", encoding="utf-8", errors="replace") as f:
                    lines = f.readlines()

                for line in lines[1:]:
                    parts = line.strip().split()
                    if len(parts) >= 3:
                        iface = parts[0]
                        dest = parts[1]
                        gateway_hex = parts[2]

                        # Default route has destination 00000000
                        if dest == "00000000" and gateway_hex != "00000000":
                            try:
                                # Gateway is stored in little-endian hex format
                                gateway_int = int(gateway_hex, 16)
                                gateway_bytes = struct.pack("<L", gateway_int)
                                gateway_ip = socket.inet_ntoa(gateway_bytes)
                                return iface, gateway_ip
                            except Exception:
                                continue
            except Exception:
                pass

        # 2. Try IPv6 /proc/net/ipv6_route fallback
        ipv6_route_file = os.path.join(self.proc_path, "net", "ipv6_route")
        if os.path.isfile(ipv6_route_file):
            try:
                with open(ipv6_route_file, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        parts = line.strip().split()
                        # Format: dst_ip dst_prefix src_ip src_prefix next_hop metric ref cnt flags iface
                        if len(parts) >= 10:
                            dst_prefix = parts[1]
                            next_hop_hex = parts[4]
                            iface = parts[9]
                            if dst_prefix == "00" and next_hop_hex != "00000000000000000000000000000000":
                                try:
                                    gw_bytes = bytes.fromhex(next_hop_hex)
                                    gw_ip = socket.inet_ntop(socket.AF_INET6, gw_bytes)
                                    return iface, gw_ip
                                except Exception:
                                    continue
            except Exception:
                pass

        return None

    def get_arp_table(self) -> Dict[str, dict]:
        """
        Parses /proc/net/arp to inspect neighbor resolution.
        Returns dictionary mapping IP address to { 'mac': str, 'device': str, 'complete': bool }.
        """
        arp_file = os.path.join(self.proc_path, "net", "arp")
        arp_map: Dict[str, dict] = {}
        if not os.path.isfile(arp_file):
            return arp_map

        try:
            with open(arp_file, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
            # Header: IP address HW type Flags HW address Mask Device
            for line in lines[1:]:
                parts = line.strip().split()
                if len(parts) >= 6:
                    ip = parts[0]
                    flags = int(parts[2], 16) if parts[2].startswith("0x") else int(parts[2])
                    mac = parts[3]
                    device = parts[5]
                    # ATF_COM (0x2) indicates completed ARP resolution
                    arp_map[ip] = {
                        "mac": mac,
                        "device": device,
                        "complete": bool(flags & 0x2),
                    }
        except Exception:
            pass
        return arp_map
