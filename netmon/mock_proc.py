"""
mock_proc.py - Creates and maintains a simulated Linux /proc and /sys filesystem.
Used for unit testing, CI pipelines, and cross-platform demonstration.
"""

import os
import shutil
import tempfile
import time


class MockLinuxProc:
    """
    Creates a temporary directory populated with standard Linux /proc/net/dev,
    /proc/net/route, and /sys/class/net files for testing and non-Linux hosts.
    """

    def __init__(self, base_dir: str = None):
        if base_dir:
            self.base_dir = base_dir
            self._cleanup_needed = False
        else:
            self.base_dir = tempfile.mkdtemp(prefix="mock_proc_")
            self._cleanup_needed = True

        self.proc_path = os.path.join(self.base_dir, "proc")
        self.sys_path = os.path.join(self.base_dir, "sys", "class", "net")

        self.proc_net = os.path.join(self.proc_path, "net")
        os.makedirs(self.proc_net, exist_ok=True)
        os.makedirs(self.sys_path, exist_ok=True)

        self._setup_initial_files()

    def _setup_initial_files(self) -> None:
        # Create initial /proc/net/route with a default gateway
        # 192.168.1.1 in hex little-endian is 0101A8C0
        route_content = (
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n"
            "eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
            "eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n"
        )
        with open(os.path.join(self.proc_net, "route"), "w", encoding="utf-8") as f:
            f.write(route_content)

        # Create initial /proc/net/arp with neighbor table
        arp_content = (
            "IP address       HW type     Flags       HW address            Mask     Device\n"
            "192.168.1.1     0x1         0x2         52:54:00:12:34:56     *        eth0\n"
        )
        with open(os.path.join(self.proc_net, "arp"), "w", encoding="utf-8") as f:
            f.write(arp_content)

        # Create initial /proc/net/ipv6_route
        # Default route ::/0 via fe80::1
        ipv6_route_content = (
            "00000000000000000000000000000000 00 00000000000000000000000000000000 00 "
            "fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n"
        )
        with open(os.path.join(self.proc_net, "ipv6_route"), "w", encoding="utf-8") as f:
            f.write(ipv6_route_content)

        # Setup interface sysfs directories
        self.add_interface(
            name="eth0",
            operstate="up",
            carrier=True,
            mac="52:54:00:12:34:56",
            mtu=1500,
            speed=1000,
            flags=0x1003,  # IFF_UP | IFF_BROADCAST | IFF_MULTICAST
            ip="192.168.1.105",
        )
        self.add_interface(
            name="wlan0",
            operstate="down",
            carrier=False,
            mac="a0:b1:c2:d3:e4:f5",
            mtu=1500,
            speed=None,
            flags=0x1002,
        )
        self.add_interface(
            name="lo",
            operstate="up",
            carrier=True,
            mac="00:00:00:00:00:00",
            mtu=65536,
            speed=None,
            flags=0x1049,  # IFF_UP | IFF_LOOPBACK | IFF_RUNNING
            ip="127.0.0.1",
        )

        # Write initial /proc/net/dev
        self.write_dev_stats({
            "lo": (1024000, 1000, 0, 0, 0, 0, 0, 0, 1024000, 1000, 0, 0, 0, 0, 0, 0),
            "eth0": (52428800, 45000, 0, 0, 0, 0, 0, 0, 26214400, 22000, 0, 0, 0, 0, 0, 0),
            "wlan0": (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        })

    def add_interface(
        self,
        name: str,
        operstate: str = "up",
        carrier: bool = True,
        mac: str = "00:00:00:00:00:00",
        mtu: int = 1500,
        speed: int = None,
        flags: int = 0x1003,
        ip: str = None,
    ) -> None:
        iface_dir = os.path.join(self.sys_path, name)
        os.makedirs(iface_dir, exist_ok=True)

        with open(os.path.join(iface_dir, "operstate"), "w", encoding="utf-8") as f:
            f.write(f"{operstate}\n")

        with open(os.path.join(iface_dir, "carrier"), "w", encoding="utf-8") as f:
            f.write("1\n" if carrier else "0\n")

        with open(os.path.join(iface_dir, "address"), "w", encoding="utf-8") as f:
            f.write(f"{mac}\n")

        with open(os.path.join(iface_dir, "mtu"), "w", encoding="utf-8") as f:
            f.write(f"{mtu}\n")

        with open(os.path.join(iface_dir, "flags"), "w", encoding="utf-8") as f:
            f.write(f"0x{flags:x}\n")

        if speed is not None:
            with open(os.path.join(iface_dir, "speed"), "w", encoding="utf-8") as f:
                f.write(f"{speed}\n")

        if ip:
            with open(os.path.join(iface_dir, "ip_address"), "w", encoding="utf-8") as f:
                f.write(f"{ip}\n")

    def write_dev_stats(self, stats: dict) -> None:
        """
        Writes stats dictionary to /proc/net/dev.
        stats format: { 'iface_name': (rx_bytes, rx_pkts, ..., tx_bytes, tx_pkts, ...) }
        """
        lines = [
            "Inter-|   Receive                                                |  Transmit\n",
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
        ]
        for iface, vals in stats.items():
            vals_str = " ".join(f"{v:>8}" for v in vals)
            lines.append(f"{iface:>6}: {vals_str}\n")

        with open(os.path.join(self.proc_net, "dev"), "w", encoding="utf-8") as f:
            f.writelines(lines)

    def cleanup(self) -> None:
        if self._cleanup_needed and os.path.isdir(self.base_dir):
            try:
                shutil.rmtree(self.base_dir)
            except Exception:
                pass
