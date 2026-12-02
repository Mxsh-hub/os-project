"""
main.py - Main entrypoint for the Linux Network Monitor application.
Coordinates data collection, availability probing, threshold alerting,
and terminal display.
"""

import os
import signal
import sys
import time
from typing import Optional

from .collector import NetworkCollector
from .availability import AvailabilityChecker
from .alerter import AlertThresholds, NetworkAlerter, AlertEvent
from .monitor import NetworkMonitor, NetworkSnapshot
from .ui import DashboardRenderer
from .config import parse_config, NetMonConfig
from .mock_proc import MockLinuxProc


class NetMonApplication:
    """Encapsulates the NetMon runtime lifecycle and monitoring loops."""

    def __init__(self, config: NetMonConfig):
        self.config = config
        self.mock_proc: Optional[MockLinuxProc] = None
        self._running = False

        # Validate or fallback Linux procfs
        proc_dev = os.path.join(self.config.proc_path, "net", "dev")
        if not os.path.isfile(proc_dev):
            # Not running on native Linux procfs -> instantiate mock procfs
            self.mock_proc = MockLinuxProc()
            self.config.proc_path = self.mock_proc.proc_path
            self.config.sys_path = self.mock_proc.sys_path
            print(
                f"[NetMon Info] Native /proc/net/dev not found. "
                f"Activated synthetic Linux kernel simulation at: {self.mock_proc.base_dir}",
                file=sys.stderr,
            )

        # 1. Initialize Collector
        self.collector = NetworkCollector(
            proc_path=self.config.proc_path,
            sys_path=self.config.sys_path,
        )

        # 2. Initialize Network Availability Checker
        self.availability_checker = AvailabilityChecker(timeout=1.0)

        # 3. Initialize Alerter with configured thresholds
        thresholds = AlertThresholds(
            total_rate_bytes_sec=self.config.threshold_bytes_sec,
            rx_rate_bytes_sec=self.config.rx_threshold_bytes_sec,
            tx_rate_bytes_sec=self.config.tx_threshold_bytes_sec,
            cumulative_bytes=self.config.quota_bytes,
            packet_rate_sec=self.config.packet_threshold_sec,
            error_rate_sec=self.config.error_threshold_sec,
            cooldown_seconds=self.config.cooldown_seconds,
        )
        self.alerter = NetworkAlerter(
            thresholds=thresholds,
            log_file=self.config.alert_log_file,
            enable_desktop_notify=self.config.enable_desktop_notify,
            enable_bell=self.config.enable_bell,
        )

        # 4. Initialize Monitor
        self.monitor = NetworkMonitor(
            collector=self.collector,
            availability_checker=self.availability_checker,
            alerter=self.alerter,
            interval=self.config.interval,
            target_interface=self.config.target_interface,
            include_loopback=self.config.include_loopback,
        )

        # 5. Initialize UI Renderer
        self.renderer = DashboardRenderer(color_enabled=not self.config.no_color)

    def _setup_signal_handlers(self) -> None:
        def _handle_exit(sig, frame):
            self._running = False

        signal.signal(signal.SIGINT, _handle_exit)
        signal.signal(signal.SIGTERM, _handle_exit)

    def run(self) -> int:
        """Starts the monitoring process according to the selected display mode."""
        self._setup_signal_handlers()
        self._running = True

        mode = self.config.display_mode

        # Interactive Web Frontend Application
        if mode == "web" or getattr(self.config, "web", False):
            self.cleanup()
            from .web import run_web_server
            return run_web_server(
                self.config,
                host=getattr(self.config, "web_host", "127.0.0.1"),
                port=getattr(self.config, "web_port", 8080),
                open_browser=getattr(self.config, "open_browser", True),
            )

        # Native Desktop GUI Application
        if mode == "gui" or getattr(self.config, "gui", False):
            self.cleanup()
            from .gui import run_gui_app
            return run_gui_app(self.config)

        # Snapshot / Once mode (or count == 1)
        if mode == "once" or self.config.count == 1:
            # First tick establishes baseline
            self.monitor.tick()
            time.sleep(min(0.3, self.config.interval))
            snapshot = self.monitor.tick()
            if mode == "json":
                print(self.renderer.to_json(snapshot))
            elif mode == "stream":
                print(self.renderer.render_stream_line(snapshot))
            else:
                print(self.renderer.render(snapshot, self.alerter))
            self.cleanup()
            return 0

        # Continuous loops
        iterations = 0
        last_rx_sim = 52428800
        last_tx_sim = 26214400

        try:
            # Baseline tick
            self.monitor.tick()

            while self._running:
                time.sleep(self.config.interval)
                if not self._running:
                    break

                # If running on mock_proc, simulate dynamic traffic variations
                if self.mock_proc:
                    # Alternating bursts to trigger alerts if needed
                    traffic_factor = 1.0
                    if (iterations % 6) in [3, 4]:
                        traffic_factor = 15.0  # Burst to cross 10 MB/s threshold
                    last_rx_sim += int(1024 * 1024 * 1.2 * traffic_factor)
                    last_tx_sim += int(1024 * 512 * traffic_factor)
                    self.mock_proc.write_dev_stats({
                        "lo": (1024000, 1000, 0, 0, 0, 0, 0, 0, 1024000, 1000, 0, 0, 0, 0, 0, 0),
                        "eth0": (last_rx_sim, 45000 + iterations * 100, 0, 0, 0, 0, 0, 0,
                                 last_tx_sim, 22000 + iterations * 50, 0, 0, 0, 0, 0, 0),
                        "wlan0": (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                    })

                snapshot = self.monitor.tick()
                iterations += 1

                if mode == "dashboard":
                    self.renderer.clear_screen()
                    print(self.renderer.render(snapshot, self.alerter), flush=True)
                elif mode == "stream":
                    print(self.renderer.render_stream_line(snapshot), flush=True)
                elif mode == "json":
                    print(self.renderer.to_json(snapshot), flush=True)

                if self.config.count > 0 and iterations >= self.config.count:
                    break

        except KeyboardInterrupt:
            pass
        finally:
            self.cleanup()

        # Print friendly shutdown message
        if mode == "dashboard":
            print("\n[NetMon] Monitor stopped. Summary logged. Have a great day!")
        return 0

    def cleanup(self) -> None:
        if self.mock_proc:
            self.mock_proc.cleanup()


def main(argv: Optional[list] = None) -> int:
    config = parse_config(argv)
    if config.web or config.display_mode == "web":
        from .web import run_web_server
        return run_web_server(
            config,
            host=getattr(config, "web_host", "127.0.0.1"),
            port=getattr(config, "web_port", 8080),
            open_browser=getattr(config, "open_browser", True),
        )
    if config.gui or config.display_mode == "gui":
        from .gui import run_gui_app
        return run_gui_app(config)
    app = NetMonApplication(config)
    return app.run()


if __name__ == "__main__":
    sys.exit(main())
