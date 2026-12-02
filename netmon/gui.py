"""
gui.py - Native Desktop GUI Application for Linux Network Monitor (netmon).
Built with Python's standard Tkinter/ttk libraries.
Monitors network interfaces, displays live RX/TX throughput, draws real-time charts,
shows active interfaces, evaluates network availability, and alerts on threshold breaches.
"""

import collections
import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional

try:
    import tkinter as tk
    from tkinter import ttk, messagebox
    TK_AVAILABLE = True
except ImportError:
    TK_AVAILABLE = False

from .collector import NetworkCollector
from .availability import AvailabilityChecker
from .alerter import AlertThresholds, NetworkAlerter, AlertEvent, format_bytes
from .monitor import NetworkMonitor, NetworkSnapshot
from .config import parse_config, parse_size_string, NetMonConfig
from .mock_proc import MockLinuxProc


class NetMonDesktopApp:
    """Tkinter-based Native Desktop Application for NetMon."""

    def __init__(self, root: "tk.Tk", config: NetMonConfig):
        self.root = root
        self.config = config
        self.mock_proc: Optional[MockLinuxProc] = None
        self._running = True

        # Setup procfs or mock
        proc_dev = os.path.join(self.config.proc_path, "net", "dev")
        if not os.path.isfile(proc_dev):
            self.mock_proc = MockLinuxProc()
            self.config.proc_path = self.mock_proc.proc_path
            self.config.sys_path = self.mock_proc.sys_path

        # Core NetMon components
        self.collector = NetworkCollector(
            proc_path=self.config.proc_path,
            sys_path=self.config.sys_path,
        )
        self.availability_checker = AvailabilityChecker(timeout=1.0)
        thresholds = AlertThresholds(
            total_rate_bytes_sec=self.config.threshold_bytes_sec,
            rx_rate_bytes_sec=self.config.rx_threshold_bytes_sec,
            tx_rate_bytes_sec=self.config.tx_threshold_bytes_sec,
            cumulative_bytes=self.config.quota_bytes,
            cooldown_seconds=self.config.cooldown_seconds,
        )
        self.alerter = NetworkAlerter(
            thresholds=thresholds,
            log_file=self.config.alert_log_file,
            enable_desktop_notify=self.config.enable_desktop_notify,
            enable_bell=self.config.enable_bell,
        )
        self.monitor = NetworkMonitor(
            collector=self.collector,
            availability_checker=self.availability_checker,
            alerter=self.alerter,
            interval=self.config.interval,
            target_interface=self.config.target_interface,
            include_loopback=self.config.include_loopback,
        )

        self.history: collections.deque = collections.deque(maxlen=60)
        self.is_paused = False
        self.simulate_burst_ticks = 0
        self._sim_rx_accum = 52428800
        self._sim_tx_accum = 26214400

        self._setup_window()
        self._create_widgets()
        self._schedule_tick()

    def _setup_window(self) -> None:
        self.root.title("Linux Network Monitor (netmon)")
        self.root.geometry("960x680")
        self.root.minsize(780, 520)

        # Style configurations
        self.style = ttk.Style()
        try:
            self.style.theme_use("clam")
        except Exception:
            pass

        self.root.configure(bg="#0f172a")

    def _create_widgets(self) -> None:
        # Header banner
        header = tk.Frame(self.root, bg="#1e293b", height=50)
        header.pack(fill="x", side="top")

        title_lbl = tk.Label(
            header,
            text="⚡ NETMON // Linux Network Monitor",
            font=("Segoe UI", 12, "bold"),
            fg="#00d2ff",
            bg="#1e293b",
            padx=12,
            pady=8,
        )
        title_lbl.pack(side="left")

        self.avail_lbl = tk.Label(
            header,
            text="● ONLINE",
            font=("Segoe UI", 10, "bold"),
            fg="#10b981",
            bg="#1e293b",
            padx=12,
        )
        self.avail_lbl.pack(side="right")

        # Top KPI Cards
        kpi_frame = tk.Frame(self.root, bg="#0f172a", pady=10, padx=12)
        kpi_frame.pack(fill="x")

        # RX Card
        rx_box = tk.LabelFrame(kpi_frame, text=" Download (RX) ", fg="#94a3b8", bg="#1e293b", font=("Segoe UI", 9, "bold"), padx=10, pady=8)
        rx_box.pack(side="left", expand=True, fill="both", padx=4)
        self.rx_val_lbl = tk.Label(rx_box, text="0.00 B/s", font=("Consolas", 16, "bold"), fg="#00d2ff", bg="#1e293b")
        self.rx_val_lbl.pack(anchor="w")
        self.rx_sub_lbl = tk.Label(rx_box, text="Session: 0.00 B", font=("Segoe UI", 8), fg="#94a3b8", bg="#1e293b")
        self.rx_sub_lbl.pack(anchor="w")

        # TX Card
        tx_box = tk.LabelFrame(kpi_frame, text=" Upload (TX) ", fg="#94a3b8", bg="#1e293b", font=("Segoe UI", 9, "bold"), padx=10, pady=8)
        tx_box.pack(side="left", expand=True, fill="both", padx=4)
        self.tx_val_lbl = tk.Label(tx_box, text="0.00 B/s", font=("Consolas", 16, "bold"), fg="#e040fb", bg="#1e293b")
        self.tx_val_lbl.pack(anchor="w")
        self.tx_sub_lbl = tk.Label(tx_box, text="Session: 0.00 B", font=("Segoe UI", 8), fg="#94a3b8", bg="#1e293b")
        self.tx_sub_lbl.pack(anchor="w")

        # Total Card
        total_box = tk.LabelFrame(kpi_frame, text=" Total Bandwidth ", fg="#94a3b8", bg="#1e293b", font=("Segoe UI", 9, "bold"), padx=10, pady=8)
        total_box.pack(side="left", expand=True, fill="both", padx=4)
        self.total_val_lbl = tk.Label(total_box, text="0.00 B/s", font=("Consolas", 16, "bold"), fg="#ffffff", bg="#1e293b")
        self.total_val_lbl.pack(anchor="w")
        self.total_sub_lbl = tk.Label(total_box, text="Limit: 10.00 MB/s", font=("Segoe UI", 8), fg="#94a3b8", bg="#1e293b")
        self.total_sub_lbl.pack(anchor="w")

        # Gateway Card
        gw_box = tk.LabelFrame(kpi_frame, text=" Network Health ", fg="#94a3b8", bg="#1e293b", font=("Segoe UI", 9, "bold"), padx=10, pady=8)
        gw_box.pack(side="left", expand=True, fill="both", padx=4)
        self.gw_val_lbl = tk.Label(gw_box, text="ONLINE", font=("Consolas", 14, "bold"), fg="#10b981", bg="#1e293b")
        self.gw_val_lbl.pack(anchor="w")
        self.gw_sub_lbl = tk.Label(gw_box, text="Gateway: 192.168.1.1", font=("Segoe UI", 8), fg="#94a3b8", bg="#1e293b")
        self.gw_sub_lbl.pack(anchor="w")

        # Alert Banner
        self.alert_frame = tk.Frame(self.root, bg="#ef4444", pady=4, padx=10)
        self.alert_lbl = tk.Label(self.alert_frame, text="THRESHOLD BREACH DETECTED", font=("Segoe UI", 9, "bold"), fg="#ffffff", bg="#ef4444")
        self.alert_lbl.pack(side="left")

        # Tabs Notebook
        self.notebook = ttk.Notebook(self.root)
        self.notebook.pack(fill="both", expand=True, padx=12, pady=6)

        # Tab 1: Live Chart
        tab_chart = tk.Frame(self.notebook, bg="#1e293b")
        self.notebook.add(tab_chart, text=" Real-Time Chart ")
        self.chart_canvas = tk.Canvas(tab_chart, bg="#111827", highlightthickness=0)
        self.chart_canvas.pack(fill="both", expand=True, padx=8, pady=8)
        self.chart_canvas.bind("<Configure>", lambda e: self._draw_chart())

        # Tab 2: Interfaces
        tab_ifaces = tk.Frame(self.notebook, bg="#1e293b")
        self.notebook.add(tab_ifaces, text=" Network Interfaces ")
        cols = ("Interface", "State", "IP Address", "MAC Address", "Speed", "RX Rate", "TX Rate", "Session RX", "Session TX")
        self.iface_tree = ttk.Treeview(tab_ifaces, columns=cols, show="headings", height=12)
        for c in cols:
            self.iface_tree.heading(c, text=c)
            self.iface_tree.column(c, width=95, anchor="center")
        self.iface_tree.column("Interface", width=80, anchor="w")
        self.iface_tree.column("MAC Address", width=120)
        self.iface_tree.pack(fill="both", expand=True, padx=8, pady=8)

        # Tab 3: Alerts Log
        tab_alerts = tk.Frame(self.notebook, bg="#1e293b")
        self.notebook.add(tab_alerts, text=" Threshold Alerts ")
        alert_cols = ("Time", "Severity", "Interface", "Metric", "Value", "Threshold", "Message")
        self.alerts_tree = ttk.Treeview(tab_alerts, columns=alert_cols, show="headings", height=12)
        for c in alert_cols:
            self.alerts_tree.heading(c, text=c)
            self.alerts_tree.column(c, width=100, anchor="center")
        self.alerts_tree.column("Message", width=260, anchor="w")
        self.alerts_tree.pack(fill="both", expand=True, padx=8, pady=8)

        # Tab 4: Settings & Thresholds
        tab_cfg = tk.Frame(self.notebook, bg="#1e293b", padx=16, pady=16)
        self.notebook.add(tab_cfg, text=" Settings & Thresholds ")

        row = 0
        tk.Label(tab_cfg, text="Total Bandwidth Threshold:", fg="#ffffff", bg="#1e293b", font=("Segoe UI", 9)).grid(row=row, column=0, sticky="w", pady=6)
        self.entry_thresh = tk.Entry(tab_cfg, font=("Consolas", 10), width=18)
        init_t = format_bytes(self.alerter.thresholds.total_rate_bytes_sec, is_rate=True).strip().replace(" ", "") if self.alerter.thresholds.total_rate_bytes_sec else "none"
        self.entry_thresh.insert(0, init_t)
        self.entry_thresh.grid(row=row, column=1, sticky="w", padx=10)

        row += 1
        tk.Label(tab_cfg, text="Download (RX) Limit:", fg="#ffffff", bg="#1e293b", font=("Segoe UI", 9)).grid(row=row, column=0, sticky="w", pady=6)
        self.entry_rx = tk.Entry(tab_cfg, font=("Consolas", 10), width=18)
        if self.alerter.thresholds.rx_rate_bytes_sec:
            self.entry_rx.insert(0, format_bytes(self.alerter.thresholds.rx_rate_bytes_sec, is_rate=True).strip().replace(" ", ""))
        self.entry_rx.grid(row=row, column=1, sticky="w", padx=10)

        row += 1
        tk.Label(tab_cfg, text="Upload (TX) Limit:", fg="#ffffff", bg="#1e293b", font=("Segoe UI", 9)).grid(row=row, column=0, sticky="w", pady=6)
        self.entry_tx = tk.Entry(tab_cfg, font=("Consolas", 10), width=18)
        if self.alerter.thresholds.tx_rate_bytes_sec:
            self.entry_tx.insert(0, format_bytes(self.alerter.thresholds.tx_rate_bytes_sec, is_rate=True).strip().replace(" ", ""))
        self.entry_tx.grid(row=row, column=1, sticky="w", padx=10)

        row += 1
        tk.Label(tab_cfg, text="Session Quota Limit:", fg="#ffffff", bg="#1e293b", font=("Segoe UI", 9)).grid(row=row, column=0, sticky="w", pady=6)
        self.entry_quota = tk.Entry(tab_cfg, font=("Consolas", 10), width=18)
        if self.alerter.thresholds.cumulative_bytes:
            self.entry_quota.insert(0, format_bytes(self.alerter.thresholds.cumulative_bytes).strip().replace(" ", ""))
        self.entry_quota.grid(row=row, column=1, sticky="w", padx=10)

        row += 1
        btn_apply = tk.Button(tab_cfg, text="Apply Thresholds", bg="#00d2ff", fg="#000000", font=("Segoe UI", 9, "bold"), padx=10, command=self._apply_settings)
        btn_apply.grid(row=row, column=1, sticky="w", pady=12, padx=10)

        # Bottom Action Bar
        actions = tk.Frame(self.root, bg="#0f172a", pady=6, padx=12)
        actions.pack(fill="x", side="bottom")

        self.btn_spike = tk.Button(actions, text="⚡ Simulate Traffic Spike", bg="#dc2626", fg="#ffffff", font=("Segoe UI", 9, "bold"), padx=8, command=self._trigger_spike)
        self.btn_spike.pack(side="left", padx=4)

        self.btn_pause = tk.Button(actions, text="⏸ Pause Monitoring", bg="#334155", fg="#ffffff", font=("Segoe UI", 9), padx=8, command=self._toggle_pause)
        self.btn_pause.pack(side="left", padx=4)

        self.btn_clear = tk.Button(actions, text="Clear Alerts", bg="#334155", fg="#ffffff", font=("Segoe UI", 9), padx=8, command=self._clear_alerts)
        self.btn_clear.pack(side="left", padx=4)

        self.lbl_status = tk.Label(actions, text="Monitoring active...", font=("Segoe UI", 8), fg="#64748b", bg="#0f172a")
        self.lbl_status.pack(side="right", padx=8)

    def _apply_settings(self, show_dialog: bool = True) -> None:
        try:
            t_str = self.entry_thresh.get().strip()
            rx_str = self.entry_rx.get().strip()
            tx_str = self.entry_tx.get().strip()
            q_str = self.entry_quota.get().strip()

            if t_str.lower() in ["none", "off", "disable", "disabled"]:
                self.alerter.thresholds.total_rate_bytes_sec = None
            elif t_str:
                self.alerter.thresholds.total_rate_bytes_sec = parse_size_string(t_str)

            if rx_str.lower() in ["none", "off", "disable", "disabled"]:
                self.alerter.thresholds.rx_rate_bytes_sec = None
            elif rx_str:
                self.alerter.thresholds.rx_rate_bytes_sec = parse_size_string(rx_str)

            if tx_str.lower() in ["none", "off", "disable", "disabled"]:
                self.alerter.thresholds.tx_rate_bytes_sec = None
            elif tx_str:
                self.alerter.thresholds.tx_rate_bytes_sec = parse_size_string(tx_str)

            if q_str.lower() in ["none", "off", "disable", "disabled"]:
                self.alerter.thresholds.cumulative_bytes = None
            elif q_str:
                self.alerter.thresholds.cumulative_bytes = parse_size_string(q_str)

            t = self.alerter.thresholds.total_rate_bytes_sec
            thresh_str = format_bytes(t, is_rate=True) if t else "Disabled"
            self.total_sub_lbl.config(text=f"Limit: {thresh_str.strip()}")
            if show_dialog:
                try:
                    messagebox.showinfo("NetMon", "Thresholds updated successfully!")
                except Exception:
                    pass
        except Exception as err:
            if show_dialog:
                try:
                    messagebox.showerror("Error", f"Failed to parse thresholds: {err}")
                except Exception:
                    pass

    def _trigger_spike(self) -> None:
        self.simulate_burst_ticks = 4
        # Add test alert event
        ev = AlertEvent(
            timestamp=time.time(),
            interface=self.config.target_interface or "eth0",
            metric_name="Total Bandwidth (Spike Test)",
            current_value=25.0 * 1024 * 1024,
            threshold_value=self.alerter.thresholds.total_rate_bytes_sec or 10.0 * 1024 * 1024,
            unit="MB/s",
            severity="CRITICAL",
            message="Simulated traffic spike (25 MB/s) exceeded alert threshold!",
        )
        self.alerter._dispatch_alert(ev)
        self._append_alert_row(ev)
        self.lbl_status.config(text="Simulated spike active!", fg="#ef4444")

    def _toggle_pause(self) -> None:
        self.is_paused = not self.is_paused
        if self.is_paused:
            self.btn_pause.config(text="▶ Resume Monitoring", bg="#16a34a")
            self.lbl_status.config(text="Monitoring paused")
        else:
            self.btn_pause.config(text="⏸ Pause Monitoring", bg="#334155")
            self.lbl_status.config(text="Monitoring active")

    def _clear_alerts(self) -> None:
        self.alerter.recent_alerts.clear()
        for item in self.alerts_tree.get_children():
            self.alerts_tree.delete(item)
        self.alert_frame.pack_forget()

    def _append_alert_row(self, ev: AlertEvent) -> None:
        t_str = time.strftime("%H:%M:%S", time.localtime(ev.timestamp))
        c_val = format_bytes(ev.current_value, is_rate=True).strip()
        th_val = format_bytes(ev.threshold_value, is_rate=True).strip() if ev.threshold_value else "-"
        self.alerts_tree.insert("", 0, values=(t_str, ev.severity, ev.interface, ev.metric_name, c_val, th_val, ev.message))

    def _schedule_tick(self) -> None:
        if self._running:
            self._tick()
            ms = int(max(0.2, self.config.interval) * 1000)
            self.root.after(ms, self._schedule_tick)

    def _tick(self) -> None:
        if self.is_paused:
            return

        if self.simulate_burst_ticks > 0:
            burst_factor = 25.0
            self.simulate_burst_ticks -= 1
        else:
            burst_factor = 1.0

        if self.mock_proc:
            self._sim_rx_accum += int(1024 * 1024 * 1.5 * burst_factor)
            self._sim_tx_accum += int(1024 * 512 * burst_factor)
            self.mock_proc.write_dev_stats({
                "lo": (1024000, 1000, 0, 0, 0, 0, 0, 0, 1024000, 1000, 0, 0, 0, 0, 0, 0),
                "eth0": (
                    self._sim_rx_accum, 45000 + int(time.time()), 0, 0, 0, 0, 0, 0,
                    self._sim_tx_accum, 22000 + int(time.time()), 0, 0, 0, 0, 0, 0
                ),
                "wlan0": (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            })
            snapshot = self.monitor.tick()
        else:
            snapshot = self.monitor.tick()
            if burst_factor > 1.0:
                burst_rx = 25.0 * 1024 * 1024
                burst_tx = 10.0 * 1024 * 1024
                target = self.config.target_interface or (list(snapshot.interfaces.keys())[0] if snapshot.interfaces else "eth0")
                if target in snapshot.interfaces:
                    iface = snapshot.interfaces[target]
                    iface.rx_bytes_sec += burst_rx
                    iface.tx_bytes_sec += burst_tx
                    iface.session_rx_bytes += int(burst_rx)
                    iface.session_tx_bytes += int(burst_tx)
                snapshot.total_rx_bytes_sec += burst_rx
                snapshot.total_tx_bytes_sec += burst_tx
                snapshot.total_session_rx_bytes += int(burst_rx)
                snapshot.total_session_tx_bytes += int(burst_tx)
                if self.alerter:
                    burst_alerts = self.alerter.check_thresholds(
                        interface=target,
                        rx_bytes_sec=burst_rx,
                        tx_bytes_sec=burst_tx,
                        now=snapshot.timestamp,
                    )
                    for a in burst_alerts:
                        if a not in snapshot.alerts:
                            snapshot.alerts.append(a)

        # Update KPI labels
        self.rx_val_lbl.config(text=format_bytes(snapshot.total_rx_bytes_sec, is_rate=True).strip())
        self.rx_sub_lbl.config(text=f"Session: {format_bytes(snapshot.total_session_rx_bytes).strip()}")

        self.tx_val_lbl.config(text=format_bytes(snapshot.total_tx_bytes_sec, is_rate=True).strip())
        self.tx_sub_lbl.config(text=f"Session: {format_bytes(snapshot.total_session_tx_bytes).strip()}")

        self.total_val_lbl.config(text=format_bytes(snapshot.total_rate_bytes_sec, is_rate=True).strip())

        # Availability
        avail = snapshot.availability
        st = avail.status
        self.avail_lbl.config(
            text=f"● {st} ({avail.latency_ms} ms)" if avail.latency_ms is not None else f"● {st}",
            fg="#10b981" if st == "ONLINE" else "#f59e0b" if st == "DEGRADED" else "#ef4444"
        )
        self.gw_val_lbl.config(text=st, fg="#10b981" if st == "ONLINE" else "#ef4444")
        self.gw_sub_lbl.config(text=f"Gateway: {avail.gateway_ip or 'None'} | {len(snapshot.active_interfaces)} active")

        # Handle alerts
        if snapshot.alerts:
            self.alert_frame.pack(fill="x", before=self.notebook)
            top = snapshot.alerts[0]
            self.alert_lbl.config(text=f"⚠️ {top.severity}: {top.message}")
            for a in snapshot.alerts:
                self._append_alert_row(a)
        else:
            self.alert_frame.pack_forget()

        # Update Interfaces Table
        seen = set()
        for name, iface in snapshot.interfaces.items():
            seen.add(name)
            state = "UP" if iface.is_up else "DOWN"
            ip_str = ", ".join(iface.ip_addresses) if iface.ip_addresses else "-"
            mac_str = iface.mac_address or "-"
            spd = f"{iface.speed_mbps} Mbps" if iface.speed_mbps else "-"
            rx_r = format_bytes(iface.rx_bytes_sec, is_rate=True).strip()
            tx_r = format_bytes(iface.tx_bytes_sec, is_rate=True).strip()
            s_rx = format_bytes(iface.session_rx_bytes).strip()
            s_tx = format_bytes(iface.session_tx_bytes).strip()
            row_vals = (name, state, ip_str, mac_str, spd, rx_r, tx_r, s_rx, s_tx)

            if self.iface_tree.exists(name):
                self.iface_tree.item(name, values=row_vals)
            else:
                self.iface_tree.insert("", "end", iid=name, values=row_vals)

        for item in self.iface_tree.get_children():
            if item not in seen:
                self.iface_tree.delete(item)

        # Store History and Draw Chart
        self.history.append((snapshot.total_rx_bytes_sec, snapshot.total_tx_bytes_sec))
        self._draw_chart()

    def _draw_chart(self) -> None:
        c = self.chart_canvas
        w = c.winfo_width()
        h = c.winfo_height()
        if w < 50 or h < 50 or len(self.history) < 2:
            return

        c.delete("all")

        pad_left = 60
        pad_bot = 20
        pad_top = 15
        pad_right = 15
        plot_w = w - pad_left - pad_right
        plot_h = h - pad_top - pad_bot

        # Find max
        max_val = self.alerter.thresholds.total_rate_bytes_sec or (5 * 1024 * 1024)
        for rx, tx in self.history:
            if rx > max_val: max_val = rx
            if tx > max_val: max_val = tx
        max_val *= 1.15

        # Horizontal grid
        for i in range(4):
            y = pad_top + (plot_h / 3) * i
            c.create_line(pad_left, y, w - pad_right, y, fill="#1e293b", dash=(2, 2))
            val = max_val * (1 - (i / 3))
            c.create_text(pad_left - 5, y, text=format_bytes(val, True).strip(), fill="#64748b", font=("Consolas", 8), anchor="e")

        # Threshold dashed line
        th = self.alerter.thresholds.total_rate_bytes_sec
        if th and th <= max_val:
            th_y = pad_top + plot_h * (1 - (th / max_val))
            c.create_line(pad_left, th_y, w - pad_right, th_y, fill="#ef4444", dash=(4, 4), width=1)
            c.create_text(w - pad_right, th_y - 8, text="LIMIT", fill="#ef4444", font=("Segoe UI", 7, "bold"), anchor="e")

        n = len(self.history)
        def get_coords(idx, val):
            x = pad_left + (plot_w / (n - 1)) * idx
            y = pad_top + plot_h * (1 - min(val / max_val, 1.0))
            return x, y

        # Draw RX line (cyan)
        rx_points = []
        for i, (rx, tx) in enumerate(self.history):
            rx_points.extend(get_coords(i, rx))
        if len(rx_points) >= 4:
            c.create_line(*rx_points, fill="#00d2ff", width=2, smooth=True)

        # Draw TX line (magenta)
        tx_points = []
        for i, (rx, tx) in enumerate(self.history):
            tx_points.extend(get_coords(i, tx))
        if len(tx_points) >= 4:
            c.create_line(*tx_points, fill="#e040fb", width=2, smooth=True)

    def cleanup(self) -> None:
        self._running = False
        if self.mock_proc:
            self.mock_proc.cleanup()


def run_gui_app(config: NetMonConfig) -> int:
    """Launches the native desktop Tkinter application."""
    if not TK_AVAILABLE:
        print("[NetMon Error] Tkinter is not installed on this system.", file=sys.stderr)
        return 1

    root = tk.Tk()
    app = NetMonDesktopApp(root, config)

    def on_closing():
        app.cleanup()
        root.destroy()

    root.protocol("WM_DELETE_WINDOW", on_closing)
    try:
        root.mainloop()
    except KeyboardInterrupt:
        on_closing()
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    config = parse_config(argv)
    return run_gui_app(config)


if __name__ == "__main__":
    sys.exit(main())
