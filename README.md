# Linux Network Activity & Interface Monitor (`netmon`)

A comprehensive, production-grade Linux system application designed to periodically monitor network interfaces, track data transmission/reception throughput, assess network availability, and dispatch real-time alerts when activity crosses user-defined thresholds.

---

## Key Features

1. **Interface Statistics & Data Tracking**:
   - Transmitted data (current upload speed in B/s, KB/s, MB/s, GB/s and cumulative total data).
   - Received data (current download speed and cumulative total data).
   - Packet rates, error rates, and dropped packet monitoring.
   - 32-bit counter rollover detection and handling.

2. **Active Interface Inspection**:
   - Identifies active (`UP`, link carrier detected) vs inactive (`DOWN`, dormant) interfaces.
   - Extracts MAC address, MTU, link speed (Mbps), and IP addresses.
   - Direct integration with Linux kernel files:
     - `/proc/net/dev`: Network device statistics.
     - `/sys/class/net/<iface>/operstate`: Operational state.
     - `/sys/class/net/<iface>/carrier`: Physical layer carrier status.
     - `/sys/class/net/<iface>/address`: Hardware MAC address.
     - `/sys/class/net/<iface>/mtu`: Maximum transmission unit.
     - `/sys/class/net/<iface>/speed`: Network interface speed.
     - `/proc/net/route`: IP kernel routing table.

3. **Network Availability Assessment**:
   - Determines gateway connectivity via `/proc/net/route`.
   - Probes external reachability (Cloudflare `1.1.1.1`, Google `8.8.8.8`, Quad9 `9.9.9.9`) via non-blocking TCP handshakes (port 53).
   - Computes live round-trip latency in milliseconds.
   - Non-privileged execution: does not require root privileges or `CAP_NET_RAW`.
   - Status classifications:
     - `● ONLINE`: Gateway and Internet reachable.
     - `▲ DEGRADED`: Gateway reachable, but Internet unreachable (e.g., captive portal or upstream outage).
     - `✖ OFFLINE`: No network connection or gateway unreachable.

4. **Threshold-Based Alerting**:
   - Configurable thresholds for:
     - Total bandwidth rate (e.g. `10MB/s`, `500KB/s`).
     - RX (download) rate limit.
     - TX (upload) rate limit.
     - Cumulative data quota (e.g. `5GB`).
     - Packet error rate.
   - Smart debouncing / cooldown to prevent alert flooding during continuous traffic spikes.
   - Recovery notifications when traffic returns below threshold (with hysteresis).
   - Multi-channel alert dispatch:
     - Terminal visual banner (highlighted in red/yellow).
     - Persistent alert log file (`netmon_alerts.log`).
     - Linux desktop notifications via `notify-send`.
     - Audible terminal bell (`\a`).

5. **Multiple Output & Frontend Application Modes**:
   - `web` (Frontend GUI Application): Real-time interactive web dashboard with live canvas throughput graphs, interface cards, gateway health, dynamic threshold configurator, and audible/visual alerts.
   - `gui` (Desktop Application): Native desktop Tkinter window application with real-time waveform plots, tabs for interfaces, alerts log, and live controls.
   - `dashboard` (CLI): Live, updating ANSI terminal dashboard.
   - `stream`: Single-line rolling logs suitable for piping or headless background monitoring.
   - `json`: Structured JSON snapshots for integration with dashboards, time-series DBs, or APIs.
   - `once`: Snapshot mode that outputs current state and exits.

6. **Dual Implementation**:
   - **Python Core & Frontend (`netmon/`)**: Modular, object-oriented, cross-platform with full test suite, web frontend server, desktop GUI, mock kernel support, and systemd integration.
   - **Native C99 (`c_version/`)**: Lightweight POSIX C application reading `/proc/net/dev` with Makefile.

---

## Project Structure

```
os project/
├── netmon/                     # Core Python Application
│   ├── __init__.py
│   ├── collector.py           # Kernel /proc/net/dev and /sys parser
│   ├── availability.py        # Network reachability and DNS/gateway tester
│   ├── monitor.py             # Periodic polling engine & rate calculator
│   ├── alerter.py             # Threshold evaluator, debouncer, & notifications
│   ├── ui.py                  # ANSI dashboard, streaming format, & JSON exporter
│   ├── web.py                 # Interactive Web Frontend & REST API server
│   ├── gui.py                 # Native Tkinter Desktop GUI Application
│   ├── config.py              # CLI args & JSON config file parser
│   ├── mock_proc.py           # Synthetic kernel procfs for testing/demo
│   ├── main.py                # Application runtime lifecycle
│   └── __main__.py            # CLI entrypoint (python -m netmon)
├── c_version/                 # Native Linux C99 Implementation
│   ├── netmon.c               # Self-contained C network monitor
│   ├── Makefile               # C build system
│   └── README.md              # Instructions for C version
├── tests/                     # Comprehensive Unit & Integration Test Suite
│   ├── test_collector.py
│   ├── test_availability.py
│   ├── test_alerter.py
│   ├── test_monitor.py
│   ├── test_config.py
│   ├── test_web.py            # Web frontend & REST API tests
│   ├── test_gui.py            # Desktop GUI application tests
│   └── test_edge_cases.py
├── systemd/
│   └── netmon.service         # Linux systemd background daemon service
├── scripts/
│   └── simulate_traffic.sh    # Traffic generation script to test alerts
├── config.json                # Default configuration file
├── run_app.py                 # Quick launcher for Web Frontend Application
├── run_gui.py                 # Quick launcher for Desktop GUI Application
├── run_app.sh                 # Linux launcher script for Web Application
├── run.sh                     # Linux launcher script for CLI
├── setup.py                   # Package setup (netmon, netmon-web, netmon-gui)
└── README.md                  # System manual and documentation
```

---

## Quick Start Guide

### 1. Launching the Interactive Web Frontend Application

NetMon features a full-featured, responsive, browser-based frontend dashboard with real-time throughput charts, interface inspection, availability latency gauges, and visual/audio threshold breach alerting:

```bash
# Using the launcher script
./run_app.sh

# Or using Python directly
python3 run_app.py

# Or via the CLI module flag
python3 -m netmon --web

# Custom host and port (e.g. for remote headless Linux server)
python3 -m netmon --web --host 0.0.0.0 --port 8080 --no-browser
```

The web dashboard opens automatically at `http://127.0.0.1:8080` with:
- **Live Bandwidth Timeline**: Real-time canvas chart of incoming (RX) and outgoing (TX) data with threshold limit lines.
- **KPI Metrics**: Current upload/download speeds, aggregate bandwidth, and cumulative session data.
- **Active Interfaces**: State badges (`UP` / `DOWN`), IP addresses, MAC addresses, MTU, link speeds, packet rates, and errors.
- **Network Health**: Online/Degraded/Offline reachability with live ping latency and default gateway tracking.
- **Alert System**: Immediate pulsating top banner, Web Audio synthesized chime, desktop notifications, and historical breach log.
- **Live Threshold Configurator**: Dynamically adjust alert limits, change polling intervals, and test alerts on the fly without restarting.
- **Traffic Spike Simulator**: Click "⚡ Test Spike" to simulate an instant traffic burst and verify threshold alerting.

### 2. Launching the Native Desktop GUI Application

For Linux desktop environments (GNOME, KDE, XFCE) or workstations:

```bash
# Using Python directly
python3 run_gui.py

# Or via CLI flag
python3 -m netmon --gui
```

### 3. Running the Interactive Terminal Dashboard

```bash
# Using Python directly
python3 -m netmon

# Or using the launcher script
./run.sh
```

### 2. Setting Alert Thresholds

```bash
# Alert if aggregate activity exceeds 5 MB/s
python3 -m netmon -t 5MB/s

# Alert if download exceeds 2 MB/s or upload exceeds 1 MB/s
python3 -m netmon --rx-threshold 2MB/s --tx-threshold 1MB/s

# Alert when total data usage in this session exceeds 1 GB
python3 -m netmon --quota 1GB

# Alert on high packet rate (e.g. 5000 pkts/s) or adjust cooldown debouncing
python3 -m netmon --packets-threshold 5000 --cooldown 30
```

### 3. Monitoring a Specific Interface

```bash
# Monitor only eth0
python3 -m netmon -d eth0

# Include loopback (lo) interface
python3 -m netmon -l
```

### 4. Headless & Scripting Modes

```bash
# Continuous single-line log stream (e.g. for logging or piping)
python3 -m netmon -m stream

# Machine-readable JSON output
python3 -m netmon -m json -n 1

# Single snapshot and exit
python3 -m netmon --once
```

### 5. Using Configuration Files

```bash
python3 -m netmon -c config.json
```

Example `config.json`:
```json
{
  "interval": 1.0,
  "threshold": "10MB/s",
  "rx_threshold": "8MB/s",
  "tx_threshold": "5MB/s",
  "quota": "10GB",
  "interface": null,
  "mode": "dashboard",
  "alert_log": "netmon_alerts.log"
}
```

---

## Running as a Linux Background Service (systemd)

1. Copy files to `/opt/netmon`:
   ```bash
   sudo mkdir -p /opt/netmon
   sudo cp -r * /opt/netmon/
   ```

2. Install systemd service unit:
   ```bash
   sudo cp systemd/netmon.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable netmon
   sudo systemctl start netmon
   ```

3. Check service status and alert logs:
   ```bash
   sudo systemctl status netmon
   tail -f /var/log/netmon_alerts.log
   ```

---

## Running the Native C Version

```bash
cd c_version
make
./netmon -i 1.0 -t 10485760  # 1s interval, 10MB/s threshold
```

---

## Verification & Test Suite

The test suite contains 64 comprehensive unit and integration tests covering kernel parsing, socket probing, rate computation, edge cases (hotplugging, counter rollover, extreme values), threshold alerting, REST API endpoints (`/api/status`, `/api/history`, `/api/export`, `/api/config`, `/api/simulate`, `/api/pause`, `/api/alerts/clear`, `/api/reset_session`), and web/GUI frontends.

Run the test suite:
```bash
python3 -m unittest discover -v tests
```

---

## Architecture & Linux Kernel Internals

1. **`/proc/net/dev`**:
   The Linux virtual filesystem exposes network device counters updated by kernel device drivers. NetMon reads cumulative bytes, packets, and errors, computing the first derivative with respect to time:
   $$\text{Rate} = \frac{\Delta \text{Bytes}}{\Delta t}$$

2. **Counter Rollover Handling**:
   In systems where interface counters use 32-bit integers, values roll over at $2^{32} = 4,294,967,296$. NetMon detects negative deltas and accounts for rollover:
   $$\Delta \text{Bytes} = (\text{Current} + 2^{32}) - \text{Previous}$$

3. **Non-Blocking Availability Probes**:
   Unlike ICMP ping which requires `CAP_NET_RAW` privileges or root execution, NetMon utilizes non-blocking TCP handshakes against standard public DNS resolvers (`1.1.1.1:53`, `8.8.8.8:53`) with low timeouts. This allows standard, unprivileged execution while measuring round-trip connectivity.
