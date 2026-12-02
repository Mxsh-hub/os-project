"""
web.py - Embedded Web Frontend Application for Linux Network Monitor (netmon).
Provides a real-time web dashboard, interactive throughput charts, active interface
inspection, network availability monitoring, threshold configuration, and live alerts.
Zero external pip dependencies required - runs with standard Python libraries.
"""

import collections
import html
import json
import os
import socket
import sys
import threading
import time
import urllib.parse
import webbrowser
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Any, Dict, List, Optional

from .collector import NetworkCollector
from .availability import AvailabilityChecker
from .alerter import AlertThresholds, NetworkAlerter, AlertEvent, format_bytes
from .monitor import NetworkMonitor, NetworkSnapshot
from .config import parse_config, parse_size_string, NetMonConfig
from .mock_proc import MockLinuxProc


HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>NetMon // Linux Network Monitor</title>
  <style>
    :root {
      --bg-base: #0a0e17;
      --bg-surface: #111827;
      --bg-card: #162032;
      --bg-card-hover: #1e2c44;
      --border: #22324c;
      --border-light: #2d4264;
      --text-main: #f1f5f9;
      --text-muted: #94a3b8;
      --text-dim: #64748b;
      --cyan: #00d2ff;
      --cyan-glow: rgba(0, 210, 255, 0.25);
      --magenta: #e040fb;
      --magenta-glow: rgba(224, 64, 251, 0.25);
      --green: #10b981;
      --green-glow: rgba(16, 185, 129, 0.25);
      --amber: #f59e0b;
      --amber-glow: rgba(245, 158, 11, 0.25);
      --red: #ef4444;
      --red-glow: rgba(239, 68, 68, 0.35);
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }

    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      background-color: var(--bg-base);
      color: var(--text-main);
      font-family: var(--font-sans);
      line-height: 1.5;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }

    /* Header Bar */
    header {
      background: rgba(17, 24, 39, 0.95);
      backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--border);
      padding: 0.75rem 1.5rem;
      position: sticky;
      top: 0;
      z-index: 50;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }

    .brand-icon {
      background: linear-gradient(135deg, var(--cyan), #0077ff);
      color: #fff;
      font-weight: 900;
      font-size: 1.1rem;
      width: 38px;
      height: 38px;
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      box-shadow: 0 0 15px var(--cyan-glow);
    }

    .brand-title {
      font-weight: 800;
      font-size: 1.15rem;
      letter-spacing: 0.05em;
      color: #fff;
    }
    .brand-tag {
      font-size: 0.7rem;
      color: var(--cyan);
      font-family: var(--font-mono);
      background: rgba(0, 210, 255, 0.1);
      padding: 2px 6px;
      border-radius: 4px;
      margin-left: 0.25rem;
      border: 1px solid rgba(0, 210, 255, 0.2);
    }

    .header-center {
      display: flex;
      align-items: center;
      gap: 1rem;
    }

    .avail-pill {
      display: inline-flex;
      align-items: center;
      gap: 0.5rem;
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 9999px;
      padding: 0.35rem 0.9rem;
      font-size: 0.825rem;
      font-family: var(--font-mono);
    }

    .pulse-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      background: var(--green);
      box-shadow: 0 0 8px var(--green);
      animation: pulse 1.5s infinite;
    }
    .pulse-dot.degraded { background: var(--amber); box-shadow: 0 0 8px var(--amber); }
    .pulse-dot.offline { background: var(--red); box-shadow: 0 0 8px var(--red); }

    @keyframes pulse {
      0% { transform: scale(0.95); opacity: 0.7; }
      50% { transform: scale(1.2); opacity: 1; }
      100% { transform: scale(0.95); opacity: 0.7; }
    }

    .header-actions {
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    button.btn {
      background: var(--bg-card);
      color: var(--text-main);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.45rem 0.85rem;
      font-size: 0.825rem;
      font-weight: 500;
      cursor: pointer;
      display: inline-flex;
      align-items: center;
      gap: 0.4rem;
      transition: all 0.15s ease;
    }
    button.btn:hover {
      background: var(--bg-card-hover);
      border-color: var(--border-light);
    }
    button.btn-primary {
      background: linear-gradient(135deg, #0077ff, var(--cyan));
      border: none;
      color: #fff;
      font-weight: 600;
      box-shadow: 0 0 10px var(--cyan-glow);
    }
    button.btn-primary:hover {
      filter: brightness(1.1);
    }
    button.btn-danger {
      background: rgba(239, 68, 68, 0.15);
      border-color: rgba(239, 68, 68, 0.4);
      color: var(--red);
    }
    button.btn-danger:hover {
      background: rgba(239, 68, 68, 0.3);
    }
    button.btn.active {
      border-color: var(--cyan);
      color: var(--cyan);
      background: rgba(0, 210, 255, 0.1);
    }

    /* Main Container */
    main {
      flex: 1;
      padding: 1.5rem;
      max-width: 1400px;
      margin: 0 auto;
      width: 100%;
      display: flex;
      flex-direction: column;
      gap: 1.5rem;
    }

    /* Alert Banner */
    #alertBanner {
      display: none;
      background: linear-gradient(90deg, rgba(239, 68, 68, 0.2), rgba(239, 68, 68, 0.05));
      border: 1px solid var(--red);
      border-radius: 8px;
      padding: 0.85rem 1.25rem;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      box-shadow: 0 0 20px var(--red-glow);
      animation: alertPulse 2s infinite ease-in-out;
    }
    @keyframes alertPulse {
      0%, 100% { border-color: var(--red); }
      50% { border-color: #ff8888; }
    }
    .alert-banner-content {
      display: flex;
      align-items: center;
      gap: 0.75rem;
    }
    .alert-badge {
      background: var(--red);
      color: #fff;
      font-size: 0.75rem;
      font-weight: 800;
      padding: 0.2rem 0.5rem;
      border-radius: 4px;
      letter-spacing: 0.05em;
    }

    /* KPI Cards Grid */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
      gap: 1rem;
    }

    .card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.25rem;
      position: relative;
      overflow: hidden;
      transition: transform 0.15s ease, border-color 0.15s ease;
    }
    .card:hover {
      border-color: var(--border-light);
    }

    .card-label {
      font-size: 0.75rem;
      text-transform: uppercase;
      letter-spacing: 0.08em;
      color: var(--text-muted);
      font-weight: 600;
      display: flex;
      justify-content: space-between;
      align-items: center;
      margin-bottom: 0.5rem;
    }

    .card-value {
      font-size: 1.85rem;
      font-weight: 800;
      font-family: var(--font-mono);
      color: #fff;
      letter-spacing: -0.02em;
    }
    .card-value.rx { color: var(--cyan); text-shadow: 0 0 15px var(--cyan-glow); }
    .card-value.tx { color: var(--magenta); text-shadow: 0 0 15px var(--magenta-glow); }
    .card-value.total { color: #fff; }

    .card-sub {
      margin-top: 0.5rem;
      font-size: 0.8rem;
      color: var(--text-muted);
      display: flex;
      justify-content: space-between;
      align-items: center;
    }

    .meter-bar {
      height: 4px;
      background: rgba(255, 255, 255, 0.08);
      border-radius: 2px;
      margin-top: 0.75rem;
      overflow: hidden;
    }
    .meter-fill {
      height: 100%;
      width: 0%;
      border-radius: 2px;
      transition: width 0.3s ease;
    }
    .meter-fill.rx { background: linear-gradient(90deg, #0077ff, var(--cyan)); }
    .meter-fill.tx { background: linear-gradient(90deg, #8800ff, var(--magenta)); }
    .meter-fill.total { background: linear-gradient(90deg, var(--green), var(--cyan)); }

    /* Chart Section */
    .chart-card {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.25rem;
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }

    .chart-header {
      display: flex;
      flex-wrap: wrap;
      justify-content: space-between;
      align-items: center;
      gap: 0.5rem;
    }
    .chart-title {
      font-size: 0.9rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      color: var(--text-main);
    }
    .chart-legend {
      display: flex;
      align-items: center;
      gap: 1.25rem;
      font-size: 0.8rem;
      font-family: var(--font-mono);
    }
    .legend-item {
      display: flex;
      align-items: center;
      gap: 0.4rem;
    }
    .legend-dot {
      width: 10px;
      height: 10px;
      border-radius: 2px;
    }
    .legend-dot.rx { background: var(--cyan); box-shadow: 0 0 6px var(--cyan); }
    .legend-dot.tx { background: var(--magenta); box-shadow: 0 0 6px var(--magenta); }
    .legend-dot.thresh { background: var(--red); height: 2px; width: 14px; }

    .canvas-container {
      width: 100%;
      height: 240px;
      position: relative;
    }
    canvas#chartCanvas {
      width: 100%;
      height: 100%;
      display: block;
    }

    /* 2 Column Layout for Interfaces & Alerts */
    .two-col {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 1.5rem;
    }
    @media (max-width: 980px) {
      .two-col { grid-template-columns: 1fr; }
    }

    .panel {
      background: var(--bg-surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1.25rem;
      display: flex;
      flex-direction: column;
      gap: 1rem;
    }

    .panel-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .panel-title {
      font-size: 0.9rem;
      font-weight: 700;
      letter-spacing: 0.05em;
      text-transform: uppercase;
      display: flex;
      align-items: center;
      gap: 0.5rem;
    }

    /* Interface Cards */
    .iface-list {
      display: flex;
      flex-direction: column;
      gap: 0.75rem;
    }
    .iface-card {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 0.85rem 1rem;
      display: flex;
      flex-direction: column;
      gap: 0.5rem;
      transition: border-color 0.15s ease;
    }
    .iface-card:hover { border-color: var(--border-light); }
    .iface-card.up { border-left: 3px solid var(--green); }
    .iface-card.down { border-left: 3px solid var(--text-dim); opacity: 0.75; }

    .iface-top {
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .iface-name {
      font-family: var(--font-mono);
      font-weight: 700;
      font-size: 0.95rem;
      color: #fff;
    }
    .status-tag {
      font-family: var(--font-mono);
      font-size: 0.7rem;
      font-weight: 700;
      padding: 0.15rem 0.5rem;
      border-radius: 4px;
      text-transform: uppercase;
    }
    .status-tag.up { background: rgba(16, 185, 129, 0.15); color: var(--green); border: 1px solid rgba(16, 185, 129, 0.3); }
    .status-tag.down { background: rgba(239, 68, 68, 0.15); color: var(--red); border: 1px solid rgba(239, 68, 68, 0.3); }

    .iface-details {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(130px, 1fr));
      gap: 0.5rem;
      font-size: 0.75rem;
      color: var(--text-muted);
      font-family: var(--font-mono);
    }
    .iface-metrics {
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: rgba(0, 0, 0, 0.2);
      border-radius: 6px;
      padding: 0.4rem 0.75rem;
      font-family: var(--font-mono);
      font-size: 0.8rem;
    }

    /* Alerts Log Table */
    .alerts-container {
      max-height: 380px;
      overflow-y: auto;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--bg-card);
    }
    table.alerts-table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.8rem;
      font-family: var(--font-mono);
    }
    table.alerts-table th {
      background: rgba(0, 0, 0, 0.3);
      padding: 0.5rem 0.75rem;
      text-align: left;
      color: var(--text-muted);
      font-weight: 600;
      border-bottom: 1px solid var(--border);
      position: sticky;
      top: 0;
    }
    table.alerts-table td {
      padding: 0.5rem 0.75rem;
      border-bottom: 1px solid rgba(255, 255, 255, 0.04);
      color: var(--text-main);
    }
    table.alerts-table tr:hover td {
      background: rgba(255, 255, 255, 0.02);
    }
    .severity-pill {
      font-size: 0.65rem;
      font-weight: 800;
      padding: 2px 6px;
      border-radius: 4px;
      display: inline-block;
    }
    .severity-pill.CRITICAL { background: rgba(239, 68, 68, 0.2); color: var(--red); border: 1px solid var(--red); }
    .severity-pill.WARNING { background: rgba(245, 158, 11, 0.2); color: var(--amber); border: 1px solid var(--amber); }
    .severity-pill.NORMAL { background: rgba(16, 185, 129, 0.2); color: var(--green); border: 1px solid var(--green); }

    .no-alerts-msg {
      padding: 2rem;
      text-align: center;
      color: var(--green);
      font-size: 0.85rem;
    }

    /* Modal */
    .modal-backdrop {
      display: none;
      position: fixed;
      top: 0; left: 0; right: 0; bottom: 0;
      background: rgba(0, 0, 0, 0.7);
      backdrop-filter: blur(4px);
      z-index: 100;
      align-items: center;
      justify-content: center;
      padding: 1rem;
    }
    .modal-backdrop.open { display: flex; }
    .modal {
      background: var(--bg-surface);
      border: 1px solid var(--border-light);
      border-radius: 12px;
      max-width: 520px;
      width: 100%;
      padding: 1.5rem;
      box-shadow: 0 20px 40px rgba(0, 0, 0, 0.6);
      display: flex;
      flex-direction: column;
      gap: 1.25rem;
    }
    .modal-title {
      font-size: 1.1rem;
      font-weight: 700;
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .form-group {
      display: flex;
      flex-direction: column;
      gap: 0.35rem;
    }
    .form-group label {
      font-size: 0.8rem;
      font-weight: 600;
      color: var(--text-muted);
    }
    .form-input {
      background: var(--bg-card);
      border: 1px solid var(--border);
      border-radius: 6px;
      color: #fff;
      padding: 0.5rem 0.75rem;
      font-size: 0.85rem;
      font-family: var(--font-mono);
      outline: none;
    }
    .form-input:focus { border-color: var(--cyan); }
    .form-row {
      display: grid;
      grid-template-columns: 1fr 1fr;
      gap: 1rem;
    }

    /* Toast Notification */
    #toast {
      position: fixed;
      bottom: 1.5rem;
      right: 1.5rem;
      background: var(--bg-card);
      border: 1px solid var(--border-light);
      border-radius: 6px;
      padding: 0.75rem 1.25rem;
      font-size: 0.85rem;
      color: #fff;
      box-shadow: 0 10px 25px rgba(0, 0, 0, 0.5);
      z-index: 200;
      display: none;
      align-items: center;
      gap: 0.5rem;
      animation: slideIn 0.2s ease;
    }
    @keyframes slideIn {
      from { transform: translateY(100%); opacity: 0; }
      to { transform: translateY(0); opacity: 1; }
    }

    footer {
      border-top: 1px solid var(--border);
      padding: 0.75rem 1.5rem;
      font-size: 0.75rem;
      color: var(--text-dim);
      display: flex;
      justify-content: space-between;
      align-items: center;
      background: var(--bg-surface);
    }
  </style>
</head>
<body>

  <!-- Top Navigation -->
  <header>
    <div class="brand">
      <div class="brand-icon">⚡</div>
      <div>
        <div class="brand-title">NETMON <span class="brand-tag">v1.0</span></div>
      </div>
    </div>

    <div class="header-center">
      <div class="avail-pill" id="availPill">
        <span class="pulse-dot" id="availDot"></span>
        <span id="availText">CHECKING...</span>
      </div>
    </div>

    <div class="header-actions">
      <button class="btn active" id="soundBtn" title="Toggle audible chime on alerts">🔊 Sound ON</button>
      <button class="btn" id="notifyBtn" title="Enable browser push notifications">🔔 Alerts</button>
      <button class="btn btn-danger" id="spikeBtn" title="Simulate traffic burst to verify alerts">⚡ Test Spike</button>
      <button class="btn" id="pauseBtn">⏸ Pause</button>
      <button class="btn btn-primary" id="settingsBtn">⚙ Settings</button>
      <button class="btn" id="exportBtn" title="Download current monitoring snapshot">📥 Export</button>
    </div>
  </header>

  <!-- Main Content -->
  <main>

    <!-- Threshold Alert Banner (shown when active) -->
    <div id="alertBanner" style="display: none;">
      <div class="alert-banner-content">
        <span class="alert-badge" id="alertBannerSeverity">CRITICAL</span>
        <span id="alertBannerMsg">Threshold breach detected</span>
      </div>
      <button class="btn" id="dismissAlertBtn" style="padding: 0.25rem 0.5rem;">Dismiss</button>
    </div>

    <!-- 4 Key Performance Indicators -->
    <section class="kpi-grid">
      <!-- RX (Download) -->
      <div class="card">
        <div class="card-label">
          <span>Download Speed (RX)</span>
          <span style="color: var(--cyan);">▼ INCOMING</span>
        </div>
        <div class="card-value rx" id="rxRate">0.00 B/s</div>
        <div class="meter-bar">
          <div class="meter-fill rx" id="rxMeter"></div>
        </div>
        <div class="card-sub">
          <span>Session: <strong id="sessionRx">0.00 B</strong></span>
          <span id="rxLimitLabel">Limit: -</span>
        </div>
      </div>

      <!-- TX (Upload) -->
      <div class="card">
        <div class="card-label">
          <span>Upload Speed (TX)</span>
          <span style="color: var(--magenta);">▲ OUTGOING</span>
        </div>
        <div class="card-value tx" id="txRate">0.00 B/s</div>
        <div class="meter-bar">
          <div class="meter-fill tx" id="txMeter"></div>
        </div>
        <div class="card-sub">
          <span>Session: <strong id="sessionTx">0.00 B</strong></span>
          <span id="txLimitLabel">Limit: -</span>
        </div>
      </div>

      <!-- Total Bandwidth -->
      <div class="card">
        <div class="card-label">
          <span>Total Bandwidth</span>
          <span style="color: var(--green);">● AGGREGATE</span>
        </div>
        <div class="card-value total" id="totalRate">0.00 B/s</div>
        <div class="meter-bar">
          <div class="meter-fill total" id="totalMeter"></div>
        </div>
        <div class="card-sub">
          <span>Total Monitored: <strong id="sessionTotal">0.00 B</strong></span>
          <span id="threshLabel">Threshold: 10.00 MB/s</span>
        </div>
      </div>

      <!-- Network Availability & Interfaces -->
      <div class="card">
        <div class="card-label">
          <span>Network Health & Gateway</span>
          <span id="latencyPill" style="font-family: var(--font-mono); color: var(--green);">0 ms</span>
        </div>
        <div class="card-value" style="font-size: 1.35rem;" id="gatewayStatus">ONLINE</div>
        <div class="card-sub" style="margin-top: 0.85rem;">
          <span>Gateway: <strong id="gatewayIp">-</strong></span>
          <span>Active: <strong id="activeCount" style="color: var(--green);">0 ifaces</strong></span>
        </div>
        <div class="card-sub">
          <span>Target Host: <strong id="targetHost">1.1.1.1:53</strong></span>
          <span id="sessionDuration">Uptime: 00:00:00</span>
        </div>
      </div>
    </section>

    <!-- Real-Time Bandwidth Chart -->
    <section class="chart-card">
      <div class="chart-header">
        <div class="chart-title">Real-Time Throughput Timeline</div>
        <div class="chart-legend">
          <div class="legend-item"><span class="legend-dot rx"></span> Download (RX)</div>
          <div class="legend-item"><span class="legend-dot tx"></span> Upload (TX)</div>
          <div class="legend-item"><span class="legend-dot thresh"></span> Alert Threshold</div>
        </div>
      </div>
      <div class="canvas-container">
        <canvas id="chartCanvas"></canvas>
      </div>
    </section>

    <!-- Split Section: Interfaces & Alerts -->
    <section class="two-col">
      <!-- Monitored Interfaces -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">Monitored Network Interfaces</div>
          <span class="brand-tag" id="interfaceSummaryTag">0 Active</span>
        </div>
        <div class="iface-list" id="interfaceList">
          <div style="color: var(--text-dim); font-size: 0.85rem;">Discovering network interfaces...</div>
        </div>
      </div>

      <!-- Threshold Alerts Log -->
      <div class="panel">
        <div class="panel-header">
          <div class="panel-title">Threshold Alerts & Breach Feed</div>
          <button class="btn" id="clearAlertsBtn" style="padding: 0.2rem 0.5rem; font-size: 0.75rem;">Clear Log</button>
        </div>
        <div class="alerts-container">
          <table class="alerts-table">
            <thead>
              <tr>
                <th>Time</th>
                <th>Severity</th>
                <th>Interface</th>
                <th>Metric / Message</th>
              </tr>
            </thead>
            <tbody id="alertsTableBody">
              <tr>
                <td colspan="4" class="no-alerts-msg">✓ No threshold breaches. All activity within normal bounds.</td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </section>

  </main>

  <!-- Settings Modal -->
  <div class="modal-backdrop" id="settingsModal">
    <div class="modal">
      <div class="modal-title">
        <span>⚙ Threshold & Monitoring Settings</span>
        <button class="btn" id="closeSettingsBtn" style="padding: 0.2rem 0.5rem;">✕</button>
      </div>

      <div class="form-group">
        <label for="cfgThreshold">Total Bandwidth Alert Threshold (e.g. 10MB/s, 500KB/s, none)</label>
        <input type="text" id="cfgThreshold" class="form-input" placeholder="10MB/s">
      </div>

      <div class="form-row">
        <div class="form-group">
          <label for="cfgRxThreshold">Download Limit (RX)</label>
          <input type="text" id="cfgRxThreshold" class="form-input" placeholder="8MB/s">
        </div>
        <div class="form-group">
          <label for="cfgTxThreshold">Upload Limit (TX)</label>
          <input type="text" id="cfgTxThreshold" class="form-input" placeholder="5MB/s">
        </div>
      </div>

      <div class="form-row">
        <div class="form-group">
          <label for="cfgQuota">Session Quota (e.g. 10GB)</label>
          <input type="text" id="cfgQuota" class="form-input" placeholder="10GB">
        </div>
        <div class="form-group">
          <label for="cfgInterval">Polling Interval</label>
          <select id="cfgInterval" class="form-input">
            <option value="0.5">0.5 seconds</option>
            <option value="1.0" selected>1.0 second</option>
            <option value="2.0">2.0 seconds</option>
            <option value="5.0">5.0 seconds</option>
          </select>
        </div>
      </div>

      <div class="form-row">
        <div class="form-group">
          <label for="cfgInterface">Target Interface</label>
          <select id="cfgInterface" class="form-input">
            <option value="">All Interfaces</option>
          </select>
        </div>
        <div class="form-group" style="justify-content: center; margin-top: 1.25rem;">
          <label style="display: flex; align-items: center; gap: 0.5rem; cursor: pointer;">
            <input type="checkbox" id="cfgLoopback"> Include Loopback (lo)
          </label>
        </div>
      </div>

      <div style="display: flex; justify-content: space-between; align-items: center; margin-top: 0.5rem;">
        <button class="btn btn-danger" id="resetSessionBtn">Reset Session Data</button>
        <div style="display: flex; gap: 0.5rem;">
          <button class="btn" id="cancelSettingsBtn">Cancel</button>
          <button class="btn btn-primary" id="saveSettingsBtn">Apply Changes</button>
        </div>
      </div>
    </div>
  </div>

  <!-- Toast Element -->
  <div id="toast"></div>

  <!-- Footer -->
  <footer>
    <div>Linux Network Activity & System Health Monitor • NetMon</div>
    <div id="footerStatus">Polling active (interval: 1.0s)</div>
  </footer>

  <!-- Frontend Logic -->
  <script>
    // State
    let soundEnabled = true;
    let notificationsEnabled = false;
    let isPaused = false;
    let currentThresholdBytes = 10 * 1024 * 1024;
    let rxThresholdBytes = null;
    let txThresholdBytes = null;
    let historyData = [];
    let pollingTimer = null;
    let currentInterval = 1000;
    let lastAlertTimestamps = new Set();

    // Format bytes helper
    function formatBytes(bytes, isRate = false) {
      if (bytes === null || bytes === undefined || isNaN(bytes)) return "0.00 B" + (isRate ? "/s" : "");
      const units = ["B", "KB", "MB", "GB", "TB"];
      let val = Math.abs(Number(bytes));
      let idx = 0;
      while (val >= 1024 && idx < units.length - 1) {
        val /= 1024;
        idx++;
      }
      return `${val.toFixed(2)} ${units[idx]}${isRate ? "/s" : ""}`;
    }

    function formatDuration(sec) {
      const s = Math.floor(sec % 60).toString().padStart(2, '0');
      const m = Math.floor((sec / 60) % 60).toString().padStart(2, '0');
      const h = Math.floor(sec / 3600).toString().padStart(2, '0');
      return `${h}:${m}:${s}`;
    }

    let latestData = null;
    let sharedAudioCtx = null;

    function getAudioContext() {
      if (!sharedAudioCtx) {
        const AudioCtx = window.AudioContext || window.webkitAudioContext;
        if (AudioCtx) sharedAudioCtx = new AudioCtx();
      }
      if (sharedAudioCtx && sharedAudioCtx.state === "suspended") {
        sharedAudioCtx.resume().catch(() => {});
      }
      return sharedAudioCtx;
    }
    document.addEventListener("click", () => { getAudioContext(); }, { passive: true });

    // Web Audio synthesizer chime
    function playAlertChime() {
      if (!soundEnabled) return;
      try {
        const ctx = getAudioContext();
        if (!ctx) return;
        const osc = ctx.createOscillator();
        const gain = ctx.createGain();
        osc.connect(gain);
        gain.connect(ctx.destination);
        osc.type = "sine";
        osc.frequency.setValueAtTime(880, ctx.currentTime);
        osc.frequency.setValueAtTime(587.33, ctx.currentTime + 0.12);
        gain.gain.setValueAtTime(0.2, ctx.currentTime);
        gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
        osc.start(ctx.currentTime);
        osc.stop(ctx.currentTime + 0.35);
      } catch (err) {
        console.warn("Audio chime prevented by browser policy", err);
      }
    }

    // Desktop Notification
    function sendDesktopNotification(title, body) {
      if (!notificationsEnabled || !("Notification" in window)) return;
      if (Notification.permission === "granted") {
        new Notification(title, { body: body, icon: "⚡" });
      }
    }

    // Toast UI
    function showToast(msg) {
      const toast = document.getElementById("toast");
      toast.textContent = msg;
      toast.style.display = "flex";
      setTimeout(() => { toast.style.display = "none"; }, 3000);
    }

    // Setup Canvas Chart
    const canvas = document.getElementById("chartCanvas");
    const ctx = canvas.getContext("2d");

    function resizeCanvas() {
      const rect = canvas.parentElement.getBoundingClientRect();
      const dpr = window.devicePixelRatio || 1;
      canvas.width = rect.width * dpr;
      canvas.height = rect.height * dpr;
      ctx.scale(dpr, dpr);
    }
    window.addEventListener("resize", resizeCanvas);
    resizeCanvas();

    function drawChart() {
      const rect = canvas.parentElement.getBoundingClientRect();
      const width = rect.width;
      const height = rect.height;

      ctx.clearRect(0, 0, width, height);
      if (!historyData || historyData.length < 2) return;

      const paddingLeft = 65;
      const paddingBottom = 25;
      const paddingTop = 15;
      const paddingRight = 15;
      const plotWidth = width - paddingLeft - paddingRight;
      const plotHeight = height - paddingTop - paddingBottom;

      // Find max value
      let maxVal = currentThresholdBytes || (5 * 1024 * 1024);
      for (const pt of historyData) {
        if (pt.rx > maxVal) maxVal = pt.rx;
        if (pt.tx > maxVal) maxVal = pt.tx;
        if (pt.total > maxVal) maxVal = pt.total;
      }
      maxVal = maxVal * 1.15; // 15% headroom

      // Grid lines
      ctx.strokeStyle = "rgba(255, 255, 255, 0.05)";
      ctx.lineWidth = 1;
      ctx.font = "10px ui-monospace, monospace";
      ctx.fillStyle = "#64748b";
      ctx.textAlign = "right";

      const gridSteps = 4;
      for (let i = 0; i <= gridSteps; i++) {
        const y = paddingTop + (plotHeight / gridSteps) * i;
        ctx.beginPath();
        ctx.moveTo(paddingLeft, y);
        ctx.lineTo(width - paddingRight, y);
        ctx.stroke();

        const labelVal = maxVal * (1 - (i / gridSteps));
        ctx.fillText(formatBytes(labelVal, true).trim(), paddingLeft - 8, y + 3);
      }

      // Threshold line
      const effectiveThreshold = currentThresholdBytes || rxThresholdBytes || null;
      if (effectiveThreshold && effectiveThreshold <= maxVal) {
        const threshY = paddingTop + plotHeight * (1 - (effectiveThreshold / maxVal));
        ctx.save();
        ctx.strokeStyle = "rgba(239, 68, 68, 0.7)";
        ctx.setLineDash([5, 4]);
        ctx.lineWidth = 1.5;
        ctx.beginPath();
        ctx.moveTo(paddingLeft, threshY);
        ctx.lineTo(width - paddingRight, threshY);
        ctx.stroke();
        ctx.fillStyle = "#ef4444";
        ctx.textAlign = "right";
        ctx.fillText("LIMIT", width - paddingRight, threshY - 4);
        ctx.restore();
      }

      // Helper to compute point coords
      const count = historyData.length;
      function getX(idx) {
        return paddingLeft + (plotWidth / (count - 1)) * idx;
      }
      function getY(val) {
        return paddingTop + plotHeight * (1 - Math.min(val / maxVal, 1));
      }

      // Function to draw series with gradient fill
      function drawSeries(key, strokeColor, fillColor) {
        ctx.beginPath();
        ctx.moveTo(getX(0), getY(historyData[0][key] || 0));
        for (let i = 1; i < count; i++) {
          ctx.lineTo(getX(i), getY(historyData[i][key] || 0));
        }

        // Fill under curve
        ctx.save();
        ctx.lineTo(getX(count - 1), paddingTop + plotHeight);
        ctx.lineTo(getX(0), paddingTop + plotHeight);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, paddingTop, 0, paddingTop + plotHeight);
        grad.addColorStop(0, fillColor);
        grad.addColorStop(1, "rgba(0, 0, 0, 0)");
        ctx.fillStyle = grad;
        ctx.fill();
        ctx.restore();

        // Stroke line
        ctx.save();
        ctx.strokeStyle = strokeColor;
        ctx.lineWidth = 2.0;
        ctx.beginPath();
        ctx.moveTo(getX(0), getY(historyData[0][key] || 0));
        for (let i = 1; i < count; i++) {
          ctx.lineTo(getX(i), getY(historyData[i][key] || 0));
        }
        ctx.stroke();
        ctx.restore();
      }

      // Draw TX (upload - magenta) then RX (download - cyan)
      drawSeries("tx", "#e040fb", "rgba(224, 64, 251, 0.2)");
      drawSeries("rx", "#00d2ff", "rgba(0, 210, 255, 0.25)");

      // Time labels
      ctx.fillStyle = "#64748b";
      ctx.textAlign = "center";
      if (historyData.length > 0) {
        ctx.fillText(historyData[0].time || "", paddingLeft, height - 5);
        ctx.fillText(historyData[historyData.length - 1].time || "", width - paddingRight, height - 5);
      }
    }

    // Polling Fetch Loop
    async function fetchStatus() {
      if (isPaused) return;
      try {
        const res = await fetch("/api/status");
        if (!res.ok) throw new Error("HTTP error " + res.status);
        const data = await res.json();
        updateUI(data);
      } catch (err) {
        console.warn("Polling error:", err);
        document.getElementById("availDot").className = "pulse-dot offline";
        document.getElementById("availText").textContent = "DISCONNECTED";
      }
    }

    function updateUI(data) {
      if (!data) return;

      const snap = data.snapshot || {};
      const agg = snap.aggregate || {};
      const avail = snap.availability || {};
      const ifaces = snap.interfaces || {};
      const thresh = data.thresholds || {};

      // Availability Pill
      const availDot = document.getElementById("availDot");
      const availText = document.getElementById("availText");
      const statusStr = avail.status || "OFFLINE";
      availDot.className = "pulse-dot" + (statusStr === "DEGRADED" ? " degraded" : statusStr === "OFFLINE" ? " offline" : "");
      availText.textContent = `${statusStr} (${avail.latency_ms !== null ? avail.latency_ms + ' ms' : 'N/A'})`;

      // Gateway Card
      document.getElementById("gatewayStatus").textContent = statusStr;
      document.getElementById("gatewayStatus").style.color = statusStr === "ONLINE" ? "var(--green)" : statusStr === "DEGRADED" ? "var(--amber)" : "var(--red)";
      document.getElementById("latencyPill").textContent = avail.latency_ms !== null ? `${avail.latency_ms} ms` : "unreachable";
      document.getElementById("gatewayIp").textContent = avail.gateway_ip || "None";
      document.getElementById("targetHost").textContent = avail.target_host || "1.1.1.1:53";
      document.getElementById("sessionDuration").textContent = "Uptime: " + formatDuration(snap.elapsed_seconds || 0);

      // KPI Numbers
      const rxRate = agg.rx_bytes_sec || 0;
      const txRate = agg.tx_bytes_sec || 0;
      const totalRate = agg.total_bytes_sec || 0;

      document.getElementById("rxRate").textContent = formatBytes(rxRate, true);
      document.getElementById("txRate").textContent = formatBytes(txRate, true);
      document.getElementById("totalRate").textContent = formatBytes(totalRate, true);

      document.getElementById("sessionRx").textContent = formatBytes(agg.session_rx_bytes || 0);
      document.getElementById("sessionTx").textContent = formatBytes(agg.session_tx_bytes || 0);
      document.getElementById("sessionTotal").textContent = formatBytes(agg.session_total_bytes || 0);

      // Update Threshold Labels
      currentThresholdBytes = thresh.total_rate_bytes_sec || null;
      rxThresholdBytes = thresh.rx_rate_bytes_sec || null;
      txThresholdBytes = thresh.tx_rate_bytes_sec || null;

      document.getElementById("threshLabel").textContent = currentThresholdBytes ? "Threshold: " + formatBytes(currentThresholdBytes, true) : "Threshold: Disabled";
      document.getElementById("rxLimitLabel").textContent = rxThresholdBytes ? "Limit: " + formatBytes(rxThresholdBytes, true) : "Limit: -";
      document.getElementById("txLimitLabel").textContent = txThresholdBytes ? "Limit: " + formatBytes(txThresholdBytes, true) : "Limit: -";

      // Meters
      const maxBandwidthForMeter = currentThresholdBytes || (10 * 1024 * 1024);
      document.getElementById("totalMeter").style.width = Math.min(100, (totalRate / maxBandwidthForMeter) * 100) + "%";
      document.getElementById("rxMeter").style.width = Math.min(100, (rxRate / (rxThresholdBytes || maxBandwidthForMeter)) * 100) + "%";
      document.getElementById("txMeter").style.width = Math.min(100, (txRate / (txThresholdBytes || maxBandwidthForMeter)) * 100) + "%";

      // Active Interfaces count
      const activeList = agg.active_interfaces || [];
      document.getElementById("activeCount").textContent = `${activeList.length} Active`;
      document.getElementById("interfaceSummaryTag").textContent = `${activeList.length} Active / ${Object.keys(ifaces).length} Total`;

      // Render Interface Cards
      renderInterfaces(ifaces);

      // Alerts Handling
      const alerts = data.recent_alerts || [];
      renderAlertsTable(alerts);

      latestData = data;

      // Active breaches & Alert Banner Handling
      const activeBreaches = data.active_breaches || [];
      const currentTickAlerts = snap.alerts || [];
      const alertBanner = document.getElementById("alertBanner");

      // Check current tick alerts for audible chimes & notifications
      for (const alert of currentTickAlerts) {
        if (alert.is_recovery) {
          showToast(`✓ Recovered: ${alert.message}`);
        } else {
          const key = alert.timestamp + ":" + alert.message;
          if (!lastAlertTimestamps.has(key)) {
            lastAlertTimestamps.add(key);
            playAlertChime();
            sendDesktopNotification(`NetMon Alert [${alert.severity}]`, alert.message);
          }
        }
      }

      if (activeBreaches.length > 0) {
        const topBreach = activeBreaches[0];
        alertBanner.style.display = "flex";
        alertBanner.style.borderColor = (topBreach.severity === "CRITICAL") ? "var(--red)" : "var(--amber)";
        const sevElem = document.getElementById("alertBannerSeverity");
        sevElem.textContent = topBreach.severity || "CRITICAL";
        sevElem.className = "alert-badge " + (topBreach.severity || "CRITICAL");
        document.getElementById("alertBannerMsg").textContent = topBreach.message || "Threshold breached!";
      } else {
        alertBanner.style.display = "none";
      }

      // History Chart Update
      if (data.history && data.history.length > 0) {
        historyData = data.history;
        drawChart();
      }
    }

    function renderInterfaces(ifaces) {
      const container = document.getElementById("interfaceList");
      const ifaceSelect = document.getElementById("cfgInterface");
      const currentSelected = ifaceSelect.value;

      container.innerHTML = "";
      const names = Object.keys(ifaces);
      if (names.length === 0) {
        container.innerHTML = '<div style="color: var(--text-dim); font-size: 0.85rem;">No network interfaces found.</div>';
        return;
      }

      // Populate select if empty
      if (ifaceSelect.options.length <= 1) {
        for (const name of names) {
          const opt = document.createElement("option");
          opt.value = name;
          opt.textContent = name;
          ifaceSelect.appendChild(opt);
        }
        ifaceSelect.value = currentSelected;
      }

      for (const name of names) {
        const iface = ifaces[name];
        const isUp = iface.is_up;
        const card = document.createElement("div");
        card.className = "iface-card " + (isUp ? "up" : "down");

        const ipStr = iface.ip_addresses && iface.ip_addresses.length ? iface.ip_addresses.join(", ") : "-";
        const macStr = iface.mac_address || "-";
        const mtuStr = iface.mtu ? `MTU: ${iface.mtu}` : "";
        const speedStr = iface.speed_mbps ? `${iface.speed_mbps} Mbps` : "";

        card.innerHTML = `
          <div class="iface-top">
            <span class="iface-name">${name}</span>
            <span class="status-tag ${isUp ? 'up' : 'down'}">${isUp ? '● UP' : '○ DOWN'}</span>
          </div>
          <div class="iface-details">
            <div>IP: <span style="color: var(--text-main);">${ipStr}</span></div>
            <div>MAC: <span style="color: var(--text-main);">${macStr}</span></div>
            <div>${mtuStr} ${speedStr ? '• ' + speedStr : ''}</div>
          </div>
          <div class="iface-metrics">
            <div>RX: <strong style="color: var(--cyan);">${formatBytes(iface.rx_bytes_sec, true)}</strong> (Total: ${formatBytes(iface.session_rx_bytes)})</div>
            <div>TX: <strong style="color: var(--magenta);">${formatBytes(iface.tx_bytes_sec, true)}</strong> (Total: ${formatBytes(iface.session_tx_bytes)})</div>
          </div>
        `;
        container.appendChild(card);
      }
    }

    function renderAlertsTable(alerts) {
      const tbody = document.getElementById("alertsTableBody");
      if (!alerts || alerts.length === 0) {
        tbody.innerHTML = '<tr><td colspan="4" class="no-alerts-msg">✓ No threshold breaches. All activity within normal bounds.</td></tr>';
        return;
      }

      tbody.innerHTML = "";
      for (const a of alerts) {
        const tr = document.createElement("tr");
        const dateStr = a.timestamp ? new Date(a.timestamp * 1000).toLocaleTimeString() : "";
        const sev = a.is_recovery ? "NORMAL" : (a.severity || "WARNING");
        const sevClass = a.is_recovery ? "NORMAL" : sev;

        tr.innerHTML = `
          <td style="color: var(--text-muted);">${dateStr}</td>
          <td><span class="severity-pill ${sevClass}">${sev}</span></td>
          <td style="font-weight: 700;">${a.interface || 'all'}</td>
          <td style="color: ${a.is_recovery ? 'var(--green)' : 'var(--text-main)'};">${a.message}</td>
        `;
        tbody.appendChild(tr);
      }
    }

    // Event Listeners
    document.getElementById("soundBtn").addEventListener("click", () => {
      soundEnabled = !soundEnabled;
      const btn = document.getElementById("soundBtn");
      btn.textContent = soundEnabled ? "🔊 Sound ON" : "🔇 Sound OFF";
      btn.className = "btn" + (soundEnabled ? " active" : "");
      showToast(soundEnabled ? "Audible alert chime enabled" : "Audible alerts muted");
    });

    document.getElementById("notifyBtn").addEventListener("click", () => {
      if (!("Notification" in window)) {
        showToast("Desktop notifications not supported in this browser");
        return;
      }
      if (Notification.permission === "granted") {
        notificationsEnabled = !notificationsEnabled;
        document.getElementById("notifyBtn").className = "btn" + (notificationsEnabled ? " active" : "");
        showToast(notificationsEnabled ? "Desktop notifications active" : "Desktop notifications disabled");
      } else {
        Notification.requestPermission().then(perm => {
          if (perm === "granted") {
            notificationsEnabled = true;
            document.getElementById("notifyBtn").className = "btn active";
            showToast("Notifications permission granted!");
          } else {
            showToast("Notifications permission denied");
          }
        });
      }
    });

    document.getElementById("pauseBtn").addEventListener("click", async () => {
      isPaused = !isPaused;
      const btn = document.getElementById("pauseBtn");
      btn.textContent = isPaused ? "▶ Resume" : "⏸ Pause";
      btn.className = "btn" + (isPaused ? " btn-danger" : "");
      showToast(isPaused ? "Monitoring paused" : "Monitoring resumed");
      try {
        await fetch("/api/pause", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ paused: isPaused })
        });
      } catch (e) {
        console.warn("Pause sync failed:", e);
      }
      if (!isPaused) fetchStatus();
    });

    document.getElementById("dismissAlertBtn").addEventListener("click", () => {
      document.getElementById("alertBanner").style.display = "none";
    });

    document.getElementById("clearAlertsBtn").addEventListener("click", async () => {
      try {
        await fetch("/api/alerts/clear", { method: "POST" });
        showToast("Alerts log cleared");
        fetchStatus();
      } catch (e) {
        console.error(e);
      }
    });

    document.getElementById("spikeBtn").addEventListener("click", async () => {
      try {
        const res = await fetch("/api/simulate", { method: "POST" });
        const json = await res.json();
        showToast("⚡ Traffic spike simulated! Testing threshold alert...");
        fetchStatus();
      } catch (e) {
        showToast("Simulation trigger failed");
      }
    });

    document.getElementById("exportBtn").addEventListener("click", () => {
      window.open("/api/export", "_blank");
    });

    // Settings Modal
    const modal = document.getElementById("settingsModal");
    document.getElementById("settingsBtn").addEventListener("click", () => {
      if (latestData) {
        const thresh = latestData.thresholds || {};
        const cfg = latestData.config || {};
        if (thresh.total_rate_bytes_sec) {
          document.getElementById("cfgThreshold").value = formatBytes(thresh.total_rate_bytes_sec, true).replace(/\s/g, '');
        } else {
          document.getElementById("cfgThreshold").value = "none";
        }
        document.getElementById("cfgRxThreshold").value = thresh.rx_rate_bytes_sec ? formatBytes(thresh.rx_rate_bytes_sec, true).replace(/\s/g, '') : "";
        document.getElementById("cfgTxThreshold").value = thresh.tx_rate_bytes_sec ? formatBytes(thresh.tx_rate_bytes_sec, true).replace(/\s/g, '') : "";
        document.getElementById("cfgQuota").value = thresh.cumulative_bytes ? formatBytes(thresh.cumulative_bytes).replace(/\s/g, '') : "";
        if (cfg.interval) {
          document.getElementById("cfgInterval").value = String(cfg.interval);
        }
        document.getElementById("cfgLoopback").checked = Boolean(cfg.include_loopback);
        if (cfg.target_interface) {
          document.getElementById("cfgInterface").value = cfg.target_interface;
        } else {
          document.getElementById("cfgInterface").value = "";
        }
      }
      modal.classList.add("open");
    });
    document.getElementById("closeSettingsBtn").addEventListener("click", () => {
      modal.classList.remove("open");
    });
    document.getElementById("cancelSettingsBtn").addEventListener("click", () => {
      modal.classList.remove("open");
    });

    document.getElementById("saveSettingsBtn").addEventListener("click", async () => {
      const payload = {
        threshold: document.getElementById("cfgThreshold").value.trim(),
        rx_threshold: document.getElementById("cfgRxThreshold").value.trim(),
        tx_threshold: document.getElementById("cfgTxThreshold").value.trim(),
        quota: document.getElementById("cfgQuota").value.trim(),
        interval: parseFloat(document.getElementById("cfgInterval").value),
        target_interface: document.getElementById("cfgInterface").value || null,
        include_loopback: document.getElementById("cfgLoopback").checked,
      };

      try {
        const res = await fetch("/api/config", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload)
        });
        if (res.ok) {
          showToast("✓ Settings updated successfully");
          modal.classList.remove("open");
          if (payload.interval) {
            currentInterval = Math.max(200, payload.interval * 1000);
            clearInterval(pollingTimer);
            pollingTimer = setInterval(fetchStatus, currentInterval);
          }
          fetchStatus();
        } else {
          showToast("Failed to apply settings");
        }
      } catch (err) {
        showToast("Error updating settings");
      }
    });

    document.getElementById("resetSessionBtn").addEventListener("click", async () => {
      try {
        await fetch("/api/reset_session", { method: "POST" });
        showToast("Session counters reset to 0");
        fetchStatus();
      } catch (e) {
        showToast("Reset failed");
      }
    });

    // Start Polling
    fetchStatus();
    pollingTimer = setInterval(fetchStatus, currentInterval);
  </script>
</body>
</html>
"""


class NetMonService:
    """
    Background worker service that polls the network interfaces, calculates rates,
    maintains time-series history buffers for frontend charting, and manages alerts.
    """

    def __init__(self, config: NetMonConfig):
        self.config = config
        self.mock_proc: Optional[MockLinuxProc] = None
        self._lock = threading.RLock()
        self._running = False
        self._worker_thread: Optional[threading.Thread] = None

        # Determine procfs vs mock
        proc_dev = os.path.join(self.config.proc_path, "net", "dev")
        if not os.path.isfile(proc_dev):
            self.mock_proc = MockLinuxProc()
            self.config.proc_path = self.mock_proc.proc_path
            self.config.sys_path = self.mock_proc.sys_path
            print(
                f"[NetMon Info] Synthetic Linux procfs activated at: {self.mock_proc.base_dir}",
                file=sys.stderr,
            )

        # 1. Collector
        self.collector = NetworkCollector(
            proc_path=self.config.proc_path,
            sys_path=self.config.sys_path,
        )

        # 2. Availability Checker
        self.availability_checker = AvailabilityChecker(timeout=1.0)

        # 3. Alerter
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

        # 4. Monitor
        self.monitor = NetworkMonitor(
            collector=self.collector,
            availability_checker=self.availability_checker,
            alerter=self.alerter,
            interval=self.config.interval,
            target_interface=self.config.target_interface,
            include_loopback=self.config.include_loopback,
        )

        # State storage
        self.history: collections.deque = collections.deque(maxlen=60)
        self.recent_alerts: collections.deque = collections.deque(maxlen=50)
        self.latest_snapshot: Optional[NetworkSnapshot] = None
        self.is_paused: bool = False
        self.simulate_burst_ticks: int = 0
        self._sim_rx_accum: int = 52428800
        self._sim_tx_accum: int = 26214400
        self.start_time: float = time.time()

        # Seed initial tick
        self.tick_once()

    def start(self) -> None:
        """Spawns background polling worker thread."""
        self._running = True
        self._worker_thread = threading.Thread(target=self._loop, daemon=True)
        self._worker_thread.start()

    def stop(self) -> None:
        """Stops background worker thread."""
        self._running = False
        if self._worker_thread and self._worker_thread.is_alive():
            self._worker_thread.join(timeout=2.0)
        if self.mock_proc:
            self.mock_proc.cleanup()

    def _loop(self) -> None:
        while self._running:
            time.sleep(self.config.interval)
            if not self._running:
                break
            if not self.is_paused:
                self.tick_once()

    def tick_once(self) -> NetworkSnapshot:
        with self._lock:
            # Handle simulated burst spikes
            if self.simulate_burst_ticks > 0:
                burst_factor = 25.0  # High burst (e.g. 25 MB/s)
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

            self.latest_snapshot = snapshot

            # Append to history point
            hist_item = {
                "time": time.strftime("%H:%M:%S", time.localtime(snapshot.timestamp)),
                "timestamp": snapshot.timestamp,
                "rx": round(snapshot.total_rx_bytes_sec, 2),
                "tx": round(snapshot.total_tx_bytes_sec, 2),
                "total": round(snapshot.total_rate_bytes_sec, 2),
                "latency": snapshot.availability.latency_ms or 0,
            }
            self.history.append(hist_item)

            # Record alerts
            for alert in snapshot.alerts:
                alert_dict = {
                    "timestamp": alert.timestamp,
                    "interface": alert.interface,
                    "metric": alert.metric_name,
                    "current": alert.current_value,
                    "threshold": alert.threshold_value,
                    "unit": alert.unit,
                    "severity": alert.severity,
                    "message": alert.message,
                    "is_recovery": alert.is_recovery,
                }
                # Prepend or append to recent alerts
                self.recent_alerts.appendleft(alert_dict)

            return snapshot

    def trigger_simulation(self, ticks: int = 5) -> None:
        """Triggers a simulated traffic burst to test threshold alerts."""
        with self._lock:
            self.simulate_burst_ticks = ticks

    def clear_alerts(self) -> None:
        with self._lock:
            self.recent_alerts.clear()
            self.alerter.recent_alerts.clear()
            self.alerter.clear_active_breaches()

    def reset_session(self) -> None:
        with self._lock:
            self.monitor._start_time = time.time()
            self.monitor._cumulative_rx.clear()
            self.monitor._cumulative_tx.clear()
            self.monitor._initial_stats.clear()
            self.history.clear()
            self.tick_once()

    def update_config(self, params: Dict[str, Any]) -> None:
        with self._lock:
            if "threshold" in params:
                val_raw = params["threshold"]
                if val_raw is not None and str(val_raw).strip() != "":
                    if str(val_raw).strip().lower() in ["none", "off", "disable", "disabled"]:
                        self.alerter.thresholds.total_rate_bytes_sec = None
                        self.config.threshold_bytes_sec = None
                    else:
                        try:
                            val = parse_size_string(val_raw)
                            self.alerter.thresholds.total_rate_bytes_sec = val
                            self.config.threshold_bytes_sec = val
                        except (ValueError, TypeError):
                            pass
                elif val_raw is None:
                    self.alerter.thresholds.total_rate_bytes_sec = None
                    self.config.threshold_bytes_sec = None

            if "rx_threshold" in params:
                val_raw = params["rx_threshold"]
                if val_raw is not None and str(val_raw).strip() != "":
                    if str(val_raw).strip().lower() in ["none", "off", "disable", "disabled"]:
                        self.alerter.thresholds.rx_rate_bytes_sec = None
                        self.config.rx_threshold_bytes_sec = None
                    else:
                        try:
                            val = parse_size_string(val_raw)
                            self.alerter.thresholds.rx_rate_bytes_sec = val
                            self.config.rx_threshold_bytes_sec = val
                        except (ValueError, TypeError):
                            pass
                elif val_raw is None:
                    self.alerter.thresholds.rx_rate_bytes_sec = None
                    self.config.rx_threshold_bytes_sec = None

            if "tx_threshold" in params:
                val_raw = params["tx_threshold"]
                if val_raw is not None and str(val_raw).strip() != "":
                    if str(val_raw).strip().lower() in ["none", "off", "disable", "disabled"]:
                        self.alerter.thresholds.tx_rate_bytes_sec = None
                        self.config.tx_threshold_bytes_sec = None
                    else:
                        try:
                            val = parse_size_string(val_raw)
                            self.alerter.thresholds.tx_rate_bytes_sec = val
                            self.config.tx_threshold_bytes_sec = val
                        except (ValueError, TypeError):
                            pass
                elif val_raw is None:
                    self.alerter.thresholds.tx_rate_bytes_sec = None
                    self.config.tx_threshold_bytes_sec = None

            if "quota" in params:
                val_raw = params["quota"]
                if val_raw is not None and str(val_raw).strip() != "":
                    if str(val_raw).strip().lower() in ["none", "off", "disable", "disabled"]:
                        self.alerter.thresholds.cumulative_bytes = None
                        self.config.quota_bytes = None
                    else:
                        try:
                            val = parse_size_string(val_raw)
                            self.alerter.thresholds.cumulative_bytes = val
                            self.config.quota_bytes = val
                        except (ValueError, TypeError):
                            pass
                elif val_raw is None:
                    self.alerter.thresholds.cumulative_bytes = None
                    self.config.quota_bytes = None

            if "interval" in params and params["interval"]:
                try:
                    ival = float(params["interval"])
                    if ival >= 0.1:
                        self.config.interval = ival
                        self.monitor.interval = ival
                except (ValueError, TypeError):
                    pass

            if "target_interface" in params:
                tif = params["target_interface"] or None
                self.config.target_interface = tif
                self.monitor.target_interface = tif

            if "include_loopback" in params:
                lb = bool(params["include_loopback"])
                self.config.include_loopback = lb
                self.monitor.include_loopback = lb

            if "paused" in params:
                self.is_paused = bool(params["paused"])

    def get_status_data(self) -> Dict[str, Any]:
        with self._lock:
            snap = self.latest_snapshot
            if not snap:
                snap = self.tick_once()

            active_breaches = self.alerter.get_active_breaches()

            snapshot_dict = {
                "timestamp": snap.timestamp,
                "elapsed_seconds": snap.elapsed_seconds,
                "availability": {
                    "is_online": snap.availability.is_online,
                    "status": snap.availability.status,
                    "latency_ms": snap.availability.latency_ms,
                    "target_host": snap.availability.target_host,
                    "gateway_ip": snap.availability.gateway_ip,
                    "gateway_reachable": snap.availability.gateway_reachable,
                    "details": snap.availability.details,
                },
                "aggregate": {
                    "rx_bytes_sec": snap.total_rx_bytes_sec,
                    "tx_bytes_sec": snap.total_tx_bytes_sec,
                    "total_bytes_sec": snap.total_rate_bytes_sec,
                    "session_rx_bytes": snap.total_session_rx_bytes,
                    "session_tx_bytes": snap.total_session_tx_bytes,
                    "session_total_bytes": snap.total_session_bytes,
                    "active_interfaces": snap.active_interfaces,
                    "inactive_interfaces": snap.inactive_interfaces,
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
                        "operstate": iface.operstate,
                        "carrier": iface.carrier,
                        "mac_address": iface.mac_address,
                        "mtu": iface.mtu,
                        "speed_mbps": iface.speed_mbps,
                        "ip_addresses": iface.ip_addresses,
                        "is_up": iface.is_up,
                    }
                    for name, iface in snap.interfaces.items()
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
                    for a in snap.alerts
                ],
            }

            return {
                "snapshot": snapshot_dict,
                "history": list(self.history),
                "recent_alerts": list(self.recent_alerts),
                "active_breaches": active_breaches,
                "thresholds": {
                    "total_rate_bytes_sec": self.alerter.thresholds.total_rate_bytes_sec,
                    "rx_rate_bytes_sec": self.alerter.thresholds.rx_rate_bytes_sec,
                    "tx_rate_bytes_sec": self.alerter.thresholds.tx_rate_bytes_sec,
                    "cumulative_bytes": self.alerter.thresholds.cumulative_bytes,
                },
                "config": {
                    "interval": self.config.interval,
                    "target_interface": self.config.target_interface,
                    "include_loopback": self.config.include_loopback,
                },
                "is_paused": self.is_paused,
                "server_time": time.time(),
            }


class NetMonHTTPHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler serving NetMon REST API and Frontend Dashboard."""

    service: Optional[NetMonService] = None  # Class-level fallback

    @property
    def netmon_service(self) -> NetMonService:
        if hasattr(self.server, "service") and getattr(self.server, "service"):
            return getattr(self.server, "service")
        return getattr(self, "service", None)

    def log_message(self, format, *args):
        # Silence default HTTP server access logs to keep terminal tidy
        pass

    def _send_cors_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")

    def do_OPTIONS(self):
        self.send_response(200)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/" or path == "/index.html":
            body = HTML_TEMPLATE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(body)

        elif path == "/api/status":
            data = self.netmon_service.get_status_data()
            body = json.dumps(data).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self.send_header("Content-Length", str(len(body)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(body)

        elif path == "/api/history":
            body = json.dumps({"history": list(self.netmon_service.history)}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(body)

        elif path == "/api/export":
            data = self.netmon_service.get_status_data()
            body = json.dumps(data, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="netmon_snapshot.json"')
            self.send_header("Content-Length", str(len(body)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(body)

        else:
            self.send_response(404)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(b"Not Found")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        content_len = int(self.headers.get("Content-Length", 0))
        post_body = self.rfile.read(content_len) if content_len > 0 else b"{}"

        try:
            params = json.loads(post_body.decode("utf-8")) if post_body else {}
        except Exception:
            params = {}

        if path == "/api/config":
            self.netmon_service.update_config(params)
            resp = json.dumps({"status": "ok", "message": "Configuration updated"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(resp)

        elif path == "/api/pause":
            paused_val = params.get("paused")
            if paused_val is not None:
                self.netmon_service.is_paused = bool(paused_val)
            else:
                self.netmon_service.is_paused = not self.netmon_service.is_paused
            resp = json.dumps({"status": "ok", "is_paused": self.netmon_service.is_paused}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(resp)

        elif path == "/api/simulate":
            self.netmon_service.trigger_simulation(ticks=5)
            self.netmon_service.tick_once()
            resp = json.dumps({"status": "ok", "message": "Simulation active"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(resp)

        elif path == "/api/alerts/clear":
            self.netmon_service.clear_alerts()
            resp = json.dumps({"status": "ok", "message": "Alerts cleared"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(resp)

        elif path == "/api/reset_session":
            self.netmon_service.reset_session()
            resp = json.dumps({"status": "ok", "message": "Session reset"}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp)))
            self._send_cors_headers()
            self.end_headers()
            self.wfile.write(resp)

        else:
            self.send_response(404)
            self.end_headers()


def find_available_port(host: str, start_port: int, max_attempts: int = 50) -> int:
    """Finds an available TCP port starting from start_port."""
    for port in range(start_port, start_port + max_attempts):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((host, port))
                return port
            except OSError:
                continue
    return start_port


def run_web_server(config: NetMonConfig, host: str = "127.0.0.1", port: int = 8080, open_browser: bool = True) -> int:
    """
    Initializes NetMonService and starts the HTTP application server.
    Opens user's browser automatically unless open_browser=False.
    """
    actual_port = find_available_port(host, port)
    service = NetMonService(config)
    service.start()

    server = HTTPServer((host, actual_port), NetMonHTTPHandler)
    server.service = service
    NetMonHTTPHandler.service = service

    url = f"http://{host}:{actual_port}"
    print(f"\n" + "=" * 70)
    print(f"  NETMON // Linux Network Interface & Activity Monitor")
    print(f"  Interactive Web Frontend running at: {url}")
    print(f"  Press Ctrl+C to terminate.")
    print(f"=" * 70 + "\n")

    if open_browser:
        try:
            threading.Timer(0.6, lambda: webbrowser.open(url)).start()
        except Exception:
            pass

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[NetMon Web] Shutting down frontend server...")
    finally:
        server.server_close()
        service.stop()

    return 0


def main(argv: Optional[List[str]] = None) -> int:
    config = parse_config(argv)
    port = getattr(config, "web_port", 8080)
    host = getattr(config, "web_host", "127.0.0.1")
    open_browser = getattr(config, "open_browser", True)
    return run_web_server(config, host=host, port=port, open_browser=open_browser)


if __name__ == "__main__":
    sys.exit(main())
