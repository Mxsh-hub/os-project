#!/usr/bin/env bash
# simulate_traffic.sh - Helper script to generate network traffic for testing alerts on Linux.

set -e

echo "[*] NetMon Traffic Simulator"
echo "[*] Generating synthetic load to trigger bandwidth alert thresholds..."

# Test if curl or wget is available
if command -v curl >/dev/null 2>&1; then
    echo "[*] Downloading test payload using curl to /dev/null..."
    curl -s -o /dev/null http://speedtest.tele2.net/10MB.zip || true
elif command -v wget >/dev/null 2>&1; then
    echo "[*] Downloading test payload using wget to /dev/null..."
    wget -q -O /dev/null http://speedtest.tele2.net/10MB.zip || true
else
    echo "[!] Neither curl nor wget available. Generating local loopback traffic using nc/dd..."
    nc -l -p 9999 > /dev/null &
    NC_PID=$!
    sleep 0.2
    dd if=/dev/urandom bs=1M count=20 | nc 127.0.0.1 9999 || true
    kill $NC_PID 2>/dev/null || true
fi

echo "[✓] Traffic simulation completed."
