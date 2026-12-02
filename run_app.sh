#!/usr/bin/env bash
# run_app.sh - Launcher for NetMon Web Frontend Application
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$SCRIPT_DIR:$PYTHONPATH"

exec python3 -m netmon --web "$@"
