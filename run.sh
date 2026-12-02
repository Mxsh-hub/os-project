#!/usr/bin/env bash
# run.sh - Launcher for NetMon

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export PYTHONPATH="$SCRIPT_DIR:$PYTHONPATH"

exec python3 -m netmon "$@"
