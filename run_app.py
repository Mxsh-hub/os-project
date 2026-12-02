#!/usr/bin/env python3
"""
run_app.py - Quick launcher for NetMon Web Frontend Application.
Runs the HTTP server and automatically opens the dashboard in your default browser.
"""

import sys
from netmon.web import main

if __name__ == "__main__":
    sys.exit(main())
