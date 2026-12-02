"""
__main__.py - Allows running netmon directly via `python -m netmon`.
"""

import sys
from .main import main

if __name__ == "__main__":
    sys.exit(main())
