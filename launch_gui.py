#!/usr/bin/env python3
"""
Quick launcher for the Security Scanner GUI application.
"""

import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

try:
    from gui_app import main
    if __name__ == "__main__":
        main()
except ImportError as e:
    print(f"Error: Failed to import GUI application: {e}")
    print("Please ensure tkinter is installed.")
    sys.exit(1)
except Exception as e:
    print(f"Error: {e}")
    sys.exit(1)

