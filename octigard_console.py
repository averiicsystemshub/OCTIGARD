#!/usr/bin/env python3
"""
OCTIGARD V1 CONSOLE -- compatibility launcher.
By Jonathan M.M. Kayomba, AVERIIC SYSTEMS.

The console is now the OCTIGARD application: the dashboard served by
octigard_app (fabric map, devices panel, agreements, event log, full
controls, per-install provisioning and access token). This script is
kept so the V1 command keeps working:

    python3 octigard_console.py [port]        (default 8770)

It launches the application exactly as `octigard [port]` does.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

from octigard_app.cli import main

if __name__ == "__main__":
    sys.exit(main())
