# SPDX-License-Identifier: MIT
"""Request one client restart through the permanent session's user manager."""

import os
from pathlib import Path
import subprocess
from typing import Literal

UNIT = Path("/usr/lib/systemd/user/frico-steam-update.service")
HELPER = Path("/usr/local/bin/frico-steam-update")
SYSTEMCTL = Path("/usr/bin/systemctl")
TIME_MARKER = Path("/run/systemd/timesync/synchronized")
Result = Literal["requested", "unavailable", "unknown"]


def available() -> bool:
    return (
        os.getuid() == os.geteuid() == 1000
        and UNIT.is_file()
        and all(p.is_file() and os.access(p, os.X_OK) for p in (HELPER, SYSTEMCTL))
    )


def time_confirmed() -> bool:
    try:
        with TIME_MARKER.open("rb"):
            return True
    except OSError:
        return False


def request() -> Result:
    if not available():
        return "unavailable"
    try:
        job = subprocess.run(
            [str(SYSTEMCTL), "--user", "start", UNIT.name],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=False,
        )
    except OSError:
        return "unavailable"
    except subprocess.TimeoutExpired:
        # Losing systemctl does not cancel the manager's job.
        return "unknown"
    # The helper can fail during cleanup after Steam accepted the restart.
    return "requested" if job.returncode == 0 else "unknown"
