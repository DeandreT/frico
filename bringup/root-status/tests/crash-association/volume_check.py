# SPDX-License-Identifier: MIT
"""Synthetic services only. No synchronization with shutdown."""

from pathlib import Path
import sys
import time

sys.path.insert(0, "/fixture")
from guest import ctl


def failure(kind: object, exc: object, tb: object) -> None:
    while tb:
        print("VOLUME failed", getattr(tb, "tb_lineno", 0))
        tb = getattr(tb, "tb_next", None)
    ctl("--no-block", "poweroff", user=False)


sys.excepthook = failure
print("\nVOLUME check")
assert Path("/fixture/test-only").is_file()
assert ctl("show", "-p", "LogTarget", "--value") == "auto"
assert ctl("show", "-p", "LogLevel", "--value") == "info"
capture = Path("/fixture/capture").exists()
if capture:
    ctl("start", "steam.service", "steamvr.service")
    print("VOLUME services")
for _ in range(100):
    if Path("/run/frico-late.sock" if capture else "/run/frico-late.result").exists():
        break
    time.sleep(0.1)
else:
    print("VOLUME absent")
    sys.path.insert(0, "/usr/lib/frico/late")
    from receipt import state

    _, pair, pin = Path("/usr/lib/frico/late/selection").read_text().split()
    state(pair, pin)
print("\nVOLUME ready")
if capture:
    for _ in range(100):
        if Path("/run/frico-late.result").exists():
            print("VOLUME anchored")
            break
        time.sleep(0.1)
    else:
        print("VOLUME unavailable")
