# SPDX-License-Identifier: MIT
"""Diskless guest only: one bounded selection during system reboot."""

import os
from pathlib import Path
import sys

sys.path.insert(0, "/fixture")
import association as c
from guest import ctl, journal, us
from late import HOME, MANAGER, start
from late_result import FAILURE, Window, classify

UNIT = "late@stop.service"
ARM = Path("/run/late-window")


def arm() -> None:
    logging = dict(
        line.split("=", 1)
        for line in ctl("show", "-p", "LogTarget,LogLevel").splitlines()
    )
    target = logging["LogTarget"]
    level = logging["LogLevel"]
    if target not in ("auto", "journal", "journal-or-kmsg", "console", "kmsg"):
        target = "other"
    if level not in ("info", "notice", "warning", "debug"):
        level = "other"
    manager = ctl("show", MANAGER, "-p", "MainPID", "--value", user=False)
    inv = start("stop")
    assert ctl("is-active", UNIT) == "active"
    assert ctl("show", UNIT, "-p", "InvocationID", "--value") == inv
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    os.umask(0o077)
    with ARM.open("x") as output:
        print(boot, manager, inv, us(), target, level, file=output)
    print("\nRETURN armed")


def observe() -> None:
    boot, manager, inv, lower, target, level = ARM.read_text().split()
    assert (
        ctl("show", MANAGER, "-p", "ActiveState", "--value", user=False) == "inactive"
    )
    assert not Path("/proc", manager).exists()
    print(f"\nRETURN inactive\nRETURN logging {target} {level}")
    data = journal(
        "_UID,_PID,_COMM,_TRANSPORT,USER_UNIT,USER_INVOCATION_ID,COMMAND,"
        "EXIT_CODE,EXIT_STATUS,MESSAGE_ID,UNIT_RESULT",
        "_UID=1000",
        "_PID=" + manager,
        "USER_UNIT=" + UNIT,
        "MESSAGE_ID=" + c.EXIT,
        "MESSAGE_ID=" + FAILURE,
    )
    result = classify(data, Window(boot, int(manager), UNIT, inv, int(lower), us()))
    if (HOME / f"stop.{inv}.post").read_text().strip() == "exit-code exited 0":
        print("RETURN main-zero")
    print("RETURN pair-255" if result == ("stop", 255) else "RETURN unknown")


if __name__ == "__main__":
    assert __debug__ and os.getuid() == 0 and Path("/fixture/test-only").is_file()
    try:
        {"arm": arm, "read": observe}[sys.argv[1]]()
    except Exception as exc:
        tb = exc.__traceback__
        while tb:
            print("RETURN error", tb.tb_lineno)
            tb = tb.tb_next
        raise
