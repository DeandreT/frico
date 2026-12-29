# SPDX-License-Identifier: MIT
"""Read only selected user-manager metadata after stopping the guest manager."""

import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, "/fixture")
import association as c
from guest import ctl, journal, us
from late_result import FAILURE, Window, classify

HOME = Path("/home/test")
MANAGER = "user@1000.service"
EXPECTED = {
    "pre": ("pre", 23),
    "main": ("main", 37),
    "stop": ("stop", 255),
    "post": ("post", 21),
    "clean": None,
}


def start(case: str) -> str:
    unit = f"late@{case}.service"
    try:
        ctl("start", unit)
    except subprocess.CalledProcessError:
        if case != "pre":
            raise
    return c.identity(ctl("show", unit, "-p", "InvocationID", "--value"))


def pre_start(data: bytes, window: Window, early: int) -> tuple[str, int] | None:
    return classify(data, window._replace(lower=early, upper=window.lower))


def run() -> None:
    assert os.getuid() == 0 and Path("/fixture/test-only").is_file()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip().replace("-", "")
    manager = ctl("show", MANAGER, "-p", "MainPID", "--value", user=False)
    assert int(manager) > 1
    stale = start("clean")
    ctl("stop", "late@clean.service")
    (HOME / "previous").touch()
    early = us()
    cases = {name: start(name) for name in EXPECTED}
    assert stale != cases["clean"]
    assert ctl("is-failed", "late@pre.service") == "failed"
    for name in ("main", "stop", "post", "clean"):
        assert ctl("is-active", f"late@{name}.service") == "active"
        assert (
            ctl("show", f"late@{name}.service", "-p", "InvocationID", "--value")
            == cases[name]
        )
    boundary = us()
    ctl("stop", MANAGER, user=False)
    assert (
        ctl("show", MANAGER, "-p", "ActiveState", "--value", user=False) == "inactive"
    )
    print("LATE manager-stopped")
    data = journal(
        "_UID,_PID,_COMM,_TRANSPORT,USER_UNIT,USER_INVOCATION_ID,COMMAND,"
        "EXIT_CODE,EXIT_STATUS,MESSAGE_ID,UNIT_RESULT",
        "_UID=1000",
        "_PID=" + manager,
        "MESSAGE_ID=" + c.EXIT,
        "MESSAGE_ID=" + FAILURE,
        *("USER_UNIT=late@" + name + ".service" for name in EXPECTED),
    )
    end = us()
    for name, inv in cases.items():
        unit = f"late@{name}.service"
        post = (HOME / f"{name}.{inv}.post").read_text().strip()
        print("LATE", name, "post", post)
        window = Window(boot, int(manager), unit, inv, boundary, end)
        result = classify(data, window)
        if name == "pre":
            assert result is None
            result = pre_start(data, window, early)
        if name == "clean":
            old = window._replace(invocation=stale)
            assert classify(data, old._replace(lower=1, upper=early)) == ("stop", 255)
            assert classify(data, old) is None
            print("LATE stale pair unknown")
        assert result == EXPECTED[name]
        print("LATE", name, "pair", *(result or ("unknown",)))
    print("LATE done")


if __name__ == "__main__":
    try:
        run()
    except Exception as exc:
        tb = exc.__traceback__
        while tb:
            print("LATE failure-line", tb.tb_lineno)
            tb = tb.tb_next
        raise
