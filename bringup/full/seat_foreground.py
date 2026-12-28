# SPDX-License-Identifier: MIT
"""Check existing seat ownership without starting a session or setting focus."""

from collections.abc import Callable
import re
import subprocess

REQUIRED = {
    "User": "1000",
    "Name": "steamos",
    "Seat": "seat0",
    "Active": "yes",
    "Remote": "no",
}


def fields(state: str) -> str:
    checks = []
    for key, expected in REQUIRED.items():
        values = [
            s.removeprefix(key + "=")
            for s in state.splitlines()
            if s.startswith(key + "=")
        ]
        if not values:
            status = "missing"
        elif len(values) != 1:
            status = "duplicate"
        elif not values[0]:
            status = "empty"
        else:
            status = "ok" if values[0] == expected else "rejected"
        checks.append(f"{key}:{status}")
    report = " ".join(checks)
    if any(not check.endswith(":ok") for check in checks):
        raise ValueError(report)
    return report


def login(*args: str) -> str:
    return subprocess.check_output(
        ["loginctl", *args], timeout=12, text=True, stderr=subprocess.DEVNULL
    )


def foreground(previous: str | None = None, query: Callable[..., str] = login) -> str:
    def read(*args: str) -> str:
        try:
            return query(*args)
        except subprocess.TimeoutExpired:
            raise RuntimeError(f"{args[0]} timeout") from None
        except subprocess.CalledProcessError as exc:
            raise RuntimeError(f"{args[0]} exit {exc.returncode}") from None

    def active() -> str:
        session = read("show-seat", "seat0", "-p", "ActiveSession", "--value").strip()
        if not session:
            raise ValueError("empty ActiveSession")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]*", session):
            raise ValueError("invalid ActiveSession")
        return session

    current = active()
    if previous is not None and current != previous:
        raise ValueError("foreground generation changed")
    state = read("show-session", current)
    if active() != current:
        raise ValueError("foreground generation changed during query")
    print("foreground", fields(state), flush=True)
    return current
