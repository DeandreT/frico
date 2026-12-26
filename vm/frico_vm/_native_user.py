# SPDX-License-Identifier: MIT
"""Pinned disk and live relationships for the stock user-manager test."""

from __future__ import annotations

import re

from ._native_boot_contract import NativeBootError

_DISK = "2a6945f8d80bdb388ca474ac1e43f468838524c87b4dc7ae53289f0622cffac3"
_PAYLOAD = "c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140"


def require_user_image(size: int, digest: str) -> None:
    if (size, digest) != (396361728, _DISK):
        raise NativeBootError(
            "Stock user proof requires the reviewed installed user-service disk"
        )


def user_witness(console: str, nonce: str) -> dict[str, int] | None:
    """Require one measured result between the current handshake and probe exit."""
    lines = console.splitlines()
    prefix = "FRICO_NATIVE_USER_WITNESS="
    rows = [line for line in lines if line.startswith(prefix)]
    pong = f"FRICO_VM_HANDSHAKE_PONG={nonce}"
    end = "FRICO_VM_RESULT=PASS"
    if (
        len(rows) != 1
        or lines.count(pong) != 1
        or lines.count(end) != 1
        or not lines.index(pong) < lines.index(rows[0]) < lines.index(end)
        or any(line.startswith("FRICO_NATIVE_USER_ERROR=") for line in lines)
    ):
        return None
    fields = rows[0].removeprefix(prefix).split(" ")
    if (
        len(fields) != 10
        or fields[0] != _PAYLOAD
        or any(not re.fullmatch(r"[0-9]{1,7}", n) for n in fields[1:])
    ):
        return None
    manager, leader, owner, uid, launcher, broker, live, status, failed = map(
        int, fields[1:]
    )
    pids = {manager, launcher, broker, live}
    if not (
        manager == leader == owner
        and uid == 1000
        and status == 0
        and failed == 0
        and len(pids) == 4
        and min(pids) > 1
    ):
        return None
    return {
        "manager": manager,
        "pam_leader": leader,
        "user_bus_owner": owner,
        "launcher": launcher,
        "broker": broker,
        "probe": live,
        "owner_uid": uid,
        "exit_status": status,
        "failed_units": failed,
    }
