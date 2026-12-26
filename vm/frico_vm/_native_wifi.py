# SPDX-License-Identifier: MIT
"""Separate whole-disk identity and paired system-bus observations."""

from __future__ import annotations

import re

from ._native_boot_contract import NativeBootError
from ._native_user import user_witness


def require_wifi_image(size: int, digest: str) -> None:
    if (size, digest) != (
        396361728,
        "92be99f0a73fe1e6ca7198ea797c6a2ce14a0aea0cb70cd095a882ae4c68ef8a",
    ):
        raise NativeBootError("Stock Wi-Fi requires the reviewed --include-wifi image")


def wifi_witness(console: str, nonce: str) -> dict[str, str | int] | None:
    session = user_witness(console, nonce)
    lines = console.splitlines()
    prefix = "FRICO_NATIVE_WIFI_WITNESS="
    rows = [line for line in lines if line.startswith(prefix)]
    if (
        session is None
        or len(rows) != 1
        or any(line.startswith("FRICO_NATIVE_WIFI_ERROR=") for line in lines)
    ):
        return None
    user = next(line for line in lines if line.startswith("FRICO_NATIVE_USER_WITNESS="))
    if (
        not lines.index(user)
        < lines.index(rows[0])
        < lines.index("FRICO_VM_RESULT=PASS")
    ):
        return None
    values = rows[0].removeprefix(prefix).split(" ")
    if len(values) != 10 or values[:4] != values[4:8]:
        return None
    nm, nm_owner, iwd, iwd_owner = values[:4]
    if (
        any(not re.fullmatch(r"[1-9][0-9]{0,6}", p) for p in (nm, iwd))
        or min(int(nm), int(iwd)) <= 1
        or nm == iwd
        or any(
            int(p) in (session["manager"], session["broker"], session["launcher"])
            for p in (nm, iwd)
        )
        or nm_owner == iwd_owner
        or any(not re.fullmatch(r":1\.[0-9]{1,10}", s) for s in (nm_owner, iwd_owner))
        or any(read not in ("allowed", "denied") for read in values[8:])
    ):
        return None
    return {
        "nm_main_pid": int(nm),
        "nm_bus_owner": nm_owner,
        "iwd_main_pid": int(iwd),
        "iwd_bus_owner": iwd_owner,
        "user_nm_startup_read": values[8],
        "user_iwd_objects_read": values[9],
    }
