# SPDX-License-Identifier: MIT
"""Offline authority disk and the single sessionless caller's paired observations."""

from __future__ import annotations

import re

from ._native_boot_contract import NativeBootError
from ._native_user import user_witness
from ._native_wifi import wifi_witness

_ACTIONS = ("network-control", "settings.modify.own", "settings.modify.system")


def require_authorization_image(size: int, digest: str) -> None:
    if (size, digest) != (
        397410304,
        "73f373bca4ce2291c346689723e708c73e472e1923cfafbbaf716fe1bab3d5f1",
    ):
        raise NativeBootError("Expected the reviewed Wi-Fi authorization disk")


def authorization_witness(console: str, nonce: str) -> dict[str, object] | None:
    session = user_witness(console, nonce)
    wifi = wifi_witness(console, nonce)
    if session is None or wifi is None:
        return None
    lines = console.splitlines()
    prefix = "FRICO_NATIVE_AUTHORIZATION_WITNESS="
    rows = [line for line in lines if line.startswith(prefix)]
    if len(rows) != 1 or any(
        line.startswith("FRICO_NATIVE_AUTHORIZATION_ERROR=") for line in lines
    ):
        return None
    user_row = next(
        i
        for i, line in enumerate(lines)
        if line.startswith("FRICO_NATIVE_USER_WITNESS=")
    )
    wifi_row = next(
        i
        for i, line in enumerate(lines)
        if line.startswith("FRICO_NATIVE_WIFI_WITNESS=")
    )
    if not user_row < lines.index(rows[0]) < wifi_row:
        return None
    values = rows[0].removeprefix(prefix).split(" ")
    if len(values) != 16 or values[4:10] != [
        "1000",
        "no-session",
        "no-seat",
        "auth",
        "auth",
        "auth",
    ]:
        return None
    pid, caller, nm, authority = values[:4]
    daemon = values[10]
    if values[11:] != [
        "102",
        "102",
        *(str(session[key]) for key in ("manager", "launcher", "broker")),
    ]:
        return None
    if any(
        not re.fullmatch(r"[1-9][0-9]{0,6}", p) or int(p) <= 1 for p in (pid, daemon)
    ):
        return None
    used = {session[k] for k in ("manager", "launcher", "broker", "probe")}
    if (
        pid == daemon
        or any(
            int(p) in used or int(p) in (wifi["nm_main_pid"], wifi["iwd_main_pid"])
            for p in (pid, daemon)
        )
        or nm != wifi["nm_bus_owner"]
        or len({caller, nm, authority, wifi["iwd_bus_owner"]}) != 4
        or any(not re.fullmatch(r":1\.[0-9]{1,10}", s) for s in (caller, authority))
    ):
        return None
    return {
        "caller_pid": int(pid),
        "caller_uid": 1000,
        "caller_bus_owner": caller,
        "logind_session": None,
        "active_local_seat": False,
        "polkit_pid": int(daemon),
        "polkit_bus_owner": authority,
        "polkit_uid": 102,
        "polkit_gid": 102,
        "actions": {
            "org.freedesktop.NetworkManager." + action: {
                "permission": result,
                "authorized": False,
                "challenge": True,
            }
            for action, result in zip(_ACTIONS, values[7:10], strict=True)
        },
    }
