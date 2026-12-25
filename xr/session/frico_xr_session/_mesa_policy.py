# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Typed, metadata-only request for the paired static Mesa/Zink decision."""

from __future__ import annotations

import json
from typing import TypedDict, TypeGuard, cast

from ._paths import SessionAuditError

_LIMIT = 64 * 1024
_MODES = frozenset(
    {
        "missing_providers",
        "direct_linked_gallium",
        "direct_linked_gallium_blocked",
        "inconsistent_partial_gallium",
        "missing",
        "legacy_dri_invalid",
        "dril_stub_without_gallium",
        "legacy_dri_blocked",
        "legacy_dri_zink",
    }
)
_UNAVAILABLE = (
    "The paired Rust Mesa/Zink policy is unavailable or refused the exchange."
)


class LegacyFacts(TypedDict):
    status: str
    is_libdril: bool
    needed: list[str]
    dependency_failure: str | None
    gallium: list[bool]


class Decision(TypedDict):
    mode: str
    ready: bool
    legacy_status: str | None
    with_gallium: list[int]
    without_gallium: list[int]
    blocked: list[int]


def _indices(value: object, count: int) -> TypeGuard[list[int]]:
    return (
        isinstance(value, list)
        and all(type(index) is int and 0 <= index < count for index in value)
        and value == sorted(set(value))
    )


def decide(
    providers: list[list[bool]], *, all_roles_present: bool, legacy: LegacyFacts | None
) -> Decision:
    from frico._engine import EngineUnavailable, run_engine

    payload = json.dumps(
        {
            "operation": "inspect_mesa_zink",
            "providers": providers,
            "all_roles_present": all_roles_present,
            "legacy": legacy,
        },
        separators=(",", ":"),
    ).encode("ascii")
    if len(payload) > _LIMIT:
        raise SessionAuditError("Mesa/Zink facts exceed the paired request limit.")
    try:
        reply = run_engine(
            ("artifact", "python-v1"), payload=payload, timeout=30, output_limit=_LIMIT
        )
        body: object = json.loads(reply.stdout)
    except (EngineUnavailable, ValueError, RecursionError):
        raise SessionAuditError(_UNAVAILABLE) from None
    match body:
        case {
            "protocol": "frico.artifact.bridge.v1",
            "result": {
                "mode": str(mode),
                "ready": bool(),
                "legacy_status": status,
                "with_gallium": linked,
                "without_gallium": unlinked,
                "blocked": blocked,
                **extra_result,
            } as result,
            **extra,
        } if (
            reply.returncode == 0
            and not extra
            and not extra_result
            and mode in _MODES
            and (status is None if legacy is None else isinstance(status, str))
            and _indices(linked, len(providers))
            and _indices(unlinked, len(providers))
            and _indices(blocked, len(providers))
            and sorted([*linked, *unlinked]) == list(range(len(providers)))
            and set(blocked).issubset(linked)
        ):
            return cast(Decision, result)
    raise SessionAuditError(_UNAVAILABLE)
