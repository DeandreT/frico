# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in `foss-compose-user-services-v1` host orchestration (#241).

Adds one fixed RAM-only payload and marker to the `foss-compose-services-v1` boot.
The private Rust host authenticates the five pinned user-service FOSS archives and
returns their single verified payload; this module only checks the reply framing and
hands the bytes to the existing curated boot lifecycle. No archive paths, members,
units, commands, users or destinations are selectable, and the payload never reaches
the minimal or services modes.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import TYPE_CHECKING, Literal, TypedDict

from .curated_boot_fixture import CuratedFixtureLease, FixtureError

if TYPE_CHECKING:
    from .curated_boot_driver import CuratedBootReport

__all__ = [
    "FOSS_COMPOSE_USER_SERVICES_PROTOCOL",
    "USER_SERVICE_PAYLOAD_BYTES",
    "USER_SERVICE_PAYLOAD_SHA256",
    "USER_SERVICE_SPEC_SHA256",
    "CuratedUserServicesChecks",
    "boot_curated_user_services_fixture",
    "collect_user_service_payload",
]

FOSS_COMPOSE_USER_SERVICES_PROTOCOL: Literal["foss-compose-user-services-v1"] = (
    "foss-compose-user-services-v1"
)
_BOOT_USER_SERVICES_MARKER_BYTES = b"foss-compose-user-services-v1\n"
USER_SERVICE_PAYLOAD_BYTES = 1_781_734
USER_SERVICE_PAYLOAD_SHA256 = (
    "c5393eb2611558e2024617afef836c0be4aa873e53902d08138b8b1339bd0140"
)
USER_SERVICE_SPEC_SHA256 = (
    "582f7de2d20f87ac747f84d70f2c3fc09cbdd070cd2124c6fbbdbc9ff4d9f1cb"
)
_PAYLOAD_HEADER = (
    f"curated_user_service_payload_v1 {USER_SERVICE_PAYLOAD_BYTES} "
    f"{USER_SERVICE_PAYLOAD_SHA256} {USER_SERVICE_SPEC_SHA256}\n"
).encode("ascii")


class CuratedUserServicesChecks(TypedDict):
    """Explicit boolean outcomes for `foss-compose-user-services-v1` (no raw data)."""

    payload_ram_only: bool
    locked_ephemeral_account: bool
    stock_pam_session: bool
    unprivileged_user_manager: bool
    delegated_cgroup: bool
    separate_user_bus: bool
    user_probe_service: bool


def _user_services_checks(verified: bool) -> CuratedUserServicesChecks:
    return {
        "payload_ram_only": verified,
        "locked_ephemeral_account": verified,
        "stock_pam_session": verified,
        "unprivileged_user_manager": verified,
        "delegated_cgroup": verified,
        "separate_user_bus": verified,
        "user_probe_service": verified,
    }


def collect_user_service_payload(packages: Path) -> bytes:
    """Authenticate the five fixed archives via Rust and return the verified payload."""
    from .curated_boot_driver import _run_rust_curated

    try:
        directory = Path(packages)
        if (
            not directory.is_absolute()
            or directory.is_symlink()
            or not directory.is_dir()
        ):
            raise FixtureError("fixture_user_service_inputs")
    except (OSError, TypeError):
        raise FixtureError("fixture_user_service_inputs") from None
    result = _run_rust_curated("user-service-payload", cwd=directory)
    if result.returncode == 2 and result.stdout == b"fixture_user_service_inputs\n":
        raise FixtureError("fixture_user_service_inputs")
    if result.returncode != 0 or not result.stdout.startswith(_PAYLOAD_HEADER):
        raise FixtureError("fixture_tool_failed")
    payload = result.stdout[len(_PAYLOAD_HEADER) :]
    if (
        len(payload) != USER_SERVICE_PAYLOAD_BYTES
        or hashlib.sha256(payload).hexdigest() != USER_SERVICE_PAYLOAD_SHA256
    ):
        raise FixtureError("fixture_tool_failed")
    return payload


def boot_curated_user_services_fixture(
    *,
    lease: CuratedFixtureLease,
    kernel_gzip: Path,
    work_dir: Path,
    user_service_payload: bytes,
    timeout: int | None = None,
) -> CuratedBootReport:
    """Production `foss-compose-user-services-v1` boot over an unforgeable curated lease.

    Stages the `foss-compose-services-v1` marker plus the fixed `/boot-user-services`
    marker and verified `/user-service-payload`, then requires the ordered
    `handoff` -> `services` -> `user-services` -> `pass` -> clean poweroff sequence.
    """
    from .curated_boot_driver import (
        _DEFAULT_BOOT_TIMEOUT,
        _build_trusted_guest_artifacts,
        _run_curated_boot,
    )

    return _run_curated_boot(
        lease=lease,
        kernel_gzip=kernel_gzip,
        work_dir=work_dir,
        artifacts_builder=lambda sel, scratch: _build_trusted_guest_artifacts(
            sel, scratch=scratch
        ),
        timeout=_DEFAULT_BOOT_TIMEOUT if timeout is None else timeout,
        include_boot_services=True,
        user_service_payload=user_service_payload,
    )
