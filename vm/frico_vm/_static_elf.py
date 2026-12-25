# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared typed VM adapter to the paired Rust static AArch64 ELF verifier."""

from __future__ import annotations

from typing import Literal

from ._package_snapshot import _select_system_adapter

_UNAVAILABLE_MESSAGE = (
    "The offline Rust artifact engine is unavailable or incompatible."
)

StaticElfRole = Literal[
    "exec_512k",
    "exec_2m",
    "exec_4m",
    "gamescope_guest_run",
]
StaticElfRefusalCode = Literal[
    "INVALID_SIZE",
    "INVALID_HEADER",
    "DYNAMIC_LOADER_SEGMENT",
    "INVALID_LOAD_SEGMENT",
    "ENTRY_NOT_EXECUTABLE",
]


class StaticElfUnavailable(ValueError):
    """The paired Rust artifact engine or adapter is unavailable or incompatible."""

    def __init__(self) -> None:
        super().__init__(_UNAVAILABLE_MESSAGE)


class StaticElfRefusal(ValueError):
    """The paired Rust verifier refused a candidate static AArch64 ELF."""

    def __init__(self, code: StaticElfRefusalCode) -> None:
        self.code: StaticElfRefusalCode = code
        super().__init__(code)


def static_elf_refusal_message(code: StaticElfRefusalCode, label: str) -> str:
    """Format a caller-specific diagnostic for one stable Rust refusal code."""
    capitalized = f"{label[0].upper()}{label[1:]}" if label else "Static ELF"
    if code == "INVALID_SIZE":
        return f"Invalid size for the static ARM64 {label}"
    if code == "DYNAMIC_LOADER_SEGMENT":
        return f"{capitalized} must not require a dynamic loader"
    if code == "INVALID_LOAD_SEGMENT":
        return f"Invalid static ARM64 {label} load segment"
    if code == "ENTRY_NOT_EXECUTABLE":
        return f"{capitalized} entry is not backed by executable bytes"
    return f"Expected a static ARM64 {label} executable"


def verify_static_aarch64_elf(role: StaticElfRole, data: bytes) -> None:
    """Validate a bounded static AArch64 ELF through paired frico-rs (no fallback)."""
    _select_system_adapter()
    try:
        from frico_system.native_boundary import ArtifactEngineUnavailable
        from frico_system.native_boundary import StaticElfRefusal as BoundaryRefusal
        from frico_system.native_boundary import verify_static_aarch64_elf as verify
    except ImportError as exc:
        raise StaticElfUnavailable() from exc
    try:
        verify(role, data)
    except BoundaryRefusal as exc:
        raise StaticElfRefusal(exc.code) from None
    except (ArtifactEngineUnavailable, ImportError) as exc:
        raise StaticElfUnavailable() from exc
