# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only sibling imports for ``frico_system_gamescope`` without modifying sibling trees."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any


def repo_root() -> Path:
    """Return the Frico repository root directory."""
    # system/gamescope/src/frico_system_gamescope/_imports.py -> parents[4] == repo root
    return Path(__file__).resolve().parents[4]


def _ensure_sys_path(path: Path) -> None:
    text = str(path.resolve())
    if text not in sys.path:
        sys.path.insert(0, text)


def import_frico_system_base() -> Any:
    """Import public ``frico_system_base`` APIs read-only."""
    _ensure_sys_path(repo_root() / "system" / "base" / "src")
    import frico_system_base  # type: ignore[import-not-found]

    return frico_system_base


def import_frico_system() -> tuple[Any, Any, Any, Any]:
    """Import ``(assembler, ext4, integrity, vfs)`` from sibling ``system/src/``."""
    _ensure_sys_path(repo_root() / "system" / "src")
    from frico_system import assembler, ext4, integrity, vfs  # type: ignore[import-not-found]

    return assembler, ext4, integrity, vfs


def import_frico_target() -> tuple[Any, Any]:
    """Import ``(catalog, verifier)`` from sibling ``target/src/``."""
    _ensure_sys_path(repo_root() / "target" / "src")
    from frico_target import catalog, verifier  # type: ignore[import-not-found]

    return catalog, verifier


def import_frico_xr_driver() -> Any:
    """Import ``smoke`` from sibling ``xr/driver/`` (for host QEMU lib resolver)."""
    _ensure_sys_path(repo_root() / "xr" / "driver")
    from frico_xr_driver import smoke  # type: ignore[import-not-found]

    return smoke


def import_frico_xr_session() -> Any:
    """Import ``inspector`` from sibling ``xr/session/`` read-only."""
    _ensure_sys_path(repo_root() / "xr" / "session")
    from frico_xr_session import inspector  # type: ignore[import-not-found]

    return inspector
