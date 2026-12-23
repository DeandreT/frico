# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only import helpers for sibling Frico modules.

Imports stable APIs from ``board/``, ``target/``, ``steamframe/``, and ``system/``
without modifying or duplicating their implementations.
"""

from __future__ import annotations

from pathlib import Path
import sys
from types import ModuleType


def repo_root() -> Path:
    """Return the Frico repository root directory (``.../frico``)."""
    # native/src/frico_native/_imports.py -> parents[3] == repo root
    return Path(__file__).resolve().parents[3]


def _ensure_sys_path(rel_path: str) -> None:
    candidate = repo_root() / rel_path
    if candidate.is_dir():
        text = str(candidate)
        if text not in sys.path:
            sys.path.insert(0, text)


def import_frico_board() -> tuple[ModuleType, ModuleType, ModuleType, ModuleType]:
    """Import ``frico_board.{audit,fdt,kbuild,kconfig}`` read-only."""
    _ensure_sys_path("board")
    import frico_board.audit as board_audit  # type: ignore[import-not-found]
    import frico_board.fdt as board_fdt  # type: ignore[import-not-found]
    import frico_board.kbuild as board_kbuild  # type: ignore[import-not-found]
    import frico_board.kconfig as board_kconfig  # type: ignore[import-not-found]

    return board_audit, board_fdt, board_kbuild, board_kconfig


def import_frico_steamframe() -> tuple[ModuleType, ModuleType, ModuleType]:
    """Import ``frico_steamframe.{kernel_audit,rootfs_audit,steamos_manager}`` read-only."""
    _ensure_sys_path("steamframe/src")
    import frico_steamframe.kernel_audit as sf_kernel  # type: ignore[import-not-found]
    import frico_steamframe.rootfs_audit as sf_rootfs  # type: ignore[import-not-found]
    import frico_steamframe.steamos_manager as sf_manager  # type: ignore[import-not-found]

    return sf_kernel, sf_rootfs, sf_manager


def import_frico_steamframe_extras() -> tuple[ModuleType, ModuleType]:
    """Import ``frico_steamframe.{elf_audit,systemd_vm}`` read-only."""
    _ensure_sys_path("steamframe/src")
    import frico_steamframe.elf_audit as sf_elf  # type: ignore[import-not-found]
    import frico_steamframe.systemd_vm as sf_systemd_vm  # type: ignore[import-not-found]

    return sf_elf, sf_systemd_vm


def import_frico_target() -> tuple[ModuleType, ModuleType, ModuleType]:
    """Import ``frico_target.{catalog,stager,verifier}`` read-only."""
    _ensure_sys_path("target/src")
    import frico_target.catalog as target_catalog  # type: ignore[import-not-found]
    import frico_target.stager as target_stager  # type: ignore[import-not-found]
    import frico_target.verifier as target_verifier  # type: ignore[import-not-found]

    return target_catalog, target_stager, target_verifier


def import_frico_system() -> tuple[ModuleType, ModuleType, ModuleType, ModuleType]:
    """Import ``frico_system.{assembler,ext4,integrity,vfs}`` read-only."""
    _ensure_sys_path("system/src")
    import frico_system.assembler as sys_assembler  # type: ignore[import-not-found]
    import frico_system.ext4 as sys_ext4  # type: ignore[import-not-found]
    import frico_system.integrity as sys_integrity  # type: ignore[import-not-found]
    import frico_system.vfs as sys_vfs  # type: ignore[import-not-found]

    return sys_assembler, sys_ext4, sys_integrity, sys_vfs
