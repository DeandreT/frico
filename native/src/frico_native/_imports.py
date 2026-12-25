# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only import helpers for sibling Frico modules.

Imports stable APIs from ``board/``, ``target/``, ``steamframe/``, and ``system/``
without modifying or duplicating their implementations.
"""

from __future__ import annotations

import importlib.util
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


def _load_sibling_module(module_name: str, rel_file_path: str) -> ModuleType:
    """Load a checked-in sibling Python module strictly read-only and cache it."""
    existing = sys.modules.get(module_name)
    if existing is not None:
        return existing

    for rel_dir in (
        "native/src",
        "system/src",
        "target/src",
        "steamframe/src",
        "board",
    ):
        _ensure_sys_path(rel_dir)

    rroot = repo_root().resolve()
    target = (rroot / rel_file_path).resolve()
    if not target.is_relative_to(rroot) or not target.is_file():
        raise ImportError(
            f"Sibling module not found inside repository: {rel_file_path}"
        )

    spec = importlib.util.spec_from_file_location(module_name, target)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load sibling module spec for {rel_file_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = mod
    try:
        spec.loader.exec_module(mod)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise
    return mod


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


def import_system_audio() -> ModuleType:
    """Import ``system/audio/check_audio_stack.py`` read-only."""
    return _load_sibling_module(
        "_frico_system_audio_check", "system/audio/check_audio_stack.py"
    )


def import_system_network() -> ModuleType:
    """Import ``system/network/check_network.py`` read-only."""
    return _load_sibling_module(
        "_frico_system_network_check", "system/network/check_network.py"
    )


def import_system_power() -> ModuleType:
    """Import ``system/power/check_power_prereqs.py`` read-only."""
    return _load_sibling_module(
        "_frico_system_power_check", "system/power/check_power_prereqs.py"
    )


def import_steam_launch_graph() -> ModuleType:
    """Load the shared XR static launch inspector only for an explicit session check."""
    _ensure_sys_path("xr/session")
    from frico_xr_session import launch_graph  # type: ignore[import-not-found]

    return launch_graph
