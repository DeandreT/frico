# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only import helpers for sibling Frico modules (``system/`` and ``xr/``)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from tempfile import gettempdir
from types import ModuleType


def repo_root() -> Path:
    """Return the Frico repository root directory (``.../frico``)."""
    # target/src/frico_target/_imports.py -> parents[3] == repo root
    return Path(__file__).resolve().parents[3]


def _add_system_source() -> None:
    system_src = repo_root() / "system" / "src"
    if system_src.is_dir():
        sys_str = str(system_src)
        if sys_str not in sys.path:
            sys.path.insert(0, sys_str)


def import_frico_system() -> tuple[ModuleType, ModuleType, ModuleType]:
    """Import ``frico_system.{contract,integrity,vfs}`` read-only without copying code."""
    _add_system_source()
    import frico_system.contract as sys_contract  # type: ignore[import-not-found]
    import frico_system.integrity as sys_integrity  # type: ignore[import-not-found]
    import frico_system.vfs as sys_vfs  # type: ignore[import-not-found]

    return sys_contract, sys_integrity, sys_vfs


def read_verified_helper(path: Path, *, sha256: str, size: int) -> bytes:
    """Read only the Rust-verified snapshot, never reopen its input path."""
    _add_system_source()
    from frico_system._file_integrity import verified_package_snapshot  # type: ignore[import-not-found]

    with verified_package_snapshot(
        path, sha256, max_bytes=size, directory=Path(gettempdir())
    ) as (snapshot, digest):
        if digest != (sha256, size):
            raise ValueError("Helper snapshot does not match the pinned identity.")
        data = snapshot.read(size + 1)
    if len(data) != size:
        raise ValueError("Helper snapshot does not match the pinned size.")
    return data


def import_xr_contract_validator() -> ModuleType:
    """Load ``xr/bridge/validate_steamvr_contract.py`` read-only without rewriting it."""
    validator_path = repo_root() / "xr" / "bridge" / "validate_steamvr_contract.py"
    if not validator_path.is_file():
        raise ImportError(
            f"XR SteamVR contract validator not found at {validator_path}"
        )
    mod_name = "_frico_xr_validate_steamvr_contract"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, validator_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot create module spec for {validator_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module
