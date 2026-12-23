# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only import helpers for sibling Frico modules (``system/`` and ``xr/``)."""

from __future__ import annotations

import importlib.util
from pathlib import Path
import sys
from types import ModuleType


def repo_root() -> Path:
    """Return the Frico repository root directory (``.../frico``)."""
    # target/src/frico_target/_imports.py -> parents[3] == repo root
    return Path(__file__).resolve().parents[3]


def import_frico_system() -> tuple[ModuleType, ModuleType, ModuleType]:
    """Import ``frico_system.{contract,integrity,vfs}`` read-only without copying code."""
    system_src = repo_root() / "system" / "src"
    if system_src.is_dir():
        sys_str = str(system_src)
        if sys_str not in sys.path:
            sys.path.insert(0, sys_str)
    import frico_system.contract as sys_contract  # type: ignore[import-not-found]
    import frico_system.integrity as sys_integrity  # type: ignore[import-not-found]
    import frico_system.vfs as sys_vfs  # type: ignore[import-not-found]

    return sys_contract, sys_integrity, sys_vfs


def import_xr_contract_validator() -> ModuleType:
    """Load ``xr/bridge/validate_steamvr_contract.py`` read-only without rewriting it."""
    validator_path = repo_root() / "xr" / "bridge" / "validate_steamvr_contract.py"
    if not validator_path.is_file():
        raise ImportError(f"XR SteamVR contract validator not found at {validator_path}")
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
