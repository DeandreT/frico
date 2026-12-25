# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only sibling imports for ``frico_system_gamescope`` without modifying sibling trees."""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Any, Protocol


class SystemBaseAPI(Protocol):
    @property
    def BaseVerifyError(self) -> type[Exception]: ...

    def describe_profile_inputs(
        self,
        profile: str = ...,
        *,
        systemd_manifest_path: Path | None = ...,
        vm_manifest_path: Path | None = ...,
        xr_driver_manifest_path: Path | None = ...,
        xr_delta_manifest_path: Path | None = ...,
        turnip_manifest_path: Path | None = ...,
        audio_pins_path: Path | None = ...,
        network_pins_path: Path | None = ...,
        pico4_delta_manifest_path: Path | None = ...,
    ) -> dict[str, Any]: ...
    def verify_clean_base(self, out_dir: Path) -> dict[str, Any]: ...
    def check_merged_viability(
        self,
        base_dir: Path,
        target_overlay_dir: Path | None = ...,
    ) -> dict[str, Any]: ...


class XrDriverSmokeAPI(Protocol):
    def _resolve_qemu_host_libs(
        self, qemu_bin: Path
    ) -> tuple[Path, dict[str, Path]]: ...


class XrSessionInspectorAPI(Protocol):
    @property
    def SessionAuditError(self) -> type[Exception]: ...
    @property
    def GAMESCOPE_OPENVR_MARKERS(self) -> tuple[bytes, ...]: ...
    @property
    def REQUIRED_BASALT_VIT_EXPORTS(self) -> tuple[str, ...]: ...
    @property
    def REQUIRED_EGL_GLX_DISPATCH_SONAMES(self) -> tuple[str, ...]: ...

    def inspect_session_prerequisites(
        self,
        base_root: Path,
        target_stage: Path,
        *,
        verify_target_manifest: bool = ...,
        user_config_dir: Path | None = ...,
        user_home_rel: str = ...,
        redact_paths: bool = ...,
    ) -> dict[str, Any]: ...
    def inspect_elf64_aarch64_bytes(
        self,
        data: bytes,
        *,
        expect_shared_object: bool = ...,
        parse_dynamic: bool = ...,
        check_exports: tuple[str, ...] = ...,
        require_executable_entry: bool = ...,
    ) -> dict[str, Any]: ...


def repo_root() -> Path:
    """Return the Frico repository root directory."""
    # system/gamescope/src/frico_system_gamescope/_imports.py -> parents[4] == repo root
    return Path(__file__).resolve().parents[4]


def _ensure_sys_path(path: Path) -> None:
    text = str(path.resolve())
    if text not in sys.path:
        sys.path.insert(0, text)


def import_frico_system_base() -> SystemBaseAPI:
    """Import public ``frico_system_base`` APIs read-only."""
    _ensure_sys_path(repo_root() / "system" / "base" / "src")
    import frico_system_base

    return frico_system_base


def import_frico_system() -> tuple[Any, Any, Any, Any]:
    """Import ``(assembler, ext4, integrity, vfs)`` from sibling ``system/src/``."""
    _ensure_sys_path(repo_root() / "system" / "src")
    from frico_system import assembler, ext4, integrity, vfs

    return assembler, ext4, integrity, vfs


def import_frico_target() -> tuple[Any, Any]:
    """Import ``(catalog, verifier)`` from sibling ``target/src/``."""
    _ensure_sys_path(repo_root() / "target" / "src")
    from frico_target import catalog, verifier

    return catalog, verifier


def import_frico_xr_driver() -> XrDriverSmokeAPI:
    """Import ``smoke`` from sibling ``xr/driver/`` (for host QEMU lib resolver)."""
    _ensure_sys_path(repo_root() / "xr" / "driver")
    from frico_xr_driver import smoke

    return smoke


def import_frico_xr_session() -> XrSessionInspectorAPI:
    """Import ``inspector`` from sibling ``xr/session/`` read-only."""
    _ensure_sys_path(repo_root() / "xr" / "session")
    from frico_xr_session import inspector

    return inspector
