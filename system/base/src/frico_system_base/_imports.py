# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only sibling imports for ``frico_system_base`` without modifying sibling trees."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
import sys
from typing import TYPE_CHECKING, Any, ParamSpec, Protocol, TypeVar

if TYPE_CHECKING:
    from frico_xr_driver.smoke import DriverClosureManifest as _DriverClosureManifest
    from frico_xr_driver.smoke import (
        ServiceBasaltDeltaManifest as _ServiceBasaltDeltaManifest,
    )

    from frico_steamframe.elf_audit import ELFAnalysis

_AuditParams = ParamSpec("_AuditParams")
_AuditResult = TypeVar("_AuditResult")


class SteamframeElfAPI(Protocol):
    @property
    def ELFParseError(self) -> type[Exception]: ...

    def arm64_audit_batch(
        self, audit: Callable[_AuditParams, _AuditResult]
    ) -> Callable[_AuditParams, _AuditResult]: ...
    def is_elf_file(self, path: Path) -> bool: ...
    def analyze_elf(self, path: Path) -> ELFAnalysis: ...


class XrDriverSmokeAPI(Protocol):
    @property
    def DEFAULT_MANIFEST_PATH(self) -> Path: ...
    @property
    def DEFAULT_SERVICE_BASALT_DELTA_PATH(self) -> Path: ...
    @property
    def DriverClosureManifest(self) -> type[_DriverClosureManifest]: ...

    def load_manifest(self, path: Path = ...) -> _DriverClosureManifest: ...
    def load_service_basalt_delta(
        self, path: Path = ...
    ) -> _ServiceBasaltDeltaManifest: ...
    def compose_service_basalt_manifest(
        self,
        base_manifest: _DriverClosureManifest,
        delta: _ServiceBasaltDeltaManifest,
    ) -> _DriverClosureManifest: ...
    def _extract_elf_build_id_bytes(self, data: bytes) -> str | None: ...
    def _resolve_qemu_host_libs(
        self, qemu_bin: Path
    ) -> tuple[Path, dict[str, Path]]: ...
    def parse_ld_list_output(
        self, stdout: str, stderr: str = ...
    ) -> Mapping[str, object]: ...


def repo_root() -> Path:
    """Return the Frico repository root directory."""
    # system/base/src/frico_system_base/_imports.py -> parents[4] == repo root
    return Path(__file__).resolve().parents[4]


def _ensure_sys_path(path: Path) -> None:
    text = str(path.resolve())
    if text not in sys.path:
        sys.path.insert(0, text)


def import_frico_steamframe() -> tuple[Any, SteamframeElfAPI, Any]:
    """Import ``(systemd_vm, elf_audit, rootfs_audit)`` from sibling ``steamframe/``."""
    _ensure_sys_path(repo_root() / "steamframe" / "src")
    from frico_steamframe import elf_audit, rootfs_audit, systemd_vm

    return systemd_vm, elf_audit, rootfs_audit


def import_frico_vm() -> tuple[Any, Any]:
    """Import ``(manifest, initramfs)`` from sibling ``vm/``."""
    _ensure_sys_path(repo_root() / "vm")
    from frico_vm import initramfs, manifest

    return manifest, initramfs


def import_frico_xr_driver() -> XrDriverSmokeAPI:
    """Import ``smoke`` from sibling ``xr/driver/``."""
    _ensure_sys_path(repo_root() / "xr" / "driver")
    from frico_xr_driver import smoke

    return smoke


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
