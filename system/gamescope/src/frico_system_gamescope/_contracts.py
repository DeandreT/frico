# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared Gamescope records, format constants, and errors."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypedDict, TypeGuard

MAX_ARCHIVE_FILE_BYTES = 64 * 1024 * 1024
MAX_PKG_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_LAYER_ENTRIES = 15_000
DEFAULT_SOURCE_DATE_EPOCH = (
    1796973319  # overpressure/packages 2026.12.6 reproducible timestamp
)
DEFAULT_QEMU_CPU = "cortex-a76"

COMPOSED_MANIFEST_NAME = "composed-manifest.json"
COMPOSED_ARTIFACT_KIND = "composed_pico4_runtime_plus_gamescope_base"

_SEARCH_SUBDIRS: tuple[str, ...] = (
    "",
    "holo",
    "packages",
    "overpressure",
    "staged-delta",
    "core",
    "extra",
)

_EXPECTED_LAYER_SCOPE_BOUNDARIES: dict[str, bool] = {
    "optional_layer_only": True,
    "default_build_modified": False,
    "base_dir_modified": False,
    "lavapipe_included": False,
    "proprietary_or_eula_artifacts": False,
    "steamvr_or_steam_client_included": False,
    "firmware_or_keys_included": False,
    "boot_ready": False,
    "flashable_image": False,
}

_EXPECTED_COMPOSED_SCOPE_BOUNDARIES: dict[str, bool] = {
    "composed_layer": True,
    "original_base_modified": False,
    "original_gamescope_modified": False,
    "lavapipe_included": False,
    "proprietary_or_eula_artifacts": False,
    "steamvr_or_steam_client_included": False,
    "firmware_or_keys_included": False,
    "boot_ready": False,
    "flashable_image": False,
}


class GamescopeBuildError(RuntimeError):
    """Raised when planning, validating, or staging the optional Gamescope layer fails."""


class GamescopeVerifyError(ValueError):
    """Raised when verifying an existing staged Gamescope layer, composed base, or sandbox run fails."""


@dataclass
class _LayerEntry:
    path: str
    kind: str  # "dir", "file", "symlink"
    mode: int
    data: bytes = b""
    size: int = 0
    linkname: str | None = None
    sha256: str | None = None
    source_pkg: str = ""

    def to_manifest_record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "path": self.path,
            "kind": self.kind,
            "mode": f"{self.mode:04o}",
            "source_pkg": self.source_pkg,
        }
        if self.kind == "file":
            rec["size_bytes"] = self.size
            rec["sha256"] = self.sha256
        elif self.kind == "symlink":
            rec["linkname"] = self.linkname
        return rec


@dataclass(frozen=True)
class _ResolvedPin:
    name: str
    role: str  # "delta" or "reused_from_base"
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    size_bytes: int
    sha256: str
    licenses: tuple[str, ...]
    manifest_source: str
    purpose: str
    extract_files: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "role": self.role,
            "repo": self.repo,
            "version": self.version,
            "arch": self.arch,
            "filename": self.filename,
            "url": self.url,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "licenses": list(self.licenses),
            "manifest_source": self.manifest_source,
            "purpose": self.purpose,
        }
        if self.extract_files:
            d["extract_files"] = list(self.extract_files)
        return d


def _is_exact_int(val: object) -> TypeGuard[int]:
    return type(val) is int


def _is_hex64(val: object) -> TypeGuard[str]:
    return (
        isinstance(val, str)
        and len(val) == 64
        and all(c in "0123456789abcdef" for c in val)
    )


class PinCatalog(TypedDict):
    manifest_doc: dict[str, Any]
    manifest_path: Path
    is_shipped_default: bool
    reused_manifests: list[dict[str, str]]
    reused_pins: list[_ResolvedPin]
    delta_pins: list[_ResolvedPin]
    all_pins: list[_ResolvedPin]
