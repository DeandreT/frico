# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared clean-base records, limits, and tree identity."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Protocol, cast

from ._imports import import_frico_system
from .profiles import SUPPORTED_PROFILES

if TYPE_CHECKING:
    from frico_target.catalog import PackageSelection
    from frico_vm.initramfs import CpioEntry
    from frico_xr_driver.smoke import DriverClosureManifest


class _TargetCatalogAPI(Protocol):
    CURATED_PACKAGES: tuple[PackageSelection, ...]


class VfsAPI(Protocol):
    def resolve_virtual_symlink(self, link_path: str, target: str, /) -> str: ...


class VmManifestAPI(Protocol):
    def resolve_input_file(
        self, root: Path, filename: str, search_subdirs: tuple[str, ...], /
    ) -> Path | None: ...
    def validate_aarch64_elf_bytes(self, data: bytes, label: str, /) -> None: ...


class ArchiveAPI(Protocol):
    CpioEntry: type[CpioEntry]

    def _decompress_package_tar(self, pkg_path: Path, /) -> bytes: ...
    def extract_allowlisted_entries(
        self, pkg_path: Path, allowlist: tuple[str, ...], /
    ) -> list[CpioEntry]: ...


class XrClosureAPI(Protocol):
    DriverClosureManifest: type[DriverClosureManifest]


MAX_JSON_READ_BYTES = 16 * 1024 * 1024
MAX_BASE_FILE_BYTES = 64 * 1024 * 1024
MAX_PKG_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_BASE_ENTRIES = 50_000
DEFAULT_SOURCE_DATE_EPOCH = (
    1796973319  # overpressure/packages 2026.12.6 reproducible timestamp
)
DEFAULT_QEMU_CPU = "cortex-a76"


class BaseBuildError(RuntimeError):
    """Raised when planning, collecting, validating, or materializing the clean base fails."""


class BaseVerifyError(ValueError):
    """Raised when an existing clean base output cannot be safely opened or fails checks."""


@dataclass
class _StagedEntry:
    path: str
    kind: str  # "dir", "file", "symlink"
    mode: int
    data: bytes = b""
    size: int | None = None
    linkname: str | None = None
    sha256: str | None = None
    sources: list[str] = field(default_factory=list)

    @property
    def byte_size(self) -> int:
        if self.kind != "file":
            return 0
        return self.size if self.size is not None else len(self.data)

    def add_source(self, src: str) -> None:
        if src not in self.sources:
            self.sources.append(src)
            self.sources.sort()

    def to_manifest_record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "path": self.path,
            "kind": self.kind,
            "mode": f"{self.mode:04o}",
            "sources": list(self.sources),
        }
        if self.kind == "file":
            rec["size_bytes"] = self.byte_size
            rec["sha256"] = self.sha256
        elif self.kind == "symlink":
            rec["linkname"] = self.linkname
        return rec


@dataclass(frozen=True)
class _PackagePinRecord:
    name: str
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    size: int
    sha256: str
    licenses: tuple[str, ...]
    manifest_sources: tuple[str, ...]
    resolved_path: Path

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "repo": self.repo,
            "version": self.version,
            "arch": self.arch,
            "filename": self.filename,
            "url": self.url,
            "size_bytes": self.size,
            "sha256": self.sha256,
            "licenses": list(self.licenses),
            "manifest_sources": list(self.manifest_sources),
        }


def _validate_profile(profile: str) -> str:
    if profile not in SUPPORTED_PROFILES:
        raise BaseBuildError(
            f"Unsupported profile {profile!r}; choose from: {', '.join(SUPPORTED_PROFILES)}"
        )
    return profile


def _target_exclusion_sets(
    target_catalog: _TargetCatalogAPI,
) -> tuple[frozenset[str], frozenset[str], tuple[str, ...]]:
    """Return ``(target_pkg_names, exact_target_paths, target_prefixes)`` from ``frico_target``."""
    pkg_names: set[str] = set()
    exact_paths: set[str] = set()
    prefixes: set[str] = set()
    for sel in target_catalog.CURATED_PACKAGES:
        pkg_names.add(sel.pkgname)
        exact_paths.update(sel.allow_exact)
        exact_paths.update(sel.required_paths)
        prefixes.update(sel.allow_prefixes)
    return frozenset(pkg_names), frozenset(exact_paths), tuple(sorted(prefixes))


def _is_target_path(
    rel_path: str, exact_paths: frozenset[str], prefixes: tuple[str, ...]
) -> bool:
    return rel_path in exact_paths or any(
        rel_path.startswith(pref) for pref in prefixes
    )


def _compute_base_tree_sha256(entries: list[_StagedEntry], *, profile: str) -> str:
    _, _, integrity, _ = import_frico_system()
    records = (
        integrity.TreeDigestEntry(
            ent.path, ent.kind, ent.mode, ent.byte_size, ent.sha256, ent.linkname
        )
        for ent in entries
    )
    try:
        return cast(
            "str", integrity.canonical_tree_sha256("clean-base", records, profile=profile)
        )
    except integrity.IntegrityError as exc:
        raise BaseBuildError(f"Cannot compute base_tree_sha256: {exc}") from None
