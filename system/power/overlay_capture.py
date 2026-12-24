# SPDX-License-Identifier: MIT
"""Capture archive metadata without unpacking or executing package members."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
from typing import BinaryIO, TypedDict, cast

from frico_target.catalog import PackageSelection
from power_bridge import PowerCheck, request_power
from power_contract import (
    MAX_PKG_COMPRESSED_BYTES,
    PICO4_POWER_STAGED_HELPER_SHA256,
    PowerPrereqError,
    _ensure_private_offline_path,
)

from frico_system.integrity import (
    FileCheck,
    IntegrityError,
    check_files,
    verified_package_snapshot,
)
from frico_system.vfs import MAX_PKGINFO_BYTES, VfsError, normalize_virtual_path


class PackageEvidence(TypedDict):
    path: str
    sha256: str
    pkginfo_depends: list[str]
    member_count: int


class _PackageInput(TypedDict):
    report: PackageEvidence
    size_bytes: int
    helper_hashes: dict[str, str]


class OverlayObserved(TypedDict):
    overlay_dir: str | None
    package: PackageEvidence | None


class OverlayReport(TypedDict):
    schema_version: int
    audit_kind: str
    passed: bool
    services_activated: bool
    session_launch_ready: bool
    real_hardware_safety_verified: bool
    observed: OverlayObserved
    checks: list[PowerCheck]
    blocking_reasons: list[str]
    warnings: list[str]


def _archive(
    path: Path,
    snapshot: BinaryIO,
    sha256: str,
    size: int,
    decompress: Callable[[Path, BinaryIO], bytes],
) -> _PackageInput:
    depends: list[str] = []
    member_names: set[str] = set()
    helper_hashes: dict[str, str] = {}
    with tarfile.open(
        fileobj=io.BytesIO(decompress(path, snapshot)), mode="r:"
    ) as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            if not member.isreg():
                continue
            if name == ".PKGINFO":
                file = archive.extractfile(member)
                assert file is not None
                for line in (
                    file.read(MAX_PKGINFO_BYTES)
                    .decode("utf-8", errors="replace")
                    .splitlines()
                ):
                    key, sep, value = line.partition("=")
                    if sep and key.strip() == "depend" and value.strip():
                        depends.append(value.strip())
                continue
            if name.startswith("."):
                continue
            try:
                normalized = normalize_virtual_path(name)
            except VfsError as exc:
                raise PowerPrereqError(
                    f"Unsafe tar path in {path.name}: {exc}"
                ) from exc
            member_names.add(normalized)
            if normalized in PICO4_POWER_STAGED_HELPER_SHA256:
                file = archive.extractfile(member)
                assert file is not None
                digest = hashlib.sha256()
                while chunk := file.read(65536):
                    digest.update(chunk)
                helper_hashes[normalized] = digest.hexdigest()
    return {
        "report": {
            "path": str(path),
            "sha256": sha256,
            "pkginfo_depends": depends,
            "member_count": len(member_names),
        },
        "size_bytes": size,
        "helper_hashes": helper_hashes,
    }


def assess_overlay(
    *,
    overlay_dir: Path | None,
    pkg_path: Path | None,
    verify_hashes: bool,
    package: PackageSelection,
    decompress: Callable[[Path, BinaryIO], bytes],
) -> OverlayReport:
    if overlay_dir is None and pkg_path is None:
        raise PowerPrereqError("Supply at least one of overlay_dir or pkg_path")
    observation = None
    pin_error = None
    if pkg_path is not None:
        path = _ensure_private_offline_path(pkg_path, label="pico4-power package")
        expected = package.sha256
        if not verify_hashes:
            # An observed digest binds the inspection to exactly one byte
            # sequence. It is not an independent package pin.
            observed = next(
                check_files(
                    [
                        FileCheck(
                            path,
                            MAX_PKG_COMPRESSED_BYTES,
                            reject_symlink_ancestry=True,
                        )
                    ]
                )
            )
            if isinstance(observed, IntegrityError):
                raise observed
            expected, _ = observed
        with ExitStack() as files:
            try:
                snapshot, (digest, size) = files.enter_context(
                    verified_package_snapshot(
                        path,
                        expected,
                        max_bytes=MAX_PKG_COMPRESSED_BYTES,
                        directory=Path(tempfile.gettempdir()),
                        label=package.filename,
                        reject_symlink_ancestry=True,
                    )
                )
            except IntegrityError as exc:
                if not verify_hashes:
                    raise
                pin_error = str(exc)
            else:
                observation = _archive(path, snapshot, digest, size, decompress)
    overlay = None
    if overlay_dir is not None and pin_error is None:
        path = _ensure_private_offline_path(overlay_dir, label="overlay_dir")
        overlay = (
            path / "overlay"
            if (path / "overlay").is_dir() and (path / "manifest.json").is_file()
            else path
        )
        if not overlay.is_dir():
            raise PowerPrereqError(f"Overlay root is not a directory: {overlay}")
    report = request_power(
        "audit_power_overlay",
        {
            "overlay": str(overlay) if overlay is not None else None,
            "package": observation,
            "expected_depends": list(package.runtime_depends),
            "verify_hashes": verify_hashes,
            "package_pin_error": pin_error,
        },
        "staged-power-overlay",
    )
    return cast("OverlayReport", report)
