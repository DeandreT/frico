# SPDX-License-Identifier: MIT
"""Independent SHA-256 pin verification, lockfile parsing, and overlay manifest checks."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import native_boundary
from ._file_integrity import (
    FileCheck,
    IntegrityError,
    check_files,
    file_batches,
    normalize_pins,
    verified_lockfile_pins,
    verified_package_snapshot,
)
from ._tree_digest import TreeDigestEntry, canonical_tree_sha256

__all__ = [
    "CHUNK_SIZE",
    "MAX_LOCKFILE_BYTES",
    "MAX_MANIFEST_BYTES",
    "FileCheck",
    "IntegrityError",
    "TreeDigestEntry",
    "canonical_tree_sha256",
    "check_files",
    "file_batches",
    "load_pinned_lockfile",
    "normalize_pins",
    "normalize_sha256",
    "sha256_file_bounded",
    "verified_package_snapshot",
    "verify_file_sha256",
    "verify_overlay_manifest",
]


CHUNK_SIZE = 65536
MAX_LOCKFILE_BYTES = 8 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024


def normalize_sha256(digest: str, *, context: str = "sha256") -> str:
    """Validate and lowercase a 64-character hexadecimal SHA-256 digest."""
    result = next(normalize_pins([(digest, context)]))
    if isinstance(result, IntegrityError):
        raise result
    return result


def sha256_file_bounded(
    path: Path,
    *,
    max_bytes: int | None = None,
    follow_symlinks: bool = False,
) -> tuple[str, int]:
    """Hash a regular file under the configured cap; refuse leaf symlinks by default."""
    result = next(
        check_files([FileCheck(path, max_bytes, follow_symlinks=follow_symlinks)])
    )
    if isinstance(result, IntegrityError):
        raise result
    return result


def verify_file_sha256(
    path: Path,
    expected_sha256: str,
    *,
    max_bytes: int | None = None,
    label: str = "input",
    follow_symlinks: bool = False,
) -> tuple[str, int]:
    """Verify a regular file matches an independent SHA-256 pin before use."""
    result = next(
        check_files(
            [FileCheck(path, max_bytes, expected_sha256, label, follow_symlinks)]
        )
    )
    if isinstance(result, IntegrityError):
        raise result
    return result


def load_pinned_lockfile(
    lockfile_path: Path,
    expected_sha256: str,
    *,
    max_bytes: int = MAX_LOCKFILE_BYTES,
) -> dict[str, str]:
    """Verify a lockfile/SHA256SUMS against its independent pin and parse entries.

    Supports standard ``<sha256>  <filename>`` (``packages.lock`` and
    ``SHA256SUMS``) format. Keys are normalized to archive basenames; conflicting
    duplicate entries for the same filename are rejected.
    """
    return verified_lockfile_pins(
        FileCheck(
            lockfile_path, max_bytes, expected_sha256, f"lockfile {lockfile_path.name}"
        ),
        limit=max_bytes,
    )


def verify_overlay_manifest(
    overlay_dir: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a staged overlay in Rust and preserve the Python caller report."""
    report = _verify_overlay_files(
        overlay_dir, expected_manifest_sha256=expected_manifest_sha256
    )
    return {
        "manifest_sha256": report["manifest_sha256"],
        "verified_files": report["verified_files"],
        "implied_dirs": report["implied_dirs"],
        "skeleton_kind": report["skeleton_kind"],
        "allowed_files": set(report["file_identities"]),
    }


def _verify_overlay_files(
    overlay_dir: Path,
    *,
    expected_manifest_sha256: str | None = None,
) -> native_boundary.OverlayReport:
    """Keep the verifier's original file pins and observations for consumption."""
    try:
        return native_boundary.verify_overlay_manifest(
            overlay_dir, expected_manifest_sha256
        )
    except (
        native_boundary.ArtifactRefusal,
        native_boundary.ArtifactEngineUnavailable,
    ) as exc:
        raise IntegrityError(str(exc)) from None
