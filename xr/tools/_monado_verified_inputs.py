# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Paired Rust verification for the Monado diagnostics' package and lock inputs."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
from typing import Any, BinaryIO

from _monado_input_files import DiagError, _read_regular_file_bytes

MAX_PACKAGE_BYTES = 128 * 1024 * 1024
PackageDigest = tuple[str, int]
PackageSnapshot = tuple[BinaryIO, PackageDigest]


def _artifact_verifier() -> ModuleType:
    # Resolve from the checkout, like the diagnostic's other sibling imports.
    # Help and manifest resolution do not need an installed or paired engine.
    system_src = str(Path(__file__).resolve().parents[2] / "system" / "src")
    if sys.path[:1] != [system_src]:
        sys.path[:] = [
            system_src,
            *(entry for entry in sys.path if entry != system_src),
        ]
    try:
        from frico_system import _file_integrity
    except ImportError as exc:
        raise DiagError(
            "The offline Rust artifact engine is unavailable or incompatible."
        ) from exc
    return _file_integrity


def check_pin(
    pkg: dict[str, Any], digest: PackageDigest, *, error: type[RuntimeError] = DiagError
) -> None:
    actual_sha, actual_size = digest
    filename = pkg["filename"]
    if actual_size != pkg["size"]:
        raise error(
            f"{filename}: size mismatch (expected {pkg['size']}, got {actual_size})"
        )
    if actual_sha != pkg["sha256"]:
        raise error(
            f"{filename}: SHA-256 mismatch (expected {pkg['sha256']}, got {actual_sha})"
        )


def package_digest(path: Path) -> PackageDigest:
    verifier = _artifact_verifier()
    (digest,) = verifier.check_files(
        [verifier.FileCheck(path, max_bytes=MAX_PACKAGE_BYTES)]
    )
    if isinstance(digest, verifier.IntegrityError):
        raise DiagError(f"{path.name}: {digest}") from digest
    actual_sha, actual_size = digest
    if (
        not isinstance(actual_sha, str)
        or not isinstance(actual_size, int)
        or isinstance(actual_size, bool)
    ):
        raise DiagError(f"{path.name}: unexpected digest payload from verifier")
    return actual_sha, actual_size


@contextmanager
def package_snapshot(
    path: Path, digest: PackageDigest, directory: Path
) -> Generator[PackageSnapshot, None, None]:
    verifier = _artifact_verifier()
    try:
        with verifier.verified_package_snapshot(
            path, digest[0], max_bytes=MAX_PACKAGE_BYTES, directory=directory
        ) as (verified, staged_digest):
            if staged_digest != digest:
                raise DiagError(f"{path.name}: verified package size changed")
            yield verified, staged_digest
    except verifier.IntegrityError as exc:
        raise DiagError(f"{path.name}: {exc}") from exc


def read_pinned_lock(
    path: Path, expected_sha256: str, *, limit: int, scratch_dir: Path | None
) -> bytes:
    # This lock follows symlinks and keeps its permissive diagnostic grammar.
    # Verify a private copy, then parse the identical, bounded bytes in memory.
    raw = _read_regular_file_bytes(
        path, max_bytes=limit, nofollow=False, label=f"packages.lock ({path})"
    )
    verifier = _artifact_verifier()
    with TemporaryDirectory(prefix="frico-monado-lock-", dir=scratch_dir) as td:
        snapshot = Path(td) / "packages.lock"
        snapshot.write_bytes(raw)
        (digest,) = verifier.check_files(
            [verifier.FileCheck(snapshot, max_bytes=limit)]
        )
    if isinstance(digest, verifier.IntegrityError):
        raise DiagError(f"packages.lock ({path}): {digest}") from digest
    actual_sha, actual_size = digest
    if actual_sha != expected_sha256:
        raise DiagError(
            f"packages.lock SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"
        )
    if actual_size != len(raw):
        raise DiagError("packages.lock: verified size changed")
    return raw
