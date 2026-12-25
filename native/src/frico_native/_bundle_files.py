# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native bundle filenames, errors, and confined file I/O."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any, cast

from .safety import assert_private_dir_mode, write_confined_new_file

MAX_JSON_READ_BYTES = 16 * 1024 * 1024
COPY_CHUNK_SIZE = 65536
BOARD_NAMES = ("Image.gz", "sm8250-pico4-phoenix.dtb", "config", "version")
REQUIRED_REPORTS = {
    "board_audit": "board-audit.json",
    "kernel_audit": "kernel-audit.json",
    "steamos_manager_dtb_match": "steamos-manager-dtb-match.json",
    "target_verify": "target-verify.json",
}
BASE_REPORTS = {
    "base_comparison": "base-comparison.json",
    "merge_plan": "merge-plan.json",
}
STANDALONE_SESSION_REPORT = ("power_prereqs", "power-prereqs.json")
WIFI_REPORT = ("wifi_check", "wifi-check.json")
AUDIO_REPORT = ("audio_integration", "audio-integration.json")
ROOTFS_IMAGE = "rootfs/pico4-native-combined.ext4"
ROOTFS_MANIFEST = ROOTFS_IMAGE + ".manifest.json"


class BundleBuildError(RuntimeError):
    """Raised when planning or building the offline native board bundle fails."""


class BundleVerifyError(ValueError):
    """Raised when an existing native board bundle cannot be safely opened for verification."""


@dataclass(frozen=True)
class PinnedManifest:
    document: dict[str, Any]
    sha256: str
    size_bytes: int
    matched: bool


def _copy_verified_regular_file(
    src_path: Path,
    dest_dir_fd: int,
    dest_name: str,
    *,
    expected_sha256: str,
    expected_size: int,
    mode: int = 0o600,
) -> None:
    """Copy a verified regular file using O_NOFOLLOW + O_CREAT|O_EXCL while re-checking SHA-256."""
    in_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    in_fd = os.open(src_path, in_flags)
    try:
        st = os.fstat(in_fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleBuildError(f"Input is not a regular file: {src_path}")
        out_fd = os.open(dest_name, out_flags, mode, dir_fd=dest_dir_fd)
        try:
            try:
                os.fchmod(out_fd, mode)
            except OSError:
                pass
            hasher = hashlib.sha256()
            total = 0
            with (
                os.fdopen(in_fd, "rb", closefd=False) as in_fh,
                os.fdopen(out_fd, "wb", closefd=False) as out_fh,
            ):
                while True:
                    chunk = in_fh.read(COPY_CHUNK_SIZE)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > expected_size:
                        raise BundleBuildError(
                            f"Input file grew beyond verified size during copy: {src_path}"
                        )
                    hasher.update(chunk)
                    out_fh.write(chunk)
                out_fh.flush()
                os.fsync(out_fd)
            actual_sha = hasher.hexdigest()
            if total != expected_size or actual_sha != expected_sha256:
                raise BundleBuildError(
                    f"TOCTOU mismatch copying {src_path.name}: expected {expected_sha256} ({expected_size} B), "
                    f"got {actual_sha} ({total} B)"
                )
        finally:
            os.close(out_fd)
    finally:
        os.close(in_fd)


def _write_json_report(
    reports_fd: int,
    filename: str,
    payload: dict[str, Any],
) -> dict[str, Any]:
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    write_confined_new_file(reports_fd, filename, raw, mode=0o600)
    return {
        "relative_path": f"reports/{filename}",
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
    }


def _check_regular_files(directory: Path, expected_names: set[str]) -> None:
    """Refuse noncanonical directory entries before any file in the directory is opened."""
    errors = assert_private_dir_mode(directory, directory.name + "/")
    if errors:
        raise BundleVerifyError(errors[0])
    with os.scandir(directory) as entries:
        observed_names = set()
        for entry in entries:
            observed_names.add(entry.name)
            if not entry.is_file(follow_symlinks=False):
                raise BundleVerifyError(
                    f"Non-regular entry in {directory.name}/: {entry.name}"
                )
    unexpected = sorted(observed_names - expected_names)
    missing = sorted(expected_names - observed_names)
    if unexpected or missing:
        raise BundleVerifyError(
            f"{directory.name}/ file set mismatch: unexpected={unexpected}, missing={missing}"
        )


def _read_json_bytes(path: Path, label: str, *, max_bytes: int) -> bytes:
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        with os.fdopen(os.open(path, flags), "rb") as fh:
            if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                raise BundleVerifyError(f"{label} is not a regular file: {path}")
            raw = fh.read(max_bytes + 1)
            if len(raw) > max_bytes:
                raise BundleVerifyError(f"{label} exceeds the JSON size limit: {path}")
            return raw
    except (OSError, ValueError) as exc:
        raise BundleVerifyError(f"Cannot parse {label} ({path}): {exc}") from exc


def _parse_json_object(raw: bytes, path: Path, label: str) -> dict[str, Any]:
    def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON key: {key!r}")
            result[key] = value
        return result

    try:
        data: object = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    except (ValueError, RecursionError) as exc:
        raise BundleVerifyError(f"Cannot parse {label} ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise BundleVerifyError(f"{label} must be a JSON object: {path}")
    return cast(dict[str, Any], data)


def _read_json_nofollow(
    path: Path, label: str, *, max_bytes: int = MAX_JSON_READ_BYTES
) -> tuple[dict[str, Any], str]:
    raw = _read_json_bytes(path, label, max_bytes=max_bytes)
    return _parse_json_object(raw, path, label), hashlib.sha256(raw).hexdigest()


def read_pinned_manifest(
    path: Path,
    label: str,
    expected_sha256: str,
    *,
    max_bytes: int = MAX_JSON_READ_BYTES,
    allow_large: bool = False,
) -> PinnedManifest:
    from frico_system.native_boundary import check_manifest_pin

    raw = _read_json_bytes(path, label, max_bytes=max_bytes)
    document = _parse_json_object(raw, path, label)
    digest, matched = check_manifest_pin(raw, expected_sha256, allow_large=allow_large)
    return PinnedManifest(document, digest, len(raw), matched)
