# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Allowlisted service payload extraction and collision-safe destination writes."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from typing import BinaryIO

import real_monado_openxr_diag as client_diag


class ServiceDiagError(RuntimeError):
    """Raised on manifest conflict, hash/license verification, sandbox, or execution failures."""


def _select_extract_member(
    pkg_name: str, rel: str, icd_files: frozenset[str], extra_xcb_libs: frozenset[str]
) -> bool:
    """Allowlist ONLY delta runtime files not already staged by xr/driver stage_verified_sysroot."""
    if pkg_name == "vulkan-swrast":
        return rel in icd_files
    if pkg_name == "libxcb":
        return rel in extra_xcb_libs
    # Top-level usr/lib/*.so* only for the 10 Lavapipe-only packages
    if rel.startswith("usr/lib/") and "/" not in rel[len("usr/lib/") :]:
        base = rel[len("usr/lib/") :]
        return base.endswith(".so") or ".so." in base
    return False


def _extract_pkg_to_tree(
    pkg_name: str,
    pkg_path: Path,
    base_root: Path,
    icd_root: Path,
    seen_paths: dict[str, str],
    *,
    verified: BinaryIO,
    select_member: Callable[[str, str], bool],
    store_member: Callable[[Path, str, str, bytes | str, dict[str, str], str], None],
    icd_files: frozenset[str],
    allowed_licenses: frozenset[str],
    custom_license_packages: frozenset[str],
    max_file_bytes: int,
    max_decompressed_bytes: int,
) -> tuple[list[str], int]:
    """Verify .PKGINFO FOSS licenses and extract ONLY Lavapipe delta files with zero overwrites."""
    if shutil.which("zstd") is None:
        raise ServiceDiagError(
            "zstd binary is required to decompress .pkg.tar.zst archives"
        )

    proc = subprocess.Popen(
        ["zstd", "-dc", "--"],
        stdin=verified,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None

    licenses: list[str] = []
    extracted_count = 0
    total_read = 0

    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for member in tf:
                if member.name in (".", "./"):
                    continue
                rel = client_diag._normalize_tar_path(member.name)
                if rel == ".PKGINFO" and member.isfile():
                    if member.size > 1024 * 1024:
                        raise ServiceDiagError(f"{pkg_path.name}: oversized .PKGINFO")
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    licenses = client_diag._parse_pkginfo_licenses(fobj.read())
                    continue

                if not select_member(pkg_name, rel):
                    continue

                dst_root = icd_root if rel in icd_files else base_root
                if member.issym():
                    target = client_diag._validate_symlink_target(rel, member.linkname)
                    store_member(dst_root, rel, "symlink", target, seen_paths, pkg_name)
                    extracted_count += 1
                elif member.isfile():
                    if member.size > max_file_bytes:
                        raise ServiceDiagError(
                            f"{pkg_path.name}: {rel} exceeds max file limit ({member.size})"
                        )
                    total_read += member.size
                    if total_read > max_decompressed_bytes:
                        raise ServiceDiagError(
                            f"{pkg_path.name}: exceeded max decompressed tar limit"
                        )
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    data = fobj.read(max_file_bytes + 1)
                    if len(data) > max_file_bytes:
                        raise ServiceDiagError(
                            f"{pkg_path.name}: {rel} read exceeded limit"
                        )
                    store_member(dst_root, rel, "file", data, seen_paths, pkg_name)
                    extracted_count += 1
                else:
                    raise ServiceDiagError(
                        f"{pkg_path.name}: disallowed tar entry kind for {rel}"
                    )
    finally:
        proc.stdout.close()
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
        proc.stderr.close()
        rc = proc.wait()
        if rc != 0:
            raise ServiceDiagError(
                f"zstd failed on {pkg_path.name} (rc={rc}): {stderr_out.strip()}"
            )

    if not licenses:
        raise ServiceDiagError(f"{pkg_path.name}: .PKGINFO declared no license")
    for lic in licenses:
        if lic not in allowed_licenses:
            raise ServiceDiagError(f"{pkg_path.name}: disallowed license {lic!r}")
        if lic == "custom" and pkg_name not in custom_license_packages:
            raise ServiceDiagError(f"{pkg_path.name}: unreviewed 'custom' license")
    if extracted_count == 0:
        raise ServiceDiagError(f"{pkg_path.name}: no runtime files extracted")
    return licenses, extracted_count


def _stage_bytes_or_symlink_no_overwrite(
    root: Path,
    rel: str,
    kind: str,
    payload: bytes | str,
    seen_paths: dict[str, str],
    owner_label: str,
) -> None:
    dst = root / rel
    if dst.exists() or dst.is_symlink():
        # Verify byte/target identity if already staged by xr/driver; fail closed on any divergence!
        if kind == "symlink":
            if not dst.is_symlink() or os.readlink(dst) != payload:
                raise ServiceDiagError(
                    f"Conflicting staged symlink for {rel!r} from {owner_label}"
                )
        else:
            assert isinstance(payload, bytes)
            if dst.is_symlink() or not dst.is_file() or dst.read_bytes() != payload:
                raise ServiceDiagError(
                    f"Conflicting staged file for {rel!r} from {owner_label}"
                )
        return
    if rel in seen_paths:
        raise ServiceDiagError(
            f"Duplicate delta extracted path {rel!r} across {seen_paths[rel]!r} and {owner_label!r}"
        )
    seen_paths[rel] = owner_label
    dst.parent.mkdir(parents=True, exist_ok=True)
    if kind == "symlink":
        assert isinstance(payload, str)
        dst.symlink_to(payload)
    else:
        assert isinstance(payload, bytes)
        dst.write_bytes(payload)
        is_exec = rel.startswith("usr/bin/") or rel.endswith(".so") or ".so." in rel
        os.chmod(dst, 0o755 if is_exec else 0o644)
