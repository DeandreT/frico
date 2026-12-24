# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Confinement and allowlisted streaming extraction for client ABI packages."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
import shutil
import subprocess
import tarfile

from _monado_input_files import DiagError


def _normalize_tar_path(raw_name: str) -> str:
    name = raw_name
    while name.startswith("./"):
        name = name[2:]
    name = name.removesuffix("/")
    if not name or "\x00" in name or name.startswith("/") or "\\" in name:
        raise DiagError(f"Unsafe tar member path: {raw_name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise DiagError(f"Path traversal or empty segment in tar member: {raw_name!r}")
    return name


def _parse_pkginfo_licenses(pkginfo_bytes: bytes) -> list[str]:
    licenses: list[str] = []
    for line in pkginfo_bytes.decode("utf-8", errors="replace").splitlines():
        if line.startswith("license = "):
            licenses.append(line.split(" = ", 1)[1].strip())
    return licenses


def _validate_symlink_target(
    member_path: str, target: str, allowed_exact_symlinks: dict[str, str]
) -> str:
    if not target or "\x00" in target or "\\" in target:
        raise DiagError(f"Unsafe symlink target for {member_path!r}: {target!r}")
    if target.startswith("/"):
        expected = allowed_exact_symlinks.get(member_path)
        if expected != target:
            raise DiagError(
                f"Disallowed absolute symlink {member_path!r} -> {target!r}"
            )
        return target
    resolved = member_path.split("/")[:-1]
    for part in target.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not resolved:
                raise DiagError(
                    f"Symlink escapes rootfs: {member_path!r} -> {target!r}"
                )
            resolved.pop()
        else:
            resolved.append(part)
    return target


def _extract_allowlisted_from_pkg(
    pkg_path: Path,
    allow_files: set[str],
    *,
    normalize_path: Callable[[str], str],
    validate_symlink: Callable[[str, str], str],
    parse_licenses: Callable[[bytes], list[str]],
    max_file_bytes: int,
    max_decompressed_bytes: int,
) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]:
    """Stream-decompress one verified .pkg.tar.zst and extract ONLY allowlisted paths + .PKGINFO."""
    if shutil.which("zstd") is None:
        raise DiagError("zstd binary is required to decompress .pkg.tar.zst archives")

    proc = subprocess.Popen(
        ["zstd", "-dc", "--", str(pkg_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    assert proc.stdout is not None and proc.stderr is not None

    extracted: dict[str, tuple[str, bytes | str]] = {}
    licenses: list[str] = []
    total_read = 0

    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            for member in tf:
                if member.name in (".", "./"):
                    continue
                rel = normalize_path(member.name)
                if rel == ".PKGINFO" and member.isfile():
                    if member.size > 1024 * 1024:
                        raise DiagError(f"{pkg_path.name}: oversized .PKGINFO")
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    licenses = parse_licenses(fobj.read())
                    continue
                if rel not in allow_files:
                    continue
                if member.issym():
                    target = validate_symlink(rel, member.linkname)
                    extracted[rel] = ("symlink", target)
                elif member.isfile():
                    if member.size > max_file_bytes:
                        raise DiagError(
                            f"{pkg_path.name}: {rel} exceeds max file bytes ({member.size})"
                        )
                    total_read += member.size
                    if total_read > max_decompressed_bytes:
                        raise DiagError(
                            f"{pkg_path.name}: exceeded max decompressed tar ceiling"
                        )
                    fobj = tf.extractfile(member)
                    assert fobj is not None
                    data = fobj.read(max_file_bytes + 1)
                    if len(data) > max_file_bytes:
                        raise DiagError(f"{pkg_path.name}: {rel} read exceeded ceiling")
                    extracted[rel] = ("file", data)
                else:
                    raise DiagError(
                        f"{pkg_path.name}: unexpected tar entry kind for {rel}"
                    )
    finally:
        proc.stdout.close()
        stderr_out = proc.stderr.read().decode("utf-8", errors="replace")
        proc.stderr.close()
        rc = proc.wait()
        if rc != 0:
            raise DiagError(
                f"zstd failed on {pkg_path.name} (rc={rc}): {stderr_out.strip()}"
            )

    missing = sorted(allow_files - set(extracted))
    if missing:
        raise DiagError(
            f"{pkg_path.name}: missing expected members: {', '.join(missing)}"
        )
    return licenses, extracted
