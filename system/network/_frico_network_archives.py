# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Verify and extract bounded, allowlisted members of pinned network packages."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import os
from pathlib import Path
import tarfile
from typing import Any, BinaryIO, Protocol

from _frico_network_pins import (
    _MIT_KRB5_PINNED_SHA256,
    NetworkCompatError,
    _import_sibling_apis,
)

# Verified additional FOSS SPDX-exception / Arch legacy license tokens used by the
# pinned Holo Core / Steam Frame packages (in addition to frico_system's allowlist).
_ADDITIONAL_VETTED_FOSS_LICENSES: frozenset[str] = frozenset(
    {
        "BSD-3-Clause WITH PCRE2-exception",
        "BSD-4-Clause-UC",
        "GFDL-1.3-or-later",
        "GPL-2.0-or-later WITH Linux-syscall-note",
        "GPL-3.0-with-GCC-exception",
        "LGPLv2+",
        "LicenseRef-PublicDomain",
    }
)
_MAX_PKG_BYTES = 64 * 1024 * 1024
_MAX_UNCOMPRESSED_STREAM_BYTES = 256 * 1024 * 1024


class _FossLicensePolicy(Protocol):
    def is_prohibited_package_name(self, pkgname: str) -> bool: ...

    def is_allowed_foss_license(self, license_expr: str) -> bool: ...


def _check_pinned_foss_license(
    pkgname: str,
    licenses: list[str],
    pkg_sha256: str,
    sys_contract: _FossLicensePolicy,
) -> None:
    if sys_contract.is_prohibited_package_name(pkgname):
        raise NetworkCompatError(f"Refusing prohibited package {pkgname!r}")
    if not licenses:
        raise NetworkCompatError(
            f"Package {pkgname!r} has no declared license in .PKGINFO"
        )
    for lic in licenses:
        if sys_contract.is_allowed_foss_license(lic):
            continue
        if lic in _ADDITIONAL_VETTED_FOSS_LICENSES:
            continue
        if (
            pkgname == "krb5"
            and lic == "custom"
            and pkg_sha256 == _MIT_KRB5_PINNED_SHA256
        ):
            continue
        raise NetworkCompatError(
            f"Package {pkgname!r} declares unvetted license {lic!r} under strict FOSS policy"
        )


def _extract_verified_members(
    pkg_path: Path,
    expected_sha256: str,
    keep_fn: Callable[[str], bool],
    dest_root: Path,
) -> dict[str, Any]:
    """Verify SHA-256 + FOSS license and stream only allowlisted members into private scratch."""
    _, sys_integrity, _, _, _, _, _, _ = _import_sibling_apis()
    with sys_integrity.verified_package_snapshot(
        pkg_path,
        expected_sha256,
        max_bytes=_MAX_PKG_BYTES,
        directory=dest_root,
    ) as (snapshot, digest):
        return _extract_snapshot(pkg_path, snapshot, digest, keep_fn, dest_root)


def _extract_snapshot(
    pkg_path: Path,
    snapshot: BinaryIO,
    digest: tuple[str, int],
    keep_fn: Callable[[str], bool],
    dest_root: Path,
) -> dict[str, Any]:
    sys_contract, _, sys_vfs, _, _, _, _, _ = _import_sibling_apis()
    actual_sha, comp_bytes = digest
    budget = [0]
    raw_stream, proc, closable = sys_vfs._open_archive_stream(
        pkg_path, snapshot=snapshot
    )
    bounded = sys_vfs._BoundedReader(raw_stream, budget, _MAX_UNCOMPRESSED_STREAM_BYTES)
    pkginfo: dict[str, Any] | None = None
    extracted: list[str] = []
    dest_real = dest_root.resolve()

    try:
        with tarfile.open(fileobj=bounded, mode="r|") as tf:
            for member in tf:
                meta_name = member.name.removeprefix("./")
                if meta_name == ".PKGINFO":
                    if not member.isreg() or member.size > sys_vfs.MAX_PKGINFO_BYTES:
                        raise NetworkCompatError(f"Invalid .PKGINFO in {pkg_path.name}")
                    ef = tf.extractfile(member)
                    assert ef is not None
                    pkginfo = sys_vfs.parse_pkginfo(
                        ef.read(sys_vfs.MAX_PKGINFO_BYTES + 1)
                    )
                    _check_pinned_foss_license(
                        pkginfo["pkgname"],
                        pkginfo["licenses"],
                        actual_sha,
                        sys_contract,
                    )
                    if pkginfo["arch"] not in ("aarch64", "any"):
                        raise NetworkCompatError(
                            f"Unexpected arch {pkginfo['arch']!r} in {pkg_path.name}"
                        )
                    continue
                if meta_name in sys_vfs.ARCH_PKG_META_FILES:
                    continue

                norm = sys_vfs.normalize_virtual_path(member.name)
                if not norm or not keep_fn(norm):
                    continue
                if (
                    member.isdev()
                    or member.isfifo()
                    or member.ischr()
                    or member.isblk()
                ):
                    raise NetworkCompatError(
                        f"Refusing special member /{norm} in {pkg_path.name}"
                    )

                target = dest_real / norm
                target = (
                    target.parent.resolve() / target.name
                    if member.issym()
                    else target.resolve()
                )
                if dest_real not in target.parents:
                    raise NetworkCompatError(f"Member /{norm} escapes destination root")
                target.parent.mkdir(parents=True, exist_ok=True)

                if member.issym():
                    sys_vfs.resolve_virtual_symlink(norm, member.linkname)
                    if os.path.lexists(target):
                        target.unlink()
                    os.symlink(member.linkname, target)
                    extracted.append(norm)
                elif member.isreg():
                    if member.mode & 0o6000:
                        raise NetworkCompatError(
                            f"Refusing setuid/setgid member /{norm} in {pkg_path.name}"
                        )
                    if member.size > _MAX_PKG_BYTES:
                        raise NetworkCompatError(
                            f"Member /{norm} exceeds size limit in {pkg_path.name}"
                        )
                    ef = tf.extractfile(member)
                    assert ef is not None
                    data = ef.read(_MAX_PKG_BYTES + 1)
                    if len(data) > _MAX_PKG_BYTES:
                        raise NetworkCompatError(
                            f"Member /{norm} exceeded size limit while reading"
                        )
                    if os.path.lexists(target):
                        target.unlink()
                    target.write_bytes(data)
                    os.chmod(target, 0o755 if (member.mode & 0o111) else 0o644)
                    extracted.append(norm)
    finally:
        if closable is not None:
            closable.close()
        if proc is not None:
            proc.wait(timeout=30)

    if pkginfo is None:
        raise NetworkCompatError(f"Package {pkg_path.name} missing .PKGINFO")
    return {
        "filename": pkg_path.name,
        "pkgname": pkginfo["pkgname"],
        "pkgver": pkginfo["pkgver"],
        "arch": pkginfo["arch"],
        "sha256": actual_sha,
        "compressed_bytes": comp_bytes,
        "extracted_count": len(extracted),
    }


def _normalize_pkg_dirs(pkg_dirs: Path | Sequence[Path]) -> tuple[Path, ...]:
    if isinstance(pkg_dirs, Path):
        return (pkg_dirs,)
    out = tuple(Path(p) for p in pkg_dirs)
    if not out:
        raise NetworkCompatError("At least one --pkg-dir must be provided")
    return out


def _find_staged_file(
    pkg_dirs: Sequence[Path], candidate_names: Sequence[str]
) -> Path | None:
    for d in pkg_dirs:
        for name in candidate_names:
            for cand in (d / name, d / "pkgs" / name):
                if os.path.lexists(cand):
                    return cand
    return None


def _find_staged_pkg(pkg_dirs: Sequence[Path], filename: str) -> Path:
    found = _find_staged_file(pkg_dirs, (filename,))
    if found is None:
        dirs_text = ", ".join(str(d) for d in pkg_dirs)
        raise NetworkCompatError(
            f"Required pinned FOSS package not found in [{dirs_text}]: {filename}"
        )
    return found
