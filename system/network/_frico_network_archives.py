# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Verify and extract bounded, allowlisted members of pinned network packages."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import os
from pathlib import Path
import tempfile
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
_SPECIAL_MEMBER_KINDS: frozenset[str] = frozenset(
    {"character_device", "block_device", "fifo"}
)


class _FossLicensePolicy(Protocol):
    def is_prohibited_package_name(self, pkgname: str) -> bool: ...

    def is_allowed_foss_license(self, license_expr: str) -> bool: ...


def _check_pinned_foss_license(
    pkgname: str,
    licenses: Sequence[str],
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


def _confined_target(dest_real: Path, norm: str, *, is_symlink: bool) -> Path:
    raw_target = dest_real / norm
    target = (
        raw_target.parent.resolve() / raw_target.name
        if is_symlink
        else raw_target.resolve()
    )
    if dest_real not in target.parents:
        raise NetworkCompatError(f"Member /{norm} escapes destination root")
    return target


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
    from frico_system import package_archive

    actual_sha, comp_bytes = digest
    dest_real = dest_root.resolve()
    member_limit = _MAX_PKG_BYTES
    limits = package_archive.ArchiveLimits(
        compressed_bytes=_MAX_PKG_BYTES,
        decoded_bytes=_MAX_UNCOMPRESSED_STREAM_BYTES,
        member_bytes=member_limit,
    )

    try:
        with package_archive.open_selective_archive(
            snapshot,
            archive_name=pkg_path.name,
            directory=dest_real,
            limits=limits,
            expected_size=comp_bytes,
        ) as archive:
            pkginfo = archive.pkginfo
            if pkginfo is None:
                raise NetworkCompatError(f"Package {pkg_path.name} missing .PKGINFO")
            _check_pinned_foss_license(
                pkginfo.pkgname,
                pkginfo.licenses,
                actual_sha,
                sys_contract,
            )
            if pkginfo.arch not in ("aarch64", "any"):
                raise NetworkCompatError(
                    f"Unexpected arch {pkginfo.arch!r} in {pkg_path.name}"
                )

            planned: list[tuple[str, package_archive.ArchiveMember]] = []
            planned_symlinks: dict[str, str] = {}
            for member in archive.members:
                norm = sys_vfs.normalize_virtual_path(member.name)
                if not norm or norm in sys_vfs.ARCH_PKG_META_FILES or not keep_fn(norm):
                    continue
                if member.kind in _SPECIAL_MEMBER_KINDS:
                    raise NetworkCompatError(
                        f"Refusing special member /{norm} in {pkg_path.name}"
                    )
                if member.kind not in ("symlink", "file"):
                    # Preserve existing policy: directories and hardlinks are never
                    # materialized or counted in extracted_count.
                    continue

                is_symlink = member.kind == "symlink"
                _confined_target(dest_real, norm, is_symlink=is_symlink)
                parts = norm.split("/")
                for idx in range(1, len(parts)):
                    ancestor = "/".join(parts[:idx])
                    link_target = planned_symlinks.get(ancestor)
                    if link_target is not None and link_target.startswith("/"):
                        raise NetworkCompatError(
                            f"Member /{norm} escapes destination root"
                        )

                if is_symlink:
                    assert member.link is not None
                    sys_vfs.resolve_virtual_symlink(norm, member.link)
                    planned_symlinks[norm] = member.link
                else:
                    prior_link = planned_symlinks.get(norm)
                    if prior_link is not None and prior_link.startswith("/"):
                        raise NetworkCompatError(
                            f"Member /{norm} escapes destination root"
                        )
                    if member.mode & 0o6000:
                        raise NetworkCompatError(
                            f"Refusing setuid/setgid member /{norm} in {pkg_path.name}"
                        )
                    if member.size > member_limit:
                        raise NetworkCompatError(
                            f"Member /{norm} exceeds size limit in {pkg_path.name}"
                        )
                    planned_symlinks.pop(norm, None)

                planned.append((norm, member))

            extracted: list[str] = []
            for norm, member in planned:
                is_symlink = member.kind == "symlink"
                target = _confined_target(dest_real, norm, is_symlink=is_symlink)
                target.parent.mkdir(parents=True, exist_ok=True)
                if is_symlink:
                    assert member.link is not None
                    if os.path.lexists(target):
                        target.unlink()
                    os.symlink(member.link, target)
                    extracted.append(norm)
                else:
                    mode = 0o755 if (member.mode & 0o111) else 0o644
                    tmp_path: Path | None = None
                    written = 0
                    try:
                        with tempfile.NamedTemporaryFile(
                            mode="wb",
                            dir=target.parent,
                            prefix=".frico-net-",
                            delete=False,
                        ) as tmp:
                            tmp_path = Path(tmp.name)
                            for chunk in archive.iter_content(member):
                                written += len(chunk)
                                if written > member_limit:
                                    raise NetworkCompatError(
                                        f"Member /{norm} exceeded size limit while reading"
                                    )
                                tmp.write(chunk)
                        os.chmod(tmp_path, mode)
                        os.replace(tmp_path, target)
                        tmp_path = None
                    finally:
                        if tmp_path is not None:
                            tmp_path.unlink(missing_ok=True)
                    extracted.append(norm)
    except package_archive.ArchiveError as exc:
        raise NetworkCompatError(
            f"Failed to read archive {pkg_path.name}: {exc}"
        ) from exc

    return {
        "filename": pkg_path.name,
        "pkgname": pkginfo.pkgname,
        "pkgver": pkginfo.pkgver,
        "arch": pkginfo.arch,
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
