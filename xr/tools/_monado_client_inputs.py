# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Confinement and allowlisted streaming extraction for client ABI packages."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from contextlib import nullcontext
from pathlib import Path
import shutil
import subprocess
import tarfile
from typing import Any, BinaryIO

from _monado_input_files import DiagError, _parse_aarch64_elf_info, _sha256_bytes
import _monado_verified_inputs as _verified_inputs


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
    verified: BinaryIO | None = None,
    normalize_path: Callable[[str], str],
    validate_symlink: Callable[[str, str], str],
    parse_licenses: Callable[[bytes], list[str]],
    max_file_bytes: int,
    max_decompressed_bytes: int,
) -> tuple[list[str], dict[str, tuple[str, bytes | str]]]:
    """Stream-decompress one verified .pkg.tar.zst and extract ONLY allowlisted paths + .PKGINFO."""
    if shutil.which("zstd") is None:
        raise DiagError("zstd binary is required to decompress .pkg.tar.zst archives")

    # The controller helper retains its path-taking API; Monado supplies stdin.
    proc = subprocess.Popen(
        ["zstd", "-dc", "--"]
        if verified is not None
        else ["zstd", "-dc", "--", str(pkg_path)],
        stdin=verified,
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


def verify_input_packages(
    inputs_dir: Path,
    pins: dict[str, Any],
    lock_entries: dict[str, str] | None,
    scratch_dir: Path,
    *,
    extract: Callable[
        [Path, set[str], BinaryIO], tuple[list[str], dict[str, tuple[str, bytes | str]]]
    ],
    allowed_licenses: frozenset[str],
    snapshots: Mapping[str, _verified_inputs.PackageSnapshot] | None,
) -> tuple[dict[str, Any], dict[str, tuple[str, bytes | str]]]:
    verified_packages: list[dict[str, Any]] = []
    all_extracted: dict[str, tuple[str, bytes | str]] = {}

    for pkg in pins["packages"]:
        pkg_path = inputs_dir / pkg["filename"]
        if snapshots is None:
            digest = _verified_inputs.package_digest(pkg_path)
            archive = _verified_inputs.package_snapshot(pkg_path, digest, scratch_dir)
        else:
            snapshot = snapshots.get(pkg_path.name)
            if snapshot is None:
                raise DiagError(f"{pkg_path.name}: no verified service archive")
            digest = snapshot[1]
            archive = nullcontext(snapshot)
        _verified_inputs.check_pin(pkg, digest)
        actual_sha, actual_size = digest
        if lock_entries is not None and pkg["repo"] in ("core", "extra"):
            lock_sha = lock_entries.get(pkg["filename"])
            if lock_sha != actual_sha:
                raise DiagError(
                    f"{pkg['filename']}: packages.lock mismatch (lock={lock_sha!r}, actual={actual_sha!r})"
                )

        with archive as (verified, _):
            verified.seek(0)
            licenses, members = extract(pkg_path, set(pkg["extract_files"]), verified)
        if not licenses:
            raise DiagError(f"{pkg['filename']}: .PKGINFO declared no license")
        bad_lic = [lic for lic in licenses if lic not in allowed_licenses]
        if bad_lic:
            raise DiagError(f"{pkg['filename']}: non-allowlisted license(s): {bad_lic}")

        for rel, entry in members.items():
            if rel in all_extracted:
                raise DiagError(f"Duplicate extracted member across packages: {rel}")
            all_extracted[rel] = entry

        verified_packages.append(
            {
                "name": pkg["name"],
                "filename": pkg["filename"],
                "sha256": actual_sha,
                "size": actual_size,
                "licenses": licenses,
                "pin_source": pkg["pin_source"],
            }
        )

    verified_members: dict[str, dict[str, Any]] = {}
    for rel, spec in pins["expected_member_digests"].items():
        if rel not in all_extracted:
            raise DiagError(f"Expected member missing from extraction: {rel}")
        kind, payload = all_extracted[rel]
        if kind != "file" or not isinstance(payload, bytes):
            raise DiagError(
                f"Expected regular file for digested member {rel}, got {kind}"
            )
        actual_sha = _sha256_bytes(payload)
        if actual_sha != spec["sha256"]:
            raise DiagError(
                f"Member {rel}: SHA-256 mismatch (expected {spec['sha256']}, got {actual_sha})"
            )
        info: dict[str, Any] = {"sha256": actual_sha, "size": len(payload)}
        if spec.get("require_aarch64_elf"):
            elf = _parse_aarch64_elf_info(payload, rel)
            if spec.get("elf_build_id") and elf["elf_build_id"] != spec["elf_build_id"]:
                raise DiagError(
                    f"Member {rel}: Build-ID mismatch (expected {spec['elf_build_id']}, got {elf['elf_build_id']})"
                )
            info["elf_build_id"] = elf["elf_build_id"]
        verified_members[rel] = info

    report = {
        "packages_lock_verified": lock_entries is not None,
        "verified_packages": verified_packages,
        "verified_member_digests": verified_members,
    }
    return report, all_extracted
