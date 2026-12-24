# SPDX-License-Identifier: MIT
"""Pinned Arch package ingestion and decompressor lifetime management."""

from __future__ import annotations

import bz2
from collections.abc import Callable
import gzip
from importlib import import_module
import io
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
from typing import TYPE_CHECKING, Any, Protocol, cast

from ._vfs_paths import NormalizePath
from ._vfs_records import PackageRecord, VfsEntry, VfsError

if TYPE_CHECKING:
    from .vfs import VirtualRootFS


# Arch package root metadata files that must never be copied into rootfs.
ARCH_PKG_META_FILES: frozenset[str] = frozenset(
    {
        ".PKGINFO",
        ".MTREE",
        ".BUILDINFO",
        ".INSTALL",
        ".CHANGELOG",
    }
)

MAX_PKGINFO_BYTES = 256 * 1024


class ReadableStream(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...

    def close(self) -> None: ...


class ZstdReader(Protocol):
    def open(self, path: Path, *, mode: str) -> ReadableStream: ...


ArchiveStream = tuple[
    ReadableStream, subprocess.Popen[bytes] | None, ReadableStream | None
]
ArchiveOpener = Callable[[Path], ArchiveStream]


class _VerifyPin(Protocol):
    def __call__(
        self, path: Path, expected_sha256: str, *, max_bytes: int, label: str
    ) -> tuple[str, int]: ...


class _ValidateLicenses(Protocol):
    def __call__(
        self, pkgname: str, licenses: list[str], /, *, policy: str
    ) -> list[str]: ...


def load_stdlib_zstd() -> ZstdReader | None:
    try:
        return cast("ZstdReader", import_module("compression.zstd"))
    except ImportError:  # Python 3.10–3.13 use the existing binary fallback.
        return None


def parse_pkginfo(raw: bytes, max_metadata_bytes: int) -> dict[str, Any]:
    """Parse Arch ``.PKGINFO`` key/value pairs without executing anything."""
    if len(raw) > max_metadata_bytes:
        raise VfsError(
            f".PKGINFO exceeds maximum bounded size ({max_metadata_bytes} bytes)"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise VfsError(f".PKGINFO is not valid UTF-8: {exc}") from exc

    single: dict[str, str] = {}
    multi: dict[str, list[str]] = {"license": []}
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        key, val = stripped.split("=", 1)
        key = key.strip()
        val = val.strip()
        if key == "license":
            if val:
                multi["license"].append(val)
        elif key not in single:
            single[key] = val

    return {
        "pkgname": single.get("pkgname", ""),
        "pkgver": single.get("pkgver", ""),
        "arch": single.get("arch", ""),
        "pkgdesc": single.get("pkgdesc", ""),
        "licenses": multi["license"],
    }


def _open_archive_stream(
    pkg_path: Path,
    *,
    stdlib_zstd: ZstdReader | None,
    find_binary: Callable[[str], Path | None],
) -> ArchiveStream:
    """Open a streaming decompressor for a verified ``.pkg.tar.*`` or ``.tar`` archive."""
    name = pkg_path.name.lower()
    if name.endswith((".zst", ".zstd")):
        if stdlib_zstd is not None:
            zf = stdlib_zstd.open(pkg_path, mode="rb")
            return zf, None, zf
        zstd_bin = find_binary("zstd")
        if zstd_bin is None:
            raise VfsError(
                "Cannot decompress .zst archive: Python lacks compression.zstd and zstd binary not found"
            )
        proc = subprocess.Popen(
            [str(zstd_bin), "-dc", "--no-progress", "--", str(pkg_path)],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None
        return proc.stdout, proc, None
    # These streams are returned open; the ingestion caller closes them.
    if name.endswith(".xz"):
        xf = lzma.open(pkg_path, mode="rb")  # noqa: SIM115
        return xf, None, xf
    if name.endswith((".gz", ".tgz")):
        gf = gzip.open(pkg_path, mode="rb")  # noqa: SIM115
        return gf, None, gf
    if name.endswith(".bz2"):
        bf = bz2.open(pkg_path, mode="rb")  # noqa: SIM115
        return bf, None, bf
    if name.endswith(".tar"):
        rf = open(pkg_path, "rb")  # noqa: SIM115
        return rf, None, rf
    raise VfsError(f"Unsupported archive compression/format: {pkg_path.name}")


def _find_system_binary(name: str) -> Path | None:
    for prefix in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        cand = Path(prefix) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    found = shutil.which(name)
    return Path(found) if found else None


def ingest_arch_package(
    root: VirtualRootFS,
    pkg_path: Path,
    expected_sha256: str,
    *,
    verify_pin: _VerifyPin,
    open_stream: ArchiveOpener,
    limit_stream: Callable[[ReadableStream, list[int], int], io.RawIOBase],
    parse_metadata: Callable[[bytes], dict[str, Any]],
    normalize_path: NormalizePath,
    validate_licenses: _ValidateLicenses,
    metadata_files: frozenset[str],
    metadata_limit: int,
    pin_source: str = "inline",
    allow_override: bool = True,
) -> PackageRecord:
    """Verify an Arch ``.pkg.tar.*`` archive against its SHA-256 pin and ingest it."""
    if root._finalized:
        raise VfsError("Cannot add inputs after finalize()")

    actual_sha, compressed_size = verify_pin(
        pkg_path,
        expected_sha256,
        max_bytes=root.limits.max_compressed_pkg_bytes,
        label=f"package {pkg_path.name}",
    )

    # First pass metadata holders (Arch packages always put .PKGINFO/.MTREE/.BUILDINFO first,
    # but we still validate policy even if .PKGINFO appears later by staging into a per-package batch.)
    pkginfo: dict[str, Any] | None = None
    has_install = False
    alpm_hooks: list[str] = []
    staged_entries: list[VfsEntry] = []
    seen_in_pkg: set[str] = set()
    layer_name = f"pkg:{pkg_path.name}"

    raw_stream, proc, closable = open_stream(pkg_path)
    bounded = limit_stream(
        raw_stream, root._uncompressed_budget, root.limits.max_uncompressed_bytes
    )
    try:
        with tarfile.open(fileobj=bounded, mode="r|") as tf:
            for member in tf:
                raw_name = member.name
                meta_name = raw_name.removeprefix("./")
                if meta_name in metadata_files:
                    if meta_name == ".PKGINFO":
                        if not member.isreg():
                            raise VfsError(f"Non-regular .PKGINFO in {pkg_path.name}")
                        if member.size > metadata_limit:
                            raise VfsError(f".PKGINFO exceeds limit in {pkg_path.name}")
                        ef = tf.extractfile(member)
                        if ef is None:
                            raise VfsError(f"Cannot read .PKGINFO from {pkg_path.name}")
                        pkginfo = parse_metadata(ef.read(metadata_limit + 1))
                    elif meta_name == ".INSTALL":
                        has_install = True
                        root.skipped_install_scripts.append(pkg_path.name)
                    continue

                norm_path = normalize_path(raw_name, max_len=root.limits.max_path_len)
                if not norm_path:
                    continue

                if (
                    member.isdev()
                    or member.isfifo()
                    or member.ischr()
                    or member.isblk()
                ):
                    raise VfsError(
                        f"Refusing special device/FIFO member /{norm_path} in {pkg_path.name}"
                    )

                uid = int(member.uid)
                gid = int(member.gid)
                mtime = root._clamp_mtime(member.mtime)

                if member.isdir():
                    kind = "dir"
                    mapped_path, mapped_kind, _ = root._map_entry_for_layout(
                        norm_path, kind, None, layer_name
                    )
                    mode = root._validate_mode(member.mode, mapped_kind, mapped_path)
                    staged_entries.append(
                        VfsEntry(
                            path=mapped_path,
                            kind="dir",
                            mode=mode,
                            uid=uid,
                            gid=gid,
                            mtime=mtime,
                            source_layer=layer_name,
                        )
                    )
                elif member.issym():
                    mapped_path, mapped_kind, mapped_target = (
                        root._map_entry_for_layout(
                            norm_path, "symlink", member.linkname, layer_name
                        )
                    )
                    assert mapped_target is not None
                    staged_entries.append(
                        VfsEntry(
                            path=mapped_path,
                            kind="symlink",
                            mode=0o777,
                            uid=uid,
                            gid=gid,
                            mtime=mtime,
                            size=len(mapped_target.encode("utf-8")),
                            linkname=mapped_target,
                            source_layer=layer_name,
                        )
                    )
                elif member.islnk():
                    mapped_path, mapped_kind, mapped_target = (
                        root._map_entry_for_layout(
                            norm_path, "hardlink", member.linkname, layer_name
                        )
                    )
                    assert mapped_target is not None
                    staged_entries.append(
                        VfsEntry(
                            path=mapped_path,
                            kind="hardlink",
                            mode=0o644,
                            uid=uid,
                            gid=gid,
                            mtime=mtime,
                            linkname=mapped_target,
                            source_layer=layer_name,
                        )
                    )
                elif member.isreg():
                    mapped_path, mapped_kind, _ = root._map_entry_for_layout(
                        norm_path, "file", None, layer_name
                    )
                    mode = root._validate_mode(member.mode, "file", mapped_path)
                    ef = tf.extractfile(member)
                    if ef is None:
                        raise VfsError(
                            f"Cannot extract file stream for /{norm_path} in {pkg_path.name}"
                        )
                    blob_path, digest, fsize, elf_info = root._store_blob_stream(
                        ef, member.size, mapped_path
                    )
                    if mapped_path.startswith(
                        "usr/share/libalpm/hooks/"
                    ) and mapped_path.endswith(".hook"):
                        alpm_hooks.append("/" + mapped_path)
                    staged_entries.append(
                        VfsEntry(
                            path=mapped_path,
                            kind="file",
                            mode=mode,
                            uid=uid,
                            gid=gid,
                            mtime=mtime,
                            size=fsize,
                            sha256=digest,
                            content_path=blob_path,
                            source_layer=layer_name,
                            elf_info=elf_info,
                        )
                    )
                else:
                    raise VfsError(
                        f"Refusing unsupported tar member type {member.type!r} at /{norm_path} in {pkg_path.name}"
                    )
    except (tarfile.TarError, lzma.LZMAError, OSError) as exc:
        if isinstance(exc, VfsError):
            raise
        raise VfsError(f"Failed to read archive {pkg_path.name}: {exc}") from exc
    finally:
        if closable is not None:
            try:
                closable.close()
            except OSError:
                pass
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.kill()
                _, err = proc.communicate(timeout=5)
            except Exception:  # noqa: BLE001 - Preserve the original read failure during cleanup.
                err = b""
            if proc.returncode not in (0, None, -9):
                raise VfsError(
                    f"zstd decompression failed for {pkg_path.name} (rc={proc.returncode}): "
                    f"{err.decode('utf-8', errors='replace').strip()}"
                )

    if pkginfo is None:
        raise VfsError(
            f"Package {pkg_path.name} is missing .PKGINFO metadata (required for arch and license validation)"
        )

    pkgname = pkginfo["pkgname"] or pkg_path.name
    pkgver = pkginfo["pkgver"]
    arch = pkginfo["arch"]
    licenses = pkginfo["licenses"]
    pkgdesc = pkginfo["pkgdesc"]

    if arch not in root.allowed_arches:
        raise VfsError(
            f"Package {pkgname!r} ({pkg_path.name}) has disallowed architecture {arch!r}; "
            f"allowed: {sorted(root.allowed_arches)}"
        )

    policy_violations = validate_licenses(pkgname, licenses, policy=root.license_policy)
    if policy_violations:
        raise VfsError("; ".join(policy_violations))

    for entry in staged_entries:
        root._put_entry(entry, allow_override=allow_override, seen_in_layer=seen_in_pkg)

    root.unexecuted_alpm_hooks.extend(alpm_hooks)
    rec = PackageRecord(
        filename=pkg_path.name,
        sha256=actual_sha,
        compressed_bytes=compressed_size,
        pkgname=pkgname,
        pkgver=pkgver,
        arch=arch,
        licenses=licenses,
        pkgdesc=pkgdesc,
        entry_count=len(staged_entries),
        has_install_script=has_install,
        alpm_hooks=alpm_hooks,
        pin_source=pin_source,
    )
    root.packages.append(rec)
    root.layers_applied.append(
        {
            "kind": "arch_package",
            "name": pkg_path.name,
            "pkgname": pkgname,
            "pkgver": pkgver,
            "arch": arch,
            "sha256": actual_sha,
            "entries": len(staged_entries),
        }
    )
    return rec
