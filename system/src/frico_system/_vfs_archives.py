# SPDX-License-Identifier: MIT
"""Project an indexed, pinned Arch package into the virtual root."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING, Any, BinaryIO, Protocol

from . import _arch_index
from ._archive_codec import ArchiveStream, decoded_spool
from ._file_integrity import FileDigest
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


ArchiveOpener = Callable[[Path], ArchiveStream]


class _ValidateLicenses(Protocol):
    def __call__(
        self, pkgname: str, licenses: list[str], /, *, policy: str
    ) -> list[str]: ...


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


def ingest_arch_package(
    root: VirtualRootFS,
    pkg_path: Path,
    package_digest: FileDigest,
    *,
    open_stream: ArchiveOpener,
    validate_licenses: _ValidateLicenses,
    pin_source: str = "inline",
    allow_override: bool = True,
) -> PackageRecord:
    """Ingest an independently pinned and snapshotted Arch package."""
    actual_sha, compressed_size = package_digest
    alpm_hooks: list[str] = []
    staged_entries: list[VfsEntry] = []
    layer_name = f"pkg:{pkg_path.name}"
    limit = root.limits.max_uncompressed_bytes

    try:
        with ExitStack() as archive:
            try:
                spool, size = archive.enter_context(
                    decoded_spool(
                        root.blob_dir,
                        pkg_path.name,
                        lambda: open_stream(pkg_path),
                        max_bytes=limit - root._uncompressed_budget[0],
                        limit_error=f"Uncompressed input stream exceeded resource limit ({limit} bytes)",
                    )
                )
                index = archive.enter_context(
                    _arch_index.index_spool(spool, size, root.blob_dir)
                )
            except (_arch_index.ArchiveError, VfsError) as exc:
                raise VfsError(
                    f"Failed to read archive {pkg_path.name}: {exc}"
                ) from exc
            info = index.pkginfo
            assert info is not None  # The VFS index requires .PKGINFO.
            licenses = list(info.licenses)
            pkgname = info.pkgname or pkg_path.name
            if info.arch not in root.allowed_arches:
                raise VfsError(
                    f"Package {pkgname!r} ({pkg_path.name}) has disallowed architecture {info.arch!r}; "
                    f"allowed: {sorted(root.allowed_arches)}"
                )
            violations = validate_licenses(
                pkgname, licenses, policy=root.license_policy
            )
            if violations:
                raise VfsError("; ".join(violations))
            root._uncompressed_budget[0] += size
            for member in index.members:
                if member.name_chars > root.limits.max_path_len:
                    raise VfsError(
                        f"Path exceeds maximum length ({root.limits.max_path_len}): {member.name[:80]!r}..."
                    )
                entry = _project_member(root, spool, member, layer_name)
                if (
                    entry.kind == "file"
                    and entry.path.startswith("usr/share/libalpm/hooks/")
                    and entry.path.endswith(".hook")
                ):
                    alpm_hooks.append("/" + entry.path)
                staged_entries.append(entry)
    except OSError as exc:
        raise VfsError(f"Failed to read archive {pkg_path.name}: {exc}") from exc

    seen_in_pkg: set[str] = set()
    for entry in staged_entries:
        root._put_entry(entry, allow_override=allow_override, seen_in_layer=seen_in_pkg)

    root.skipped_install_scripts.extend([pkg_path.name] * index.install_scripts)
    root.unexecuted_alpm_hooks.extend(alpm_hooks)
    record = PackageRecord(
        filename=pkg_path.name,
        sha256=actual_sha,
        compressed_bytes=compressed_size,
        pkgname=pkgname,
        pkgver=info.pkgver,
        arch=info.arch,
        licenses=licenses,
        pkgdesc=info.pkgdesc,
        entry_count=len(staged_entries),
        has_install_script=bool(index.install_scripts),
        alpm_hooks=alpm_hooks,
        pin_source=pin_source,
    )
    root.packages.append(record)
    root.layers_applied.append(
        {
            "kind": "arch_package",
            "name": pkg_path.name,
            "pkgname": pkgname,
            "pkgver": info.pkgver,
            "arch": info.arch,
            "sha256": actual_sha,
            "entries": len(staged_entries),
        }
    )
    return record


def _project_member(
    root: VirtualRootFS, spool: BinaryIO, member: _arch_index.ArchiveMember, layer: str
) -> VfsEntry:
    path, kind, target = root._map_entry_for_layout(
        member.name, member.kind, member.link, layer
    )
    entry = VfsEntry(
        path=path,
        kind=kind,
        mode=root._validate_mode(member.mode, kind, path)
        if kind in ("file", "dir")
        else 0o644,
        uid=member.uid,
        gid=member.gid,
        mtime=root._clamp_mtime(member.mtime),
        linkname=target,
        source_layer=layer,
    )
    if kind == "symlink":
        assert target is not None
        entry.mode = 0o777
        entry.size = len(target.encode("utf-8"))
    elif kind == "file":
        entry.content_path, entry.sha256, entry.size, entry.elf_info = (
            root._store_blob_stream(
                _arch_index.RangeReader(spool, member), member.size, path
            )
        )
    return entry
