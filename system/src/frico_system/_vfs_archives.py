# SPDX-License-Identifier: MIT
"""Pinned Arch package ingestion and decompressor lifetime management."""

from __future__ import annotations

import bz2
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
import gzip
from importlib import import_module
import lzma
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryFile
from time import monotonic
from typing import TYPE_CHECKING, Any, BinaryIO, Protocol, cast
import zlib

from . import _arch_index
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


class ReadableStream(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...

    def close(self) -> None: ...


class _Decoder(Protocol):
    @property
    def needs_input(self) -> bool: ...
    @property
    def eof(self) -> bool: ...
    @property
    def unused_data(self) -> bytes: ...
    def decompress(self, data: bytes, max_length: int, /) -> bytes: ...


class _ZstdParameters(Protocol):
    window_log_max: int


class ZstdReader(Protocol):
    DecompressionParameter: _ZstdParameters
    ZstdError: type[Exception]

    def ZstdDecompressor(self, *, options: dict[int, int]) -> _Decoder: ...


class _FrameReader:
    """Decode bounded chunks and require every compressed frame to finish."""

    def __init__(
        self,
        source: BinaryIO,
        decoder: Callable[[], _Decoder],
        error: type[Exception],
        *,
        xz_padding: bool = False,
    ) -> None:
        self.source = source
        self.decoder = decoder
        self.error = error
        self.xz_padding = xz_padding
        self.frame = decoder()
        self.deadline = monotonic() + _arch_index._TIMEOUT

    def _next_frame(self) -> bytes:
        data = self.frame.unused_data or self.source.read(_arch_index.CHUNK)
        if self.xz_padding:
            padding = 0
            while data:
                _arch_index.time_left(self.deadline)
                unpadded = data.lstrip(b"\0")
                padding += len(data) - len(unpadded)
                if unpadded:
                    data = unpadded
                    break
                data = self.source.read(_arch_index.CHUNK)
            if padding % 4:
                raise VfsError("Invalid XZ stream padding")
        if data:
            self.frame = self.decoder()
        return data

    def read(self, size: int = -1, /) -> bytes:
        if size == 0:
            return b""
        size = _arch_index.CHUNK if size < 0 else size
        while True:
            _arch_index.time_left(self.deadline)
            if self.frame.eof:
                data = self._next_frame()
                if not data:
                    return b""
            elif self.frame.needs_input:
                data = self.source.read(_arch_index.CHUNK)
                if not data:
                    raise VfsError("Truncated compressed frame")
            else:
                data = b""
            try:
                chunk = self.frame.decompress(data, size)
            except self.error as exc:
                raise VfsError("Invalid compressed frame") from exc
            if chunk:
                return chunk

    def close(self) -> None:
        self.source.close()


ArchiveStream = tuple[
    ReadableStream, subprocess.Popen[bytes] | None, ReadableStream | None
]
ArchiveOpener = Callable[[Path], ArchiveStream]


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
    snapshot: BinaryIO | None = None,
) -> ArchiveStream:
    """Choose a codec by the archive name, reading from the snapshot when supplied."""
    name = pkg_path.name.lower()
    if name.endswith((".zst", ".zstd")) and stdlib_zstd is None:
        zstd_bin = find_binary("zstd")
        if zstd_bin is None:
            raise VfsError(
                "Cannot decompress .zst archive: Python lacks compression.zstd and zstd binary not found"
            )
        args = [str(zstd_bin), "-dc", "--no-progress", "-M256MB"]
        if snapshot is None:
            args.extend(("--", str(pkg_path)))
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL if snapshot is None else snapshot,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            env={"LC_ALL": "C"},
        )
        assert proc.stdout is not None
        return proc.stdout, proc, None
    if not name.endswith((".tar", ".xz", ".gz", ".tgz", ".bz2", ".zst", ".zstd")):
        raise VfsError(f"Unsupported archive compression/format: {pkg_path.name}")
    if name.endswith((".gz", ".tgz")):
        gf = gzip.open(pkg_path if snapshot is None else snapshot, mode="rb")  # noqa: SIM115
        return gf, None, gf
    source = open(pkg_path, "rb") if snapshot is None else snapshot  # noqa: SIM115
    owner: ReadableStream | None = source if snapshot is None else None
    if name.endswith((".zst", ".zstd")):
        assert stdlib_zstd is not None
        return (
            _FrameReader(
                source,
                lambda: stdlib_zstd.ZstdDecompressor(
                    options={stdlib_zstd.DecompressionParameter.window_log_max: 28},
                ),
                stdlib_zstd.ZstdError,
            ),
            None,
            owner,
        )
    if name.endswith(".xz"):
        return (
            _FrameReader(
                source,
                lambda: lzma.LZMADecompressor(
                    format=lzma.FORMAT_XZ, memlimit=256 * 1024**2
                ),
                lzma.LZMAError,
                xz_padding=True,
            ),
            None,
            owner,
        )
    if name.endswith(".bz2"):
        return _FrameReader(source, bz2.BZ2Decompressor, OSError), None, owner
    return source, None, owner


def _find_system_binary(name: str) -> Path | None:
    for prefix in ("/usr/bin", "/usr/sbin", "/bin", "/sbin"):
        cand = Path(prefix) / name
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


@contextmanager
def _decoded_spool(
    root: VirtualRootFS, path: Path, open_stream: ArchiveOpener
) -> Generator[tuple[BinaryIO, int], None, None]:
    limit = root.limits.max_uncompressed_bytes
    available = min(limit - root._uncompressed_budget[0], _arch_index.STREAM_LIMIT)
    limit_error = f"Uncompressed input stream exceeded resource limit ({limit} bytes)"
    if available < 0:
        raise VfsError(limit_error)
    count = 0
    with TemporaryFile(dir=root.blob_dir) as writable:
        stream, process, owner = open_stream(path)
        try:
            if process is not None:
                with process:
                    status, count = _arch_index.copy_process_output(
                        process, writable, available, limit_error
                    )
                if status != 0:
                    raise VfsError(
                        f"zstd decompression failed for {path.name} (rc={status})"
                    )
            else:
                deadline = monotonic() + _arch_index._TIMEOUT
                while True:
                    _arch_index.time_left(deadline)
                    data = stream.read(min(_arch_index.CHUNK, available - count + 1))
                    if not data:
                        break
                    count += len(data)
                    if count > available:
                        raise VfsError(limit_error)
                    writable.write(data)
        finally:
            if owner is not None:
                owner.close()
        # The Rust helper receives only this read-only view, positioned at zero.
        writable.flush()
        with open(f"/proc/self/fd/{writable.fileno()}", "rb", buffering=0) as spool:
            writable.close()
            yield spool, count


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

    try:
        with ExitStack() as archive:
            try:
                spool, size = archive.enter_context(
                    _decoded_spool(root, pkg_path, open_stream)
                )
                info, members = archive.enter_context(
                    _arch_index.index_spool(spool, size, root.blob_dir)
                )
            except VfsError as exc:
                raise VfsError(
                    f"Failed to read archive {pkg_path.name}: {exc}"
                ) from exc
            pkgname = info.pkgname or pkg_path.name
            if info.arch not in root.allowed_arches:
                raise VfsError(
                    f"Package {pkgname!r} ({pkg_path.name}) has disallowed architecture {info.arch!r}; "
                    f"allowed: {sorted(root.allowed_arches)}"
                )
            violations = validate_licenses(
                pkgname, info.licenses, policy=root.license_policy
            )
            if violations:
                raise VfsError("; ".join(violations))
            root._uncompressed_budget[0] += size
            for member in members:
                if member.path_chars > root.limits.max_path_len:
                    raise VfsError(
                        f"Path exceeds maximum length ({root.limits.max_path_len}): {member.path[:80]!r}..."
                    )
                entry = _project_member(root, spool, member, layer_name)
                if (
                    entry.kind == "file"
                    and entry.path.startswith("usr/share/libalpm/hooks/")
                    and entry.path.endswith(".hook")
                ):
                    alpm_hooks.append("/" + entry.path)
                staged_entries.append(entry)
    except (
        OSError,
        EOFError,
        lzma.LZMAError,
        zlib.error,
        subprocess.TimeoutExpired,
    ) as exc:
        raise VfsError(f"Failed to read archive {pkg_path.name}: {exc}") from exc

    seen_in_pkg: set[str] = set()
    for entry in staged_entries:
        root._put_entry(entry, allow_override=allow_override, seen_in_layer=seen_in_pkg)

    root.skipped_install_scripts.extend([pkg_path.name] * info.install_scripts)
    root.unexecuted_alpm_hooks.extend(alpm_hooks)
    record = PackageRecord(
        filename=pkg_path.name,
        sha256=actual_sha,
        compressed_bytes=compressed_size,
        pkgname=pkgname,
        pkgver=info.pkgver,
        arch=info.arch,
        licenses=info.licenses,
        pkgdesc=info.pkgdesc,
        entry_count=len(staged_entries),
        has_install_script=bool(info.install_scripts),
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
    root: VirtualRootFS, spool: BinaryIO, member: _arch_index.Member, layer: str
) -> VfsEntry:
    path, kind, target = root._map_entry_for_layout(
        member.path, member.kind, member.link, layer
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
