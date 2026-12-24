# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Verified archive extraction into the Gamescope layer model."""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
import hashlib
from importlib import import_module
import io
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
from types import ModuleType
from typing import BinaryIO, Protocol, cast

from ._contracts import GamescopeBuildError, _LayerEntry, _ResolvedPin
from .profile import (
    FORBIDDEN_EXACT_PATHS,
    FORBIDDEN_EXTRACT_PREFIXES,
    should_extract_delta_member,
)
from .safety import normalize_relpath, validate_symlink_target_confined


class _StdlibZstd(Protocol):
    def decompress(self, data: bytes, /) -> bytes: ...


class _ZstdDecoder(Protocol):
    def stream_reader(
        self, source: io.BytesIO, /
    ) -> AbstractContextManager[BinaryIO]: ...


class _ThirdPartyZstd(Protocol):
    def ZstdDecompressor(self) -> _ZstdDecoder: ...


def _optional_module(name: str) -> ModuleType | None:
    try:
        return import_module(name)
    except ImportError:
        return None


def load_stdlib_zstd() -> _StdlibZstd | None:
    return cast("_StdlibZstd | None", _optional_module("compression.zstd"))


def load_thirdparty_zstd() -> _ThirdPartyZstd | None:
    return cast("_ThirdPartyZstd | None", _optional_module("zstandard"))


def _read_verified_archive_tar_stream(
    pkg_path: Path,
    expected_sha: str,
    expected_size: int,
    *,
    max_archive_bytes: int,
    max_uncompressed_bytes: int,
    stdlib_zstd: _StdlibZstd | None,
    thirdparty_zstd: _ThirdPartyZstd | None,
) -> bytes:
    """Read, SHA-256 verify, and decompress an archive strictly into bounded memory."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(pkg_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GamescopeBuildError(f"Archive is not a regular file: {pkg_path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            c = os.read(fd, 65536)
            if not c:
                break
            total += len(c)
            if total > max_archive_bytes:
                raise GamescopeBuildError(
                    f"Archive {pkg_path.name} exceeds compressed read cap"
                )
            chunks.append(c)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    actual_sha = hashlib.sha256(raw).hexdigest()
    if len(raw) != expected_size or actual_sha != expected_sha:
        raise GamescopeBuildError(
            f"TOCTOU digest/size mismatch on {pkg_path.name}: expected {expected_sha} ({expected_size} B), "
            f"got {actual_sha} ({len(raw)} B)"
        )

    name = pkg_path.name
    if name.endswith((".zst", ".zstd")):
        if stdlib_zstd is not None:
            out = stdlib_zstd.decompress(raw)
        elif thirdparty_zstd is not None:
            dctx = thirdparty_zstd.ZstdDecompressor()
            with dctx.stream_reader(io.BytesIO(raw)) as rdr:
                parts: list[bytes] = []
                acc = 0
                while True:
                    blk = rdr.read(65536)
                    if not blk:
                        break
                    acc += len(blk)
                    if acc > max_uncompressed_bytes:
                        raise GamescopeBuildError(
                            f"{pkg_path.name} exceeds uncompressed limit"
                        )
                    parts.append(blk)
                out = b"".join(parts)
        else:
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise GamescopeBuildError(
                    "Cannot decompress .zst archive: no zstd module or binary available"
                )
            proc = subprocess.run(
                [zstd_bin, "-dc", "--no-progress"],
                input=raw,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise GamescopeBuildError(
                    f"zstd failed on {pkg_path.name}: {proc.stderr.decode(errors='replace')}"
                )
            out = proc.stdout
        if len(out) > max_uncompressed_bytes:
            raise GamescopeBuildError(
                f"{pkg_path.name} exceeds uncompressed limit ({len(out)} B)"
            )
        return out
    return raw


def _extract_selected_entries(
    pin: _ResolvedPin,
    pkg_path: Path,
    entries_by_path: dict[str, _LayerEntry],
    *,
    read_archive: Callable[[Path, str, int], bytes],
    max_entries: int,
) -> None:
    """Extract allowlisted clean entries from a verified archive into ``entries_by_path``."""
    tar_bytes = read_archive(pkg_path, pin.sha256, pin.size_bytes)
    exact_allow = set(pin.extract_files) if pin.role == "reused_from_base" else None
    found_exact: set[str] = set()

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            raw_name = member.name.lstrip("./")
            if not raw_name or raw_name.startswith("."):
                continue
            rel = normalize_relpath(raw_name)
            if member.isdir():
                continue

            if exact_allow is not None:
                if rel not in exact_allow:
                    continue
                found_exact.add(rel)
            else:
                if not should_extract_delta_member(pin.name, rel):
                    continue

            if rel in FORBIDDEN_EXACT_PATHS or any(
                rel.startswith(pref) for pref in FORBIDDEN_EXTRACT_PREFIXES
            ):
                raise GamescopeBuildError(
                    f"Forbidden path {rel!r} matched in {pin.name}"
                )

            mode = stat.S_IMODE(member.mode)
            if mode & 0o6000:
                raise GamescopeBuildError(
                    f"Refusing SUID/SGID archive member /{rel} ({mode:04o}) in {pin.name}"
                )

            if member.issym():
                validate_symlink_target_confined(rel, member.linkname)
                ent = _LayerEntry(
                    path=rel,
                    kind="symlink",
                    mode=0o777,
                    linkname=member.linkname,
                    source_pkg=pin.name,
                )
            elif member.isreg():
                fh = tf.extractfile(member)
                if fh is None:
                    raise GamescopeBuildError(
                        f"Unable to read regular member /{rel} from {pin.name}"
                    )
                data = fh.read()
                clean_mode = 0o755 if (mode & 0o111) else 0o644
                ent = _LayerEntry(
                    path=rel,
                    kind="file",
                    mode=clean_mode,
                    data=data,
                    size=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                    source_pkg=pin.name,
                )
            else:
                raise GamescopeBuildError(
                    f"Refusing non-regular/non-symlink member /{rel} in {pin.name}"
                )

            prev = entries_by_path.get(rel)
            if prev is not None:
                same = (
                    prev.kind == ent.kind
                    and prev.mode == ent.mode
                    and prev.sha256 == ent.sha256
                    and prev.linkname == ent.linkname
                )
                if not same:
                    raise GamescopeBuildError(
                        f"Intra-layer path collision at /{rel} between {prev.source_pkg!r} and {pin.name!r}"
                    )
                continue

            if len(entries_by_path) >= max_entries:
                raise GamescopeBuildError(
                    f"Layer entry count exceeded cap ({max_entries})"
                )
            entries_by_path[rel] = ent

    if exact_allow is not None:
        missing_members = sorted(exact_allow - found_exact)
        if missing_members:
            raise GamescopeBuildError(
                f"Reused archive {pin.filename} missing expected members: {', '.join(missing_members)}"
            )
