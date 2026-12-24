# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Verified archive extraction into the Gamescope layer model."""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import AbstractContextManager, contextmanager
import hashlib
from importlib import import_module
import io
from pathlib import Path
import shutil
import stat
import subprocess
import tarfile
from tempfile import TemporaryFile, gettempdir
from types import ModuleType
from typing import BinaryIO, Protocol, cast

from ._contracts import GamescopeBuildError, _LayerEntry, _ResolvedPin
from ._imports import import_frico_system
from .profile import (
    FORBIDDEN_EXACT_PATHS,
    FORBIDDEN_EXTRACT_PREFIXES,
    should_extract_delta_member,
)
from .safety import normalize_relpath, validate_symlink_target_confined


class _StdlibZstd(Protocol):
    def open(
        self, source: BinaryIO, mode: str, /
    ) -> AbstractContextManager[BinaryIO]: ...


class _ZstdDecoder(Protocol):
    def stream_reader(
        self, source: BinaryIO, /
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


@contextmanager
def _verified_archive_input(
    pkg_path: Path,
    pin: _ResolvedPin,
    *,
    max_archive_bytes: int,
) -> Generator[BinaryIO, None, None]:
    """Check the independent catalog pin and retain only the Rust-approved archive bytes."""
    _, _, integrity, _ = import_frico_system()
    with integrity.verified_package_snapshot(
        pkg_path,
        pin.sha256,
        max_bytes=max_archive_bytes,
        directory=Path(gettempdir()),
        reject_symlink_ancestry=True,
    ) as (snapshot, (sha, size)):
        if size != pin.size_bytes:
            raise GamescopeBuildError(
                f"Digest/size mismatch for {pin.filename}: expected {pin.sha256} ({pin.size_bytes} B), "
                f"got {sha} ({size} B)"
            )
        yield snapshot


def _read_bounded_zstd(
    read: Callable[[int], bytes], name: str, max_bytes: int
) -> bytes:
    out = bytearray()
    while chunk := read(min(65536, max_bytes - len(out) + 1)):
        out.extend(chunk)
        if len(out) > max_bytes:
            raise GamescopeBuildError(f"{name} exceeds uncompressed limit")
    return bytes(out)


def _decode_archive_tar_stream(
    snapshot: BinaryIO,
    name: str,
    *,
    max_uncompressed_bytes: int,
    stdlib_zstd: _StdlibZstd | None,
    thirdparty_zstd: _ThirdPartyZstd | None,
) -> bytes:
    """Decode the verified snapshot without reopening the caller's archive."""
    if not name.endswith((".zst", ".zstd")):
        return snapshot.read()
    if stdlib_zstd is not None:
        with stdlib_zstd.open(snapshot, "rb") as reader:
            return _read_bounded_zstd(reader.read, name, max_uncompressed_bytes)
    if thirdparty_zstd is not None:
        with thirdparty_zstd.ZstdDecompressor().stream_reader(snapshot) as reader:
            return _read_bounded_zstd(reader.read, name, max_uncompressed_bytes)

    zstd_bin = shutil.which("zstd")
    if not zstd_bin:
        raise GamescopeBuildError(
            "Cannot decompress .zst archive: no zstd module or binary available"
        )
    with (
        TemporaryFile() as stderr,
        subprocess.Popen(
            [zstd_bin, "-dc", "--no-progress"],
            stdin=snapshot,
            stdout=subprocess.PIPE,
            stderr=stderr,
        ) as proc,
    ):
        assert proc.stdout is not None
        try:
            decoded = _read_bounded_zstd(proc.stdout.read, name, max_uncompressed_bytes)
            if proc.wait(timeout=30) != 0:
                stderr.seek(0)
                reason = stderr.read(65536).decode(errors="replace")
                raise GamescopeBuildError(f"zstd failed on {name}: {reason}")
            return decoded
        except subprocess.TimeoutExpired as exc:
            raise GamescopeBuildError(
                f"zstd did not exit after decoding {name}"
            ) from exc
        finally:
            if proc.poll() is None:
                proc.kill()


def _extract_selected_entries(
    pin: _ResolvedPin,
    tar_bytes: bytes,
    entries_by_path: dict[str, _LayerEntry],
    *,
    max_entries: int,
) -> None:
    """Extract allowlisted clean entries from a verified archive into ``entries_by_path``."""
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
