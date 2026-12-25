# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Verified archive extraction into the Gamescope layer model."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import AbstractContextManager, contextmanager
import hashlib
from importlib import import_module
from pathlib import Path
import stat
from tempfile import TemporaryFile, gettempdir
from types import ModuleType
from typing import TYPE_CHECKING, BinaryIO, Protocol, cast

from ._contracts import GamescopeBuildError, _LayerEntry, _ResolvedPin
from ._imports import import_frico_system
from .profile import (
    FORBIDDEN_EXACT_PATHS,
    FORBIDDEN_EXTRACT_PREFIXES,
    should_extract_delta_member,
)
from .safety import (
    GamescopeSafetyError,
    normalize_relpath,
    validate_symlink_target_confined,
)

if TYPE_CHECKING:
    from frico_system.package_archive import ArchiveMember, SelectiveArchive

_MISSING_ZSTD_TEXT = "Python lacks compression.zstd and zstd binary not found"
_SAFETY_REFUSAL_CODES = frozenset(
    {"invalid_link", "invalid_name", "link_escape", "path_traversal"}
)
_ZSTD_WINDOW_BYTES = 1 << 28
_ZSTD_WRITE_BYTES = 65_536
# RFC 8878 blocks expand at most 128 KiB per 4-byte RLE block, so 32-byte slices
# keep each decompressobj.decompress() allocation bounded even on zstd bombs.
_ZSTD_INPUT_STEP = 32
_UNSUPPORTED_ZSTANDARD_TEXT = (
    "installed zstandard backend lacks bounded frame-verified decompression support"
)


class _StdlibZstd(Protocol):
    def open(
        self, source: BinaryIO, mode: str, /
    ) -> AbstractContextManager[BinaryIO]: ...


class _ZstdDecompressionObj(Protocol):
    @property
    def eof(self) -> bool: ...

    @property
    def unused_data(self) -> bytes: ...

    @property
    def unconsumed_tail(self) -> bytes: ...

    def decompress(self, data: bytes, /) -> bytes: ...

    def flush(self, length: int = ..., /) -> bytes: ...


class _ZstdDecoder(Protocol):
    def decompressobj(
        self, write_size: int = ..., read_across_frames: bool = ...
    ) -> _ZstdDecompressionObj: ...


class _ThirdPartyZstd(Protocol):
    ZstdError: type[Exception]

    def ZstdDecompressor(self, *, max_window_size: int = ...) -> _ZstdDecoder: ...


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


def _decoded_tar_name(filename: str) -> str:
    lower = filename.lower()
    for suffix in (".zst", ".zstd"):
        if lower.endswith(suffix):
            base = filename[: -len(suffix)]
            if base and base not in (".", ".."):
                return base if base.lower().endswith(".tar") else f"{base}.tar"
    return "archive.tar"


def _translate_archive_error(
    pin: _ResolvedPin, exc: Exception
) -> GamescopeBuildError | GamescopeSafetyError:
    message = str(exc)
    prefix = "Rust Arch index refused archive: "
    if message.startswith(prefix) and message[len(prefix) :] in _SAFETY_REFUSAL_CODES:
        return GamescopeSafetyError(f"{pin.filename}: {message}")
    return GamescopeBuildError(f"Cannot extract {pin.filename}: {message}")


def _open_thirdparty_frame(
    decompressor: _ZstdDecoder, name: str
) -> _ZstdDecompressionObj:
    try:
        frame = decompressor.decompressobj(
            write_size=_ZSTD_WRITE_BYTES, read_across_frames=False
        )
    except (AttributeError, TypeError) as exc:
        raise GamescopeBuildError(
            f"Cannot extract {name}: {_UNSUPPORTED_ZSTANDARD_TEXT}"
        ) from exc
    if (
        not isinstance(getattr(frame, "eof", None), bool)
        or not isinstance(getattr(frame, "unused_data", None), bytes)
        or not isinstance(getattr(frame, "unconsumed_tail", None), bytes)
        or not callable(getattr(frame, "decompress", None))
        or not callable(getattr(frame, "flush", None))
    ):
        raise GamescopeBuildError(
            f"Cannot extract {name}: {_UNSUPPORTED_ZSTANDARD_TEXT}"
        )
    return frame


@contextmanager
def _decode_thirdparty_zstd_spool(
    snapshot: BinaryIO,
    name: str,
    *,
    directory: Path,
    max_uncompressed_bytes: int,
    thirdparty_zstd: _ThirdPartyZstd,
) -> Generator[tuple[BinaryIO, int], None, None]:
    """Bounded optional python-zstandard fallback producing a read-only TAR spool."""
    if max_uncompressed_bytes < 0:
        raise GamescopeBuildError(
            f"Cannot extract {name}: Archive limits must be nonnegative"
        )
    zstd_error = getattr(thirdparty_zstd, "ZstdError", None)
    if not (isinstance(zstd_error, type) and issubclass(zstd_error, Exception)):
        raise GamescopeBuildError(
            f"Cannot extract {name}: {_UNSUPPORTED_ZSTANDARD_TEXT}"
        )
    caught: tuple[type[Exception], ...] = (OSError, EOFError, ValueError, zstd_error)
    try:
        snapshot.seek(0)
        decompressor = thirdparty_zstd.ZstdDecompressor(
            max_window_size=_ZSTD_WINDOW_BYTES
        )
    except (AttributeError, TypeError) as exc:
        raise GamescopeBuildError(
            f"Cannot extract {name}: {_UNSUPPORTED_ZSTANDARD_TEXT}"
        ) from exc
    except caught as exc:
        raise GamescopeBuildError(
            f"Cannot extract {name}: zstandard failed: {exc}"
        ) from exc

    with TemporaryFile(dir=directory) as writable:
        total = 0
        frames = 0
        buf = b""
        offset = 0
        try:
            while True:
                if offset >= len(buf):
                    buf = snapshot.read(_ZSTD_WRITE_BYTES)
                    offset = 0
                    if not buf:
                        break
                frame = _open_thirdparty_frame(decompressor, name)
                frames += 1
                while not frame.eof:
                    if offset >= len(buf):
                        buf = snapshot.read(_ZSTD_WRITE_BYTES)
                        offset = 0
                        if not buf:
                            raise GamescopeBuildError(
                                f"Cannot extract {name}: Truncated compressed frame"
                            )
                    piece = buf[offset : offset + _ZSTD_INPUT_STEP]
                    decoded = frame.decompress(piece)
                    if frame.unconsumed_tail:
                        raise GamescopeBuildError(
                            f"Cannot extract {name}: {_UNSUPPORTED_ZSTANDARD_TEXT}"
                        )
                    if total + len(decoded) > max_uncompressed_bytes:
                        raise GamescopeBuildError(
                            f"Cannot extract {name}: Archive exceeds decoded limit "
                            f"({max_uncompressed_bytes} bytes)"
                        )
                    if decoded:
                        writable.write(decoded)
                        total += len(decoded)
                    if frame.eof:
                        consumed = len(piece) - len(frame.unused_data)
                        if consumed <= 0 or consumed > len(piece):
                            raise GamescopeBuildError(
                                f"Cannot extract {name}: {_UNSUPPORTED_ZSTANDARD_TEXT}"
                            )
                        offset += consumed
                    else:
                        offset += len(piece)
                tail = frame.flush()
                if tail:
                    if total + len(tail) > max_uncompressed_bytes:
                        raise GamescopeBuildError(
                            f"Cannot extract {name}: Archive exceeds decoded limit "
                            f"({max_uncompressed_bytes} bytes)"
                        )
                    writable.write(tail)
                    total += len(tail)
            if frames == 0:
                raise GamescopeBuildError(
                    f"Cannot extract {name}: Truncated compressed frame"
                )
            writable.flush()
            spool = open(f"/proc/self/fd/{writable.fileno()}", "rb", buffering=0)  # noqa: SIM115
        except GamescopeBuildError:
            raise
        except (AttributeError, TypeError) as exc:
            raise GamescopeBuildError(
                f"Cannot extract {name}: {_UNSUPPORTED_ZSTANDARD_TEXT}"
            ) from exc
        except caught as exc:
            raise GamescopeBuildError(
                f"Cannot extract {name}: zstandard failed: {exc}"
            ) from exc
        with spool:
            writable.close()
            yield spool, total


@contextmanager
def _open_verified_archive(
    snapshot: BinaryIO,
    pin: _ResolvedPin,
    *,
    max_archive_bytes: int,
    max_uncompressed_bytes: int,
    thirdparty_zstd: _ThirdPartyZstd | None,
) -> Generator[SelectiveArchive, None, None]:
    """Open one verified snapshot through the paired selective Arch reader."""
    import_frico_system()
    from frico_system import package_archive

    directory = Path(gettempdir())
    yielded = False
    fallback_needed = False
    try:
        limits = package_archive.ArchiveLimits(
            compressed_bytes=max_archive_bytes,
            decoded_bytes=max_uncompressed_bytes,
            member_bytes=max_uncompressed_bytes,
        )
        with package_archive.open_selective_archive(
            snapshot,
            archive_name=pin.filename,
            directory=directory,
            limits=limits,
            expected_size=pin.size_bytes,
        ) as archive:
            yielded = True
            yield archive
            return
    except package_archive.ArchiveError as exc:
        if (
            not yielded
            and thirdparty_zstd is not None
            and pin.filename.lower().endswith((".zst", ".zstd"))
            and _MISSING_ZSTD_TEXT in str(exc)
        ):
            fallback_needed = True
        else:
            raise _translate_archive_error(pin, exc) from exc

    assert fallback_needed and thirdparty_zstd is not None
    with _decode_thirdparty_zstd_spool(
        snapshot,
        pin.filename,
        directory=directory,
        max_uncompressed_bytes=max_uncompressed_bytes,
        thirdparty_zstd=thirdparty_zstd,
    ) as (tar_spool, decoded_size):
        tar_limits = package_archive.ArchiveLimits(
            compressed_bytes=max_uncompressed_bytes,
            decoded_bytes=max_uncompressed_bytes,
            member_bytes=max_uncompressed_bytes,
        )
        try:
            with package_archive.open_selective_archive(
                tar_spool,
                archive_name=_decoded_tar_name(pin.filename),
                directory=directory,
                limits=tar_limits,
                expected_size=decoded_size,
            ) as archive:
                yield archive
        except package_archive.ArchiveError as exc:
            raise _translate_archive_error(pin, exc) from exc


def _member_relpath(raw: str, *, is_dir: bool) -> str | None:
    """Resolve an archive member name without aliasing absolute or dot-prefixed paths."""
    if raw.startswith("/"):
        return None
    stripped = raw
    while stripped.startswith("./"):
        stripped = stripped[2:]
    if not stripped or stripped.startswith((".", "/")):
        return None
    if not is_dir and stripped.endswith("/"):
        raise GamescopeSafetyError(f"Invalid archive member path: {raw!r}")
    return normalize_relpath(stripped)


def _read_regular_member(
    archive: SelectiveArchive,
    member: ArchiveMember,
    *,
    rel: str,
    pin: _ResolvedPin,
) -> tuple[bytes, str]:
    chunks = bytearray()
    digest = hashlib.sha256()
    for chunk in archive.iter_content(member):
        chunks.extend(chunk)
        digest.update(chunk)
    if len(chunks) != member.size:
        raise GamescopeBuildError(
            f"Unable to read regular member /{rel} from {pin.name}"
        )
    return bytes(chunks), digest.hexdigest()


def _extract_selected_entries(
    pin: _ResolvedPin,
    snapshot: BinaryIO,
    entries_by_path: dict[str, _LayerEntry],
    *,
    max_archive_bytes: int,
    max_uncompressed_bytes: int,
    max_entries: int,
    thirdparty_zstd: _ThirdPartyZstd | None = None,
) -> None:
    """Extract allowlisted clean entries from a verified archive into ``entries_by_path``."""
    exact_allow = (
        set(pin.extract_files)
        if pin.role == "reused_from_base" or pin.extract_files
        else None
    )
    found_exact: set[str] = set()

    with _open_verified_archive(
        snapshot,
        pin,
        max_archive_bytes=max_archive_bytes,
        max_uncompressed_bytes=max_uncompressed_bytes,
        thirdparty_zstd=thirdparty_zstd,
    ) as archive:
        for member in archive.members:
            rel = _member_relpath(member.name, is_dir=member.kind == "dir")
            if rel is None or member.kind == "dir":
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

            if member.kind == "symlink":
                if member.link is None:
                    raise GamescopeBuildError(
                        f"Symlink member /{rel} in {pin.name} has no target"
                    )
                validate_symlink_target_confined(rel, member.link)
                ent = _LayerEntry(
                    path=rel,
                    kind="symlink",
                    mode=0o777,
                    linkname=member.link,
                    source_pkg=pin.name,
                )
            elif member.kind == "file":
                data, sha256 = _read_regular_member(archive, member, rel=rel, pin=pin)
                clean_mode = 0o755 if (mode & 0o111) else 0o644
                ent = _LayerEntry(
                    path=rel,
                    kind="file",
                    mode=clean_mode,
                    data=data,
                    size=len(data),
                    sha256=sha256,
                    source_pkg=pin.name,
                )
            else:
                raise GamescopeBuildError(
                    f"Refusing non-regular/non-symlink member /{rel} ({member.kind}) in {pin.name}"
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
