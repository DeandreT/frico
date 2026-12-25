# SPDX-License-Identifier: MIT
"""Fixed stdin-only handoff to the paired Arch TAR index."""

from __future__ import annotations

from collections.abc import Generator, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
from selectors import EVENT_READ, DefaultSelector
import subprocess
import sys
from tempfile import TemporaryFile
from time import monotonic
from typing import BinaryIO, Literal, cast

CHUNK = 64 * 1024
STREAM_LIMIT = 16 * 1024**3
INDEX_LIMIT = 64 * 1024**2
HEADER_LIMIT = 262_144
RECORD_LIMIT = 2 * 1024**2
_TIMEOUT = 900
MemberKind = Literal[
    "file", "dir", "symlink", "hardlink", "character_device", "block_device", "fifo"
]
_SPECIAL = ("character_device", "block_device", "fifo")


class ArchiveError(ValueError):
    """An archive, codec, limit, or paired index handoff was refused."""


def time_left(deadline: float) -> float:
    remaining = deadline - monotonic()
    if remaining <= 0:
        raise subprocess.TimeoutExpired("Arch archive reader", _TIMEOUT)
    return remaining


def copy_process_output(
    process: subprocess.Popen[bytes], sink: BinaryIO, limit: int, limit_error: str
) -> tuple[int, int]:
    """Drain one bounded stdout pipe; stderr is discarded by the caller."""
    reader = process.stdout
    assert reader is not None
    deadline = monotonic() + _TIMEOUT
    count = 0
    try:
        with DefaultSelector() as selector:
            selector.register(reader, EVENT_READ)
            while selector.select(time_left(deadline)):
                data = os.read(reader.fileno(), min(CHUNK, limit - count + 1))
                if not data:
                    return process.wait(timeout=time_left(deadline)), count
                count += len(data)
                if count > limit:
                    raise ArchiveError(limit_error)
                sink.write(data)
            raise subprocess.TimeoutExpired("Arch archive reader", _TIMEOUT)
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()


@dataclass(frozen=True, slots=True)
class ArchiveMember:
    ordinal: int
    name: str
    name_chars: int
    kind: MemberKind
    mode: int
    uid: int
    gid: int
    mtime: int
    offset: int
    size: int
    link: str | None


@dataclass(frozen=True, slots=True)
class PackageMetadata:
    pkgname: str
    pkgver: str
    arch: str
    pkgdesc: str
    licenses: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Index:
    pkginfo: PackageMetadata | None
    install_scripts: int
    members: tuple[ArchiveMember, ...]


def _records(report: BinaryIO) -> Iterator[object]:
    while line := report.readline(RECORD_LIMIT + 1):
        if len(line) > RECORD_LIMIT or not line.endswith(b"\n"):
            raise ArchiveError("Invalid Rust Arch index record")
        yield json.loads(line)


def _decode_pkginfo(raw: object, *, selective: bool) -> PackageMetadata | None:
    match raw:
        case None if selective:
            return None
        case {
            "pkgname": str(name),
            "pkgver": str(version),
            "arch": str(arch),
            "pkgdesc": str(description),
            "licenses": list(values),
        }:
            licenses: list[str] = []
            for value in values:
                if not isinstance(value, str):
                    raise ArchiveError("Invalid license in Rust Arch index")
                licenses.append(value)
            return PackageMetadata(name, version, arch, description, tuple(licenses))
    raise ArchiveError("Invalid package metadata in Rust Arch index")


def _decode_index(
    report: BinaryIO, status: int, spool_size: int, *, selective: bool
) -> _Index:
    records = _records(report)
    header: dict[str, object] = {"type": "header", "version": 1}
    if selective:
        header["profile"] = "selective"
    if next(records, None) != header:
        raise ArchiveError("Missing or incompatible Rust Arch index header")
    members: list[ArchiveMember] = []
    end = 0
    eof = object()
    for record in records:
        match record:
            case {"type": "refused", "code": str(code)} if status == 2:
                detail = {
                    "missing_pkginfo": "missing .PKGINFO metadata",
                    "bad_checksum": "invalid TAR checksum",
                }.get(code, code)
                raise ArchiveError(f"Rust Arch index refused archive: {detail}")
            case {
                "type": "member",
                "path": str(path),
                "path_chars": int(path_chars),
                "kind": (
                    "file"
                    | "dir"
                    | "symlink"
                    | "hardlink"
                    | "character_device"
                    | "block_device"
                    | "fifo"
                ) as kind,
                "mode": int(mode),
                "uid": int(uid),
                "gid": int(gid),
                "mtime": int(mtime),
                "offset": int(offset),
                "size": int(size),
                "link": (str() | None) as link,
            } if (
                len(members) < HEADER_LIMIT
                and 0 < path_chars <= 16 * 1024
                and (not selective or len(path) == path_chars)
                and (selective or kind not in _SPECIAL)
                and 0 <= mode <= 0o7777
                and 0 <= uid < 2**32
                and 0 <= gid < 2**32
                and end + 512 <= offset <= spool_size
                and offset % 512 == 0
                and 0 <= size <= spool_size - offset
                and (kind == "file" or size == 0)
                and (link is not None) == (kind in ("symlink", "hardlink"))
            ):
                members.append(
                    ArchiveMember(
                        len(members),
                        path,
                        path_chars,
                        cast("MemberKind", kind),
                        mode,
                        uid,
                        gid,
                        mtime,
                        offset,
                        size,
                        link,
                    )
                )
                end = offset + size
            case {
                "type": "complete",
                "bytes": int(size),
                "members": int(count),
                "install_scripts": int(installs),
                "pkginfo": pkginfo,
            } if (
                status == 0
                and size == spool_size
                and count == len(members)
                and 0 <= installs <= HEADER_LIMIT
                and next(records, eof) is eof
            ):
                return _Index(
                    _decode_pkginfo(pkginfo, selective=selective),
                    installs,
                    tuple(members),
                )
            case _:
                raise ArchiveError("Invalid Rust Arch index record")
    raise ArchiveError("Incomplete Rust Arch index")


@contextmanager
def index_spool(
    spool: BinaryIO, size: int, directory: Path, *, selective: bool = False
) -> Generator[_Index, None, None]:
    # Match standalone system/src entry points without altering the paired
    # engine's transport or granting this role a path or a configurable argv.
    system_dir = Path(__file__).resolve().parents[2]
    source = system_dir.parent / "src"
    if (
        system_dir.name == "system"
        and (source / "frico" / "__init__.py").is_file()
        and sys.path[:1] != [str(source)]
    ):
        sys.path[:] = [str(source), *(p for p in sys.path if p != str(source))]
    from frico._engine import EngineSpec, EngineUnavailable, _pinned_engine

    try:
        with (
            TemporaryFile(dir=directory) as report,
            _pinned_engine(EngineSpec.FRICO_RS) as executable,
            subprocess.Popen(
                (
                    "frico-rs",
                    "arch-tar-select-v1" if selective else "arch-tar-index-v1",
                ),
                executable=f"/proc/self/fd/{executable}",
                stdin=spool,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env={"LC_ALL": "C"},
                pass_fds=(executable,),
            ) as process,
        ):
            status, _ = copy_process_output(
                process, report, INDEX_LIMIT, "Rust Arch index exceeds its output limit"
            )
            report.seek(0)
            index = _decode_index(report, status, size, selective=selective)
    except (
        EngineUnavailable,
        OSError,
        json.JSONDecodeError,
        UnicodeError,
        RecursionError,
        subprocess.TimeoutExpired,
    ) as exc:
        raise ArchiveError("Cannot read the paired Rust Arch index") from exc
    yield index


class RangeReader:
    """Expose just one validated regular member to the existing blob writer."""

    def __init__(self, spool: BinaryIO, member: ArchiveMember) -> None:
        self._spool = spool
        self._remaining = member.size
        spool.seek(member.offset)

    def read(self, size: int = -1, /) -> bytes:
        if size < 0:
            size = CHUNK
        data = self._spool.read(min(size, self._remaining))
        self._remaining -= len(data)
        return data

    def close(self) -> None:
        """The enclosing archive scope owns the spool."""
