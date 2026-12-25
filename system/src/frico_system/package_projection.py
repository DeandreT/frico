# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Pinned selective package projection for callers with exact allowlists."""

from __future__ import annotations

from collections.abc import Generator, Sequence
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
import stat
from tempfile import TemporaryDirectory
from typing import Final

from ._file_integrity import IntegrityError, verified_package_snapshot
from .package_archive import (
    ArchiveError,
    ArchiveLimits,
    ArchiveMember,
    SelectiveArchive,
    open_selective_archive,
)

__all__ = [
    "MAX_DECODED_PACKAGE_BYTES",
    "MAX_EXACT_MEMBER_BYTES",
    "ArchiveError",
    "PackageEntry",
    "PackagePin",
    "extract_exact_package",
    "open_pinned_package",
    "select_exact_entries",
    "selected_content",
    "validate_exact_symlink",
]

MAX_DECODED_PACKAGE_BYTES: Final = 200 * 1024**2
MAX_EXACT_MEMBER_BYTES: Final = 32 * 1024**2


@dataclass(frozen=True, slots=True)
class PackagePin:
    path: Path
    filename: str
    size: int
    sha256: str


@dataclass(frozen=True, slots=True)
class PackageEntry:
    path: str
    mode: int
    data: bytes = b""


@contextmanager
def open_pinned_package(
    pin: PackagePin,
    *,
    member_bytes: int,
    decoded_bytes: int = MAX_DECODED_PACKAGE_BYTES,
    scratch: Path | None = None,
) -> Generator[SelectiveArchive, None, None]:
    """Verify the original pin at consumption and hold only anonymous package spools."""
    limits = ArchiveLimits(pin.size, decoded_bytes, member_bytes)
    with ExitStack() as stack:
        directory = Path(
            stack.enter_context(
                TemporaryDirectory(prefix="frico-package-projection-", dir=scratch)
            )
        )
        try:
            snapshot, _ = stack.enter_context(
                verified_package_snapshot(
                    pin.path, pin.sha256, max_bytes=pin.size, directory=directory
                )
            )
            archive = stack.enter_context(
                open_selective_archive(
                    snapshot,
                    archive_name=pin.filename,
                    directory=directory,
                    limits=limits,
                    expected_size=pin.size,
                )
            )
        except IntegrityError as exc:
            raise ArchiveError(str(exc)) from exc
        yield archive


def _exact_name(raw: str) -> str:
    name = raw
    while name.startswith("./"):
        name = name[2:]
    name = name.removesuffix("/")
    if not name or name.startswith("/") or "\\" in name or "\0" in name:
        raise ArchiveError(f"Unsafe tar member path: {raw!r}")
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise ArchiveError(f"Path traversal or invalid segment in tar member: {raw!r}")
    return name


def validate_exact_symlink(path: str, target: str) -> str:
    """Require a relative, root-confined exact-selector link; preserve its text."""
    if not target or "\0" in target or "\\" in target:
        raise ArchiveError(f"Unsafe symlink target for {path!r}: {target!r}")
    if target.startswith("/"):
        raise ArchiveError(
            f"Absolute symlink target not permitted in {path!r}: {target!r}"
        )
    depth = path.count("/")
    for part in target.split("/"):
        if part == "..":
            depth -= 1
            if depth < 0:
                raise ArchiveError(
                    f"Symlink target escapes rootfs for {path!r}: {target!r}"
                )
        elif part not in ("", "."):
            depth += 1
    return target


def selected_content(
    archive: SelectiveArchive, member: ArchiveMember, retained: dict[int, bytes]
) -> bytes:
    """Reuse already-projected bytes for duplicate selections and hardlink aliases."""
    if member.ordinal not in retained:
        retained[member.ordinal] = b"".join(archive.iter_content(member))
    return retained[member.ordinal]


def select_exact_entries(
    archive: SelectiveArchive,
    allowlist: Sequence[str],
    *,
    package_name: str,
) -> list[PackageEntry]:
    """Return exact entries in allowlist order, with last archive member winning lookup."""
    members: dict[str, ArchiveMember] = {}
    for member in archive.members:
        try:
            name = _exact_name(member.name)
        except ArchiveError:
            if ".." in member.name or member.name.startswith("/"):
                raise
            continue
        members[name] = member

    missing = sorted(set(allowlist) - members.keys())
    if missing:
        raise ArchiveError(
            f"Package {package_name} missing required allowlisted files: {', '.join(missing)}"
        )
    entries: list[PackageEntry] = []
    retained: dict[int, bytes] = {}
    for name in allowlist:
        member = members[name]
        if member.kind == "symlink":
            assert member.link is not None
            target = validate_exact_symlink(name, member.link)
            entries.append(
                PackageEntry(name, stat.S_IFLNK | 0o777, target.encode("utf-8"))
            )
            continue
        if member.kind == "hardlink":
            assert member.link is not None
            target_member = members.get(_exact_name(member.link))
            if target_member is None or target_member.kind != "file":
                raise ArchiveError(
                    f"Hardlink target {member.link!r} for {name!r} missing or non-regular in {package_name}"
                )
            member = target_member
        if member.kind != "file":
            raise ArchiveError(
                f"Unsupported tar member type {member.kind!r} for allowlisted {name!r} in {package_name}"
            )
        mode = 0o755 if member.mode & 0o111 else 0o644
        entries.append(
            PackageEntry(
                name,
                stat.S_IFREG | mode,
                selected_content(archive, member, retained),
            )
        )
    return entries


def extract_exact_package(
    pin: PackagePin,
    allowlist: Sequence[str],
    *,
    scratch: Path | None = None,
) -> list[PackageEntry]:
    """Verify one pinned package and return exact allowlisted entries."""
    with open_pinned_package(
        pin,
        member_bytes=MAX_EXACT_MEMBER_BYTES,
        decoded_bytes=MAX_DECODED_PACKAGE_BYTES,
        scratch=scratch,
    ) as archive:
        return select_exact_entries(archive, allowlist, package_name=pin.filename)
