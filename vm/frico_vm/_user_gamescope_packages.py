# SPDX-License-Identifier: MIT
"""Project the pinned software smoke closure into the private graphics prefix."""

from __future__ import annotations

from collections.abc import Iterator
import hashlib
import json
from pathlib import Path
import posixpath
import stat
from typing import TYPE_CHECKING, NotRequired, TypedDict

from .curated_boot_fixture import _ensure_repo_packages
from .guest_compose import directory, regular_at, stamp
from .guest_gamescope import (
    MAX_INITRD_BYTES,
    MAX_MEMBERS,
    MAX_TAR_BYTES,
    PINS,
    SmokeError,
    require,
    safe_member,
)

if TYPE_CHECKING:
    from frico_system.package_projection import PackageEntry


class _Package(TypedDict):
    filename: str
    size: int
    sha256: str
    files: list[str]
    trees: NotRequired[list[str]]


class _Manifest(TypedDict):
    schema_version: int
    packages: list[_Package]
    runtime_links: dict[str, str]
    expected_members: dict[str, str]


def verify_graphics_readback(inputs: Path) -> None:
    """Check the exact archive pins again after the sealed boot has ended."""
    manifest: _Manifest = json.loads(PINS.read_bytes())
    with directory(inputs) as parent:
        for pkg in manifest["packages"]:
            with regular_at(
                parent, pkg["filename"], failure="graphics_readback"
            ) as archive:
                before = stamp(archive)
                require(before[2] == pkg["size"], "graphics_readback")
                observed = hashlib.file_digest(archive, "sha256").hexdigest()
                require(
                    observed == pkg["sha256"] and stamp(archive) == before,
                    "graphics_readback",
                )


def _relative_link(name: str, target: str) -> tuple[str, str]:
    """Relocate links within the projected /usr without exposing stock /usr."""
    parent = posixpath.dirname(name)
    require(bool(target) and "\\" not in target and "\0" not in target, "graphics_link")
    if target.startswith("/"):
        destination = target[1:]
    else:
        destination = posixpath.normpath(posixpath.join(parent, target))
    require(
        safe_member(destination) and destination.startswith("usr/"), "graphics_link"
    )
    return posixpath.relpath(destination, parent), destination


def graphics_entries(inputs: Path, scratch: Path) -> Iterator[PackageEntry]:
    """Read the same pinned members as the standalone Gamescope smoke.

    Each archive is consumed through the existing verified snapshot and Rust
    selective index. Paths in the result are relative to one fixed private root.
    """
    _ensure_repo_packages()
    from frico_system.package_projection import (
        PackageEntry,
        PackagePin,
        open_pinned_package,
    )

    manifest: _Manifest = json.loads(PINS.read_bytes())
    packages = manifest["packages"]
    expected = manifest["expected_members"]
    require(
        manifest["schema_version"] == 1
        and 1 <= len(packages) <= 128
        and len({pkg["filename"] for pkg in packages}) == len(packages),
        "graphics_manifest",
    )
    entries: dict[str, int] = {}
    destinations: set[str] = set()
    verified: set[str] = set()
    payload_bytes = 0
    for pkg in packages:
        filename = pkg["filename"]
        require(safe_member(filename) and "/" not in filename, "graphics_manifest")
        pin = PackagePin(inputs / filename, filename, pkg["size"], pkg["sha256"])
        exact = set(pkg["files"])
        trees = tuple(tree + "/" for tree in pkg.get("trees", ()))
        found: set[str] = set()
        with open_pinned_package(
            pin,
            member_bytes=MAX_TAR_BYTES,
            decoded_bytes=MAX_TAR_BYTES,
            scratch=scratch,
        ) as archive:
            for member in archive.members:
                name = member.name.removeprefix("./")
                if member.kind == "dir" or (
                    name not in exact and not name.startswith(trees)
                ):
                    continue
                require(
                    safe_member(name)
                    and name.startswith("usr/")
                    and name not in entries,
                    "graphics_member",
                )
                if member.kind == "symlink":
                    if member.link is None or name in expected:
                        raise SmokeError("graphics_link")
                    target, destination = _relative_link(name, member.link)
                    mode, data = stat.S_IFLNK | 0o777, target.encode()
                    destinations.add(destination)
                else:
                    require(member.kind == "file", "graphics_member")
                    require(
                        member.size <= MAX_INITRD_BYTES - payload_bytes, "graphics_size"
                    )
                    mode = stat.S_IFREG | (0o755 if member.mode & 0o111 else 0o644)
                    data = b"".join(archive.iter_content(member))
                    if name in expected:
                        require(
                            hashlib.sha256(data).hexdigest() == expected[name],
                            "graphics_member",
                        )
                        verified.add(name)
                payload_bytes += len(data)
                entries[name] = mode
                found.add(name)
                require(len(entries) <= MAX_MEMBERS, "graphics_size")
                yield PackageEntry(name, mode, data)
        require(
            exact <= found
            and all(any(p.startswith(tree) for p in found) for tree in trees),
            "graphics_members_missing",
        )

    require(verified == expected.keys(), "graphics_members_missing")
    for name, target in manifest["runtime_links"].items():
        require(
            safe_member(name) and name.startswith("usr/lib/") and name not in entries,
            "graphics_link",
        )
        relative, destination = _relative_link(name, target)
        require(
            destination.startswith("usr/lib/")
            and stat.S_ISREG(entries.get(destination, 0)),
            "graphics_link",
        )
        entries[name] = stat.S_IFLNK | 0o777
        yield PackageEntry(name, entries[name], relative.encode())
    for name in entries:
        parent = posixpath.dirname(name)
        while parent:
            require(parent not in entries, "graphics_path_collision")
            destinations.discard(parent)
            parent = posixpath.dirname(parent)
    require(
        not destinations.difference(entries)
        and len(entries) <= MAX_MEMBERS
        and payload_bytes <= MAX_INITRD_BYTES,
        "graphics_link",
    )
