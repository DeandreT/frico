# SPDX-License-Identifier: MIT
"""Virtual root records and ELF header metadata."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
import struct
from typing import Any

_ELF_MACHINES: dict[int, str] = {
    3: "x86",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}


class VfsError(ValueError):
    """Raised on unsafe paths, policy violations, resource exhaustion, or merge conflicts."""


@dataclass(frozen=True)
class ResourceLimits:
    max_compressed_pkg_bytes: int = 256 * 1024 * 1024
    max_uncompressed_bytes: int = 512 * 1024 * 1024
    max_file_bytes: int = 128 * 1024 * 1024
    max_entries: int = 100_000
    max_path_len: int = 4096
    max_symlink_len: int = 4096
    max_image_mib: int = 1024


@dataclass(frozen=True)
class VerifiedSource:
    root: Path
    relative_path: str
    stamp: tuple[int, ...]


@dataclass
class VfsEntry:
    path: str
    kind: str  # "dir", "file", "symlink", "hardlink"
    mode: int
    uid: int
    gid: int
    mtime: int
    size: int = 0
    sha256: str | None = None
    linkname: str | None = None
    content_path: Path | None = None  # Backing regular file for "file" entries
    source_layer: str = ""
    elf_info: dict[str, Any] | None = None
    verified_source: VerifiedSource | None = None

    def manifest_record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "path": "/" + self.path if self.path else "/",
            "kind": self.kind,
            "mode": f"{self.mode:04o}",
            "uid": self.uid,
            "gid": self.gid,
            "mtime": self.mtime,
            "size": self.size,
            "source_layer": self.source_layer,
        }
        if self.sha256 is not None:
            rec["sha256"] = self.sha256
        if self.linkname is not None:
            rec["linkname"] = self.linkname
        if self.elf_info is not None:
            rec["elf"] = self.elf_info
        return rec


@dataclass
class PackageRecord:
    filename: str
    sha256: str
    compressed_bytes: int
    pkgname: str
    pkgver: str
    arch: str
    licenses: list[str]
    pkgdesc: str
    entry_count: int
    has_install_script: bool
    alpm_hooks: list[str]
    pin_source: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "compressed_bytes": self.compressed_bytes,
            "pkgname": self.pkgname,
            "pkgver": self.pkgver,
            "arch": self.arch,
            "licenses": list(self.licenses),
            "pkgdesc": self.pkgdesc,
            "entry_count": self.entry_count,
            "has_install_script": self.has_install_script,
            "alpm_hooks": list(self.alpm_hooks),
            "pin_source": self.pin_source,
        }


def parse_elf_header(
    header: bytes, machines: Mapping[int, str]
) -> dict[str, Any] | None:
    """Parse the first 64 bytes of a regular file if it starts with ELF magic."""
    if len(header) < 20 or header[:4] != b"\x7fELF":
        return None
    ei_class = header[4]
    ei_data = header[5]
    if ei_class not in (1, 2) or ei_data not in (1, 2):
        return {"valid": False, "reason": "unknown ELF class or endianness"}
    endian = "<" if ei_data == 1 else ">"
    e_type, e_machine = struct.unpack(f"{endian}HH", header[16:20])
    return {
        "valid": True,
        "bits": 32 if ei_class == 1 else 64,
        "endian": "little" if ei_data == 1 else "big",
        "e_type": e_type,
        "e_machine": e_machine,
        "arch": machines.get(e_machine, f"unknown({e_machine})"),
    }
