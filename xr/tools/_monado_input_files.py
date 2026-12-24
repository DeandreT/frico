# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded regular-file reads and ARM64 ELF evidence for the diagnostics."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat
import struct
from typing import Any


class DiagError(RuntimeError):
    """Raised when pin resolution, verification, or isolated execution fails."""


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_regular_file_bytes(
    path: Path,
    *,
    max_bytes: int,
    nofollow: bool = False,
    label: str = "",
) -> bytes:
    """Open nonblocking, verify fstat S_ISREG (rejecting FIFOs/devices), and read bounded bytes."""
    tag = label or str(path)
    flags = os.O_RDONLY | os.O_NONBLOCK | (os.O_NOFOLLOW if nofollow else 0)
    fd = -1
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DiagError(f"{tag}: not a regular file")
        if st.st_size > max_bytes:
            raise DiagError(
                f"{tag}: exceeds size limit ({st.st_size} > {max_bytes} bytes)"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DiagError(f"{tag}: exceeded size limit ({max_bytes} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    except OSError as exc:
        raise DiagError(
            f"{tag}: unable to open/read regular file safely: {exc}"
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _sha256_regular_file(
    path: Path,
    *,
    max_bytes: int,
    nofollow: bool = False,
    label: str = "",
) -> tuple[int, str]:
    """Nonblocking regular-file-only SHA-256 + byte-size calculation (never hangs on FIFOs)."""
    tag = label or str(path)
    flags = os.O_RDONLY | os.O_NONBLOCK | (os.O_NOFOLLOW if nofollow else 0)
    fd = -1
    h = hashlib.sha256()
    total = 0
    try:
        fd = os.open(path, flags)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DiagError(f"{tag}: not a regular file")
        if st.st_size > max_bytes:
            raise DiagError(
                f"{tag}: exceeds size limit ({st.st_size} > {max_bytes} bytes)"
            )
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise DiagError(f"{tag}: exceeded size limit ({max_bytes} bytes)")
            h.update(chunk)
        return total, h.hexdigest()
    except OSError as exc:
        raise DiagError(
            f"{tag}: unable to open/read regular file safely: {exc}"
        ) from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _parse_aarch64_elf_info(data: bytes, label: str) -> dict[str, Any]:
    """Validate ELF64 little-endian AArch64 header and extract GNU Build-ID if present."""
    if len(data) < 64 or data[:4] != b"\x7fELF":
        raise DiagError(f"{label}: not an ELF binary")
    ei_class, ei_data = data[4], data[5]
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    if ei_class != 2 or ei_data != 1 or e_machine != 183:
        raise DiagError(
            f"{label}: expected ELF64 LE AArch64 (class=2, data=1, machine=183), "
            f"got class={ei_class}, data={ei_data}, machine={e_machine}"
        )
    if e_type not in (2, 3):  # ET_EXEC or ET_DYN
        raise DiagError(
            f"{label}: unexpected ELF type {e_type} (expected ET_EXEC or ET_DYN)"
        )

    build_id: str | None = None
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    if e_shoff and e_shentsize >= 64 and e_shnum > 0:
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            if off + 64 > len(data):
                break
            sh_type = struct.unpack_from("<I", data, off + 4)[0]
            if sh_type != 7:  # SHT_NOTE
                continue
            sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
            if sh_offset + sh_size > len(data):
                continue
            pos = sh_offset
            end = sh_offset + sh_size
            while pos + 12 <= end:
                namesz, descsz, ntype = struct.unpack_from("<III", data, pos)
                pos += 12
                name_end = pos + namesz
                name_aligned = pos + ((namesz + 3) & ~3)
                desc_end = name_aligned + descsz
                desc_aligned = name_aligned + ((descsz + 3) & ~3)
                if desc_end > end:
                    break
                name_bytes = data[pos:name_end].rstrip(b"\x00")
                if name_bytes == b"GNU" and ntype == 3:  # NT_GNU_BUILD_ID
                    build_id = data[name_aligned:desc_end].hex()
                    break
                pos = desc_aligned
            if build_id:
                break

    return {"e_type": e_type, "e_machine": e_machine, "elf_build_id": build_id}
