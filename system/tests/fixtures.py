# SPDX-License-Identifier: MIT
"""Pure-Python deterministic archive and ELF fixtures for offline tests."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
import gzip
import hashlib
import io
import lzma
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import IO, Any

if sys.version_info >= (3, 14):
    try:
        from compression import zstd as _stdlib_zstd
    except ImportError:
        _stdlib_zstd = None
else:
    _stdlib_zstd = None


def compress_zstd(raw: bytes) -> bytes:
    """Compress bytes to a zstd frame using stdlib compression.zstd or host zstd."""
    if _stdlib_zstd is not None:
        return _stdlib_zstd.compress(raw)
    proc = subprocess.run(
        ["zstd", "-q", "-c", "-"],
        input=raw,
        capture_output=True,
        check=True,
    )
    return proc.stdout


@contextmanager
def open_zstd_writer(buf: io.BytesIO) -> Generator[IO[bytes], None, None]:
    """Yield a binary writer whose compressed zstd output is appended to ``buf``."""
    if _stdlib_zstd is not None:
        with _stdlib_zstd.open(buf, mode="wb") as zf:
            yield zf
        return
    # The decoded-limit fixture exceeds 200 MiB; keep the raw tar off heap.
    with tempfile.TemporaryFile() as raw:
        yield raw
        raw.seek(0)
        proc = subprocess.run(
            ["zstd", "-q", "-c", "-"],
            stdin=raw,
            capture_output=True,
            check=True,
        )
    buf.write(proc.stdout)


def make_minimal_elf64(
    *, e_machine: int = 183, e_type: int = 3, extra: bytes = b""
) -> bytes:
    """Construct a valid 64-byte ELF64 little-endian header (default EM_AARCH64=183)."""
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\x00" * 8
    rest = struct.pack(
        "<HHIQQQIHHHHHH",
        e_type,
        e_machine,
        1,  # e_version
        0,  # e_entry
        64,  # e_phoff
        0,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        56,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        0,  # e_shnum
        0,  # e_shstrndx
    )
    return ident + rest + extra


def build_arch_pkg(
    dest_path: Path,
    *,
    pkgname: str,
    pkgver: str = "1.0-1",
    arch: str = "aarch64",
    licenses: list[str] | None = None,
    entries: list[dict[str, Any]] | None = None,
    install_script: str | None = None,
    include_pkginfo: bool = True,
    epoch: int = 1796973319,
) -> tuple[Path, str]:
    """Create a synthetic Arch ``.pkg.tar.{zst,xz,gz}`` archive and return ``(path, sha256)``."""
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        if include_pkginfo:
            lic_lines = [
                f"license = {lic}"
                for lic in (licenses if licenses is not None else ["MIT"])
            ]
            pkginfo = "\n".join(
                [
                    f"pkgname = {pkgname}",
                    f"pkgver = {pkgver}",
                    f"pkgdesc = Synthetic test package {pkgname}",
                    f"arch = {arch}",
                    *lic_lines,
                    "",
                ]
            ).encode("utf-8")
            ti = tarfile.TarInfo(".PKGINFO")
            ti.size = len(pkginfo)
            ti.mode = 0o644
            ti.mtime = epoch
            tf.addfile(ti, io.BytesIO(pkginfo))

        if install_script is not None:
            raw_inst = install_script.encode("utf-8")
            ti = tarfile.TarInfo(".INSTALL")
            ti.size = len(raw_inst)
            ti.mode = 0o644
            ti.mtime = epoch
            tf.addfile(ti, io.BytesIO(raw_inst))

        for item in entries or []:
            kind = item.get("kind", "file")
            ti = tarfile.TarInfo(item["name"])
            ti.uid = int(item.get("uid", 0))
            ti.gid = int(item.get("gid", 0))
            ti.mtime = int(item.get("mtime", epoch))
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                ti.mode = int(item.get("mode", 0o755))
                tf.addfile(ti)
            elif kind == "file":
                data = item["data"]
                if isinstance(data, str):
                    data = data.encode("utf-8")
                ti.type = tarfile.REGTYPE
                ti.mode = int(item.get("mode", 0o644))
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
            elif kind == "symlink":
                ti.type = tarfile.SYMTYPE
                ti.mode = 0o777
                ti.linkname = item["target"]
                tf.addfile(ti)
            elif kind == "hardlink":
                ti.type = tarfile.LNKTYPE
                ti.mode = int(item.get("mode", 0o644))
                ti.linkname = item["target"]
                tf.addfile(ti)
            elif kind == "chr":
                ti.type = tarfile.CHRTYPE
                ti.mode = 0o666
                ti.devmajor = 1
                ti.devminor = 3
                tf.addfile(ti)
            elif kind == "fifo":
                ti.type = tarfile.FIFOTYPE
                ti.mode = 0o644
                tf.addfile(ti)
            else:
                raise ValueError(f"Unknown fixture kind: {kind}")

    raw_tar = tar_buf.getvalue()
    name = dest_path.name.lower()
    if name.endswith(".zst"):
        compressed = compress_zstd(raw_tar)
    elif name.endswith(".xz"):
        compressed = lzma.compress(raw_tar)
    elif name.endswith(".gz"):
        compressed = gzip.compress(raw_tar, mtime=0)
    elif name.endswith(".tar"):
        compressed = raw_tar
    else:
        raise ValueError(f"Unsupported test archive extension: {dest_path.name}")

    dest_path.write_bytes(compressed)
    return dest_path, hashlib.sha256(compressed).hexdigest()
