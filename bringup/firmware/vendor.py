# SPDX-License-Identifier: MIT
"""Reconstruct the full vendor block stream in RAM and inspect ext4 read-only."""

from __future__ import annotations

import bisect
from collections.abc import Generator
import contextlib
import ctypes as ct
import fcntl
import hashlib
import os
import re
import resource
import struct
import subprocess
import sys
from typing import Final
from zipfile import ZipFile

from containers import MAX_FILE, MIB, ImageReference, Refused, member, require

BLOCK = 4096
VENDOR_DATA = "vendor.new.dat.br"
MAX_IMAGE = 1536 * MIB
MAX_BLOCKS = MAX_IMAGE // BLOCK
MAX_RANGE_PAIRS = 65536
MAX_DIR_OUTPUT = 512 * 1024

# Linux UAPI: include/uapi/linux/fcntl.h and include/uapi/asm-generic/fcntl.h.
# Some Linux Python builds omit these constants even though fcntl supports them.
_F_ADD_SEALS: Final[int] = getattr(fcntl, "F_ADD_SEALS", 1024 + 9)
_F_GET_SEALS: Final[int] = getattr(fcntl, "F_GET_SEALS", 1024 + 10)
_VENDOR_SEALS: Final[int] = (
    getattr(fcntl, "F_SEAL_SEAL", 0x0001)
    | getattr(fcntl, "F_SEAL_SHRINK", 0x0002)
    | getattr(fcntl, "F_SEAL_GROW", 0x0004)
    | getattr(fcntl, "F_SEAL_WRITE", 0x0008)
)


def _ranges(values):
    require(values and all(re.fullmatch(rb"[0-9]{1,9}", value) for value in values),
            "Malformed vendor transfer range")
    count, *bounds = map(int, values)
    require(0 < count <= 2 * MAX_RANGE_PAIRS and count == len(bounds) and count % 2 == 0,
            "Invalid vendor transfer range count")
    pairs = list(zip(bounds[::2], bounds[1::2]))
    require(all(0 <= a < b <= MAX_BLOCKS for a, b in pairs)
            and all(left[1] <= right[0] for left, right in zip(pairs, pairs[1:])),
            "Invalid vendor transfer block bounds")
    return pairs


def _plan(archive, *, complete=False):
    require(member(archive, "vendor.patch.dat", 0, empty=True) == b"", "Delta vendor OTA")
    lines = member(archive, "vendor.transfer.list", 2 * MIB).splitlines()
    require(len(lines) >= 5 and lines[0] == b"4" and lines[2:4] == [b"0", b"0"]
            and re.fullmatch(rb"[0-9]{1,9}", lines[1]), "Unsupported vendor transfer header")
    new = []
    zero = []
    erase = []
    groups = {b"new": new, b"zero": zero, b"erase": erase}
    for line in lines[4:]:
        fields = line.split()
        require(len(fields) == 2 and fields[0] in groups, "Delta or unsupported vendor transfer operation")
        pair_list = groups[fields[0]]
        pair_list.extend(_ranges(fields[1].split(b",")))
        require(len(pair_list) <= MAX_RANGE_PAIRS, "Too many vendor transfer ranges")
    written = sorted(new + zero)
    require(new and sum(b - a for a, b in written) == int(lines[1])
            and all(left[1] <= right[0] for left, right in zip(written, written[1:])),
            "Conflicting vendor transfer ranges or block counts")
    starts = [a for a, _ in written]
    for a, b in erase:
        index = bisect.bisect_left(starts, b)
        require(index == 0 or written[index - 1][1] <= a, "Vendor erase conflicts with written blocks")
    require(any(a == 0 for a, _ in new), "Vendor transfer does not supply the filesystem header")
    if complete:
        require(not erase and written[0][0] == 0
                and all(left[1] == right[0] for left, right in zip(written, written[1:])),
                "Component verification needs complete vendor coverage with only new or explicit zero")
    return new, max(b for _, b in written + erase) * BLOCK


def _decoded(reader):
    lib = ct.CDLL("/usr/lib/libbrotlidec.so.1")
    pointer = ct.POINTER(ct.c_uint8)
    count = ct.POINTER(ct.c_size_t)
    lib.BrotliDecoderCreateInstance.argtypes = [ct.c_void_p] * 3
    lib.BrotliDecoderCreateInstance.restype = ct.c_void_p
    lib.BrotliDecoderDestroyInstance.argtypes = [ct.c_void_p]
    lib.BrotliDecoderDestroyInstance.restype = None
    lib.BrotliDecoderDecompressStream.argtypes = [
        ct.c_void_p, count, ct.POINTER(pointer), count, ct.POINTER(pointer), count,
    ]
    lib.BrotliDecoderDecompressStream.restype = ct.c_int
    decoder = lib.BrotliDecoderCreateInstance(None, None, None)
    require(decoder, "Could not initialize Brotli decoder")
    output = (ct.c_uint8 * MIB)()
    result = 2  # BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT
    try:
        while result != 1:  # BROTLI_DECODER_RESULT_SUCCESS
            if result == 2:
                block = reader.read(64 * 1024)
                require(block, "Truncated vendor Brotli stream")
                source = (ct.c_uint8 * len(block)).from_buffer_copy(block)
                in_pointer = ct.cast(source, pointer)
                available = ct.c_size_t(len(block))
            out_pointer = ct.cast(output, pointer)
            space = ct.c_size_t(MIB)
            before = available.value
            result = lib.BrotliDecoderDecompressStream(
                decoder, ct.byref(available), ct.byref(in_pointer),
                ct.byref(space), ct.byref(out_pointer), None,
            )
            produced = MIB - space.value
            require(result in {1, 2, 3} and (result != 2 or not available.value),
                    "Invalid vendor Brotli stream")
            require(result != 3 or produced or available.value < before, "Stalled vendor Brotli stream")
            if produced:
                yield bytes(memoryview(output).cast("B")[:produced])
        require(not available.value and not reader.read(1), "Trailing data after vendor Brotli stream")
    finally:
        lib.BrotliDecoderDestroyInstance(decoder)


def _write_transfer(fd, ranges, decoded):
    pieces = iter(decoded)
    piece = memoryview(b"")
    for start, stop in ranges:
        position, end = start * BLOCK, stop * BLOCK
        while position < end:
            if not piece:
                piece = memoryview(next(pieces, b""))
                require(piece, "Short vendor Brotli output")
            size = min(end - position, len(piece))
            written = os.pwrite(fd, piece[:size], position)
            require(written == size, "Could not reconstruct anonymous vendor image")
            position += size
            piece = piece[size:]
    require(not piece and next(pieces, None) is None, "Excess vendor Brotli output")


def _ext4_extent(fd, image_size):
    sb = os.pread(fd, 1024, 1024)
    require(len(sb) == 1024 and sb[56:58] == b"\x53\xef", "Vendor image is not ext4")
    exponent = struct.unpack_from("<I", sb, 24)[0]
    incompat = struct.unpack_from("<I", sb, 96)[0]
    blocks = struct.unpack_from("<I", sb, 4)[0]
    if incompat & 0x80:
        blocks |= struct.unpack_from("<I", sb, 336)[0] << 32
    require(exponent <= 2 and incompat & 0x40 and not incompat & 0x4
            and 0 < blocks * (1024 << exponent) <= image_size,
            "Unsupported, dirty, or truncated vendor ext4 image")


def _seal_vendor_image(fd: int) -> None:
    try:
        require(fcntl.fcntl(fd, _F_ADD_SEALS, _VENDOR_SEALS) == 0,
                "Could not apply the required vendor image seals")
        actual = fcntl.fcntl(fd, _F_GET_SEALS)
    except OSError:
        raise Refused("Could not apply or read back the required vendor image seals") from None
    require(actual >= 0 and actual & _VENDOR_SEALS == _VENDOR_SEALS,
            "Vendor image is missing required memfd seals")


@contextlib.contextmanager
def vendor_fs(archive: ZipFile, *, expected: ImageReference | None = None) -> Generator[Ext4, None, None]:
    ranges, length = _plan(archive, complete=expected is not None)
    if expected is not None:
        require(length == expected.size, "Raw vendor length did not match the selected component set")
    try:
        info = archive.getinfo(VENDOR_DATA)
    except KeyError:
        raise Refused("Missing vendor Brotli data") from None
    require(0 < info.file_size <= MAX_IMAGE, "Vendor compressed data exceeds the bound")
    require(sys.platform == "linux", "Linux sealable memfd support is required")
    try:
        fd = os.memfd_create("frico-vendor", os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
    except (AttributeError, OSError):
        raise Refused("Could not create a sealable vendor image") from None
    try:
        os.ftruncate(fd, length)
        with archive.open(info) as input_file:
            _write_transfer(fd, ranges, _decoded(input_file))
        _seal_vendor_image(fd)
        if expected is not None:
            with os.fdopen(os.dup(fd), "rb") as image:
                digest = hashlib.file_digest(image, "sha256").digest()
            expected.verify(os.fstat(fd).st_size, digest, "Raw vendor")
        _ext4_extent(fd, length)
        yield Ext4(fd)
    finally:
        os.close(fd)


def _debugfs_limits():
    resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE + MIB, MAX_FILE + MIB))
    resource.setrlimit(resource.RLIMIT_AS, (1024 * MIB, 1024 * MIB))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


class Ext4:
    """Walk by numeric inode; only the fixed debugfs read commands reach the sandbox."""

    def __init__(self, fd):
        self.fd = fd
        self.dirs = {}

    def _command(self, action, inode, limit):
        require(action in {"ls -p", "cat"} and 2 <= inode <= 0xFFFFFFFF,
                "Invalid ext4 lookup")
        invocation = [
            "/usr/bin/bwrap", "--unshare-all", "--die-with-parent", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib",
            "--symlink", "usr/lib", "/lib64", "--proc", "/proc", "--dev", "/dev",
            "--setenv", "LC_ALL", "C", "--chdir", "/", "--",
            "/usr/bin/debugfs", "-R", f"{action} <{inode}>", f"/proc/self/fd/{self.fd}",
        ]
        with (os.fdopen(os.memfd_create("frico-read"), "rb") as stdout,
              os.fdopen(os.memfd_create("frico-status"), "rb") as stderr):
            process = subprocess.run(invocation, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
                                     pass_fds=(self.fd,), cwd="/", env={"LC_ALL": "C"},
                                     preexec_fn=_debugfs_limits, timeout=15, check=False)
            diagnostics = os.pread(stderr.fileno(), 4097, 0).splitlines()
            require(process.returncode == 0 and len(diagnostics) == 1
                    and diagnostics[0].startswith(b"debugfs "), "Sandboxed ext4 read failed")
            size = os.fstat(stdout.fileno()).st_size
            require(size <= limit, "ext4 metadata or file exceeds the bound")
            return os.pread(stdout.fileno(), size, 0)

    def _listing(self, inode):
        if inode not in self.dirs:
            records = {}
            for row in self._command("ls -p", inode, MAX_DIR_OUTPUT).splitlines():
                if not row:
                    continue
                fields = row.split(b"/")
                require(len(fields) == 8 and fields[0] == fields[-1] == b""
                        and re.fullmatch(rb"[0-9]{1,10}", fields[1])
                        and re.fullmatch(rb"[0-7]{5,7}", fields[2]), "Malformed ext4 directory")
                name = fields[5]
                if name in {b".", b".."}:
                    continue
                require(name and name not in records and len(records) < 4096, "Conflicting ext4 entries")
                size = fields[6]
                require(not size or re.fullmatch(rb"[0-9]{1,12}", size), "Malformed ext4 entry size")
                records[name] = int(fields[1]), int(fields[2], 8) & 0o170000, int(size or b"0")
            self.dirs[inode] = records
        return self.dirs[inode]

    def lookup(self, path):
        entry = (2, 0o040000, 0)
        for part in path.split("/") if path else ():
            require(entry[1] == 0o040000, "Non-directory in an ext4 lookup")
            entry = self._listing(entry[0]).get(part.encode("ascii"))
            if entry is None:
                return None
        return entry

    def listing(self, path):
        entry = self.lookup(path)
        require(entry and entry[1] == 0o040000, "Required ext4 directory missing or unsafe")
        return self._listing(entry[0])

    def read(self, path, *, optional=False):
        entry = self.lookup(path)
        if entry is None and optional:
            return None
        require(entry and entry[1] == 0o100000 and 0 < entry[2] <= MAX_FILE,
                "Required ext4 file missing, unsafe, or oversized")
        data = self._command("cat", entry[0], entry[2])
        require(len(data) == entry[2], "Short ext4 file read")
        return data
