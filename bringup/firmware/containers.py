# SPDX-License-Identifier: MIT
"""Read the narrow ZIP, FAT16 and Qualcomm MDT formats used by the stock OTA."""

from dataclasses import dataclass
import hashlib
import hmac
import os
import re
import stat
import struct
import zipfile

MIB = 1024**2
CHUNK = MIB
MAX_FILE = 32 * MIB
TARGET = "phoenix_ovs"
VERSION = "5.13.8"
METADATA = "META-INF/com/android/metadata"
MODEM = "firmware-update/NON-HLOS.bin"
BLUETOOTH = "firmware-update/BTFM.bin"
LOCAL_FS = {"btrfs", "ext4", "xfs", "f2fs", "tmpfs", "zfs", "bcachefs"}


class Refused(ValueError):
    """An input or operation outside this tool's supported format."""


def require(condition, message):
    if not condition:
        raise Refused(message)


@dataclass(frozen=True)
class ImageReference:
    size: int
    sha256: str

    def verify(self, size, digest, label):
        require(size == self.size and hmac.compare_digest(digest, bytes.fromhex(self.sha256)),
                f"{label} size or SHA-256 did not match the selected component set")


def path_parts(path):
    require(isinstance(path, str) and path.startswith("/"), "Absolute local paths are required")
    parts = path[1:].split("/")
    require(all(part not in {"", ".", ".."} for part in parts), "Unsafe local path")
    return parts


def parent_fd(parts):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open("/", flags)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
        return fd
    except BaseException:
        os.close(fd)
        raise


def require_local(fd):
    with open(f"/proc/self/fdinfo/{fd}", encoding="ascii") as info:
        mount_id = next((s.split()[1] for s in info if s.startswith("mnt_id:")), None)
    with open("/proc/self/mountinfo", encoding="ascii") as mounts:
        for line in mounts:
            left, right = line.split(" - ", 1)
            if left.split()[0] == mount_id:
                require(right.split()[0] in LOCAL_FS, "Unsupported non-local filesystem")
                return
    raise Refused("Could not establish a local filesystem")


def open_ota(path):
    parts = path_parts(path)
    directory = parent_fd(parts)
    try:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOATIME
        fd = os.open(parts[-1], flags, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        require(stat.S_ISREG(os.fstat(fd).st_mode), "OTA must be a regular file")
        require_local(fd)
        return os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise


def stamp(st):
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def verify_digest(source, expected):
    require(re.fullmatch(r"[0-9a-fA-F]{64}", expected), "Expected SHA-256 must contain 64 hex digits")
    size = os.fstat(source.fileno()).st_size
    require(0 < size <= 8 * 1024 * MIB, "OTA size exceeds the supported bound")
    sha = hashlib.sha256()
    remaining = size
    while remaining:
        chunk = source.read(min(remaining, CHUNK))
        require(chunk, "OTA size changed during verification")
        sha.update(chunk)
        remaining -= len(chunk)
    require(not source.read(1), "OTA size changed during verification")
    require(hmac.compare_digest(sha.digest(), bytes.fromhex(expected)), "OTA SHA-256 did not match")
    source.seek(0)


def zip_entry_count(source):
    """Bound the ordinary single-volume central directory before zipfile allocates it."""
    size = os.fstat(source.fileno()).st_size
    span = min(size, 22 + 65535)
    source.seek(size - span)
    tail = source.read(span)
    offset = tail.rfind(b"PK\x05\x06")
    require(0 <= offset <= len(tail) - 22, "Missing ZIP end record")
    disk, central_disk, disk_entries, entries, length, start, comment = struct.unpack_from(
        "<4H2IH", tail, offset + 4
    )
    source.seek(0)
    require(
        disk == central_disk == 0 and disk_entries == entries and 0 < entries <= 512
        and entries * 46 <= length <= MIB and start + length == size - span + offset
        and offset + 22 + comment == len(tail) and source.read(4) == b"PK\x03\x04",
        "Unsupported ZIP envelope or central directory",
    )
    source.seek(0)
    return entries


def checked_zip(archive, *, crc):
    entries = archive.infolist()
    require(0 < len(entries) <= 512, "Unexpected ZIP entry count")
    require(sum(i.file_size for i in entries) <= 12 * 1024 * MIB, "ZIP inflated size exceeds the bound")
    seen = set()
    fixed = {n.rsplit("/", 1)[-1].casefold(): n for n in (
        MODEM, BLUETOOTH, "vendor.transfer.list", "vendor.new.dat.br", "vendor.patch.dat",
    )}
    for entry in entries:
        name = entry.filename.rstrip("/") if entry.is_dir() else entry.filename
        parts = name.split("/")
        mode = stat.S_IFMT(entry.external_attr >> 16)
        expected = stat.S_IFDIR if entry.is_dir() else stat.S_IFREG
        reserved = fixed.get(parts[-1].casefold())
        require(
            entry.orig_filename == entry.filename
            and all(re.fullmatch(r"[A-Za-z0-9_.+-]{1,128}", p) and p not in {".", ".."} for p in parts)
            and name.casefold() not in seen
            and mode in {0, expected}
            and not entry.flag_bits & ~0x080E
            and entry.compress_type in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED},
            "Unsafe or conflicting ZIP entry",
        )
        require((not reserved or entry.filename == reserved)
                and parts[-1].casefold() not in {"payload.bin", "super.img", "vendor.img", "vendor.new.dat"},
                "Conflicting OTA container")
        seen.add(name.casefold())
    regular = {i.filename.casefold() for i in entries if not i.is_dir()}
    for entry in entries:
        parts = entry.filename.rstrip("/").casefold().split("/")
        require(not any("/".join(parts[:n]) in regular for n in range(1, len(parts))),
                "ZIP file conflicts with a directory")
        if crc:
            with archive.open(entry) as reader:
                while reader.read(CHUNK):
                    pass


def member(archive, name, limit, *, empty=False):
    try:
        info = archive.getinfo(name)
    except KeyError:
        raise Refused("Required OTA member missing") from None
    require(not info.is_dir() and (0 if empty else 1) <= info.file_size <= limit,
            "Unexpected OTA member size")
    with archive.open(info) as reader:
        data = reader.read(limit + 1)
    require(len(data) == info.file_size, "Short OTA member")
    return data


def verified_member(archive, name, expected, label):
    data = member(archive, name, expected.size)
    expected.verify(len(data), hashlib.sha256(data).digest(), label)
    return data


def check_metadata(archive, target, version):
    require(target == TARGET and version == VERSION, "Unsupported expected target or version")
    values = {}
    for line in member(archive, METADATA, 64 * 1024).splitlines():
        key, sep, value = line.partition(b"=")
        require(sep and key not in values, "Malformed OTA identity metadata")
        values[key] = value
    product, sep, build = values.get(b"post-build", b"").lower().partition(b":")
    release = rb"(?<![0-9.])" + re.escape(version.encode("ascii")) + rb"(?![0-9.])"
    require(
        values.get(b"ota-type") == b"BLOCK"
        and values.get(b"pre-device", b"").lower() == b"picoa8110"
        and sep and product.split(b"/")[-2:] == [target.encode("ascii"), b"picoa8110"]
        and re.search(release, build.split(b":", 1)[0])
        and not any(values.get(key) for key in (
            b"pre-build", b"pre-build-incremental", b"ota-downgrade", b"ota-wipe"
        )),
        "OTA identity or full-update metadata did not match",
    )


class Fat16:
    """Read regular entries only; a short store is valid only for in-store chains."""

    def __init__(self, data):
        self.data = memoryview(data)
        require(len(data) >= 512 and data[510:512] == b"\x55\xaa", "Invalid FAT boot sector")
        sector, spc, reserved, fats, roots, total16, _, fat_sectors = struct.unpack_from(
            "<HBHBHHBH", data, 11
        )
        total = total16 or struct.unpack_from("<I", data, 32)[0]
        require(sector in {512, 1024, 2048, 4096} and spc in {1, 2, 4, 8, 16, 32, 64}
                and reserved and fats in {1, 2} and roots and fat_sectors
                and len(data) % sector == 0, "Unsupported FAT geometry")
        self.cluster_size = sector * spc
        fat_start = reserved * sector
        fat_size = fat_sectors * sector
        root = fat_start + fats * fat_size
        self.start = root + (roots * 32 + sector - 1) // sector * sector
        clusters = (total * sector - self.start) // self.cluster_size
        self.last_cluster = min(clusters + 1, 0xFFEF)
        require(4085 <= clusters < 65525 and (self.last_cluster + 1) * 2 <= fat_size
                and self.start + self.cluster_size <= len(data), "Invalid FAT16 table bounds")
        self.table = self.data[fat_start:fat_start + fat_size]
        if fats == 2:
            require(self.table == self.data[fat_start + fat_size:root], "Conflicting FAT mirrors")
        self.used = set()
        self.directories = {(): self._directory(self.data[root:root + roots * 32])}

    def _chain(self, cluster, size, *, directory):
        seen = set()
        remaining = size
        while 2 <= cluster <= self.last_cluster:
            require(cluster not in seen and cluster not in self.used, "Overlapping or cyclic FAT chain")
            length = self.cluster_size if directory else min(self.cluster_size, remaining)
            start = self.start + (cluster - 2) * self.cluster_size
            require(length > 0 and start + length <= len(self.data), "FAT chain exceeds stored image")
            seen.add(cluster)
            yield self.data[start:start + length]
            remaining -= length
            cluster = struct.unpack_from("<H", self.table, cluster * 2)[0]
            require(remaining >= 0, "FAT chain exceeds supported size")
        require(cluster >= 0xFFF8 and (directory or remaining == 0), "Invalid FAT chain termination")
        self.used.update(seen)

    @staticmethod
    def _directory(data):
        entries = {}
        pending_lfn = []
        for offset in range(0, len(data), 32):
            entry = data[offset:offset + 32]
            first, attr = entry[0], entry[11]
            if first == 0:
                break
            if first == 0xE5:
                pending_lfn.clear()
                continue
            if attr == 0x0F:
                require(len(pending_lfn) < 20, "Invalid FAT long name sequence")
                pending_lfn.append(bytes(entry))
                continue
            short = bytes(entry[:8]).rstrip() + b"." + bytes(entry[8:11]).rstrip()
            name = short.rstrip(b".").decode("ascii", "replace")
            if pending_lfn:
                count = len(pending_lfn)
                checksum = 0
                for n in entry[:11]:
                    checksum = (((checksum & 1) << 7) + (checksum >> 1) + n) & 0xff
                require(all(row[0] == (count - index | (0x40 if index == 0 else 0))
                            and row[13] == checksum and row[12] == 0 and row[26:28] == b"\0\0"
                            for index, row in enumerate(pending_lfn)), "Invalid FAT long name")
                chars = b"".join(row[1:11] + row[14:26] + row[28:32] for row in reversed(pending_lfn))
                name = chars.decode("utf-16-le").split("\0", 1)[0]
                pending_lfn.clear()
            if name in {"", ".", ".."} or attr & 0x08:
                continue
            name = name.casefold()
            require(name not in entries and not any(c in name for c in "/\\\0"),
                    "Unsafe or conflicting FAT entry")
            require(len(entries) < 4096 and entry[20:22] == b"\0\0", "Unsupported FAT directory")
            entries[name] = (bool(attr & 0x10), struct.unpack_from("<H", entry, 26)[0],
                             struct.unpack_from("<I", entry, 28)[0])
        return entries

    def listing(self, path):
        key = tuple(path.split("/")) if path else ()
        if key not in self.directories:
            container = self.listing("/".join(key[:-1]))
            require(key[-1] in container and container[key[-1]][0], "Required FAT directory missing")
            cluster = container[key[-1]][1]
            blocks = self._chain(cluster, 256 * 1024, directory=True)
            self.directories[key] = self._directory(b"".join(blocks))
        return self.directories[key]

    def read(self, path, *, optional=False):
        directory, _, name = path.rpartition("/")
        entries = self.listing(directory)
        if name not in entries and optional:
            return None
        require(name in entries, "Required FAT firmware missing")
        is_dir, cluster, size = entries[name]
        require(not is_dir and 0 < size <= MAX_FILE, "Invalid FAT firmware entry")
        return b"".join(self._chain(cluster, size, directory=False))


def mdt_segments(header):
    """Return the sibling indices and sizes required by the Qualcomm split loader."""
    require(len(header) >= 52 and header[:7] == b"\x7fELF\x01\x01\x01", "Invalid MDT header")
    offset = struct.unpack_from("<I", header, 28)[0]
    entry_size, count = struct.unpack_from("<HH", header, 42)
    require(offset >= 52 and entry_size == 32 and 0 < count <= 100
            and offset + entry_size * count <= len(header), "Invalid MDT program headers")
    external = False
    load = {}
    for index in range(count):
        kind, start, _, _, filesz, memsz, flags, _ = struct.unpack_from("<8I", header, offset + index * 32)
        if kind != 1 or not filesz:
            continue
        external |= start + filesz > len(header)
        if flags & (7 << 24) == 2 << 24:  # Qualcomm metadata hash segment
            continue
        require(0 < filesz <= memsz and filesz <= MAX_FILE, "Invalid MDT load segment size")
        load[index] = filesz
    require(load, "MDT contains no loadable segments")
    return load if external else {}
