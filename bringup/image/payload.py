# SPDX-License-Identifier: MIT
"""Byte-level checks for the diagnostics kernel, device tree and initramfs."""

import gzip
import hashlib
import io
import re
import stat
import struct
import sys
import zlib
from dataclasses import dataclass

from paths import REPO, ImageError

sys.path.insert(0, str(REPO))
from vm.frico_vm.initramfs import CpioEntry, encode_cpio_newc

MIB = 1024 * 1024
MAX_IMAGE = 96 * MIB
MAX_IMAGE_GZ = 96 * MIB
MAX_KERNEL_RAM = 256 * MIB
MAX_INIT = 2 * MIB
MAX_CPIO = MAX_INIT + 4096
MAX_RAMDISK = MAX_CPIO + 4096
MAX_DTB = 2 * MIB
MAX_CONFIG = 2 * MIB
M2 = 2 * MIB
PHYS_LIMIT = 1 << 48
DEFAULT_ARGS = "rdinit=/init debugfs=off loglevel=7"
PRODUCTION_MARKER = b"FRICO_PHOENIX_DIAG_INIT_PHYSICAL_V1"
FIXTURE_MARKER = b"FRICO_ARM64_DIAG_INIT_QEMU_FIXTURE_V1"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def gunzip_one(data, limit, label):
    stream = zlib.decompressobj(wbits=31)
    try:
        plain = stream.decompress(data, limit + 1)
    except zlib.error as exc:
        raise ImageError(f"{label}: invalid gzip stream") from exc
    if len(plain) > limit or stream.unconsumed_tail:
        raise ImageError(f"{label}: decompressed size exceeds {limit} bytes")
    if not stream.eof or stream.unused_data:
        raise ImageError(f"{label}: expected exactly one complete gzip member with no trailing data")
    return plain


def boot_args(value, *, packaged=True):
    if len(value) > 511 or not value.isascii():
        raise ImageError("boot args must be ASCII and at most 511 bytes")
    seen = set()
    for token in value.split(" ") if value else ():
        key = token.partition("=")[0]
        if key in seen:
            raise ImageError(f"duplicate boot argument: {key}")
        if key == "debugfs":
            if not packaged or token != "debugfs=off":
                raise ImageError("debugfs=off is allowed only in the packaged boot args")
        elif token != "rdinit=/init" and not re.fullmatch(r"loglevel=[0-8]", token):
            raise ImageError("boot args may only select rdinit=/init, debugfs=off and loglevel=0..8")
        seen.add(key)
    if packaged and not {"rdinit", "debugfs"} <= seen:
        raise ImageError("packaged boot args require rdinit=/init and debugfs=off")
    return value.encode("ascii")


def check_config(data):
    config = {}
    if b"\0" in data:
        raise ImageError("config: embedded NUL")
    for line in data.decode("utf-8").splitlines():
        disabled = re.fullmatch(r"# (CONFIG_[A-Za-z0-9_]+) is not set", line)
        setting = re.fullmatch(r"(CONFIG_[A-Za-z0-9_]+)=(.+)", line)
        if disabled:
            key, value = disabled[1], "n"
        elif setting:
            key, value = setting.groups()
        elif not line or line.startswith("#"):
            continue
        else:
            raise ImageError("config: malformed Kconfig line")
        if key in config:
            raise ImageError(f"config: duplicate {key}")
        config[key] = value

    for key in (
        "ARM64", "ARM64_4K_PAGES", "BLK_DEV_INITRD", "RD_GZIP", "BINFMT_ELF",
        "DEBUG_FS", "DEBUG_FS_ALLOW_NONE",
    ):
        if config.get(f"CONFIG_{key}") != "y":
            raise ImageError(f"config: CONFIG_{key}=y required")
    if config.get("CONFIG_BLOCK") != "n":
        raise ImageError("config: explicit CONFIG_BLOCK=n required")
    for key in (
        "CPU_BIG_ENDIAN", "MODULES", "MTD", "MMC", "USB_STORAGE", "USB_UAS", "SCSI",
        "SCSI_UFSHCD", "SCSI_UFS_QCOM", "PHY_QCOM_QMP_UFS", "KEXEC", "KEXEC_FILE",
        "HIBERNATION", "BOOT_CONFIG", "CMDLINE_FORCE", "CMDLINE_EXTEND",
        "DEBUG_FS_ALLOW_ALL", "DEBUG_FS_DISALLOW_MOUNT",
    ):
        if config.get(f"CONFIG_{key}", "n") != "n":
            raise ImageError(f"config: CONFIG_{key} must be disabled")
    for key in ("INITRAMFS_SOURCE", "EXTRA_FIRMWARE"):
        if config.get(f"CONFIG_{key}", '""') != '""':
            raise ImageError(f"config: CONFIG_{key} must be empty")
    cmdline = config.get("CONFIG_CMDLINE", '""')
    if not cmdline.startswith('"') or not cmdline.endswith('"') or len(cmdline) < 2:
        raise ImageError("config: malformed CONFIG_CMDLINE")
    boot_args(cmdline[1:-1], packaged=False)


@dataclass(frozen=True)
class Kernel:
    text_offset: int
    image_size: int
    efi_size: int

    @property
    def ram_size(self):
        return max(self.image_size, self.efi_size)


def kernel_header(data):
    if len(data) < 64:
        raise ImageError("Image: truncated ARM64 header")
    offset, size, flags, r2, r3, r4, magic, pe = struct.unpack_from("<6Q2I", data, 8)
    if magic != 0x644D5241 or flags not in (2, 10) or r2 or r3 or r4:
        raise ImageError("Image: expected a little-endian 4 KiB ARM64 Image header")
    if offset >= M2 or offset % 4096 or not len(data) <= size <= MAX_KERNEL_RAM:
        raise ImageError("Image: invalid ARM64 text offset or effective size (including BSS)")

    efi_size = 0
    if data[:2] == b"MZ":
        if not 64 <= pe <= len(data) - 24 or data[pe:pe + 4] != b"PE\0\0":
            raise ImageError("Image: invalid EFI PE signature or offset")
        machine, sections = struct.unpack_from("<HH", data, pe + 4)
        optional_size = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        if (machine != 0xAA64 or not 1 <= sections <= 96 or optional_size < 112
                or opt + optional_size + sections * 40 > len(data)
                or struct.unpack_from("<H", data, opt)[0] != 0x20B):
            raise ImageError("Image: invalid ARM64 EFI PE32+ header")
        alignment = struct.unpack_from("<I", data, opt + 32)[0]
        efi_size = struct.unpack_from("<I", data, opt + 56)[0]
        if (not alignment or alignment & (alignment - 1) or efi_size % alignment
                or not len(data) <= efi_size <= MAX_KERNEL_RAM):
            raise ImageError("Image: invalid EFI SizeOfImage")
        for index in range(sections):
            section = opt + optional_size + index * 40
            virtual_size, address, raw_size, raw_start = struct.unpack_from("<4I", data, section + 8)
            if address + virtual_size > efi_size or raw_start + raw_size > len(data):
                raise ImageError("Image: EFI section extends beyond the image")
    elif pe:
        raise ImageError("Image: unexpected EFI PE offset without MZ signature")
    return Kernel(offset, size, efi_size)


def check_init(data, expected):
    if not re.fullmatch(r"[0-9a-f]{64}", expected) or digest(data) != expected:
        raise ImageError("init: SHA-256 must match the explicit production digest")
    if FIXTURE_MARKER in data:
        raise ImageError("init: QEMU fixture marker is forbidden")
    if len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01":
        raise ImageError("init: expected ELF64 little-endian executable")
    elf = struct.unpack_from("<HHIQQQI6H", data, 16)
    kind, machine, version, entry, phoff, _, _, ehsize, phsize, phnum, *_ = elf
    if (
        (kind, machine, version, ehsize, phsize) != (2, 183, 1, 64, 56)
        or not 64 <= phoff or not 1 <= phnum <= 128
        or phoff + phnum * phsize > len(data)
    ):
        raise ImageError("init: malformed static AArch64 ELF program headers")
    if entry % 4:
        raise ImageError("init: AArch64 entry point must be four-byte aligned")

    found_entry = found_marker = False
    for index in range(phnum):
        fields = struct.unpack_from("<II6Q", data, phoff + index * phsize)
        kind, flags, offset, virtual, _, filesz, memsz, alignment = fields
        if kind in (2, 3):  # PT_DYNAMIC, PT_INTERP; no dynamic dependencies or loader.
            raise ImageError("init: dynamic segment or interpreter is forbidden")
        if offset + filesz > len(data):
            raise ImageError("init: ELF segment extends past end of file")
        if kind != 1:  # PT_LOAD
            continue
        if (
            filesz > memsz or memsz > MAX_INIT or virtual + memsz > PHYS_LIMIT
            or (virtual - offset) % 4096
            or (alignment > 1 and (alignment & (alignment - 1) or (virtual - offset) % alignment))
        ):
            raise ImageError("init: invalid ELF load segment")
        found_entry |= bool(flags & 1 and virtual <= entry and entry + 4 <= virtual + filesz)
        found_marker |= bool(flags & 4 and PRODUCTION_MARKER in data[offset:offset + filesz])
    if not found_entry:
        raise ImageError("init: entry point needs four file-backed executable bytes")
    if not found_marker:
        raise ImageError("init: missing production marker in a readable load segment")


def ramdisk_bytes(init):
    entries = [
        CpioEntry("dev", stat.S_IFDIR | 0o755),
        CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
        CpioEntry("dev/null", stat.S_IFCHR | 0o666, rdev_major=1, rdev_minor=3),
        CpioEntry("proc", stat.S_IFDIR | 0o755),
        CpioEntry("sys", stat.S_IFDIR | 0o755),
        CpioEntry("init", stat.S_IFREG | 0o755, init),
    ]
    return encode_cpio_newc(entries)


def compress_ramdisk(cpio):
    # GzipFile keeps the OS byte independent of Python's gzip.compress fast paths.
    output = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=output, compresslevel=9, mtime=0) as stream:
        stream.write(cpio)
    return output.getvalue()


@dataclass(frozen=True)
class Dtb:
    ram: tuple
    reserved: tuple
    dynamic_reservations: int


def _dt_blocks(data):
    """Read one strict v17 tree; retain raw cells for all memory tuples."""
    if not 40 <= len(data) <= MAX_DTB:
        raise ImageError("DTB: invalid size")
    magic, total, structure, strings, reservations, version, compat, _, str_size, st_size = (
        struct.unpack_from(">10I", data)
    )
    if (
        (magic, version, compat) != (0xD00DFEED, 17, 16) or total != len(data)
        or reservations % 8 or structure % 4 or st_size % 4
        or not 40 <= reservations < structure < structure + st_size <= strings
        or not strings < strings + str_size <= total
    ):
        raise ImageError("DTB: expected one complete v17 FDT with bounded blocks")

    reserved = []
    for pos in range(reservations, structure - 15, 16):
        address, size = struct.unpack_from(">2Q", data, pos)
        if address == size == 0:
            break
        reserved.append(_interval(address, size))
    else:
        raise ImageError("DTB: unterminated reservation map")

    pos, end = structure, structure + st_size
    string_end = strings + str_size
    nodes, stack = {}, []
    while pos < end:
        token = struct.unpack_from(">I", data, pos)[0]
        pos += 4
        if token == 1:
            stop = data.find(b"\0", pos, end)
            if stop < 0 or stop - pos > 255 or len(stack) >= 64:
                raise ImageError("DTB: invalid node name or nesting depth")
            name = data[pos:stop].decode("ascii")
            pos = (stop + 4) & ~3
            path = (*stack[-1], name) if stack else ()
            if (not stack and (name or nodes)) or (stack and (not name or "/" in name)) or path in nodes:
                raise ImageError("DTB: invalid or duplicate node")
            nodes[path] = {}
            stack.append(path)
        elif token == 2 and stack:
            stack.pop()
        elif token == 3 and stack and pos + 8 <= end:
            size, name_offset = struct.unpack_from(">2I", data, pos)
            pos += 8
            start = strings + name_offset
            stop = data.find(b"\0", start, string_end)
            if stop <= start or stop - start > 255 or pos + size > end:
                raise ImageError("DTB: invalid property name or size")
            name = data[start:stop].decode("ascii")
            props = nodes[stack[-1]]
            if name in props:
                raise ImageError("DTB: duplicate property")
            props[name] = data[pos:pos + size]
            pos += (size + 3) & ~3
        elif token == 4:
            continue  # FDT_NOP
        elif token == 9 and not stack and nodes and pos == end:
            return nodes, reserved
        else:
            raise ImageError("DTB: invalid structure token or unexpected end")
    raise ImageError("DTB: missing FDT_END")


def _strings(raw):
    if not raw or raw[-1] != 0:
        raise ImageError("DTB: missing string terminator")
    return raw[:-1].split(b"\0")


def _interval(address, size):
    if not 0 < size or not 0 <= address < address + size <= PHYS_LIMIT:
        raise ImageError("DTB: invalid physical memory tuple")
    return address, address + size


def _reg(raw, address_bytes, size_bytes, *, allow_empty=False):
    width = address_bytes + size_bytes
    if not raw or len(raw) % width:
        raise ImageError("DTB: malformed memory reg tuples")
    out = []
    for pos in range(0, len(raw), width):
        address = int.from_bytes(raw[pos:pos + address_bytes], "big")
        size = int.from_bytes(raw[pos + address_bytes:pos + width], "big")
        if size or not allow_empty:
            out.append(_interval(address, size))
        elif address >= PHYS_LIMIT:
            raise ImageError("DTB: invalid placeholder RAM address")
    return out


def check_dtb(data):
    nodes, reserved = _dt_blocks(data)
    root = nodes[()]
    compatible = _strings(root.get("compatible", b""))
    if compatible[:1] != [b"pico,phoenix"] or b"qcom,sm8250" not in compatible:
        raise ImageError("DTB: expected PICO 4 Phoenix SM8250 root compatible")
    if any(path and (path[0] == "__fixups__" or path[0].startswith("fragment@")) for path in nodes):
        raise ImageError("DTB: an overlay is not a board DTB")

    ac = root.get("#address-cells", b"\0\0\0\2")
    sc = root.get("#size-cells", b"\0\0\0\1")
    if any(cell not in (b"\0\0\0\1", b"\0\0\0\2") for cell in (ac, sc)):
        raise ImageError("DTB: unsupported root memory cell widths")
    ab, sb = ac[-1] * 4, sc[-1] * 4
    reserve_root = nodes.get(("reserved-memory",))
    if reserve_root is not None and (
        reserve_root.get("#address-cells") != ac or reserve_root.get("#size-cells") != sc
        or reserve_root.get("ranges") != b""
    ):
        raise ImageError("DTB: unsupported reserved-memory address mapping")

    ram = []
    dynamic = 0
    storage = set()
    for path, props in nodes.items():
        if not path:
            continue
        name = path[-1]
        compatible = _strings(props.get("compatible", b"\0"))
        status, *rest = _strings(props.get("status", b"okay\0"))
        if rest:
            raise ImageError("DTB: expected one status string")
        # Matching bindings plus the generic node name also catch a renamed device.
        ufs_phy = any(b"ufs" in value and b"phy" in value for value in compatible)
        ufs_host = name.split("@")[0] in ("ufs", "ufshc") or any(
            b"ufs" in value and (b"ufshc" in value or b"ufs-controller" in value)
            for value in compatible
        )
        if ufs_phy or ufs_host:
            if status != b"disabled":
                raise ImageError("DTB: UFS controller and PHY must be explicitly disabled")
            storage.add("phy" if ufs_phy else "host")
        if len(path) == 1 and name.split("@")[0] == "chosen":
            args = _strings(props.get("bootargs", b"\0"))
            if len(args) != 1 or any(
                key.startswith(("linux,initrd-", "linux,usable-memory", "linux,elfcorehdr"))
                or key == "bootconfig" for key in props
            ):
                raise ImageError("DTB: unsupported /chosen boot payload or memory override")
            boot_args(args[0].decode("ascii"), packaged=False)
        if status not in (b"okay", b"ok"):
            continue
        if len(path) == 1 and props.get("device_type") == b"memory\0":
            ram.extend(_reg(props.get("linux,usable-memory", props.get("reg", b"")),
                            ab, sb, allow_empty=True))
        if path[0] == "reserved-memory" and len(path) == 2:
            if "reg" in props:
                reserved.extend(_reg(props["reg"], ab, sb))
            elif len(props.get("size", b"")) == sb:
                _interval(0, int.from_bytes(props["size"], "big"))
                if "alloc-ranges" in props:
                    _reg(props["alloc-ranges"], ab, sb)
                dynamic += 1
            else:
                raise ImageError("DTB: reserved-memory child must specify reg or dynamic size")
    if storage != {"phy", "host"}:
        raise ImageError("DTB: missing disabled UFS controller or PHY")
    return Dtb(tuple(ram), tuple(reserved), dynamic)
