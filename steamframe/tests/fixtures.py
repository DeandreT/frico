# SPDX-License-Identifier: MIT
"""Deterministic, bounded binary and archive fixture builders for offline tests."""

from __future__ import annotations

import bz2
import io
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tarfile
import uuid
import zlib

from frico_steamframe.elf_audit import (
    DT_FLAGS_1,
    DT_NEEDED,
    DT_NULL,
    EI_CLASS_64,
    EI_DATA_LSB,
    EI_DATA_MSB,
    ELF_MAGIC,
    EM_AARCH64,
    ET_DYN,
    GNU_PROPERTY_AARCH64_FEATURE_1_AND,
    NT_GNU_PROPERTY_TYPE_0,
    PT_DYNAMIC,
    PT_INTERP,
    PT_LOAD,
    PT_NOTE,
    SHT_DYNAMIC,
    SHT_GNU_VERNEED,
    SHT_STRTAB,
)
from frico_steamframe.image_audit import (
    ESP_TYPE_GUID,
    LINUX_FS_TYPE_GUID,
    LINUX_ROOT_ARM64_GUID,
)


def build_elf64_bytes(
    *,
    machine: int = EM_AARCH64,
    little_endian: bool = True,
    interp: str | None = "/usr/lib/ld-linux-aarch64.so.1",
    needed_libs: list[str] | None = None,
    glibc_versions: list[str] | None = None,
    aarch64_feature_mask: int = 0,
    load_offset: int = 0x1000,
    load_vaddr: int = 0x1000,
    load_align: int = 0x1000,
    elf_type: int = ET_DYN,
    entry_point: int | None = None,
    include_pt_load: bool = True,
    dt_flags_1: int = 0,
    include_section_headers: bool = True,
) -> bytes:
    """Construct a spec-valid, tiny synthetic ELF64 binary with PT_LOAD/PT_INTERP/PT_NOTE/DYNAMIC/VERNEED."""
    endian = "<" if little_endian else ">"
    ei_data = EI_DATA_LSB if little_endian else EI_DATA_MSB
    needed_libs = needed_libs or []
    glibc_versions = glibc_versions or []

    # Build .dynstr table
    strtab = bytearray(b"\x00")
    str_offsets: dict[str, int] = {}

    def add_str(s: str) -> int:
        if s not in str_offsets:
            str_offsets[s] = len(strtab)
            strtab.extend(s.encode("utf-8") + b"\x00")
        return str_offsets[s]

    for lib in needed_libs:
        add_str(lib)
    for ver in glibc_versions:
        add_str(ver)
    libc_name_off = add_str("libc.so.6") if glibc_versions else 0

    # Build SHT_DYNAMIC / PT_DYNAMIC bytes
    dyn_buf = bytearray()
    for lib in needed_libs:
        dyn_buf.extend(struct.pack(f"{endian}qQ", DT_NEEDED, str_offsets[lib]))
    if dt_flags_1:
        dyn_buf.extend(struct.pack(f"{endian}qQ", DT_FLAGS_1, dt_flags_1))
    dyn_buf.extend(struct.pack(f"{endian}qQ", DT_NULL, 0))

    # Build SHT_GNU_verneed bytes
    vn_buf = bytearray()
    if glibc_versions:
        vn_buf.extend(
            struct.pack(f"{endian}HHIII", 1, len(glibc_versions), libc_name_off, 16, 0)
        )
        for idx, ver in enumerate(glibc_versions):
            vna_next = 16 if idx + 1 < len(glibc_versions) else 0
            vn_buf.extend(
                struct.pack(f"{endian}IHHII", 0, 0, idx + 2, str_offsets[ver], vna_next)
            )

    # Build PT_NOTE (NT_GNU_PROPERTY_TYPE_0) bytes if requested
    note_buf = bytearray()
    if aarch64_feature_mask:
        # Property item: pr_type(4), pr_datasz(4), mask(4), pad(4) -> 16 bytes (8-byte aligned)
        prop = struct.pack(
            f"{endian}III", GNU_PROPERTY_AARCH64_FEATURE_1_AND, 4, aarch64_feature_mask
        )
        prop += b"\x00" * ((8 - (len(prop) % 8)) % 8)
        name = b"GNU\x00"
        # Header (12 B) + name (4 B) = 16 B, already 8-byte aligned per ELF64 GNU property ABI
        note_buf.extend(
            struct.pack(f"{endian}III", len(name), len(prop), NT_GNU_PROPERTY_TYPE_0)
        )
        note_buf.extend(name)
        note_buf.extend(prop)

    interp_buf = (interp.encode("utf-8") + b"\x00") if interp else b""

    # Layout:
    # 0x0000: ELF64 Header (64 B)
    # 0x0040: Program Headers (up to 4 * 56 B = 224 B)
    # 0x0180: interp, note, strtab, dynamic, verneed
    # Section Headers placed cleanly after payload
    phdrs: list[tuple[int, int, int, int, int, int, int, int]] = []
    # Dummy payload starts at 0x1000 if load_offset == 0x1000; ensure file is large enough
    payload_pos = 0x180
    body = bytearray(b"\x00" * payload_pos)

    def append_blob(blob: bytes, align: int = 8) -> tuple[int, int]:
        pad = (align - (len(body) % align)) % align
        if pad:
            body.extend(b"\x00" * pad)
        off = len(body)
        body.extend(blob)
        return off, len(blob)

    interp_off, interp_sz = append_blob(interp_buf, 1) if interp_buf else (0, 0)
    note_off, note_sz = append_blob(bytes(note_buf), 8) if note_buf else (0, 0)
    strtab_off, strtab_sz = append_blob(bytes(strtab), 1)
    dyn_off, dyn_sz = append_blob(bytes(dyn_buf), 8)
    vn_off, vn_sz = append_blob(bytes(vn_buf), 8) if vn_buf else (0, 0)

    # Program headers: optional PT_LOAD, optional PT_INTERP, optional PT_DYNAMIC, optional PT_NOTE
    if include_pt_load:
        phdrs.append(
            (PT_LOAD, 5, load_offset, load_vaddr, load_vaddr, 0x20, 0x20, load_align)
        )
    if interp_sz:
        phdrs.append(
            (PT_INTERP, 4, interp_off, interp_off, interp_off, interp_sz, interp_sz, 1)
        )
    if dt_flags_1 or needed_libs:
        phdrs.append((PT_DYNAMIC, 6, dyn_off, dyn_off, dyn_off, dyn_sz, dyn_sz, 8))
    if note_sz:
        phdrs.append((PT_NOTE, 4, note_off, note_off, note_off, note_sz, note_sz, 8))

    # Section headers: [0]=NULL, [1]=.dynstr, [2]=.dynamic, [3]=.gnu.version_r (optional)
    shdrs: list[tuple[int, int, int, int, int, int, int, int, int, int]] = []
    shoff = 0
    if include_section_headers:
        shdrs = [
            (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
            (0, SHT_STRTAB, 2, strtab_off, strtab_off, strtab_sz, 0, 0, 1, 0),
            (0, SHT_DYNAMIC, 3, dyn_off, dyn_off, dyn_sz, 1, 0, 8, 16),
        ]
        if vn_sz:
            shdrs.append((0, SHT_GNU_VERNEED, 2, vn_off, vn_off, vn_sz, 1, 1, 8, 0))
        shoff, _ = append_blob(
            b"".join(struct.pack(f"{endian}IIQQQQIIQQ", *s) for s in shdrs), 8
        )

    # Ensure file covers load_offset + 0x20
    if include_pt_load and len(body) < load_offset + 0x20:
        body.extend(b"\x00" * (load_offset + 0x20 - len(body)))

    e_entry = load_vaddr if entry_point is None else entry_point
    e_phoff = 64 if phdrs else 0

    # Write ELF64 Header at offset 0
    e_ident = ELF_MAGIC + bytes([EI_CLASS_64, ei_data, 1, 0]) + (b"\x00" * 8)
    ehdr = e_ident + struct.pack(
        f"{endian}HHIQQQIHHHHHH",
        elf_type,
        machine,
        1,  # EV_CURRENT
        e_entry,
        e_phoff,
        shoff,
        0,
        64,  # e_ehsize
        56,  # e_phentsize
        len(phdrs),
        64,  # e_shentsize
        len(shdrs),
        0,
    )
    body[0:64] = ehdr

    # Write Program Headers at offset 64
    if phdrs:
        ph_bytes = b"".join(struct.pack(f"{endian}IIQQQQQQ", *p) for p in phdrs)
        body[64 : 64 + len(ph_bytes)] = ph_bytes

    return bytes(body)


def _uuid_to_gpt_bytes(guid_str: str) -> bytes:
    u = uuid.UUID(guid_str)
    # GPT uses mixed-endian bytes_le
    return u.bytes_le


def build_gpt_image_bytes(
    partitions: list[tuple[str, str, int, int]],
    *,
    sector_size: int = 512,
    corrupt_header_crc: bool = False,
    corrupt_entries_crc: bool = False,
    include_protective_mbr: bool = True,
) -> bytes:
    """Build a bounded, valid (or intentionally corrupted) GPT disk image header prefix."""
    num_entries = 128
    entry_size = 128
    entries_bytes = bytearray(num_entries * entry_size)

    for idx, (name, type_guid, first_lba, last_lba) in enumerate(partitions):
        e_off = idx * entry_size
        entries_bytes[e_off : e_off + 16] = _uuid_to_gpt_bytes(type_guid)
        entries_bytes[e_off + 16 : e_off + 32] = uuid.uuid5(
            uuid.NAMESPACE_DNS, f"frico-{idx}-{name}"
        ).bytes_le
        struct.pack_into("<QQQ", entries_bytes, e_off + 32, first_lba, last_lba, 0)
        encoded_name = name.encode("utf-16-le")[:72]
        entries_bytes[e_off + 56 : e_off + 56 + len(encoded_name)] = encoded_name

    entries_crc = zlib.crc32(entries_bytes) & 0xFFFFFFFF
    if corrupt_entries_crc:
        entries_crc ^= 0xDEADBEEF

    # Build LBA 0 (Protective MBR)
    lba0 = bytearray(sector_size)
    if include_protective_mbr:
        lba0[446 + 4] = 0xEE
        lba0[510:512] = b"\x55\xaa"

    # Build LBA 1 (GPT Header)
    part_entry_lba = 2
    disk_guid = _uuid_to_gpt_bytes("12345678-1234-5678-9abc-def012345678")
    hdr_no_crc = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        0x00010000,
        92,
        0,
        0,
        1,
        4095,
        34,
        4062,
        disk_guid,
        part_entry_lba,
        num_entries,
        entry_size,
        entries_crc,
    )
    hdr_crc = zlib.crc32(hdr_no_crc) & 0xFFFFFFFF
    if corrupt_header_crc:
        hdr_crc ^= 0x12345678

    lba1 = bytearray(sector_size)
    lba1[0:92] = struct.pack(
        "<8sIIIIQQQQ16sQIII",
        b"EFI PART",
        0x00010000,
        92,
        hdr_crc,
        0,
        1,
        4095,
        34,
        4062,
        disk_guid,
        part_entry_lba,
        num_entries,
        entry_size,
        entries_crc,
    )

    return bytes(lba0) + bytes(lba1) + bytes(entries_bytes)


def write_steamframe_gpt_fixture(
    path: Path, *, compress_bz2: bool = False, sector_size: int = 512
) -> Path:
    parts = [
        ("esp", ESP_TYPE_GUID, 2048, 133119),
        ("efi-A", ESP_TYPE_GUID, 133120, 198655),
        ("efi-B", ESP_TYPE_GUID, 198656, 264191),
        ("rootfs-A", LINUX_ROOT_ARM64_GUID, 264192, 10749951),
        ("rootfs-B", LINUX_ROOT_ARM64_GUID, 10749952, 21235711),
        ("var-A", LINUX_FS_TYPE_GUID, 21235712, 21760000),
        ("home", LINUX_FS_TYPE_GUID, 21760001, 25000000),
    ]
    raw = build_gpt_image_bytes(parts, sector_size=sector_size)
    if compress_bz2:
        path.write_bytes(bz2.compress(raw, compresslevel=1))
    else:
        path.write_bytes(raw)
    return path


def format_pacman_desc(
    name: str,
    version: str,
    arch: str,
    licenses: list[str],
    desc: str = "test package",
    depends: list[str] | None = None,
) -> str:
    blocks = [
        f"%NAME%\n{name}",
        f"%VERSION%\n{version}",
        f"%ARCH%\n{arch}",
        f"%DESC%\n{desc}",
    ]
    if licenses:
        blocks.append("%LICENSE%\n" + "\n".join(licenses))
    if depends:
        blocks.append("%DEPENDS%\n" + "\n".join(depends))
    return "\n\n".join(blocks) + "\n"


def write_pacman_db_tar_xz(
    path: Path, pkg_descs: list[tuple[str, str]], *, bad_member_name: str | None = None
) -> Path:
    """Create a real Pacman sync DB (.db.tar.xz) from (dir_name, desc_text) tuples."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:xz") as tf:
        if bad_member_name is not None:
            data = b"%NAME%\nevil\n"
            ti = tarfile.TarInfo(name=bad_member_name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        for dirname, desc_text in pkg_descs:
            data = desc_text.encode("utf-8")
            ti = tarfile.TarInfo(name=f"{dirname}/desc")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    path.write_bytes(buf.getvalue())
    return path


def compress_zstd_bytes(data: bytes) -> bytes:
    """Compress raw bytes into a real Zstandard frame via 3.14+ stdlib or host zstd."""
    if sys.version_info >= (3, 14):
        from compression import zstd

        return zstd.compress(data)
    zstd_bin = shutil.which("zstd")
    if zstd_bin is None:
        raise RuntimeError(
            "Creating real Zstandard fixtures on Python < 3.14 requires the host 'zstd' CLI."
        )
    proc = subprocess.run(
        [zstd_bin, "-q", "--no-progress", "-c"],
        input=data,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"Host 'zstd' failed to compress fixture: {detail}")
    return proc.stdout


def write_pacman_db_tar_zst(path: Path, pkg_descs: list[tuple[str, str]]) -> Path:
    """Create a real Zstandard-compressed Pacman sync DB (.db.tar.zst)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:") as tf:
        for dirname, desc_text in pkg_descs:
            data = desc_text.encode("utf-8")
            ti = tarfile.TarInfo(name=f"{dirname}/desc")
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    path.write_bytes(compress_zstd_bytes(buf.getvalue()))
    return path


def synthetic_static_aarch64_smoke_elf() -> bytes:
    """Create a minimal valid static AArch64 ET_EXEC ELF64 fixture for fast unit tests."""
    data = bytearray(128)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        data,
        16,
        2,  # ET_EXEC
        EM_AARCH64,
        1,
        0x400078,
        64,
        0,
        0,
        64,
        56,
        1,
        0,
        0,
        0,
    )
    struct.pack_into(
        "<IIQQQQQQ",
        data,
        64,
        PT_LOAD,
        5,  # PF_R | PF_X
        0,
        0x400000,
        0,
        len(data),
        len(data),
        4096,
    )
    return bytes(data)
