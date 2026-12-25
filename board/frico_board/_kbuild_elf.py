# SPDX-License-Identifier: MIT
"""Offline ARM64 Linux Image and ELF64 AArch64 artifact inspection helpers for Kbuild."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, TypedDict

ARM64_IMAGE_MAGIC = 0x644D5241  # "ARM\x64" little-endian
ARM64_IMAGE_HEADER_SIZE = 64
ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
EM_AARCH64 = 183
ET_REL = 1
MODULE_SIG_MARKER = b"~Module signature appended~\n"


class KbuildError(RuntimeError):
    """Raised when sandboxed Kbuild planning, execution, or postcondition checks fail."""


class Arm64ImageHeader(TypedDict):
    path: str
    file_size_bytes: int
    sha256: str
    magic: str
    text_offset: str
    image_size_bytes: int
    image_size_hex: str
    flags: str
    endianness: str
    page_size: str
    phys_placement: int
    banner: str | None


class Elf64Aarch64Info(TypedDict):
    path: str
    file_size_bytes: int
    sha256: str
    elf_type: int
    machine: str
    endianness: str


class ModinfoMetadata(TypedDict, total=False):
    vermagic: str | None
    license: str | None
    name: str | None
    description: str | None
    depends: str | None


class KernelModuleElfInfo(Elf64Aarch64Info):
    modinfo: ModinfoMetadata
    signature_marker_present: bool
    hardware_load_verified: bool
    evidence_scope: str


class ResolvedConfigArtifact(TypedDict):
    path: str
    sha256: str
    builtin_count: int
    module_count: int
    config_rust: str | None
    config_rustc_version: str | None


class ImageGzArtifact(TypedDict):
    path: str
    file_size_bytes: int
    sha256: str
    decompressed_header: Arm64ImageHeader


class DtbArtifact(TypedDict):
    target: str
    path: str
    file_size_bytes: int
    sha256: str
    board_audit: dict[str, Any]


class ModulesArtifact(TypedDict):
    modules_order_count: int
    verified_ko_count: int
    sample_modules: list[str]


class _VerifiedArtifactsRequired(TypedDict):
    resolved_config: ResolvedConfigArtifact


class VerifiedArtifacts(_VerifiedArtifactsRequired, total=False):
    kernel_release: str
    rust_readiness: dict[str, Any]
    image: Arm64ImageHeader
    image_gz: ImageGzArtifact
    dtb: DtbArtifact
    dtbs: list[DtbArtifact]
    modules: ModulesArtifact
    verified_ko_modules: list[KernelModuleElfInfo]
    elf_targets: list[Elf64Aarch64Info | KernelModuleElfInfo]
    other_targets: list[str]


def _parse_arm64_image_bytes(data: bytes, label: str) -> Arm64ImageHeader:
    if len(data) < ARM64_IMAGE_HEADER_SIZE:
        raise KbuildError(
            f"Truncated ARM64 Image ({len(data)} bytes < {ARM64_IMAGE_HEADER_SIZE}): {label}"
        )

    text_offset = int.from_bytes(data[8:16], "little")
    image_size = int.from_bytes(data[16:24], "little")
    flags = int.from_bytes(data[24:32], "little")
    magic = int.from_bytes(data[56:60], "little")

    if magic != ARM64_IMAGE_MAGIC:
        raise KbuildError(
            f"Invalid ARM64 Image magic 0x{magic:08x} (expected 0x{ARM64_IMAGE_MAGIC:08x}): {label}"
        )

    endian = "big-endian" if (flags & 1) else "little-endian"
    page_code = (flags >> 1) & 0x3
    page_size = {0: "unspecified", 1: "4K", 2: "16K", 3: "64K"}[page_code]
    phys_placement = (flags >> 3) & 0x1

    banner: str | None = None
    idx = data.find(b"Linux version ")
    if idx != -1:
        end = data.find(b"\x00", idx)
        raw_banner = data[idx : end if end != -1 else idx + 256]
        banner = raw_banner.decode("ascii", errors="replace").strip()

    return {
        "path": label,
        "file_size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "magic": f"0x{magic:08x}",
        "text_offset": f"0x{text_offset:x}",
        "image_size_bytes": image_size,
        "image_size_hex": f"0x{image_size:x}",
        "flags": f"0x{flags:x}",
        "endianness": endian,
        "page_size": page_size,
        "phys_placement": phys_placement,
        "banner": banner,
    }


def parse_arm64_image_header(path: Path) -> Arm64ImageHeader:
    """Parse an ARM64 Linux kernel `Image` 64-byte header and extract banner metadata."""
    if not path.is_file():
        raise KbuildError(f"Expected ARM64 Image artifact missing: {path}")
    return _parse_arm64_image_bytes(path.read_bytes(), str(path))


def _assert_arm64_le_4k_image(info: Arm64ImageHeader) -> None:
    if info["endianness"] != "little-endian":
        raise KbuildError(
            f"ARM64 Image format mismatch ({info['path']}): expected little-endian, got {info['endianness']}."
        )
    if info["page_size"] != "4K":
        raise KbuildError(
            f"ARM64 Image page-size mismatch ({info['path']}): expected 4K pages, got {info['page_size']}."
        )
    if info["image_size_bytes"] <= 0:
        raise KbuildError(
            f"ARM64 Image reports non-positive image_size ({info['image_size_bytes']}): {info['path']}."
        )


def verify_elf64_aarch64(path: Path) -> Elf64Aarch64Info:
    """Verify a compiled object/module/vmlinux is ELF64 Little-Endian AArch64 (EM_AARCH64)."""
    if not path.is_file():
        raise KbuildError(f"Expected ELF artifact missing: {path}")
    raw = path.read_bytes()
    if len(raw) < 20:
        raise KbuildError(f"Truncated ELF header ({len(raw)} bytes < 20): {path}")
    if raw[:4] != ELF_MAGIC:
        raise KbuildError(f"Invalid ELF magic in {path}")
    ei_class = raw[4]
    ei_data = raw[5]
    if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB:
        raise KbuildError(
            f"Unexpected ELF class/endianness in {path}: class={ei_class} data={ei_data} "
            "(expected ELF64 little-endian)."
        )
    e_type = int.from_bytes(raw[16:18], "little")
    e_machine = int.from_bytes(raw[18:20], "little")
    if e_machine != EM_AARCH64:
        raise KbuildError(
            f"Unexpected ELF machine {e_machine} in {path} (expected EM_AARCH64={EM_AARCH64})."
        )
    return {
        "path": str(path),
        "file_size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "elf_type": e_type,
        "machine": "AArch64",
        "endianness": "little-endian",
    }


def _extract_elf64_modinfo(raw: bytes) -> ModinfoMetadata:
    """Extract bounded `.modinfo` key/value metadata from an ELF64 LE relocatable object."""
    if len(raw) < 64:
        return {}
    e_shoff = int.from_bytes(raw[40:48], "little")
    e_shentsize = int.from_bytes(raw[58:60], "little")
    e_shnum = int.from_bytes(raw[60:62], "little")
    e_shstrndx = int.from_bytes(raw[62:64], "little")
    if (
        e_shoff == 0
        or e_shentsize < 64
        or e_shnum == 0
        or e_shnum > 4096
        or e_shstrndx >= e_shnum
    ):
        return {}
    table_end = e_shoff + e_shentsize * e_shnum
    if table_end > len(raw):
        return {}

    shstr_hdr_off = e_shoff + e_shstrndx * e_shentsize
    shstr_off = int.from_bytes(raw[shstr_hdr_off + 24 : shstr_hdr_off + 32], "little")
    shstr_size = int.from_bytes(raw[shstr_hdr_off + 32 : shstr_hdr_off + 40], "little")
    if shstr_off + shstr_size > len(raw):
        return {}
    shstr = raw[shstr_off : shstr_off + shstr_size]

    for idx in range(e_shnum):
        hdr_off = e_shoff + idx * e_shentsize
        sh_name = int.from_bytes(raw[hdr_off : hdr_off + 4], "little")
        if sh_name >= len(shstr):
            continue
        name_end = shstr.find(b"\x00", sh_name)
        sec_name = shstr[sh_name : name_end if name_end != -1 else len(shstr)]
        if sec_name != b".modinfo":
            continue
        sec_off = int.from_bytes(raw[hdr_off + 24 : hdr_off + 32], "little")
        sec_size = int.from_bytes(raw[hdr_off + 32 : hdr_off + 40], "little")
        if sec_off + sec_size > len(raw) or sec_size > 262144:
            return {}
        modinfo_raw = raw[sec_off : sec_off + sec_size]
        fields: dict[str, list[str]] = {}
        for item in modinfo_raw.split(b"\x00"):
            if not item or b"=" not in item:
                continue
            k_b, v_b = item.split(b"=", 1)
            key = k_b.decode("ascii", errors="replace").strip()
            val = v_b.decode("utf-8", errors="replace").strip()
            if key in (
                "vermagic",
                "license",
                "description",
                "name",
                "depends",
                "author",
            ):
                fields.setdefault(key, []).append(val)
        return {
            "vermagic": fields["vermagic"][0] if "vermagic" in fields else None,
            "license": fields["license"][0] if "license" in fields else None,
            "name": fields["name"][0] if "name" in fields else None,
            "description": fields["description"][0]
            if "description" in fields
            else None,
            "depends": fields["depends"][0] if "depends" in fields else None,
        }
    return {}


def inspect_kernel_module_elf(path: Path) -> KernelModuleElfInfo:
    """Verify an ELF64 LE AArch64 `.ko` and record non-secret build-time metadata."""
    info = verify_elf64_aarch64(path)
    if info["elf_type"] != ET_REL:
        raise KbuildError(
            f"Kernel module {path} is not a relocatable ELF object "
            f"(e_type={info['elf_type']}, expected ET_REL={ET_REL})."
        )
    raw = path.read_bytes()
    modinfo = _extract_elf64_modinfo(raw)
    sig_present = raw.endswith(MODULE_SIG_MARKER)
    return {
        "path": info["path"],
        "file_size_bytes": info["file_size_bytes"],
        "sha256": info["sha256"],
        "elf_type": info["elf_type"],
        "machine": info["machine"],
        "endianness": info["endianness"],
        "modinfo": modinfo,
        "signature_marker_present": sig_present,
        "hardware_load_verified": False,
        "evidence_scope": (
            "Offline ELF64 AArch64 build-time artifact check only; trailing module signature "
            "marker presence does not verify a trusted device keyring or live hardware loading."
        ),
    }
