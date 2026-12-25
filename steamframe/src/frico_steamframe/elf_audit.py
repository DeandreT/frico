# SPDX-License-Identifier: MIT
"""Strictly read-only ELF binary analyzer for Steam Frame / PICO 4 ABI checks.

Never executes analyzed files. Enforces regular-file checks, strict bounds on
header/table reads, and clean OSError handling without tracebacks.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from functools import wraps
import os
from pathlib import Path
import stat
import struct
import sys
from typing import Any, BinaryIO, ParamSpec, TypeVar

# The source-tree CLI also runs with just PYTHONPATH=steamframe/src.
_checkout_src = Path(__file__).resolve().parents[3] / "src"
if (_checkout_src / "frico" / "_elf_session.py").is_file() and str(
    _checkout_src
) not in sys.path:
    sys.path.insert(0, str(_checkout_src))

from frico._elf_session import (
    ElfRole,
    ElfSessionError,
    elf_batch,
    inspect_steamframe,
    string_list,
)

ELF_MAGIC = b"\x7fELF"

EI_CLASS_32 = 1
EI_CLASS_64 = 2
EI_DATA_LSB = 1
EI_DATA_MSB = 2

ET_NONE = 0
ET_REL = 1
ET_EXEC = 2
ET_DYN = 3
ET_CORE = 4

ELF_TYPE_NAMES: dict[int, str] = {
    ET_NONE: "ET_NONE",
    ET_REL: "ET_REL",
    ET_EXEC: "ET_EXEC",
    ET_DYN: "ET_DYN",
    ET_CORE: "ET_CORE",
}

EM_386 = 3
EM_ARM = 40
EM_X86_64 = 62
EM_AARCH64 = 183

MACHINE_NAMES: dict[int, str] = {
    EM_386: "x86 (i386)",
    EM_ARM: "ARM (32-bit)",
    EM_X86_64: "x86_64",
    EM_AARCH64: "aarch64",
}

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_NOTE = 4

SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_GNU_VERNEED = 0x6FFFFFFE

DT_NULL = 0
DT_NEEDED = 1
DT_FLAGS_1 = 0x6FFFFFFB
DF_1_PIE = 0x08000000

NT_GNU_PROPERTY_TYPE_0 = 5
GNU_PROPERTY_AARCH64_FEATURE_1_AND = 0xC0000000
GNU_PROPERTY_AARCH64_FEATURE_1_BTI = 0x1
GNU_PROPERTY_AARCH64_FEATURE_1_PAC = 0x2
GNU_PROPERTY_AARCH64_FEATURE_1_GCS = 0x4

MAX_PHDRS = 256
MAX_SHDRS = 4096
MAX_TABLE_BYTES = 4 * 1024 * 1024
MAX_STRTAB_BYTES = 2 * 1024 * 1024
MAX_INTERP_BYTES = 512
TARGET_PAGE_SIZE = 4096


class ELFParseError(ValueError):
    """Raised when a file is not a valid or safely readable ELF binary."""


@dataclass
class ELFAnalysis:
    path: str
    elf_class: int
    endian: str
    machine_id: int
    machine_name: str
    interp: str | None = None
    needed_libs: list[str] = field(default_factory=list)
    glibc_versions: list[str] = field(default_factory=list)
    max_glibc_version: str | None = None
    aarch64_features: list[str] = field(default_factory=list)
    load_alignments: list[int] = field(default_factory=list)
    page_4k_compatible: bool = True
    abi_verdict: str = (
        "compatible"  # "compatible", "fex_x86_shard", "warning", "incompatible"
    )
    notes: list[str] = field(default_factory=list)
    elf_type: int = ET_NONE
    elf_type_name: str = "ET_NONE"
    entry_point: int = 0
    has_pt_load: bool = False
    is_pie: bool = False
    has_dynamic_deps: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _read_exact_at(
    fh: BinaryIO, offset: int, size: int, file_size: int, label: str
) -> bytes:
    if offset < 0 or size < 0 or size > MAX_TABLE_BYTES or offset + size > file_size:
        raise ELFParseError(
            f"{label} out of bounds (offset={offset}, size={size}, file_size={file_size})"
        )
    try:
        fh.seek(offset)
        data = fh.read(size)
    except OSError as exc:
        raise ELFParseError(f"I/O error reading {label}: {exc}") from exc
    if len(data) != size:
        raise ELFParseError(
            f"truncated read for {label} (wanted {size}, got {len(data)})"
        )
    return data


def _read_cstr(buf: bytes, offset: int, max_len: int = 512) -> str:
    if offset < 0 or offset >= len(buf):
        return ""
    end = buf.find(b"\x00", offset, min(len(buf), offset + max_len))
    if end == -1:
        end = min(len(buf), offset + max_len)
    return buf[offset:end].decode("utf-8", errors="replace")


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    parts: list[int] = []
    for tok in ver.split("."):
        try:
            parts.append(int(tok))
        except ValueError:
            break
    return tuple(parts)


_P = ParamSpec("_P")
_T = TypeVar("_T")


def arm64_audit_batch(audit: Callable[_P, _T]) -> Callable[_P, _T]:
    """Use one lazy paired inspector for all ELF reads in this audit."""

    @wraps(audit)
    def run(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        try:
            with elf_batch(ElfRole.STEAM_FRAME):
                return audit(*args, **kwargs)
        except ElfSessionError as exc:
            raise ELFParseError(str(exc)) from None

    return run


def _arm64_facts(file: BinaryIO, label: str) -> ELFAnalysis:
    try:
        facts = inspect_steamframe(file)
    except ElfSessionError as exc:
        raise ELFParseError(str(exc)) from None
    if isinstance(error := facts.get("error"), str):
        raise ELFParseError(
            f"{label}: {error}" if facts.get("with_label") is True else error
        )

    elf_type = facts.get("elf_type")
    entry = facts.get("entry_point")
    interp = facts.get("interp")
    needed = facts.get("needed_libs")
    candidates = facts.get("glibc_candidates")
    features = facts.get("aarch64_features")
    aligns = facts.get("load_alignments")
    notes = facts.get("notes")
    has_load = facts.get("has_pt_load")
    pie = facts.get("is_pie")
    dynamic = facts.get("has_dynamic_deps")
    if not (
        isinstance(elf_type, int)
        and isinstance(entry, int)
        and "interp" in facts
        and (interp is None or isinstance(interp, str))
        and string_list(needed)
        and string_list(candidates)
        and string_list(features)
        and isinstance(aligns, list)
        and all(type(value) is int for value in aligns)
        and string_list(notes)
        and isinstance(has_load, bool)
        and isinstance(pie, bool)
        and isinstance(dynamic, bool)
    ):
        raise ELFParseError(str(ElfSessionError()))
    versions = sorted(
        {ver for ver in candidates if ver and ver[0].isdigit()},
        key=_parse_version_tuple,
    )
    return ELFAnalysis(
        path=label,
        elf_class=64,
        endian="little",
        machine_id=EM_AARCH64,
        machine_name="aarch64",
        interp=interp,
        needed_libs=needed,
        glibc_versions=versions,
        max_glibc_version=versions[-1] if versions else None,
        aarch64_features=features,
        load_alignments=aligns,
        page_4k_compatible=not notes,
        notes=notes,
        elf_type=elf_type,
        elf_type_name=ELF_TYPE_NAMES.get(elf_type, f"unknown({elf_type})"),
        entry_point=entry,
        has_pt_load=has_load,
        is_pie=pie,
        has_dynamic_deps=dynamic,
    )


def _classify_arm64(result: ELFAnalysis) -> ELFAnalysis:
    if not result.page_4k_compatible:
        result.abi_verdict = "incompatible"
    elif result.interp and result.interp.startswith("/system/bin/linker"):
        result.abi_verdict = "warning"
        result.notes.append(
            f"Android Bionic interpreter ({result.interp}): targets Android container (e.g. Lepton), "
            "not host glibc userspace."
        )
    if result.aarch64_features:
        result.notes.append(
            f"GNU AArch64 property features {result.aarch64_features}: hint-space instructions "
            "(BTI/PAC/GCS) execute as NOPs on ARMv8.2-A (no hardware enforcement)."
        )
    if any("gsl" in lib.lower() or "kgsl" in lib.lower() for lib in result.needed_libs):
        result.abi_verdict = "warning"
        result.notes.append(
            "Links Qualcomm KGSL library; mainline SM8250 Turnip expects DRM msm rather than downstream KGSL."
        )
    return result


def _parse_gnu_properties(
    note_data: bytes, endian: str, is_64: bool, align: int
) -> list[str]:
    """Parse PT_NOTE / SHT_NOTE payload for GNU_PROPERTY_AARCH64_FEATURE_1_AND."""
    features: list[str] = []
    note_align = 8 if (is_64 and align >= 8) else 4
    prop_align = 8 if is_64 else 4

    def _align_up(val: int, a: int) -> int:
        return (val + a - 1) & ~(a - 1)

    pos = 0
    total = len(note_data)
    while pos + 12 <= total:
        namesz, descsz, ntype = struct.unpack_from(f"{endian}III", note_data, pos)
        pos += 12
        if namesz > total - pos:
            break
        name = note_data[pos : pos + namesz]
        pos = _align_up(pos + namesz, note_align)
        if descsz > total - pos:
            break
        desc = note_data[pos : pos + descsz]
        pos = _align_up(pos + descsz, note_align)

        if ntype == NT_GNU_PROPERTY_TYPE_0 and name.rstrip(b"\x00") == b"GNU":
            p = 0
            while p + 8 <= len(desc):
                pr_type, pr_datasz = struct.unpack_from(f"{endian}II", desc, p)
                p += 8
                if pr_datasz > len(desc) - p:
                    break
                pdata = desc[p : p + pr_datasz]
                p = _align_up(p + pr_datasz, prop_align)
                if pr_type == GNU_PROPERTY_AARCH64_FEATURE_1_AND and len(pdata) >= 4:
                    (mask,) = struct.unpack_from(f"{endian}I", pdata, 0)
                    if mask & GNU_PROPERTY_AARCH64_FEATURE_1_BTI:
                        features.append("BTI")
                    if mask & GNU_PROPERTY_AARCH64_FEATURE_1_PAC:
                        features.append("PAC")
                    if mask & GNU_PROPERTY_AARCH64_FEATURE_1_GCS:
                        features.append("GCS")
    return sorted(set(features))


def is_elf_file(path: Path) -> bool:
    """Fast magic-byte check on a regular file without following symlinks."""
    flags = os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return False
        return os.read(fd, 4) == ELF_MAGIC
    except OSError:
        return False
    finally:
        os.close(fd)


def analyze_elf(
    path: Path, display_path: str | None = None, *, follow_symlinks: bool = True
) -> ELFAnalysis:
    """Inspect an ELF binary strictly read-only for PICO 4 (ARMv8.2-A 4K LE) compatibility."""
    label = display_path or str(path)
    flags = (
        os.O_RDONLY
        | os.O_NONBLOCK
        | (0 if follow_symlinks else getattr(os, "O_NOFOLLOW", 0))
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ELFParseError(f"cannot open {label}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            os.close(fd)
            raise ELFParseError(f"{label}: not a regular file")
        file_size = st.st_size
        if file_size < 52:
            os.close(fd)
            raise ELFParseError(f"{label}: too small to be ELF ({file_size} bytes)")
        fh = os.fdopen(fd, "rb")
    except ELFParseError:
        raise
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        raise ELFParseError(f"cannot inspect {label}: {exc}") from exc

    with fh:
        try:
            ident = fh.read(16)
        except OSError as exc:
            raise ELFParseError(f"I/O error reading {label}: {exc}") from exc
        if len(ident) < 16 or ident[:4] != ELF_MAGIC:
            raise ELFParseError(f"{label}: invalid ELF magic")

        elf_class = ident[4]
        ei_data = ident[5]
        if elf_class not in (EI_CLASS_32, EI_CLASS_64):
            raise ELFParseError(f"{label}: unsupported ELF class {elf_class}")
        if ei_data not in (EI_DATA_LSB, EI_DATA_MSB):
            raise ELFParseError(f"{label}: unsupported ELF endianness {ei_data}")

        endian = "<" if ei_data == EI_DATA_LSB else ">"
        is_64 = elf_class == EI_CLASS_64

        if is_64:
            if file_size < 64:
                raise ELFParseError(f"{label}: truncated ELF64 header")
            ehdr_rest = _read_exact_at(fh, 16, 48, file_size, "ELF64 header")
            if (
                ei_data == EI_DATA_LSB
                and int.from_bytes(ehdr_rest[2:4], "little") == EM_AARCH64
            ):
                return _classify_arm64(_arm64_facts(fh, label))
            (
                e_type,
                e_machine,
                _e_version,
                e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                _e_shstrndx,
            ) = struct.unpack(f"{endian}HHIQQQIHHHHHH", ehdr_rest)
        else:
            ehdr_rest = _read_exact_at(fh, 16, 36, file_size, "ELF32 header")
            (
                e_type,
                e_machine,
                _e_version,
                e_entry,
                e_phoff,
                e_shoff,
                _e_flags,
                _e_ehsize,
                e_phentsize,
                e_phnum,
                e_shentsize,
                e_shnum,
                _e_shstrndx,
            ) = struct.unpack(f"{endian}HHIIIIIHHHHHH", ehdr_rest)

        machine_name = MACHINE_NAMES.get(e_machine, f"unknown({e_machine})")
        result = ELFAnalysis(
            path=label,
            elf_class=64 if is_64 else 32,
            endian="little" if ei_data == EI_DATA_LSB else "big",
            machine_id=e_machine,
            machine_name=machine_name,
            elf_type=e_type,
            elf_type_name=ELF_TYPE_NAMES.get(e_type, f"unknown({e_type})"),
            entry_point=e_entry,
        )

        # Parse Program Headers
        if e_phnum > MAX_PHDRS:
            raise ELFParseError(f"{label}: excessive program header count ({e_phnum})")
        if e_phnum > 0 and e_phoff > 0:
            min_phent = 56 if is_64 else 32
            if e_phentsize < min_phent:
                raise ELFParseError(f"{label}: invalid phentsize {e_phentsize}")
            ph_table = _read_exact_at(
                fh, e_phoff, e_phnum * e_phentsize, file_size, "phdr table"
            )
            load_aligns: list[int] = []
            for idx in range(e_phnum):
                off = idx * e_phentsize
                if is_64:
                    (
                        p_type,
                        _p_flags,
                        p_offset,
                        p_vaddr,
                        _p_paddr,
                        p_filesz,
                        _p_memsz,
                        p_align,
                    ) = struct.unpack_from(f"{endian}IIQQQQQQ", ph_table, off)
                else:
                    (
                        p_type,
                        p_offset,
                        p_vaddr,
                        _p_paddr,
                        p_filesz,
                        _p_memsz,
                        _p_flags,
                        p_align,
                    ) = struct.unpack_from(f"{endian}IIIIIIII", ph_table, off)

                if p_type == PT_LOAD:
                    result.has_pt_load = True
                    if p_align > 0:
                        load_aligns.append(p_align)
                    if (p_offset % TARGET_PAGE_SIZE) != (p_vaddr % TARGET_PAGE_SIZE):
                        result.page_4k_compatible = False
                        result.notes.append(
                            f"PT_LOAD[{idx}] offset/vaddr misaligned for 4 KiB pages "
                            f"(p_offset=0x{p_offset:x}, p_vaddr=0x{p_vaddr:x})"
                        )
                    if p_align != 0 and (p_align & (p_align - 1)) != 0:
                        result.page_4k_compatible = False
                        result.notes.append(
                            f"PT_LOAD[{idx}] has non-power-of-two p_align={p_align}"
                        )
                    elif p_align != 0 and p_align < TARGET_PAGE_SIZE:
                        result.page_4k_compatible = False
                        result.notes.append(f"PT_LOAD[{idx}] p_align={p_align} < 4096")
                elif p_type == PT_DYNAMIC and 0 < p_filesz <= MAX_TABLE_BYTES:
                    dyn_raw = _read_exact_at(
                        fh, p_offset, p_filesz, file_size, "PT_DYNAMIC"
                    )
                    ent_size = 16 if is_64 else 8
                    dyn_fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
                    for pos in range(0, len(dyn_raw) - ent_size + 1, ent_size):
                        d_tag, d_val = struct.unpack_from(dyn_fmt, dyn_raw, pos)
                        if d_tag == DT_NULL:
                            break
                        if d_tag == DT_NEEDED:
                            result.has_dynamic_deps = True
                        elif d_tag == DT_FLAGS_1 and (d_val & DF_1_PIE):
                            result.is_pie = True
                elif p_type == PT_INTERP and p_filesz > 0:
                    read_len = min(p_filesz, MAX_INTERP_BYTES)
                    raw_interp = _read_exact_at(
                        fh, p_offset, read_len, file_size, "PT_INTERP"
                    )
                    result.interp = raw_interp.split(b"\x00", 1)[0].decode(
                        "utf-8", errors="replace"
                    )
                elif (
                    p_type == PT_NOTE
                    and 0 < p_filesz <= 65536
                    and e_machine == EM_AARCH64
                ):
                    note_raw = _read_exact_at(
                        fh, p_offset, p_filesz, file_size, "PT_NOTE"
                    )
                    feats = _parse_gnu_properties(note_raw, endian, is_64, p_align or 4)
                    if feats:
                        result.aarch64_features = sorted(
                            set(result.aarch64_features) | set(feats)
                        )
            result.load_alignments = sorted(set(load_aligns))

        # Parse Section Headers (DT_NEEDED, SHT_GNU_verneed, and SHT_NOTE fallback)
        if e_shnum > MAX_SHDRS:
            raise ELFParseError(f"{label}: excessive section header count ({e_shnum})")
        if e_shnum > 0 and e_shoff > 0:
            min_shent = 64 if is_64 else 40
            if e_shentsize < min_shent:
                raise ELFParseError(f"{label}: invalid shentsize {e_shentsize}")
            sh_table = _read_exact_at(
                fh, e_shoff, e_shnum * e_shentsize, file_size, "shdr table"
            )
            sections: list[tuple[int, int, int, int, int]] = []
            for idx in range(e_shnum):
                off = idx * e_shentsize
                if is_64:
                    (
                        _sh_name,
                        sh_type,
                        _sh_flags,
                        _sh_addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        _sh_info,
                        sh_addralign,
                        _sh_entsize,
                    ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", sh_table, off)
                else:
                    (
                        _sh_name,
                        sh_type,
                        _sh_flags,
                        _sh_addr,
                        sh_offset,
                        sh_size,
                        sh_link,
                        _sh_info,
                        sh_addralign,
                        _sh_entsize,
                    ) = struct.unpack_from(f"{endian}IIIIIIIIII", sh_table, off)
                sections.append((sh_type, sh_offset, sh_size, sh_link, sh_addralign))

            def _load_strtab(link_idx: int) -> bytes:
                if link_idx < 0 or link_idx >= len(sections):
                    return b""
                st_type, st_off, st_sz, _, _ = sections[link_idx]
                if st_type != SHT_STRTAB or st_sz <= 0 or st_sz > MAX_STRTAB_BYTES:
                    return b""
                return _read_exact_at(
                    fh, st_off, st_sz, file_size, f"strtab[{link_idx}]"
                )

            needed: list[str] = []
            glibc_vers: set[str] = set()

            for sh_type, sh_offset, sh_size, sh_link, sh_addralign in sections:
                if sh_type == SHT_DYNAMIC and 0 < sh_size <= MAX_TABLE_BYTES:
                    strtab = _load_strtab(sh_link)
                    dyn_raw = _read_exact_at(
                        fh, sh_offset, sh_size, file_size, "SHT_DYNAMIC"
                    )
                    ent_size = 16 if is_64 else 8
                    fmt = f"{endian}qQ" if is_64 else f"{endian}iI"
                    for pos in range(0, len(dyn_raw) - ent_size + 1, ent_size):
                        d_tag, d_val = struct.unpack_from(fmt, dyn_raw, pos)
                        if d_tag == DT_NULL:
                            break
                        if d_tag == DT_NEEDED:
                            result.has_dynamic_deps = True
                            if strtab:
                                lib = _read_cstr(strtab, d_val)
                                if lib:
                                    needed.append(lib)
                        elif d_tag == DT_FLAGS_1 and (d_val & DF_1_PIE):
                            result.is_pie = True
                elif sh_type == SHT_GNU_VERNEED and 16 <= sh_size <= MAX_TABLE_BYTES:
                    strtab = _load_strtab(sh_link)
                    vn_raw = _read_exact_at(
                        fh, sh_offset, sh_size, file_size, "SHT_GNU_verneed"
                    )
                    pos = 0
                    visited_vn = 0
                    while pos + 16 <= len(vn_raw) and visited_vn < 512:
                        visited_vn += 1
                        _vn_ver, vn_cnt, _vn_file, vn_aux, vn_next = struct.unpack_from(
                            f"{endian}HHIII", vn_raw, pos
                        )
                        aux_pos = pos + vn_aux
                        for _ in range(min(vn_cnt, 512)):
                            if aux_pos + 16 > len(vn_raw):
                                break
                            _vna_hash, _vna_flags, _vna_other, vna_name, vna_next = (
                                struct.unpack_from(f"{endian}IHHII", vn_raw, aux_pos)
                            )
                            vname = _read_cstr(strtab, vna_name)
                            if (
                                vname.startswith("GLIBC_")
                                and len(vname) > 6
                                and vname[6].isdigit()
                            ):
                                glibc_vers.add(vname[6:])
                            if vna_next == 0:
                                break
                            aux_pos += vna_next
                        if vn_next == 0:
                            break
                        pos += vn_next
                elif (
                    sh_type == SHT_NOTE
                    and 0 < sh_size <= 65536
                    and e_machine == EM_AARCH64
                    and not result.aarch64_features
                ):
                    note_raw = _read_exact_at(
                        fh, sh_offset, sh_size, file_size, "SHT_NOTE"
                    )
                    feats = _parse_gnu_properties(
                        note_raw, endian, is_64, sh_addralign or 4
                    )
                    if feats:
                        result.aarch64_features = sorted(
                            set(result.aarch64_features) | set(feats)
                        )

            result.needed_libs = sorted(set(needed))
            if glibc_vers:
                sorted_vers = sorted(glibc_vers, key=_parse_version_tuple)
                result.glibc_versions = sorted_vers
                result.max_glibc_version = sorted_vers[-1]

        if ei_data != EI_DATA_LSB:
            result.abi_verdict = "incompatible"
            result.notes.append(
                "Big-endian ELF is incompatible with PICO 4 SM8250 (aarch64 little-endian)."
            )
        elif e_machine == EM_AARCH64:
            return _classify_arm64(result)
        elif e_machine in (EM_X86_64, EM_386):
            result.abi_verdict = "fex_x86_shard"
            result.notes.append(
                f"{machine_name} binary: cannot execute natively on ARM64; requires user-mode x86 translation "
                "(e.g., FEX rootfs shard or x86 application)."
            )
        else:
            result.abi_verdict = "incompatible"
            result.notes.append(
                f"Unsupported CPU architecture {machine_name} for PICO 4 native aarch64 userspace."
            )

        return result
