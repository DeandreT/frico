# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""ELF inspection and lookup of staged binary dependencies."""

from __future__ import annotations

import stat
import struct
from typing import Any, Protocol, TypedDict

from ._paths import MAX_INSPECT_ELF_BYTES, TwoLayerRoot, VirtualLookup

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
ET_DYN = 3
EM_AARCH64 = 183

_ELF_MACHINE_NAMES: dict[int, str] = {
    3: "x86",
    40: "ARM32",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}


def inspect_elf64_aarch64_bytes(
    data: bytes,
    *,
    expect_shared_object: bool = False,
    parse_dynamic: bool = True,
    check_exports: tuple[str, ...] = (),
    require_executable_entry: bool = False,
) -> dict[str, Any]:
    """Pure-Python read-only ELF64 Little-Endian AArch64 structural, DT_NEEDED, and .dynsym inspector.

    Requires a minimally structurally loadable ELF64 image: valid ELF header, bounded program
    header table with at least one loadable PT_LOAD segment, all segment file extents within
    EOF, and (when section headers are present) bounded section table and non-NOBITS extents.
    The direct-launch caller also requires a file-backed AArch64 entry instruction.
    """
    nbytes = len(data)
    if nbytes < 64 or data[:4] != ELF_MAGIC:
        return {
            "ok": False,
            "code": "not_elf",
            "detail": "missing ELF magic or file < 64 bytes",
        }
    ei_class, ei_data, ei_version = data[4], data[5], data[6]
    if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB or ei_version != 1:
        return {
            "ok": False,
            "code": "wrong_elf_format",
            "detail": f"expected ELF64 LSB v1, got class={ei_class} data={ei_data} ver={ei_version}",
        }
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    machine_name = _ELF_MACHINE_NAMES.get(e_machine, f"machine({e_machine})")
    if e_version != 1:
        return {
            "ok": False,
            "code": "wrong_elf_format",
            "machine": machine_name,
            "detail": f"expected ELF e_version=1, got {e_version}",
        }
    if e_machine != EM_AARCH64:
        return {
            "ok": False,
            "code": "wrong_elf_arch",
            "machine": machine_name,
            "e_machine": e_machine,
            "detail": f"expected AArch64 (183), got {machine_name} ({e_machine})",
        }
    if expect_shared_object and e_type != ET_DYN:
        return {
            "ok": False,
            "code": "wrong_elf_type",
            "machine": machine_name,
            "detail": f"expected ET_DYN (3), got e_type={e_type}",
        }
    if not expect_shared_object and e_type not in (ET_EXEC, ET_DYN):
        return {
            "ok": False,
            "code": "wrong_elf_type",
            "machine": machine_name,
            "detail": f"expected ET_EXEC/ET_DYN, got e_type={e_type}",
        }

    e_entry, e_phoff, e_shoff = struct.unpack_from("<QQQ", data, 24)
    e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from(
        "<HHHHH", data, 52
    )
    if e_ehsize < 64:
        return {
            "ok": False,
            "code": "invalid_elf_structure",
            "machine": machine_name,
            "detail": f"invalid ELF64 header size e_ehsize={e_ehsize}",
        }
    if e_phoff < 64 or e_phentsize < 56 or e_phnum == 0 or e_phnum > 4096:
        return {
            "ok": False,
            "code": "invalid_elf_structure",
            "machine": machine_name,
            "detail": (
                f"missing or invalid ELF64 program header table "
                f"(e_phoff={e_phoff}, e_phentsize={e_phentsize}, e_phnum={e_phnum})"
            ),
        }
    ph_end = e_phoff + e_phnum * e_phentsize
    if ph_end > nbytes:
        return {
            "ok": False,
            "code": "truncated_elf",
            "machine": machine_name,
            "detail": f"ELF64 program header table truncated ({ph_end} > {nbytes} bytes)",
        }

    pt_load_count = 0
    entry_file_backed = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, off)
        )
        if p_filesz > 0 and p_offset + p_filesz > nbytes:
            return {
                "ok": False,
                "code": "truncated_elf",
                "machine": machine_name,
                "detail": f"ELF64 program segment {i} (type={p_type}) truncated ({p_offset + p_filesz} > {nbytes} bytes)",
            }
        if p_type == 1:  # PT_LOAD
            if p_filesz > p_memsz:
                return {
                    "ok": False,
                    "code": "invalid_elf_structure",
                    "machine": machine_name,
                    "detail": f"ELF64 PT_LOAD segment {i} has p_filesz ({p_filesz}) > p_memsz ({p_memsz})",
                }
            if p_offset > nbytes:
                return {
                    "ok": False,
                    "code": "truncated_elf",
                    "machine": machine_name,
                    "detail": f"ELF64 PT_LOAD segment {i} offset past EOF ({p_offset} > {nbytes})",
                }
            if p_memsz > 0 and p_filesz > 0:
                pt_load_count += 1
            if (
                require_executable_entry
                and (p_flags & 1)
                and 0 <= e_entry - p_vaddr <= p_filesz - 4
            ):
                entry_file_backed = True

    if pt_load_count == 0:
        return {
            "ok": False,
            "code": "invalid_elf_structure",
            "machine": machine_name,
            "detail": "ELF64 image has no file-backed loadable PT_LOAD segment",
        }
    if require_executable_entry and (
        e_entry == 0 or e_entry % 4 != 0 or not entry_file_backed
    ):
        return {
            "ok": False,
            "code": "invalid_elf_entry",
            "machine": machine_name,
            "detail": "AArch64 entry must be nonzero, aligned, and backed by four bytes in an executable PT_LOAD.",
        }

    sections: list[tuple[int, int, int, int, int]] = []
    if e_shoff != 0 or e_shnum != 0:
        if e_shoff < 64 or e_shentsize < 64 or e_shnum == 0:
            return {
                "ok": False,
                "code": "invalid_elf_structure",
                "machine": machine_name,
                "detail": (
                    f"invalid ELF64 section header table "
                    f"(e_shoff={e_shoff}, e_shentsize={e_shentsize}, e_shnum={e_shnum})"
                ),
            }
        sh_end = e_shoff + e_shnum * e_shentsize
        if sh_end > nbytes:
            return {
                "ok": False,
                "code": "truncated_elf",
                "machine": machine_name,
                "detail": f"ELF64 section header table truncated ({sh_end} > {nbytes} bytes)",
            }
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            (
                _name,
                sh_type,
                _flags,
                _addr,
                sh_offset,
                sh_size,
                sh_link,
                _info,
                _align,
                sh_entsize,
            ) = struct.unpack_from("<IIQQQQIIQQ", data, off)
            if (
                sh_type != 8 and sh_size > 0 and sh_offset + sh_size > nbytes
            ):  # SHT_NOBITS == 8
                return {
                    "ok": False,
                    "code": "truncated_elf",
                    "machine": machine_name,
                    "detail": f"ELF64 section {i} (type={sh_type}) truncated ({sh_offset + sh_size} > {nbytes} bytes)",
                }
            sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    dt_needed: list[str] = []
    dt_rpaths: list[str] = []
    exported_symbols: set[str] = set()

    if parse_dynamic and sections:

        def _cstr(strtab: bytes, idx: int) -> str:
            if idx < 0 or idx >= len(strtab):
                return ""
            end = strtab.find(b"\x00", idx)
            return strtab[idx : end if end != -1 else len(strtab)].decode(
                "utf-8", errors="replace"
            )

        for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
            # SHT_DYNAMIC == 6
            if sh_type == 6 and 0 <= sh_link < len(sections):
                _, st_off, st_sz, _, _ = sections[sh_link]
                strtab = data[st_off : st_off + st_sz]
                step = max(sh_entsize, 16)
                for pos in range(sh_offset, sh_offset + sh_size - 15, step):
                    d_tag, d_val = struct.unpack_from("<qQ", data, pos)
                    if d_tag == 0:
                        break
                    if d_tag == 1:  # DT_NEEDED
                        s = _cstr(strtab, d_val)
                        if s:
                            dt_needed.append(s)
                    elif d_tag in (15, 29):  # DT_RPATH / DT_RUNPATH
                        s = _cstr(strtab, d_val)
                        if s:
                            dt_rpaths.extend(p for p in s.split(":") if p)
            # SHT_DYNSYM == 11
            elif sh_type == 11 and 0 <= sh_link < len(sections):
                _, st_off, st_sz, _, _ = sections[sh_link]
                strtab = data[st_off : st_off + st_sz]
                step = max(sh_entsize, 24)
                for pos in range(sh_offset, sh_offset + sh_size - 23, step):
                    st_name, st_info, _other, st_shndx, _val, _sz = struct.unpack_from(
                        "<IBBHQQ", data, pos
                    )
                    bind = st_info >> 4
                    if st_shndx != 0 and bind in (
                        1,
                        2,
                    ):  # STB_GLOBAL or STB_WEAK defined
                        sym = _cstr(strtab, st_name)
                        if sym:
                            exported_symbols.add(sym)

    result: dict[str, Any] = {
        "ok": True,
        "code": "ok",
        "machine": machine_name,
        "e_type": e_type,
        "size_bytes": nbytes,
        "pt_load_segments": pt_load_count,
        "dt_needed": dt_needed,
        "dt_rpaths": dt_rpaths,
        "has_hmd_driver_factory": "HmdDriverFactory" in exported_symbols,
    }
    if check_exports:
        result["present_exports"] = [s for s in check_exports if s in exported_symbols]
        result["missing_exports"] = [
            s for s in check_exports if s not in exported_symbols
        ]
    return result


def _expand_elf_rpaths(rpaths: list[str], binary_vpath: str) -> tuple[str, ...]:
    """Expand $ORIGIN in ELF DT_RPATH/DT_RUNPATH entries into safe in-root virtual prefixes."""
    origin_dir = "/" + "/".join(binary_vpath.strip("/").split("/")[:-1])
    out: list[str] = []
    for raw in rpaths:
        expanded = raw.replace("${ORIGIN}", origin_dir).replace("$ORIGIN", origin_dir)
        if not expanded.startswith("/") or "\x00" in expanded or "\\" in expanded:
            continue
        parts: list[str] = []
        escaped = False
        for seg in expanded.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if not parts:
                    escaped = True
                    break
                parts.pop()
            else:
                parts.append(seg)
        if not escaped and parts:
            v = "/".join(parts)
            if v not in out:
                out.append(v)
    return tuple(out)


def _find_library_in_root(
    root: TwoLayerRoot,
    soname: str,
    *,
    extra_prefixes: tuple[str, ...] = (),
) -> VirtualLookup:
    seen: set[str] = set()
    for prefix in (
        *extra_prefixes,
        "usr/lib",
        "lib",
        "usr/lib/aarch64-linux-gnu",
        "lib/aarch64-linux-gnu",
    ):
        clean = prefix.strip("/")
        if not clean or clean in seen:
            continue
        seen.add(clean)
        res = root.resolve(f"{clean}/{soname}")
        if res.status != "missing":
            return res
    return VirtualLookup(
        requested=f"usr/lib/{soname}", status="missing", detail=f"{soname} not found"
    )


def _find_file_in_dirs(
    root: TwoLayerRoot, search_dirs: tuple[str, ...], filename: str
) -> VirtualLookup:
    """Locate ``filename`` across candidate virtual directories without masking non-missing hazards."""
    seen: set[str] = set()
    for d in search_dirs:
        clean = d.strip("/")
        if not clean or clean in seen:
            continue
        seen.add(clean)
        res = root.resolve(f"{clean}/{filename}")
        if res.status != "missing":
            return res
    default_dir = search_dirs[0].strip("/") if search_dirs else "usr/lib"
    return VirtualLookup(
        requested=f"{default_dir}/{filename}",
        status="missing",
        detail=f"{filename} not found",
    )


class _BinaryStatus(TypedDict):
    status: str


class BinaryInspection(_BinaryStatus, total=False):
    path: str
    layer: str | None
    resolved_vpath: str
    symlink_chain: list[list[str]]
    detail: str | None
    mode: str
    machine: str | None
    size_bytes: int
    pt_load_segments: int
    dt_needed: list[str]
    dt_rpaths: list[str]
    has_hmd_driver_factory: bool
    present_exports: list[str]
    missing_exports: list[str]
    _raw_bytes_checked: bool


def _inspect_binary_entry(
    root: TwoLayerRoot,
    vpath: str,
    *,
    expect_shared_object: bool = False,
    parse_dynamic: bool = False,
    require_executable: bool = False,
    require_executable_entry: bool = False,
    check_exports: tuple[str, ...] = (),
    required_markers: tuple[bytes, ...] = (),
) -> BinaryInspection:
    """Inspect a binary/shared-object path, distinguishing absent, dir decoy, bad symlink, mode, and ELF validity."""
    res = root.resolve(vpath)
    if res.status == "missing":
        return {"path": f"/{vpath}", "status": "missing"}
    if res.status == "dir":
        return {
            "path": f"/{vpath}",
            "status": "directory_decoy",
            "layer": res.layer,
            "detail": f"expected ELF binary at /{vpath}, found directory decoy",
        }
    if res.status in ("unresolved_symlink", "escaping_symlink", "symlink_loop"):
        return {
            "path": f"/{vpath}",
            "status": res.status,
            "symlink_chain": [list(p) for p in res.symlink_chain],
            "detail": res.detail,
        }
    data, st_mode, _, err = root.read_bytes_with_mode(
        vpath, max_bytes=MAX_INSPECT_ELF_BYTES
    )
    if data is None or st_mode is None:
        return {"path": f"/{vpath}", "status": "unreadable", "detail": err}
    if require_executable and (st_mode & 0o111) == 0:
        return {
            "path": f"/{vpath}",
            "status": "not_executable",
            "layer": res.layer,
            "mode": oct(stat.S_IMODE(st_mode)),
            "detail": f"expected executable binary at /{vpath}, mode {oct(stat.S_IMODE(st_mode))} lacks execute bits",
        }
    elf = inspect_elf64_aarch64_bytes(
        data,
        expect_shared_object=expect_shared_object,
        parse_dynamic=parse_dynamic,
        check_exports=check_exports,
        require_executable_entry=require_executable_entry,
    )
    if not elf["ok"]:
        return {
            "path": f"/{vpath}",
            "status": elf["code"],
            "layer": res.layer,
            "machine": elf.get("machine"),
            "detail": elf["detail"],
        }
    if any(marker not in data for marker in required_markers):
        return {"status": "missing_binary_markers"}
    out: BinaryInspection = {
        "path": f"/{vpath}",
        "status": "ok_aarch64",
        "layer": res.layer,
        "resolved_vpath": f"/{res.resolved_vpath}",
        "mode": oct(stat.S_IMODE(st_mode)),
        "machine": elf["machine"],
        "size_bytes": elf["size_bytes"],
        "pt_load_segments": elf["pt_load_segments"],
        "dt_needed": elf["dt_needed"],
        "dt_rpaths": elf["dt_rpaths"],
        "has_hmd_driver_factory": elf["has_hmd_driver_factory"],
        "_raw_bytes_checked": True,
    }
    if check_exports:
        out["present_exports"] = elf.get("present_exports", [])
        out["missing_exports"] = elf.get("missing_exports", [])
    return out


class InspectBinary(Protocol):
    def __call__(
        self,
        root: TwoLayerRoot,
        vpath: str,
        *,
        expect_shared_object: bool = False,
        parse_dynamic: bool = False,
        require_executable: bool = False,
        require_executable_entry: bool = False,
        check_exports: tuple[str, ...] = (),
        required_markers: tuple[bytes, ...] = (),
    ) -> BinaryInspection: ...


class FindLibrary(Protocol):
    def __call__(
        self,
        root: TwoLayerRoot,
        soname: str,
        *,
        extra_prefixes: tuple[str, ...] = (),
    ) -> VirtualLookup: ...
