# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""ELF inspection and lookup of staged binary dependencies."""

from __future__ import annotations

from collections.abc import Callable
from functools import wraps
from pathlib import Path
import stat
import sys
from typing import Any, ParamSpec, Protocol, TypedDict, TypeVar

from ._paths import MAX_INSPECT_ELF_BYTES, TwoLayerRoot, VirtualLookup

# The source-tree CLI also runs with just PYTHONPATH=xr/session.
_checkout_src = Path(__file__).resolve().parents[3] / "src"
if (_checkout_src / "frico" / "_elf_session.py").is_file() and str(
    _checkout_src
) not in sys.path:
    sys.path.insert(0, str(_checkout_src))

from frico._elf_session import (
    ElfRole,
    ElfSessionError,
    XrOptions,
    elf_batch,
    inspect_xr,
    string_list,
)

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
ET_DYN = 3
EM_AARCH64 = 183

_P = ParamSpec("_P")
_T = TypeVar("_T")


def xr_elf_batch(audit: Callable[_P, _T]) -> Callable[_P, _T]:
    """Reuse one lazy paired process throughout inspection."""

    @wraps(audit)
    def run(*args: _P.args, **kwargs: _P.kwargs) -> _T:
        with elf_batch(ElfRole.XR):
            return audit(*args, **kwargs)

    return run


def inspect_elf64_aarch64_bytes(
    data: bytes,
    *,
    expect_shared_object: bool = False,
    parse_dynamic: bool = True,
    check_exports: tuple[str, ...] = (),
    require_executable_entry: bool = False,
) -> dict[str, Any]:
    """Return static structure and direct linkage facts for the existing XR report."""
    try:
        result = inspect_xr(
            data,
            XrOptions(
                expect_shared_object,
                parse_dynamic,
                check_exports,
                require_executable_entry,
            ),
        )
        if (
            result.get("ok") is False
            and isinstance(result.get("detail"), str)
            and result.get("code")
            in (
                "not_elf",
                "wrong_elf_format",
                "wrong_elf_arch",
                "wrong_elf_type",
                "invalid_elf_structure",
                "truncated_elf",
                "invalid_elf_entry",
            )
        ):
            return result
        present = result.get("present_exports")
        missing = result.get("missing_exports")
        if (
            result.get("ok") is True
            and result.get("code") == "ok"
            and result.get("machine") == "AArch64"
            and result.get("e_type") in ((3,) if expect_shared_object else (2, 3))
            and result.get("size_bytes") == len(data)
            and isinstance(count := result.get("pt_load_segments"), int)
            and count > 0
            and string_list(result.get("dt_needed"))
            and string_list(result.get("dt_rpaths"))
            and isinstance(result.get("has_hmd_driver_factory"), bool)
            and (
                not check_exports
                or (
                    string_list(present)
                    and string_list(missing)
                    and sorted([*present, *missing]) == sorted(check_exports)
                    and not set(present).intersection(missing)
                )
            )
        ):
            return result
    except ElfSessionError:
        pass
    return {"ok": False, "code": "unreadable", "detail": str(ElfSessionError())}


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
