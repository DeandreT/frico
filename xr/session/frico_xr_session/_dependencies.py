# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Per-inspection shared-object cache and direct dependency checks."""

from __future__ import annotations

import re
from typing import Any

from ._elf import (
    BinaryInspection,
    InspectBinary,
    _expand_elf_rpaths,
    _find_library_in_root,
)
from ._paths import _UNSAFE_PATH_STATUSES, TwoLayerRoot, VirtualLookup, _lookup_status

_GALLIUM_SONAME_RE = re.compile(
    r"^libgallium(?:-[A-Za-z0-9.+_-]+)?\.so(?:\.[0-9A-Za-z._+-]+)*$"
)


_STATUS_SEVERITY: dict[str, int] = {
    "escaping_symlink": 100,
    "symlink_loop": 95,
    "unsafe_path": 90,
    "wrong_elf_arch": 80,
    "wrong_elf_format": 78,
    "wrong_elf_type": 76,
    "not_elf": 74,
    "truncated_elf": 72,
    "invalid_elf_structure": 70,
    "directory_decoy": 68,
    "special": 66,
    "unreadable": 64,
    "malformed_json": 60,
    "unresolved_symlink": 30,
    "missing": 20,
}


def _is_gallium_soname(soname: str) -> bool:
    return bool(_GALLIUM_SONAME_RE.match(soname))


def _pick_highest_severity(statuses: list[str]) -> str:
    return max(statuses, key=lambda s: _STATUS_SEVERITY.get(s, 50))


class SharedObjects:
    """Reuse static ELF reads across Mesa, Basalt, and the Vulkan layer checks."""

    def __init__(
        self,
        root: TwoLayerRoot,
        foss_errors: list[dict[str, str]],
        inspect_binary: InspectBinary,
    ) -> None:
        self.root = root
        self.foss_errors = foss_errors
        self._inspect_binary = inspect_binary
        self._elf_cache: dict[tuple[str, bool], BinaryInspection] = {}

    def _cached_so_inspect(
        self, vpath: str, *, parse_dynamic: bool = False
    ) -> BinaryInspection:
        key = (vpath, parse_dynamic)
        if key not in self._elf_cache:
            if not parse_dynamic and (vpath, True) in self._elf_cache:
                return self._elf_cache[(vpath, True)]
            self._elf_cache[key] = self._inspect_binary(
                self.root, vpath, expect_shared_object=True, parse_dynamic=parse_dynamic
            )
        return self._elf_cache[key]

    def resolve(
        self, lk: VirtualLookup, *, parse_dynamic: bool = True
    ) -> tuple[BinaryInspection | None, str, str | None, str | None, str | None]:
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = self._cached_so_inspect(
                lk.resolved_vpath, parse_dynamic=parse_dynamic
            )
            return (
                lib_elf,
                lib_elf["status"],
                lk.resolved_vpath,
                lk.layer,
                lib_elf.get("detail"),
            )
        st_code = _lookup_status(lk)
        detail = None if st_code in _UNSAFE_PATH_STATUSES else lk.detail
        return None, st_code, None, lk.layer, detail

    def check_direct_dt_needed(
        self,
        owner_label: str,
        owner_vpath: str,
        owner_elf: BinaryInspection,
        error_prefix: str,
        *,
        errors: list[dict[str, str]] | None = None,
    ) -> tuple[dict[str, dict[str, Any]], list[str]]:
        deps_report: dict[str, dict[str, Any]] = {}
        bad_statuses: list[str] = []
        rpath_prefixes = _expand_elf_rpaths(
            owner_elf.get("dt_rpaths") or [], owner_vpath
        )
        for dep in owner_elf.get("dt_needed") or []:
            dlk = _find_library_in_root(self.root, dep, extra_prefixes=rpath_prefixes)
            delf, dst, dvpath, dlayer, ddetail = self.resolve(
                dlk, parse_dynamic=_is_gallium_soname(dep)
            )
            if dst == "ok_aarch64" and delf is not None and dvpath is not None:
                deps_report[dep] = {
                    "status": dst,
                    "resolved_vpath": f"/{dvpath}",
                    "layer": dlayer,
                    "machine": delf.get("machine"),
                }
            else:
                bad_statuses.append(dst)
                dep_entry: dict[str, Any] = {"status": dst}
                if dvpath is not None:
                    dep_entry["resolved_vpath"] = f"/{dvpath}"
                    dep_entry["layer"] = dlayer
                if delf is not None and delf.get("machine") is not None:
                    dep_entry["machine"] = delf.get("machine")
                if ddetail is not None:
                    dep_entry["detail"] = ddetail
                deps_report[dep] = dep_entry
                loc = f" at /{dvpath}" if dvpath is not None else ""
                reason = ddetail or dst
                (self.foss_errors if errors is None else errors).append(
                    {
                        "code": f"{error_prefix}_{dst}",
                        "message": f"{owner_label} dependency {dep}{loc}: {reason}",
                    }
                )
        return deps_report, bad_statuses
