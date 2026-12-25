# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only merged filesystem and ARM64 runtime viability analysis."""

from __future__ import annotations

import os
from pathlib import Path
import stat
from typing import Any, TypedDict

from ._base_contract import BaseVerifyError, VfsAPI
from ._imports import SteamframeElfAPI, import_frico_steamframe, import_frico_system
from .safety import BaseSafetyError, validate_existing_dir

_ELF_SEARCH_DIRS: tuple[str, ...] = ("usr/lib", "usr/lib/systemd")


class _MergedEntry(TypedDict):
    kind: str
    host_path: Path
    layer: str
    linkname: str | None


def _scan_merged_tree(
    base_dir: Path,
    target_overlay_dir: Path | None,
    sys_vfs: VfsAPI,
) -> dict[str, _MergedEntry]:
    """Build a read-only virtual view of ``base_dir`` merged with optional ``target_overlay_dir``."""
    merged: dict[str, _MergedEntry] = {}

    def _ingest(root: Path, layer: str) -> None:
        def _walk(cur: Path, rel_parts: list[str]) -> None:
            for dirent in sorted(os.scandir(cur), key=lambda d: d.name):
                if dirent.name in (".", ".."):
                    continue
                child = Path(dirent.path)
                st = os.lstat(child)
                rel = "/".join(rel_parts + [dirent.name])
                if stat.S_ISDIR(st.st_mode):
                    merged[rel] = {
                        "kind": "dir",
                        "host_path": child,
                        "layer": layer,
                        "linkname": None,
                    }
                    _walk(child, rel_parts + [dirent.name])
                elif stat.S_ISLNK(st.st_mode):
                    linkname = os.readlink(child)
                    merged[rel] = {
                        "kind": "symlink",
                        "host_path": child,
                        "layer": layer,
                        "linkname": linkname,
                    }
                elif stat.S_ISREG(st.st_mode):
                    merged[rel] = {
                        "kind": "file",
                        "host_path": child,
                        "layer": layer,
                        "linkname": None,
                    }

        _walk(root, [])

    _ingest(base_dir, "base")
    if target_overlay_dir is not None:
        _ingest(target_overlay_dir, "target")
    return merged


def _resolve_in_merged(
    merged: dict[str, _MergedEntry],
    rel_path: str,
    sys_vfs: VfsAPI,
    *,
    max_hops: int = 16,
) -> tuple[str | None, _MergedEntry | None]:
    """Resolve ``rel_path`` (including usr-merge & relative/absolute symlinks) strictly inside ``merged``."""
    cur = rel_path.lstrip("/")
    for _ in range(max_hops):
        parts = [p for p in cur.split("/") if p and p != "."]
        if not parts:
            return None, None
        resolved_prefix = ""
        restarted = False
        for idx, seg in enumerate(parts):
            cand = f"{resolved_prefix}/{seg}" if resolved_prefix else seg
            ent = merged.get(cand)
            if ent is None:
                return None, None
            if ent["kind"] == "symlink":
                linkname = ent["linkname"]
                assert isinstance(linkname, str)
                try:
                    target_rel = sys_vfs.resolve_virtual_symlink(cand, linkname)
                # Treat a rejected sibling resolver result as an unavailable path.
                except Exception:  # noqa: BLE001
                    return None, None
                rem = "/".join(parts[idx + 1 :])
                cur = f"{target_rel}/{rem}" if rem else target_rel
                restarted = True
                break
            resolved_prefix = cand
        if not restarted:
            return resolved_prefix, merged.get(resolved_prefix)
    return None, None


def _parse_shebang_interpreter(host_path: Path) -> tuple[str, list[str]] | None:
    try:
        with host_path.open("rb") as fh:
            first_line = fh.readline(256)
    except OSError:
        return None
    if not first_line.startswith(b"#!"):
        return None
    tokens = first_line[2:].decode("utf-8", errors="replace").strip().split()
    if not tokens:
        return None
    return tokens[0], tokens[1:]


def check_merged_viability(
    base_dir: Path,
    target_overlay_dir: Path | None = None,
) -> dict[str, Any]:
    """Offline read-only ELF DT_NEEDED, PT_INTERP, and script interpreter viability check."""
    _, sf_elf, _ = import_frico_steamframe()
    try:
        return sf_elf.arm64_audit_batch(_check_merged_viability)(
            base_dir, target_overlay_dir, sf_elf
        )
    except sf_elf.ELFParseError as exc:
        raise BaseVerifyError(str(exc)) from exc


def _check_merged_viability(
    base_dir: Path,
    target_overlay_dir: Path | None,
    sf_elf: SteamframeElfAPI,
) -> dict[str, Any]:
    _, _, _, sys_vfs = import_frico_system()

    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_target = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except BaseSafetyError as exc:
        raise BaseVerifyError(str(exc)) from exc

    merged = _scan_merged_tree(resolved_base, resolved_target, sys_vfs)

    def _find_soname(soname: str) -> str | None:
        for sdir in _ELF_SEARCH_DIRS:
            res_path, ent = _resolve_in_merged(merged, f"{sdir}/{soname}", sys_vfs)
            if ent is not None and ent["kind"] == "file" and res_path is not None:
                return "/" + res_path
        return None

    elf_reports: list[dict[str, Any]] = []
    script_reports: list[dict[str, Any]] = []
    missing_sonames_map: dict[str, list[str]] = {}
    missing_interpreters_map: dict[str, list[str]] = {}

    for rel in sorted(merged):
        ent = merged[rel]
        if ent["kind"] != "file":
            continue
        host_p: Path = ent["host_path"]
        layer: str = ent["layer"]

        if sf_elf.is_elf_file(host_p):
            try:
                analysis = sf_elf.analyze_elf(host_p)
            # Preserve a per-file failure even when the sibling analyzer fails.
            except Exception as exc:  # noqa: BLE001
                elf_reports.append(
                    {
                        "path": "/" + rel,
                        "layer": layer,
                        "parse_error": str(exc),
                        "viable": False,
                    }
                )
                continue

            interp_ok = True
            resolved_interp: str | None = None
            if analysis.interp:
                res_i, i_ent = _resolve_in_merged(merged, analysis.interp, sys_vfs)
                if i_ent is not None and i_ent["kind"] == "file" and res_i is not None:
                    resolved_interp = "/" + res_i
                else:
                    interp_ok = False
                    missing_interpreters_map.setdefault(analysis.interp, []).append(
                        "/" + rel
                    )

            resolved_libs: dict[str, str] = {}
            missing_libs: list[str] = []
            for lib in analysis.needed_libs:
                found = _find_soname(lib)
                if found is not None:
                    resolved_libs[lib] = found
                else:
                    missing_libs.append(lib)
                    missing_sonames_map.setdefault(lib, []).append("/" + rel)

            viable = bool(
                analysis.abi_verdict == "compatible"
                and analysis.page_4k_compatible
                and interp_ok
                and not missing_libs
            )
            elf_reports.append(
                {
                    "path": "/" + rel,
                    "layer": layer,
                    "machine": analysis.machine_name,
                    "abi_verdict": analysis.abi_verdict,
                    "max_glibc_version": analysis.max_glibc_version,
                    "interp": analysis.interp,
                    "resolved_interp": resolved_interp,
                    "interp_ok": interp_ok,
                    "needed_count": len(analysis.needed_libs),
                    "missing_dt_needed": missing_libs,
                    "viable": viable,
                }
            )
            continue

        shebang = _parse_shebang_interpreter(host_p)
        if shebang is not None:
            prog, args = shebang
            res_prog, prog_ent = _resolve_in_merged(merged, prog, sys_vfs)
            prog_ok = prog_ent is not None and prog_ent["kind"] == "file"
            effective_interp = prog
            resolved_effective = "/" + res_prog if (prog_ok and res_prog) else None

            if prog_ok and Path(prog).name == "env" and args:
                # Resolve `#!/usr/bin/env <tool>` against standard /usr/bin/<tool>.
                tool = next((a for a in args if not a.startswith("-")), None)
                if tool:
                    effective_interp = tool
                    res_tool, tool_ent = _resolve_in_merged(
                        merged, f"usr/bin/{tool}", sys_vfs
                    )
                    if tool_ent is not None and tool_ent["kind"] == "file" and res_tool:
                        resolved_effective = "/" + res_tool
                    else:
                        prog_ok = False
                        resolved_effective = None

            if not prog_ok:
                missing_interpreters_map.setdefault(effective_interp, []).append(
                    "/" + rel
                )

            script_reports.append(
                {
                    "path": "/" + rel,
                    "layer": layer,
                    "shebang": " ".join([prog, *args]),
                    "effective_interpreter": effective_interp,
                    "resolved_interpreter": resolved_effective,
                    "interpreter_present": prog_ok,
                }
            )

    def _layer_summary(layer_name: str) -> dict[str, Any]:
        l_elfs = [r for r in elf_reports if r["layer"] == layer_name]
        l_scripts = [r for r in script_reports if r["layer"] == layer_name]
        return {
            "elf_total": len(l_elfs),
            "elf_viable": sum(1 for r in l_elfs if r["viable"]),
            "elf_missing_deps": [
                {"path": r["path"], "missing_dt_needed": r.get("missing_dt_needed", [])}
                for r in l_elfs
                if not r["viable"]
            ],
            "script_total": len(l_scripts),
            "script_interpreter_present": sum(
                1 for r in l_scripts if r["interpreter_present"]
            ),
            "script_missing_interpreter": [
                {"path": r["path"], "effective_interpreter": r["effective_interpreter"]}
                for r in l_scripts
                if not r["interpreter_present"]
            ],
        }

    return {
        "schema_version": 1,
        "base_dir": str(resolved_base),
        "target_overlay_dir": str(resolved_target)
        if resolved_target is not None
        else None,
        "base_summary": _layer_summary("base"),
        "target_summary": _layer_summary("target")
        if resolved_target is not None
        else None,
        "missing_sonames": {
            k: sorted(v) for k, v in sorted(missing_sonames_map.items())
        },
        "missing_interpreters": {
            k: sorted(v) for k, v in sorted(missing_interpreters_map.items())
        },
        "elf_details": elf_reports,
        "script_details": script_reports,
        "note": (
            "Static ELF DT_NEEDED, PT_INTERP, and script #! interpreter audit only. "
            "Satisfied static dependencies do not imply hardware boot readiness, kernel driver "
            "binding, daemon startup, or presence of Python modules/firmware/Vulkan ICDs."
        ),
        "boot_ready": False,
    }
