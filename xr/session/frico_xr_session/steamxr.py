# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in Linux ARM64 SteamXR metadata check. Never open an account tree.

Run with PYTHONPATH=xr/session:src python3 -m frico_xr_session.steamxr --help.
Inputs are unpacked system trees in installation order. The caller supplies
loader settings, never the inspection host's environment. Fresh login models
the result of a successful no-clobber link in an initially empty config.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from ._paths import (
    MAX_INSPECT_ELF_BYTES,
    SessionAuditError,
    TwoLayerRoot,
    VirtualLookup,
)
from .launch_graph import PRIVATE_TREES, _effective_unit

MANIFEST = "opt/steamvr/steamxr_linuxarm64.json"
LIBRARY = "opt/steamvr/bin/linuxarm64/vrclient.so"
NEGOTIATE = "xrNegotiateLoaderRuntimeInterface"
HOOK = "usr/share/deckard/steamvr_first_init.sh"
# The original and bringup/steam-repair/stage.py's adapted hook both install
# the same link. Neither replaces an existing user selection on normal login.
HOOK_PINS = {
    "273f6228f39e2325184b01126ae94bd3d2dd5def109b2aa09d637a61162e376e",
    "e49467853d243a3cb46821bbc9c57ebb3b20f903c9d04a7b1552a4e51f19c9f5",
}
UNIT_PIN = "aafbd2844a4b2781505b1a2f76ec945618548b507e9ea5669b868e024c6e87b5"
PASS = "static_steamxr_contract_satisfied"


class _FrameRoot(TwoLayerRoot):
    def resolve(self, vpath: str) -> VirtualLookup:
        # Frame aliases this whole search directory. A missing unit beneath
        # the existing directory is distinct from a dangling unit symlink.
        alias = "etc/xdg/systemd/user"
        if vpath.startswith(alias + "/"):
            parent = super().resolve(alias)
            if parent.status == "dir" and parent.resolved_vpath == "etc/systemd/user":
                return super().resolve("etc/systemd/user" + vpath[len(alias) :])
        return super().resolve(vpath)


def _fresh_link(root: TwoLayerRoot) -> bool:
    status, texts = _effective_unit(root, "steamvr.service")
    if status != "ok" or hashlib.sha256(texts[0].encode()).hexdigest() != UNIT_PIN:
        return False
    for text in texts[1:]:
        if any(
            line.strip()
            and not line.strip().startswith(
                ("#", ";", "[Service]", "Environment=", "Restart=")
            )
            or line.rstrip().endswith("\\")
            or "XR_RUNTIME_JSON" in line
            or "XDG_CONFIG" in line
            for line in text.splitlines()
        ):
            return False
    data, mode, _, _ = root.read_bytes_with_mode(HOOK)
    return bool(
        data and mode and mode & 0o111 and hashlib.sha256(data).hexdigest() in HOOK_PINS
    )


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous manifest")
    return result


def _library(data: bytes) -> str:
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=_unique)
    if not isinstance(doc, dict) or doc.get("file_format_version") != "1.0.0":
        raise ValueError("unsupported manifest")
    runtime = doc.get("runtime")
    if not isinstance(runtime, dict):
        raise TypeError("missing runtime")
    functions = runtime.get("functions", {})
    if (
        not isinstance(functions, dict)
        or functions.get(NEGOTIATE, NEGOTIATE) != NEGOTIATE
    ):
        raise ValueError("nonstandard negotiation")
    path = runtime.get("library_path")
    if not isinstance(path, str) or not _safe(path) or "/" not in path:
        raise ValueError("not a confined library path")
    # The Linux loader resolves relative paths against the canonical manifest,
    # not the directory containing active_runtime.json.
    return path if path.startswith("/") else f"opt/steamvr/{path}"


def _safe(path: str) -> bool:
    return bool(
        path
        and path == path.strip()
        and not path.endswith("/")
        and ".." not in path.split("/")
        and not set("\\\0\r\n").intersection(path)
    )


def _export(data: bytes) -> str:
    # Use GNU readelf on the bounded, already confined bytes. In particular,
    # never pass a guest path to the host loader or follow a guest symlink.
    if data[:7] != b"\x7fELF\x02\x01\x01" or data[16:20] != b"\x03\0\xb7\0":
        return "incompatible_elf"
    fd = os.memfd_create("steamxr")
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        proc = subprocess.run(
            ["/usr/bin/readelf", "-W", "-l", "-D", "-s", f"/proc/self/fd/{fd}"],
            pass_fds=(fd,),
            check=False,
            capture_output=True,
            env={"LC_ALL": "C"},
            timeout=10,
        )
    if proc.returncode or proc.stderr:
        return "invalid_elf"
    segments = []
    symbols = []
    dynamic = False
    for line in proc.stdout.decode("ascii", "replace").splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "DYNAMIC":
            dynamic = True
        if fields[0] == "INTERP":
            return "executable"
        if fields[0] == "LOAD" and "E" in "".join(fields[6:-1]):
            offset, address, _, size, memory = (int(v, 16) for v in fields[1:6])
            if offset + size <= len(data) and size <= memory:
                segments.append((address, address + size))
        if (
            len(fields) == 8
            and fields[0].endswith(":")
            and fields[3] == "FUNC"
            and fields[4] in {"GLOBAL", "WEAK"}
            and fields[5] in {"DEFAULT", "PROTECTED"}
            and fields[6].isdecimal()
            and int(fields[6]) > 0
            and re.fullmatch(NEGOTIATE + r"(@@[^@]+)?", fields[7])
        ):
            symbols.append(int(fields[1], 16))
    if not dynamic or not segments:
        return "invalid_elf"
    if any(
        addr and addr % 4 == 0 and start <= addr <= end - 4
        for start, end in segments
        for addr in symbols
    ):
        return "defined_function"
    return "missing_negotiation_export"


def inspect(
    base: Path,
    overlays: list[Path],
    *,
    fresh: bool = False,
    runtime_json: str = "",
    config_home: str = "",
    config_dirs: str = "",
) -> dict[str, object]:
    """Inspect a proposed selection. No assertion about an existing user's home."""
    result: dict[str, object] = {
        "status": "inconclusive",
        "passed": False,
        "runtime_initialized": "not_checked",
        "user_selection": "unobserved",
        "selection": "unknown",
    }

    def finish(reason: str, status: str = "inconclusive") -> dict[str, object]:
        return {**result, "issue": reason, "status": status, "passed": status == PASS}

    try:
        if not overlays:
            return finish("missing_overlay")
        root = _FrameRoot(
            base,
            overlays[0],
            additional_overlays=tuple(
                (f"layer_{i}", p) for i, p in enumerate(overlays[1:])
            ),
            excluded_paths=PRIVATE_TREES
            | {"run/user", "run/frico-home", "proc", "sys", "dev"},
            strict=True,
        )
        # Khronos Linux loader: per-directory ABI-specific name before plain
        # name. A broken or unreadable competing entry cannot prove SteamXR.
        dirs = [d for d in (config_dirs or "/etc/xdg").split(":") if d]
        candidates = []
        for tier, directory in [
            ("xdg_home", config_home),
            *(("xdg_dirs", d) for d in dirs),
            ("system", "/etc"),
        ]:
            if not directory:
                continue
            if not directory.startswith("/") or not _safe(directory):
                return finish("unsupported_config_directory")
            for suffix in (".aarch64", ""):
                path = f"{directory}/openxr/1/active_runtime{suffix}.json"
                lookup = root.resolve(path)
                if lookup.status != "missing":
                    candidates.append((tier + ("_abi" if suffix else ""), lookup))
        result["candidates"] = [
            {
                "tier": tier,
                "target": (
                    "unresolved"
                    if lookup.status != "file"
                    else "steamxr"
                    if lookup.resolved_vpath == MANIFEST
                    else "monado"
                    if lookup.resolved_vpath == "usr/share/openxr/1/openxr_monado.json"
                    else "other"
                ),
            }
            for tier, lookup in candidates
        ]
        if runtime_json:
            if not runtime_json.startswith("/") or not _safe(runtime_json):
                return finish("unsupported_override")
            tier, selected = "runtime_json", root.resolve(runtime_json)
        elif not config_home:
            if not fresh or not _fresh_link(root):
                return finish("user_selection_unknown")
            tier, selected = "fresh_user_link", root.resolve(MANIFEST)
            result["user_selection"] = "projected_after_first_init"
        elif candidates:
            tier, selected = candidates[0]
        else:
            return finish("no_selection")
        result["selection"] = tier
        if selected.status != "file":
            return finish("selection_unresolved")
        if selected.resolved_vpath != MANIFEST:
            return finish("alternate_runtime_selected", "blocked")
        result["manifest"] = "/" + MANIFEST
        data, _, _ = root.read_bytes(MANIFEST)
        if data is None:
            return finish("manifest_unreadable")
        try:
            path = _library(data)
        except (TypeError, ValueError, RecursionError):
            return finish("invalid_or_unsupported_manifest", "blocked")
        library = root.resolve(path)
        if library.status != "file":
            return finish("library_unresolved")
        if library.resolved_vpath != LIBRARY:
            return finish("alternate_library", "blocked")
        result["library"] = "/" + LIBRARY
        payload, _, _ = root.read_bytes(LIBRARY, max_bytes=MAX_INSPECT_ELF_BYTES)
        if payload is None:
            return finish("library_unreadable")
        evidence = _export(payload)
        result["negotiation"] = evidence
        if evidence != "defined_function":
            return finish(evidence, "blocked")
        return finish("none", PASS)
    except (OSError, SessionAuditError, subprocess.TimeoutExpired, ValueError):
        return finish("inspection_unavailable")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-root", type=Path, required=True)
    parser.add_argument(
        "--overlay",
        type=Path,
        required=True,
        action="append",
        help="repeat, lowest first",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--fresh-steam-user",
        action="store_true",
        help="project successful packaged first init; no pending path or preexisting user state",
    )
    mode.add_argument(
        "--xdg-config-home",
        default="",
        help="absolute virtual system directory outside account trees",
    )
    parser.add_argument("--xdg-config-dirs", default="")
    parser.add_argument("--xr-runtime-json", default="")
    args = parser.parse_args()
    report = inspect(
        args.base_root,
        args.overlay,
        fresh=args.fresh_steam_user,
        runtime_json=args.xr_runtime_json,
        config_home=args.xdg_config_home,
        config_dirs=args.xdg_config_dirs,
    )
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
