# SPDX-License-Identifier: MIT
"""Bounded static contract for the documented Steam Frame user session."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
import posixpath
import re
from typing import Any

from .handoff import _inspect_vpath_entry, _iter_systemd_logical_lines
from .inspector import GAMESCOPE_OPENVR_MARKERS, SessionAuditError, TwoLayerRoot, _inspect_binary_entry

TARGET = "gamescope-session.target"
GAMESCOPE = "gamescope-session.service"
STEAMVR = "steamvr.service"
STEAM = "steam.service"
SERVICES = (GAMESCOPE, STEAMVR, STEAM)
PRIVATE_TREES = frozenset({"home", "root", "var/home"})

# Persistent, system-provided user-unit tiers, low to high. No user home/XDG or
# generated/runtime units are loaded by this static contract.
_UNIT_DIRS = (
    "usr/lib/systemd/user", "usr/local/lib/systemd/user", "usr/share/systemd/user",
    "usr/local/share/systemd/user", "etc/systemd/user", "etc/xdg/systemd/user",
)
_GAMESCOPE_BINARY = "usr/bin/gamescope"
_VR_BIN = "opt/steamvr/bin/linuxarm64"
_VR_STARTUP = f"{_VR_BIN}/vrstartup"
_CLIENT_BINARY = "usr/lib/steam/steamrtarm64/steam"
_BOOTSTRAP = "usr/lib/steam/steam.tar.zst"
_LAUNCHERS = {GAMESCOPE: _GAMESCOPE_BINARY, STEAMVR: _VR_STARTUP, STEAM: _CLIENT_BINARY}
_TOKEN = re.compile(r"[A-Za-z0-9_./@+=:-]+")


def launch_result(status: str, issue: str | None = None, **evidence: Any) -> dict[str, Any]:
    """Only caller-defined status codes and fixed public unit names belong here."""
    return {
        "status": status,
        "passed": status == "static_launch_contract_satisfied",
        "runtime_verified": False,
        "inputs_executed": False,
        "issue": issue,
        **evidence,
    }


def _in_unit_path(path: str, name: str) -> bool:
    return any(path == f"{directory}/{name}" for directory in _UNIT_DIRS)


def _unit_text(root: TwoLayerRoot, path: str, name: str) -> tuple[str, str]:
    entry = _inspect_vpath_entry(root, path)
    lookup = entry["resolved"]
    if entry["is_devnull_mask"] or lookup.resolved_vpath == "dev/null":
        return "masked", ""
    if lookup.status != "file":
        return lookup.status, ""
    if not _in_unit_path(lookup.resolved_vpath or "", name):
        return "unsupported_unit_alias", ""
    raw, _, _ = root.read_bytes(path)
    if raw is None or b"\x00" in raw:
        return "invalid_unit", ""
    try:
        return ("ok", raw.decode("utf-8")) if raw else ("masked", "")
    except UnicodeDecodeError:
        return "invalid_unit", ""


def _effective_unit(root: TwoLayerRoot, name: str) -> tuple[str, list[str]]:
    for directory in reversed(_UNIT_DIRS):
        status, main = _unit_text(root, f"{directory}/{name}", name)
        if status != "missing":
            break
    if status != "ok":
        return status, []
    dropins: dict[str, str] = {}
    unit_type = name.rsplit(".", 1)[1]
    broad_dropins = [f"{unit_type}.d"]
    if "-" in name:
        broad_dropins.append(f"{name.rsplit('-', 1)[0]}-.{unit_type}.d")
    for directory in _UNIT_DIRS:
        for broad in broad_dropins:
            if root.resolve(f"{directory}/{broad}").status != "missing":
                return "unsupported_broad_dropins", []
        folder = f"{directory}/{name}.d"
        lookup = root.resolve(folder)
        if lookup.status == "missing":
            continue
        if lookup.status != "dir" or not _in_unit_path(lookup.resolved_vpath or "", f"{name}.d"):
            return "invalid_dropin_directory", []
        for filename in root.list_merged_dir(folder, limit=128):
            if filename.endswith(".conf"):
                dropins[filename] = folder
    if len(dropins) > 128:
        return "unsupported_dropin_count", []
    texts = [main]
    for filename, folder in sorted(dropins.items()):
        relative = f"{name}.d/{filename}"
        status, text = _unit_text(root, f"{folder}/{filename}", relative)
        if status == "ok":
            texts.append(text)
        elif status != "masked":
            return status, []
    return "ok", texts


def _directives(texts: list[str], *, target: bool) -> tuple[str, list[str], dict[str, set[str]]]:
    commands: list[str] = []
    edges: dict[str, set[str]] = {name: set() for name in SERVICES}
    for text in texts:
        section = ""
        for _, line, _ in _iter_systemd_logical_lines(text):
            line = line.strip()
            if not line:
                continue
            if line.startswith("[") and line.endswith("]"):
                section = line
                continue
            key, sep, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if not sep or not key or not section:
                return "invalid_unit", [], edges
            if section == "[Unit]":
                if key.startswith(("Condition", "Assert")) or key in {"Conflicts", "Requisite", "BindsTo", "Upholds"}:
                    return "unsupported_unit_directive", [], edges
                if target and key in {"Wants", "Requires"}:
                    for word in value.split():
                        if not _TOKEN.fullmatch(word):
                            return "unsupported_dependency_syntax", [], edges
                        if word in edges:
                            edges[word].add(key.lower())
            elif section == "[Service]" and not target:
                if key == "ExecStart":
                    if value:
                        commands.append(value)
                    else:
                        commands.clear()
                elif key in {"ExecCondition", "ExecStartPre", "RootDirectory", "RootImage", "ExecSearchPath"}:
                    return "unsupported_service_directive", [], edges
    return "ok", commands, edges


def _target_edges(root: TwoLayerRoot, edges: dict[str, set[str]]) -> str:
    for directory in _UNIT_DIRS:
        for kind in ("wants", "requires"):
            folder = f"{directory}/{TARGET}.{kind}"
            lookup = root.resolve(folder)
            if lookup.status == "missing":
                continue
            if lookup.status != "dir" or not _in_unit_path(lookup.resolved_vpath or "", f"{TARGET}.{kind}"):
                return "invalid_dependency_directory"
            for service in SERVICES:
                entry = root.resolve(f"{folder}/{service}")
                if entry.status == "missing":
                    continue
                if entry.status != "file" or not _in_unit_path(entry.resolved_vpath or "", service):
                    return "invalid_dependency_link"
                # An ancestor alias is not itself an enablement link.
                _, target, kind_at_entry = root.lstat_link_raw(f"{lookup.resolved_vpath}/{service}")
                if kind_at_entry != "symlink" or not target:
                    return "invalid_dependency_link"
                destination = posixpath.normpath(posixpath.join("/", lookup.resolved_vpath, target))
                if not _in_unit_path(destination.removeprefix("/"), service):
                    return "invalid_dependency_link"
                edges[service].add(kind)
    return "ok" if all(edges.values()) else "missing_dependency"


def _elf_status(root: TwoLayerRoot, path: str) -> str:
    # Check only fixed payload locations; do not read arbitrary symlink destinations.
    lookup = root.resolve(path)
    if lookup.status != "file":
        return lookup.status
    if PurePosixPath(lookup.resolved_vpath or "").parent != PurePosixPath(path).parent:
        return "unsupported_payload_link"
    markers = GAMESCOPE_OPENVR_MARKERS if path == _GAMESCOPE_BINARY else ()
    return _inspect_binary_entry(
        root, path, require_executable=True, require_executable_entry=True, required_markers=markers,
    )["status"]


def _service_status(root: TwoLayerRoot, service: str, commands: list[str]) -> str:
    if not commands:
        return "missing_exec_start"
    if len(commands) != 1:
        return "unsupported_exec_start"
    words = commands[0].split()
    if not all(_TOKEN.fullmatch(word) for word in words):
        return "unsupported_exec_start"
    binary, *args = words
    if not binary.startswith("/") or any(part in ("", ".", "..") for part in binary[1:].split("/")):
        return "unsupported_exec_start"
    expected = _LAUNCHERS[service]
    name = PurePosixPath(expected).name
    if binary.lstrip("/") not in (expected, "usr/bin/" + name, "bin/" + name):
        return "unsupported_launcher"
    launch = root.resolve(binary)
    if launch.status != "file":
        return "unusable_launcher"
    if launch.resolved_vpath != expected:
        return "unsupported_launcher"
    if service == GAMESCOPE:
        options = args[:args.index("--")] if "--" in args else args
        backend_flags = [index for index, arg in enumerate(options) if arg == "--backend" or arg.startswith("--backend=")]
        if len(backend_flags) != 1:
            return "wrong_gamescope_backend"
        backend = backend_flags[0]
        if options[backend] != "--backend=openvr" and options[backend:backend + 2] != ["--backend", "openvr"]:
            return "wrong_gamescope_backend"
    elif service == STEAM and "-vrgamepadui" not in args:
        return "missing_steam_vr_ui_argument"
    status = _elf_status(root, expected)
    if status == "not_elf":
        prefix, _, _, _ = root.read_bytes_with_mode(expected, max_bytes=2, prefix_only=True)
        if prefix == b"#!":
            return "unsupported_launcher"
    return status


def _steam_client(root: TwoLayerRoot) -> str:
    native = _elf_status(root, _CLIENT_BINARY)
    if native == "ok_aarch64":
        return "arm64_present"
    if native != "missing":
        return "incompatible"
    lookup = root.resolve(_BOOTSTRAP)
    if lookup.status == "missing":
        return "missing"
    if lookup.status != "file" or lookup.resolved_vpath != _BOOTSTRAP:
        return "incompatible"
    prefix, _, _, _ = root.read_bytes_with_mode(_BOOTSTRAP, max_bytes=5, prefix_only=True)
    if prefix is None or len(prefix) < 5 or not prefix.startswith(b"\x28\xb5\x2f\xfd"):
        return "incompatible"
    return "bootstrap_only"


def inspect_static_launch_graph(
    base_root: Path,
    overlay_root: Path,
    *,
    additional_overlays: tuple[tuple[str, Path], ...] = (),
) -> dict[str, Any]:
    """Validate a system-provided launch graph without consuming owner home data."""
    try:
        root = TwoLayerRoot(
            base_root, overlay_root, additional_overlays=additional_overlays,
            excluded_paths=PRIVATE_TREES, strict=True,
        )
        if any(root.resolve(path).status != "missing" for path in ("run/user", "run/systemd/user")):
            return launch_result("inconclusive", "runtime_unit_tree_present")
        target_status, unit_texts = _effective_unit(root, TARGET)
        edges: dict[str, set[str]] = {name: set() for name in SERVICES}
        if target_status == "ok":
            target_status, _, edges = _directives(unit_texts, target=True)
        if target_status == "ok":
            target_status = _target_edges(root, edges)
        services = {}
        for name in SERVICES:
            status, texts = _effective_unit(root, name)
            if status == "ok":
                status, commands, _ = _directives(texts, target=False)
            if status == "ok":
                status = _service_status(root, name, commands)
            services[name] = status
        vr_payload = {name: _elf_status(root, f"{_VR_BIN}/{name}") for name in ("vrserver", "vrcompositor")}
        client = _steam_client(root)
    except (OSError, SessionAuditError):
        return launch_result("inconclusive", "virtual_root_unreadable_or_budget_exceeded")

    failures = {target_status, *services.values(), *vr_payload.values()} - {"ok", "ok_aarch64"}
    if any(not failure.startswith("unsupported_") for failure in failures) or client in {"missing", "incompatible"}:
        status = "blocked"
    elif failures or client == "bootstrap_only":
        status = "inconclusive"
    else:
        status = "static_launch_contract_satisfied"
    return launch_result(
        status, target={"status": target_status, "edges": {name: sorted(kinds) for name, kinds in edges.items()}},
        services=services, steamvr_binaries=vr_payload, steam_client=client,
    )
