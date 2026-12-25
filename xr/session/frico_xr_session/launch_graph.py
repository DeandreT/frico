# SPDX-License-Identifier: MIT
"""Bounded static contract for the documented Steam Frame user session."""

from __future__ import annotations

import json
from pathlib import Path, PurePosixPath
import posixpath
from typing import Literal, TypedDict, cast

# _elf locates the paired frico package in source-tree use before this import.
from frico._engine import EngineUnavailable, run_engine

from ._elf import _inspect_binary_entry
from ._graphics import GAMESCOPE_OPENVR_MARKERS
from ._paths import SessionAuditError, TwoLayerRoot, _inspect_vpath_entry

TARGET = "gamescope-session.target"
GAMESCOPE = "gamescope-session.service"
STEAMVR = "steamvr.service"
STEAM = "steam.service"
SERVICES = (GAMESCOPE, STEAMVR, STEAM)
PRIVATE_TREES = frozenset({"home", "root", "var/home"})

# Persistent, system-provided user-unit tiers, low to high. No user home/XDG or
# generated/runtime units are loaded by this static contract.
_UNIT_DIRS = (
    "usr/lib/systemd/user",
    "usr/local/lib/systemd/user",
    "usr/share/systemd/user",
    "usr/local/share/systemd/user",
    "etc/systemd/user",
    "etc/xdg/systemd/user",
)
_GAMESCOPE_BINARY = "usr/bin/gamescope"
_VR_BIN = "opt/steamvr/bin/linuxarm64"
_VR_STARTUP = f"{_VR_BIN}/vrstartup"
_CLIENT_BINARY = "usr/lib/steam/steamrtarm64/steam"
_BOOTSTRAP = "usr/lib/steam/steam.tar.zst"
_LAUNCHERS = {GAMESCOPE: _GAMESCOPE_BINARY, STEAMVR: _VR_STARTUP, STEAM: _CLIENT_BINARY}
_ROLES = ("gamescope", "steamvr", "steam")
_MAX_REQUEST = 13 * 1024 * 1024

_Status = Literal["blocked", "inconclusive", "static_launch_contract_satisfied"]
_Findings = dict[str, object]


class _Exec(TypedDict):
    kind: str


class _Candidate(_Exec):
    path: Literal["main", "usr_bin", "bin"]
    argument_status: str


class _Directives(TypedDict):
    status: str
    edges: list[int]
    exec: _Exec


class _ServiceObservation(TypedDict):
    unit: str
    directives: _Directives
    launcher: Literal["not_observed", "non_file", "wrong_path", "matched"]
    payload: str | None
    shebang: bool


class _EdgeObservation(TypedDict, total=False):
    kind: Literal["link", "invalid_directory", "invalid_link"]
    service: int
    edge: Literal["wants", "requires"]


class _Graph(TypedDict):
    target_unit: str
    target: _Directives
    links: list[_EdgeObservation]
    services: list[_ServiceObservation]
    vr_payloads: tuple[str, str]
    client_binary: str
    bootstrap: Literal["not_observed", "missing", "incompatible", "zstd_prefix"]


class _PolicyUnavailable(RuntimeError):
    """The paired engine did not return a valid launch graph response."""


def _policy(inputs: dict[str, object]) -> _Findings:
    try:
        payload = json.dumps(
            {"operation": "evaluate_steam_launch", "inputs": inputs},
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode()
        if len(payload) > _MAX_REQUEST:
            raise _PolicyUnavailable
        reply = run_engine(
            ("--format", "json", "device", "python-v1"),
            payload=payload,
            timeout=15,
            output_limit=4096,
        )
        envelope: object = json.loads(reply.stdout)
    except (EngineUnavailable, ValueError, RecursionError):
        raise _PolicyUnavailable from None
    if (
        reply.returncode == 0
        and isinstance(envelope, dict)
        and envelope.get("protocol") == "frico.assessment.bridge.v1"
        and isinstance(result := envelope.get("result"), dict)
    ):
        return cast("_Findings", result)
    raise _PolicyUnavailable


def _directive_reply(reply: _Findings) -> _Directives:
    status = reply.get("status")
    edges = reply.get("edges")
    command = reply.get("exec")
    if (
        status
        not in (
            "ok",
            "invalid_unit",
            "unsupported_unit_directive",
            "unsupported_dependency_syntax",
            "unsupported_service_directive",
        )
        or not isinstance(edges, list)
        or len(edges) != len(SERVICES)
        or any(type(value) is not int or not 0 <= value <= 3 for value in edges)
        or not isinstance(command, dict)
    ):
        raise _PolicyUnavailable
    kind = command.get("kind")
    if kind == "candidate":
        if command.get("path") not in ("main", "usr_bin", "bin") or command.get(
            "argument_status"
        ) not in ("ok", "wrong_gamescope_backend", "missing_steam_vr_ui_argument"):
            raise _PolicyUnavailable
    elif kind not in ("missing", "multiple", "invalid", "unsupported_launcher"):
        raise _PolicyUnavailable
    return cast("_Directives", reply)


def _directives(texts: list[str], role: str) -> _Directives:
    previous: _Directives = {
        "status": "ok",
        "edges": [0, 0, 0],
        "exec": {"kind": "missing"},
    }
    batch: list[str] = []
    size = 0
    for text in texts:
        encoded_size = len(json.dumps(text, ensure_ascii=False).encode()) + 1
        if batch and size + encoded_size > _MAX_REQUEST - 4096:
            previous = _directive_reply(
                _policy(
                    {
                        "phase": "directives",
                        "unit": role,
                        "previous": previous,
                        "documents": batch,
                    }
                )
            )
            if previous["status"] != "ok":
                return previous
            batch.clear()
            size = 0
        batch.append(text)
        size += encoded_size
    if batch:
        previous = _directive_reply(
            _policy(
                {
                    "phase": "directives",
                    "unit": role,
                    "previous": previous,
                    "documents": batch,
                }
            )
        )
    return previous


def launch_result(status: _Status, issue: str | None = None) -> _Findings:
    """Render an early refusal before a launch graph can be evaluated."""
    return {
        "status": status,
        "passed": status == "static_launch_contract_satisfied",
        "runtime_verified": False,
        "inputs_executed": False,
        "issue": issue,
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
    status, main = "missing", ""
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
        if lookup.status != "dir" or not _in_unit_path(
            lookup.resolved_vpath or "", f"{name}.d"
        ):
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


def _observe_target_edges(root: TwoLayerRoot) -> list[_EdgeObservation]:
    facts: list[_EdgeObservation] = []
    for directory in _UNIT_DIRS:
        for kind in ("wants", "requires"):
            folder = f"{directory}/{TARGET}.{kind}"
            lookup = root.resolve(folder)
            if lookup.status == "missing":
                continue
            resolved = lookup.resolved_vpath
            if (
                lookup.status != "dir"
                or resolved is None
                or not _in_unit_path(resolved, f"{TARGET}.{kind}")
            ):
                return [*facts, {"kind": "invalid_directory"}]
            for index, service in enumerate(SERVICES):
                entry = root.resolve(f"{folder}/{service}")
                if entry.status == "missing":
                    continue
                if entry.status != "file" or not _in_unit_path(
                    entry.resolved_vpath or "", service
                ):
                    return [*facts, {"kind": "invalid_link"}]
                # An ancestor alias is not itself an enablement link.
                _, target, kind_at_entry = root.lstat_link_raw(f"{resolved}/{service}")
                if kind_at_entry != "symlink" or not target:
                    return [*facts, {"kind": "invalid_link"}]
                destination = posixpath.normpath(posixpath.join("/", resolved, target))
                if not _in_unit_path(destination.removeprefix("/"), service):
                    return [*facts, {"kind": "invalid_link"}]
                facts.append({"kind": "link", "service": index, "edge": kind})
    return facts


def _elf_status(root: TwoLayerRoot, path: str) -> str:
    # Check only fixed payload locations; do not read arbitrary symlink destinations.
    lookup = root.resolve(path)
    if lookup.status != "file":
        return lookup.status
    if PurePosixPath(lookup.resolved_vpath or "").parent != PurePosixPath(path).parent:
        return "unsupported_payload_link"
    markers = GAMESCOPE_OPENVR_MARKERS if path == _GAMESCOPE_BINARY else ()
    return _inspect_binary_entry(
        root,
        path,
        require_executable=True,
        require_executable_entry=True,
        required_markers=markers,
    )["status"]


def _observe_service(
    root: TwoLayerRoot, service: str, role: str
) -> _ServiceObservation:
    status, texts = _effective_unit(root, service)
    directives = _directives(texts, role)
    observed: _ServiceObservation = {
        "unit": status,
        "directives": directives,
        "launcher": "not_observed",
        "payload": None,
        "shebang": False,
    }
    if (
        status != "ok"
        or directives["status"] != "ok"
        or directives["exec"]["kind"] != "candidate"
    ):
        return observed
    command = cast("_Candidate", directives["exec"])
    expected = _LAUNCHERS[service]
    name = PurePosixPath(expected).name
    binary = {"main": expected, "usr_bin": f"usr/bin/{name}", "bin": f"bin/{name}"}[
        command["path"]
    ]
    launch = root.resolve(binary)
    if launch.status != "file":
        observed["launcher"] = "non_file"
        return observed
    if launch.resolved_vpath != expected:
        observed["launcher"] = "wrong_path"
        return observed
    observed["launcher"] = "matched"
    if command["argument_status"] == "ok":
        observed["payload"] = _elf_status(root, expected)
        if observed["payload"] == "not_elf":
            prefix, _, _, _ = root.read_bytes_with_mode(
                expected, max_bytes=2, prefix_only=True
            )
            observed["shebang"] = prefix == b"#!"
    return observed


def _observe_bootstrap(
    root: TwoLayerRoot,
) -> Literal["missing", "incompatible", "zstd_prefix"]:
    lookup = root.resolve(_BOOTSTRAP)
    if lookup.status == "missing":
        return "missing"
    if lookup.status != "file" or lookup.resolved_vpath != _BOOTSTRAP:
        return "incompatible"
    prefix, _, _, _ = root.read_bytes_with_mode(
        _BOOTSTRAP, max_bytes=5, prefix_only=True
    )
    if prefix is None or len(prefix) < 5 or not prefix.startswith(b"\x28\xb5\x2f\xfd"):
        return "incompatible"
    return "zstd_prefix"


def _verdict_reply(reply: _Findings) -> _Findings:
    status = reply.get("status")
    target = reply.get("target")
    services = reply.get("services")
    binaries = reply.get("steamvr_binaries")
    if (
        status not in ("blocked", "inconclusive", "static_launch_contract_satisfied")
        or reply.get("passed") is not (status == "static_launch_contract_satisfied")
        or reply.get("runtime_verified") is not False
        or reply.get("inputs_executed") is not False
        or "issue" not in reply
        or reply["issue"] is not None
        or reply.get("steam_client")
        not in ("arm64_present", "bootstrap_only", "missing", "incompatible")
        or not isinstance(target, dict)
        or not isinstance(target.get("status"), str)
        or not isinstance(edges := target.get("edges"), dict)
        or set(edges) != set(SERVICES)
        or any(
            value not in ([], ["requires"], ["wants"], ["requires", "wants"])
            for value in edges.values()
        )
        or not isinstance(services, dict)
        or set(services) != set(SERVICES)
        or not all(isinstance(value, str) for value in services.values())
        or not isinstance(binaries, dict)
        or set(binaries) != {"vrserver", "vrcompositor"}
        or not all(isinstance(value, str) for value in binaries.values())
    ):
        raise _PolicyUnavailable
    return reply


def inspect_static_launch_graph(
    base_root: Path,
    overlay_root: Path,
    *,
    additional_overlays: tuple[tuple[str, Path], ...] = (),
) -> _Findings:
    """Validate a system-provided launch graph without consuming owner home data."""
    try:
        root = TwoLayerRoot(
            base_root,
            overlay_root,
            additional_overlays=additional_overlays,
            excluded_paths=PRIVATE_TREES,
            strict=True,
        )
        if any(
            root.resolve(path).status != "missing"
            for path in ("run/user", "run/systemd/user")
        ):
            return launch_result("inconclusive", "runtime_unit_tree_present")
        target_status, unit_texts = _effective_unit(root, TARGET)
        target = _directives(unit_texts, "target")
        links = (
            _observe_target_edges(root)
            if target_status == target["status"] == "ok"
            else []
        )
        services = [
            _observe_service(root, name, role) for name, role in zip(SERVICES, _ROLES)
        ]
        vrserver = _elf_status(root, f"{_VR_BIN}/vrserver")
        vrcompositor = _elf_status(root, f"{_VR_BIN}/vrcompositor")
        client = _elf_status(root, _CLIENT_BINARY)
        graph: _Graph = {
            "target_unit": target_status,
            "target": target,
            "links": links,
            "services": services,
            "vr_payloads": (vrserver, vrcompositor),
            "client_binary": client,
            "bootstrap": _observe_bootstrap(root)
            if client == "missing"
            else "not_observed",
        }
        return _verdict_reply(_policy({"phase": "verdict", "graph": graph}))
    except (OSError, SessionAuditError):
        return launch_result(
            "inconclusive", "virtual_root_unreadable_or_budget_exceeded"
        )
    except _PolicyUnavailable:
        return launch_result("inconclusive", "rust_launch_policy_unavailable")
