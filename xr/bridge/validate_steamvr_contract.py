#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Validate SteamVR / overpressure PICO 4 runtime contracts and local staging trees.

Checks coherence of the upstream released pico4-monado + pico4-session (+ optional
pico4-basalt) SteamVR/OpenXR runtime files against the real PICO 4 driver contract:
  - openvrpaths.vrpath (requires /usr/share/steamvr-monado registration + /opt/steamvr runtime)
  - steamvr.vrsettings (forcedDriver=monado, driver_monado enabled, Frame hardware drivers disabled)
  - driver.vrdrivermanifest & openxr_monado.json
  - pico4_controller_profile.json (requires all essential PICO 4 controller inputs/poses/haptic)
  - pico4_vrcompositor_bindings.json & pico4_vrlink_bindings.json (including chords)
  - pico4_hmd_profile.json & pico4_hmd_vrcompositor_bindings.json
  - frame-controller-remapping.json
  - Local staging tree ELF64 AArch64 ABI check + stage-only user config materialization
    for Frico's system/ integration (never writes to host configuration; not a package manager).
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import stat
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any

EXPECTED_DRIVER_ROOT = "/usr/share/steamvr-monado"
EXPECTED_STEAMVR_RUNTIME = "/opt/steamvr"
EXPECTED_REMAPPING_SYMLINK_TARGET = "/opt/steamvr/resources/input/default_pico_controller_remapping.json"

# Essential PICO 4 controller input_source entries verified against shipped
# overpressure/packages 2026.12.6 pico4-monado-25.1.0-41 pico4_controller_profile.json.
REQUIRED_CONTROLLER_SOURCES: dict[str, dict[str, Any]] = {
    "/input/system": {"type": "button", "flags": ("click",)},
    "/input/trigger": {"type": "trigger", "flags": ("value", "click", "touch")},
    "/input/joystick": {"type": "joystick", "flags": ("click", "touch")},
    "/input/grip": {"type": "trigger", "flags": ("value", "click")},
    "/input/a": {"type": "button", "side": "right", "flags": ("click", "touch")},
    "/input/b": {"type": "button", "side": "right", "flags": ("click", "touch")},
    "/input/x": {"type": "button", "side": "left", "flags": ("click", "touch")},
    "/input/y": {"type": "button", "side": "left", "flags": ("click", "touch")},
    "/input/menu": {"type": "button", "flags": ("click",)},
    "/output/haptic": {"type": "vibration", "flags": ()},
    "/pose/raw": {"type": "pose", "flags": ()},
    "/pose/aim": {"type": "pose", "flags": ()},
    "/pose/grip": {"type": "pose", "flags": ()},
}

# Allowed non-pose input sources exposed by AddPico4Controls() in driver_monado.
ALLOWED_DRIVER_NON_POSE_SOURCES: set[str] = {
    "/input/system",
    "/input/trigger",
    "/input/joystick",
    "/input/grip",
    "/input/a",
    "/input/b",
    "/input/x",
    "/input/y",
    "/input/menu",
    "/input/pico",
    "/output/haptic",
}

REQUIRED_HMD_SOURCES: dict[str, str] = {
    "/input/volume_up": "button",
    "/input/volume_down": "button",
    "/input/head_control": "button",
    "/pose/raw": "pose",
}

CONFLICTING_FRAME_DRIVERS = (
    "driver_cv",
    "driver_frame_hmd",
    "driver_frame_controller",
)


def _strip_user_prefix(path: str) -> tuple[str | None, str]:
    for role, prefix in (
        ("left", "/user/hand/left"),
        ("right", "/user/hand/right"),
        ("head", "/user/head"),
    ):
        if path.startswith(prefix + "/"):
            return role, path[len(prefix) :]
    return None, path


_MAX_CONFIG_BYTES = 1024 * 1024


def _read_regular_fd_bounded(fd: int, max_bytes: int, label: str) -> bytes:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"{label} is not a regular file")
    if st.st_size > max_bytes:
        raise ValueError(f"{label} exceeds size limit ({st.st_size} bytes)")
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = os.read(fd, min(65536, max_bytes - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds size limit ({max_bytes} bytes)")
        chunks.append(chunk)
    return b"".join(chunks)


def _load_json_safe(path: Path, label: str) -> tuple[Any | None, list[str]]:
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        raw_bytes = _read_regular_fd_bounded(fd, _MAX_CONFIG_BYTES, f"{label}: {path}")
        raw = raw_bytes.decode("utf-8")
    except (OSError, ValueError) as exc:
        return None, [f"{label}: unable to read {path}: {exc}"]
    except UnicodeDecodeError as exc:
        return None, [f"{label}: invalid UTF-8 in {path}: {exc}"]
    finally:
        if fd >= 0:
            os.close(fd)
    try:
        return json.loads(raw), []
    except json.JSONDecodeError as exc:
        return None, [f"{label}: malformed JSON in {path}: {exc}"]


def _is_safe_abs_posix_path(raw: Any) -> bool:
    if not isinstance(raw, str) or not raw.startswith("/") or "\x00" in raw or "\\" in raw:
        return False
    parts = [p for p in raw.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    return True


def validate_openvrpaths(
    doc: Any,
    expected_driver_root: str = EXPECTED_DRIVER_ROOT,
    expected_runtime: str = EXPECTED_STEAMVR_RUNTIME,
    *,
    require_user_dirs: bool = False,
) -> list[str]:
    if not isinstance(doc, dict):
        return ["openvrpaths.vrpath: root JSON value must be an object"]
    errors: list[str] = []
    if doc.get("jsonid") != "vrpathreg":
        errors.append("openvrpaths.vrpath: jsonid must be 'vrpathreg'")
    ver = doc.get("version")
    if type(ver) is not int or ver != 1:
        errors.append("openvrpaths.vrpath: version must be integer 1")

    ext = doc.get("external_drivers")
    if not isinstance(ext, list) or not all(_is_safe_abs_posix_path(p) for p in ext):
        errors.append("openvrpaths.vrpath: external_drivers must be a list of safe absolute paths")
    elif expected_driver_root not in ext:
        errors.append(
            f"openvrpaths.vrpath: external_drivers must register {expected_driver_root!r}"
        )

    runtime = doc.get("runtime")
    if not isinstance(runtime, list) or not all(_is_safe_abs_posix_path(p) for p in runtime):
        errors.append("openvrpaths.vrpath: runtime must be a list of safe absolute paths")
    elif expected_runtime and expected_runtime not in runtime:
        errors.append(
            f"openvrpaths.vrpath: runtime must include {expected_runtime!r}"
        )

    for key in ("config", "log"):
        if key in doc or require_user_dirs:
            vals = doc.get(key)
            if not isinstance(vals, list) or not vals or not all(_is_safe_abs_posix_path(p) for p in vals):
                errors.append(f"openvrpaths.vrpath: {key} must be a non-empty list of safe absolute paths")
    return errors


def validate_steamvr_settings(
    doc: Any,
    *,
    require_runtime_flags: bool = True,
) -> list[str]:
    if not isinstance(doc, dict):
        return ["steamvr.vrsettings: root JSON value must be an object"]
    errors: list[str] = []
    if doc.get("jsonid") != "vrsettings":
        errors.append("steamvr.vrsettings: jsonid must be 'vrsettings'")

    steamvr = doc.get("steamvr")
    if not isinstance(steamvr, dict):
        errors.append("steamvr.vrsettings: missing or non-object 'steamvr' section")
    else:
        forced = steamvr.get("forcedDriver")
        if forced != "monado":
            errors.append("steamvr.vrsettings: steamvr.forcedDriver must be 'monado'")
        if "enableLinuxVulkanAsync" in steamvr or require_runtime_flags:
            if steamvr.get("enableLinuxVulkanAsync") is not True:
                errors.append(
                    "steamvr.vrsettings: steamvr.enableLinuxVulkanAsync must be true (required for Turnip compute queue)"
                )
        if "activateMultipleDrivers" in steamvr or require_runtime_flags:
            if steamvr.get("activateMultipleDrivers") is not False:
                errors.append("steamvr.vrsettings: steamvr.activateMultipleDrivers must be false")

    monado_sec = doc.get("driver_monado")
    if not isinstance(monado_sec, dict) or monado_sec.get("enable") is not True:
        errors.append("steamvr.vrsettings: driver_monado.enable must be true")

    for drv in CONFLICTING_FRAME_DRIVERS:
        drv_sec = doc.get(drv)
        if not isinstance(drv_sec, dict) or drv_sec.get("enable") is not False:
            errors.append(
                f"steamvr.vrsettings: conflicting Steam Frame driver {drv}.enable must be false"
            )
    return errors


def validate_driver_manifest(doc: Any) -> list[str]:
    if not isinstance(doc, dict):
        return ["driver.vrdrivermanifest: root JSON value must be an object"]
    errors: list[str] = []
    if doc.get("name") != "monado":
        errors.append(f"driver.vrdrivermanifest: expected name 'monado', got {doc.get('name')!r}")
    if doc.get("resourceOnly") is not False:
        errors.append("driver.vrdrivermanifest: resourceOnly must be false for active driver_monado.so")
    return errors


def validate_openxr_manifest(doc: Any) -> list[str]:
    if not isinstance(doc, dict):
        return ["openxr_monado.json: root JSON value must be an object"]
    errors: list[str] = []
    if doc.get("file_format_version") != "1.0.0":
        errors.append(
            f"openxr_monado.json: expected file_format_version '1.0.0', got {doc.get('file_format_version')!r}"
        )
    rt = doc.get("runtime")
    if not isinstance(rt, dict):
        errors.append("openxr_monado.json: missing or non-object 'runtime' section")
    else:
        lib_path = rt.get("library_path")
        if not isinstance(lib_path, str) or not lib_path.endswith("libopenxr_monado.so"):
            errors.append(
                f"openxr_monado.json: runtime.library_path must end with 'libopenxr_monado.so', got {lib_path!r}"
            )
    return errors


def validate_controller_profile(profile: Any) -> list[str]:
    if not isinstance(profile, dict):
        return ["controller_profile: root JSON value must be an object"]
    errors: list[str] = []
    if profile.get("jsonid") != "input_profile":
        errors.append("controller_profile: jsonid must be 'input_profile'")
    if profile.get("controller_type") != "pico_controller":
        errors.append(
            f"controller_profile: controller_type expected 'pico_controller', got {profile.get('controller_type')!r}"
        )
    if profile.get("device_class") not in (None, "TrackedDeviceClass_Controller"):
        errors.append(
            f"controller_profile: unexpected device_class {profile.get('device_class')!r}"
        )

    sources = profile.get("input_source")
    if not isinstance(sources, dict) or not sources:
        errors.append("controller_profile: input_source must be a non-empty object")
        return errors

    # Require all essential PICO 4 controller inputs, output, and poses.
    for req_path, spec in REQUIRED_CONTROLLER_SOURCES.items():
        entry = sources.get(req_path)
        if not isinstance(entry, dict):
            errors.append(f"controller_profile: missing required input_source {req_path!r}")
            continue
        if entry.get("type") != spec["type"]:
            errors.append(
                f"controller_profile: {req_path!r} expected type {spec['type']!r}, got {entry.get('type')!r}"
            )
        req_side = spec.get("side")
        if req_side is not None and entry.get("side") != req_side:
            errors.append(
                f"controller_profile: {req_path!r} expected side {req_side!r}, got {entry.get('side')!r}"
            )
        for flag in spec["flags"]:
            if entry.get(flag) is not True:
                errors.append(f"controller_profile: {req_path!r} must enable {flag!r}: true")

    # Reject unknown non-pose sources or inverted hand metadata.
    for src_path, meta in sources.items():
        if not isinstance(meta, dict):
            errors.append(f"controller_profile: entry {src_path!r} must be an object")
            continue
        if src_path.startswith("/pose/"):
            continue
        if src_path not in ALLOWED_DRIVER_NON_POSE_SOURCES:
            errors.append(f"controller_profile: input_source {src_path!r} is not exposed by driver")
            continue
        side = meta.get("side")
        if side == "left" and src_path in ("/input/a", "/input/b"):
            errors.append(f"controller_profile: {src_path} marked left but belongs to right hand")
        if side == "right" and src_path in ("/input/x", "/input/y"):
            errors.append(f"controller_profile: {src_path} marked right but belongs to left hand")
    return errors


def validate_hmd_profile(profile: Any) -> list[str]:
    if not isinstance(profile, dict):
        return ["hmd_profile: root JSON value must be an object"]
    errors: list[str] = []
    if profile.get("jsonid") != "input_profile":
        errors.append("hmd_profile: jsonid must be 'input_profile'")
    if profile.get("controller_type") != "pico4_hmd":
        errors.append(
            f"hmd_profile: controller_type expected 'pico4_hmd', got {profile.get('controller_type')!r}"
        )
    sources = profile.get("input_source")
    if not isinstance(sources, dict) or not sources:
        errors.append("hmd_profile: input_source must be a non-empty object")
        return errors
    for req_path, req_type in REQUIRED_HMD_SOURCES.items():
        entry = sources.get(req_path)
        if not isinstance(entry, dict) or entry.get("type") != req_type:
            errors.append(f"hmd_profile: missing or invalid required source {req_path!r} (type={req_type!r})")
    return errors


def validate_bindings(profile: Any, bindings: Any, label: str = "bindings") -> list[str]:
    if not isinstance(profile, dict) or not isinstance(profile.get("input_source"), dict):
        return [f"{label}: valid profile with input_source object is required"]
    if not isinstance(bindings, dict):
        return [f"{label}: root JSON value must be an object"]

    errors: list[str] = []
    sources = profile["input_source"]
    if bindings.get("controller_type") != profile.get("controller_type"):
        errors.append(
            f"{label}: controller_type {bindings.get('controller_type')!r} != profile {profile.get('controller_type')!r}"
        )
    action_sets = bindings.get("bindings")
    if not isinstance(action_sets, dict) or not action_sets:
        errors.append(f"{label}: missing or empty 'bindings' object")
        return errors

    for set_name, set_body in action_sets.items():
        if not isinstance(set_body, dict):
            errors.append(f"{label}[{set_name}]: action set entry must be an object")
            continue
        for section in ("sources", "poses", "haptics"):
            items = set_body.get(section, [])
            if not isinstance(items, list):
                errors.append(f"{label}[{set_name}].{section}: expected list")
                continue
            for entry in items:
                if not isinstance(entry, dict) or not isinstance(entry.get("path"), str):
                    errors.append(f"{label}[{set_name}].{section}: entry missing string 'path'")
                    continue
                raw_path = entry["path"]
                role, rel = _strip_user_prefix(raw_path)
                if rel not in sources:
                    errors.append(
                        f"{label}[{set_name}].{section}: path {raw_path!r} ({rel!r}) absent from profile"
                    )
                elif role in ("left", "right") and isinstance(sources[rel], dict):
                    declared_side = sources[rel].get("side")
                    if declared_side is not None and declared_side != role:
                        errors.append(
                            f"{label}[{set_name}].{section}: path {raw_path!r} violates side={declared_side!r}"
                        )

        chords = set_body.get("chords", [])
        if not isinstance(chords, list):
            errors.append(f"{label}[{set_name}].chords: expected list")
            continue
        for chord in chords:
            if not isinstance(chord, dict) or not isinstance(chord.get("inputs"), list):
                errors.append(f"{label}[{set_name}].chords: malformed chord entry")
                continue
            for pair in chord["inputs"]:
                if not isinstance(pair, list) or not pair or not isinstance(pair[0], str):
                    errors.append(f"{label}[{set_name}].chords: malformed chord input pair")
                    continue
                role, rel = _strip_user_prefix(pair[0])
                if rel not in sources:
                    errors.append(
                        f"{label}[{set_name}].chords: path {pair[0]!r} ({rel!r}) absent from profile"
                    )
                elif role in ("left", "right") and isinstance(sources[rel], dict):
                    declared_side = sources[rel].get("side")
                    if declared_side is not None and declared_side != role:
                        errors.append(
                            f"{label}[{set_name}].chords: path {pair[0]!r} violates side={declared_side!r}"
                        )
    return errors


def validate_remapping(profile: Any, remapping: Any) -> list[str]:
    if not isinstance(profile, dict) or not isinstance(profile.get("input_source"), dict):
        return ["remapping: valid profile with input_source object is required"]
    if not isinstance(remapping, dict):
        return ["remapping: root JSON value must be an object"]
    errors: list[str] = []
    sources = profile["input_source"]
    if remapping.get("from_controller_type") != "frame_controller":
        errors.append("remapping: expected from_controller_type == 'frame_controller'")
    entries = remapping.get("autoremappings")
    if not isinstance(entries, list) or not entries:
        errors.append("remapping: autoremappings must be a non-empty list")
        return errors
    for item in entries:
        if not isinstance(item, dict):
            errors.append("remapping: entry must be an object")
            continue
        from_path = item.get("from")
        if not isinstance(from_path, str) or not from_path.startswith("/") or "\x00" in from_path:
            errors.append("remapping: entry missing valid string 'from' path")
        to_path = item.get("to")
        if not isinstance(to_path, str) or not to_path.startswith("/") or "\x00" in to_path:
            errors.append("remapping: entry missing valid string 'to' path")
            continue
        role, rel = _strip_user_prefix(to_path)
        if rel not in sources:
            errors.append(f"remapping: target {to_path!r} ({rel!r}) absent from controller_profile")
        elif role in ("left", "right") and isinstance(sources[rel], dict):
            declared_side = sources[rel].get("side")
            if declared_side is not None and declared_side != role:
                errors.append(f"remapping: target {to_path!r} violates side={declared_side!r}")
    return errors


def validate_remapping_collection(profile: Any, doc: Any) -> dict[str, Any]:
    """Validate SteamVR ``default_pico_controller_remapping.json`` multi-layout structure and Frame merge.

    Requires a non-empty ``layouts`` array of valid controller layout objects (rejecting empty ``{}``
    and flat single-layout JSON). Enforces full ``validate_remapping()`` checks on every
    ``frame_controller`` layout and enforces known-source hand/side constraints on other layouts
    without overconstraining unrelated SteamVR controller types.
    """
    errors: list[str] = []
    frame_errors: list[str] = []
    controller_types: list[str] = []
    frame_layouts: list[dict[str, Any]] = []

    if not isinstance(profile, dict) or not isinstance(profile.get("input_source"), dict):
        return {
            "valid_schema": False,
            "layout_count": 0,
            "controller_types": [],
            "frame_controller_found": False,
            "frame_controller_valid": False,
            "errors": ["remapping_collection: valid controller_profile with input_source object is required"],
            "frame_errors": [],
        }

    if not isinstance(doc, dict):
        return {
            "valid_schema": False,
            "layout_count": 0,
            "controller_types": [],
            "frame_controller_found": False,
            "frame_controller_valid": False,
            "errors": ["remapping_collection: root JSON value must be an object"],
            "frame_errors": [],
        }

    layouts = doc.get("layouts")
    if not isinstance(layouts, list) or not layouts:
        return {
            "valid_schema": False,
            "layout_count": 0,
            "controller_types": [],
            "frame_controller_found": False,
            "frame_controller_valid": False,
            "errors": ["remapping_collection: 'layouts' must be a non-empty array of layout objects"],
            "frame_errors": [],
        }

    sources = profile["input_source"]
    for idx, layout in enumerate(layouts):
        if not isinstance(layout, dict):
            errors.append(f"remapping_collection: layouts[{idx}] must be a JSON object")
            continue
        ctype = layout.get("from_controller_type")
        if not isinstance(ctype, str) or not ctype.strip() or "\x00" in ctype:
            errors.append(f"remapping_collection: layouts[{idx}] missing non-empty string 'from_controller_type'")
            continue
        controller_types.append(ctype)

        if ctype == "frame_controller":
            frame_layouts.append(layout)
            frame_errors.extend(validate_remapping(profile, layout))
            continue

        auto = layout.get("autoremappings")
        if auto is not None:
            if not isinstance(auto, list):
                errors.append(f"remapping_collection: layouts[{idx}] ({ctype}) 'autoremappings' must be a list")
                continue
            for m_idx, item in enumerate(auto):
                if not isinstance(item, dict):
                    errors.append(
                        f"remapping_collection: layouts[{idx}] ({ctype}) autoremappings[{m_idx}] must be an object"
                    )
                    continue
                if "from" in item and (not isinstance(item["from"], str) or not item["from"].strip()):
                    errors.append(
                        f"remapping_collection: layouts[{idx}] ({ctype}) autoremappings[{m_idx}] has invalid 'from'"
                    )
                if "to" in item:
                    to_val = item["to"]
                    if not isinstance(to_val, str) or not to_val.strip():
                        errors.append(
                            f"remapping_collection: layouts[{idx}] ({ctype}) autoremappings[{m_idx}] has invalid 'to'"
                        )
                        continue
                    role, rel = _strip_user_prefix(to_val)
                    if role in ("left", "right") and rel in sources and isinstance(sources[rel], dict):
                        declared_side = sources[rel].get("side")
                        if declared_side is not None and declared_side != role:
                            errors.append(
                                f"remapping_collection: layouts[{idx}] ({ctype}) target {to_val!r} "
                                f"violates side={declared_side!r}"
                            )

    if len(frame_layouts) > 1:
        frame_errors.append("remapping_collection: duplicate 'frame_controller' layout entries found")

    valid_schema = len(errors) == 0
    frame_found = len(frame_layouts) >= 1
    frame_valid = valid_schema and frame_found and len(frame_errors) == 0
    return {
        "valid_schema": valid_schema,
        "layout_count": len(layouts),
        "controller_types": controller_types,
        "frame_controller_found": frame_found,
        "frame_controller_valid": frame_valid,
        "errors": errors,
        "frame_errors": frame_errors,
    }


def inspect_elf_aarch64_so(path: Path) -> list[str]:
    """Verify ELF64 little-endian AArch64 shared object header without external binaries."""
    fd = -1
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return [f"elf: {path} is not a regular file"]
        hdr = os.read(fd, 24)
    except OSError as exc:
        return [f"elf: cannot read {path}: {exc}"]
    finally:
        if fd >= 0:
            os.close(fd)
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return [f"elf: {path} is not an ELF file"]
    ei_class, ei_data = hdr[4], hdr[5]
    e_type, e_machine = struct.unpack("<HH", hdr[16:20])
    errors: list[str] = []
    if ei_class != 2:
        errors.append(f"elf: {path} expected ELF64 (class=2), got {ei_class}")
    if ei_data != 1:
        errors.append(f"elf: {path} expected little-endian (data=1), got {ei_data}")
    if e_type != 3:  # ET_DYN
        errors.append(f"elf: {path} expected ET_DYN shared object (type=3), got {e_type}")
    if e_machine != 183:  # EM_AARCH64
        errors.append(f"elf: {path} expected EM_AARCH64 (machine=183), got {e_machine}")
    return errors


_FORBIDDEN_STAGE_ROOTS: frozenset[Path] = frozenset(
    Path(p)
    for p in (
        "/",
        "/bin",
        "/boot",
        "/dev",
        "/etc",
        "/home",
        "/lib",
        "/lib64",
        "/opt",
        "/proc",
        "/root",
        "/run",
        "/sbin",
        "/sys",
        "/tmp",
        "/usr",
        "/var",
    )
)

_FORBIDDEN_STAGE_ANCESTORS: tuple[Path, ...] = tuple(
    Path(p) for p in ("/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr")
)


def _validate_rel_parts(rel: str, label: str) -> tuple[str, ...]:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel or rel.startswith("/"):
        raise ValueError(f"{label} must be a safe non-empty relative path, got {rel!r}")
    parts = tuple(rel.split("/"))
    if any(p in ("", ".", "..") for p in parts):
        raise ValueError(f"{label} contains unsafe path segment: {rel!r}")
    return parts


def _validate_private_stage_root(stage_root: Path) -> Path:
    raw = str(stage_root)
    if not raw or "\x00" in raw:
        raise ValueError(f"invalid stage_root: {raw!r}")
    try:
        st = os.lstat(stage_root)
    except OSError as exc:
        raise ValueError(f"stage_root is not accessible ({stage_root}): {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"refusing symlink stage_root: {stage_root}")
    if not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"stage_root is not a directory: {stage_root}")

    root_resolved = stage_root.resolve(strict=True)
    if root_resolved in _FORBIDDEN_STAGE_ROOTS:
        raise ValueError(f"refusing live or system root as stage_root: {root_resolved}")
    for anc in _FORBIDDEN_STAGE_ANCESTORS:
        if anc in root_resolved.parents:
            raise ValueError(f"refusing stage_root inside system tree {anc}: {root_resolved}")

    try:
        live_home = Path.home().resolve()
    except RuntimeError:
        live_home = None
    if live_home is not None:
        if root_resolved == live_home:
            raise ValueError(f"refusing live user home as stage_root: {root_resolved}")
        for sub in (live_home / ".config", live_home / ".local"):
            if root_resolved == sub or sub in root_resolved.parents:
                raise ValueError(f"refusing stage_root inside live user config tree: {root_resolved}")

    return root_resolved


def _read_json_nofollow(root_fd: int, rel_parts: tuple[str, ...], label: str) -> tuple[Any | None, list[str]]:
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for part in rel_parts[:-1]:
            cur_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            opened.append(cur_fd)
        file_fd = os.open(rel_parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=cur_fd)
        opened.append(file_fd)
        raw_bytes = _read_regular_fd_bounded(file_fd, _MAX_CONFIG_BYTES, f"{label}: {'/'.join(rel_parts)}")
        text = raw_bytes.decode("utf-8")
    except (OSError, ValueError) as exc:
        return None, [f"{label}: unable to safely read {'/'.join(rel_parts)}: {exc}"]
    except UnicodeDecodeError as exc:
        return None, [f"{label}: invalid UTF-8 in {'/'.join(rel_parts)}: {exc}"]
    finally:
        for fd in reversed(opened):
            os.close(fd)
    try:
        return json.loads(text), []
    except json.JSONDecodeError as exc:
        return None, [f"{label}: malformed JSON in {'/'.join(rel_parts)}: {exc}"]


def _preflight_fresh_target(root_fd: int, rel_parts: tuple[str, ...]) -> None:
    """Verify no ancestor is a symlink/non-dir and the final target does not already exist."""
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for idx, part in enumerate(rel_parts[:-1]):
            try:
                st = os.lstat(part, dir_fd=cur_fd)
            except FileNotFoundError:
                return
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(
                    f"refusing unsafe symlink ancestor in destination path: {'/'.join(rel_parts[: idx + 1])}"
                )
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError(
                    f"refusing non-directory ancestor in destination path: {'/'.join(rel_parts[: idx + 1])}"
                )
            cur_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            opened.append(cur_fd)

        try:
            os.lstat(rel_parts[-1], dir_fd=cur_fd)
        except FileNotFoundError:
            return
        raise ValueError(
            f"refusing to overwrite existing destination {'/'.join(rel_parts)}; "
            "stage_steamvr_user_config writes fresh configs into a fresh private user tree only"
        )
    except OSError as exc:
        raise ValueError(f"destination preflight failed for {'/'.join(rel_parts)}: {exc}") from exc
    finally:
        for fd in reversed(opened):
            os.close(fd)


def _write_fresh_json_nofollow(root_fd: int, rel_parts: tuple[str, ...], doc: dict[str, Any]) -> None:
    """Create missing directories without following symlinks and write a fresh file via O_CREAT|O_EXCL|O_NOFOLLOW."""
    payload = (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for idx, part in enumerate(rel_parts[:-1]):
            try:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            try:
                cur_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            except OSError as exc:
                raise ValueError(
                    f"refusing unsafe destination directory {'/'.join(rel_parts[: idx + 1])}: {exc}"
                ) from exc
            opened.append(cur_fd)

        try:
            file_fd = os.open(
                rel_parts[-1],
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                0o644,
                dir_fd=cur_fd,
            )
        except OSError as exc:
            raise ValueError(f"refusing to create {'/'.join(rel_parts)}: {exc}") from exc
        opened.append(file_fd)

        view = memoryview(payload)
        written = 0
        while written < len(view):
            n = os.write(file_fd, view[written:])
            if n <= 0:
                raise ValueError(f"short write while staging {'/'.join(rel_parts)}")
            written += n
        os.fchmod(file_fd, 0o644)
    finally:
        for fd in reversed(opened):
            os.close(fd)


def stage_steamvr_user_config(stage_root: Path, user_home_rel: str = "home/steamos") -> dict[str, str]:
    """Write fresh validated pico4-session user configs into a fresh private user tree.

    Fail-closed safety guarantees:
      - Rejects host root (/), system trees, live user $HOME, and symlinked stage_root.
      - Reads and strictly validates usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings}
        without following symlinks before performing any destination checks or writes.
      - Refuses any symlink or non-directory ancestor under stage_root (including under
        .config or .local) and refuses any pre-existing destination file (valid, malformed,
        or dangling symlink) so existing owner data is never modified or overwritten.
      - Creates fresh destination files exclusively via O_CREAT | O_EXCL | O_NOFOLLOW (0644).
    """
    root_resolved = _validate_private_stage_root(stage_root)
    home_parts = _validate_rel_parts(user_home_rel, "user_home_rel")

    dst_vrpath_parts = home_parts + (".config", "openvr", "openvrpaths.vrpath")
    dst_vrsettings_parts = home_parts + (".local", "share", "Steam", "config", "steamvr.vrsettings")

    try:
        root_fd = os.open(root_resolved, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        raise ValueError(f"unable to open stage_root safely ({root_resolved}): {exc}") from exc

    try:
        # 1. Read and validate both source configs before touching any destination path.
        vrpath_doc, errs = _read_json_nofollow(
            root_fd, ("usr", "share", "pico4", "openvrpaths.vrpath"), "openvrpaths.vrpath"
        )
        if not errs:
            errs.extend(validate_openvrpaths(vrpath_doc, require_user_dirs=True))

        vrsettings_doc, s_errs = _read_json_nofollow(
            root_fd, ("usr", "share", "pico4", "steamvr.vrsettings"), "steamvr.vrsettings"
        )
        if not s_errs:
            s_errs.extend(validate_steamvr_settings(vrsettings_doc, require_runtime_flags=True))
        errs.extend(s_errs)
        if errs:
            raise ValueError("refusing to stage invalid SteamVR configs: " + "; ".join(errs))

        assert isinstance(vrpath_doc, dict)
        assert isinstance(vrsettings_doc, dict)

        # 2. Preflight BOTH destinations completely before creating ANY directory or file.
        _preflight_fresh_target(root_fd, dst_vrpath_parts)
        _preflight_fresh_target(root_fd, dst_vrsettings_parts)

        # 3. Write fresh configs exclusively (never overwrites or follows symlinks).
        _write_fresh_json_nofollow(root_fd, dst_vrpath_parts, vrpath_doc)
        _write_fresh_json_nofollow(root_fd, dst_vrsettings_parts, vrsettings_doc)
    finally:
        os.close(root_fd)

    return {
        "openvrpaths": str(root_resolved.joinpath(*dst_vrpath_parts)),
        "steamvr_vrsettings": str(root_resolved.joinpath(*dst_vrsettings_parts)),
    }


def validate_staged_root(stage_root: Path) -> tuple[list[str], dict[str, Any]]:
    """Validate an already-unpacked local staging tree containing pico4-monado + pico4-session."""
    root = stage_root.resolve()
    errors: list[str] = []
    notes: dict[str, Any] = {
        "stage_root": str(root),
        "optional_basalt_present": False,
        "external_dependencies": [
            "Valve deckard-steamvr-rel (/opt/steamvr, incl. default_pico_controller_remapping.json)",
            "Owner-only stock calibration (/usr/share/qcom/pico4/calibration/*) & DSP/GPU firmware",
            "Target ARM64 shared libs: opencv 4.12 (libopencv_core/imgcodecs.so.412), vulkan-icd-loader, libusb, libudev, systemd-libs, libdrm, wayland",
        ],
    }

    driver_so = root / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
    openxr_so = root / "usr/lib/libopenxr_monado.so"
    errors.extend(inspect_elf_aarch64_so(driver_so))
    errors.extend(inspect_elf_aarch64_so(openxr_so))

    drv_manifest, e = _load_json_safe(
        root / "usr/share/steamvr-monado/driver.vrdrivermanifest", "driver.vrdrivermanifest"
    )
    errors.extend(e or validate_driver_manifest(drv_manifest))

    oxr_manifest, e = _load_json_safe(
        root / "usr/share/openxr/1/openxr_monado.json", "openxr_monado.json"
    )
    errors.extend(e or validate_openxr_manifest(oxr_manifest))

    active_oxr = root / "etc/openxr/1/active_runtime.json"
    if not active_oxr.is_symlink():
        errors.append("etc/openxr/1/active_runtime.json: expected symlink to /usr/share/openxr/1/openxr_monado.json")
    elif os.readlink(active_oxr) != "/usr/share/openxr/1/openxr_monado.json":
        errors.append(
            f"etc/openxr/1/active_runtime.json: unexpected symlink target {os.readlink(active_oxr)!r}"
        )

    remap_link = root / "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json"
    if not remap_link.is_symlink():
        errors.append(
            "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json: expected symlink"
        )
    elif os.readlink(remap_link) != EXPECTED_REMAPPING_SYMLINK_TARGET:
        errors.append(
            f"default_pico_controller_remapping.json: expected target {EXPECTED_REMAPPING_SYMLINK_TARGET!r}, "
            f"got {os.readlink(remap_link)!r}"
        )

    # Ensure no proprietary stock render models leaked into the open staging tree.
    rendermodels = root / "usr/share/steamvr-monado/resources/rendermodels"
    if rendermodels.exists() and any(rendermodels.glob("pico4_controller_*")):
        errors.append("proprietary stock controller render models must not be bundled in open stage")

    vrpath_doc, e = _load_json_safe(root / "usr/share/pico4/openvrpaths.vrpath", "openvrpaths.vrpath")
    errors.extend(e or validate_openvrpaths(vrpath_doc, require_user_dirs=True))

    vrsettings_doc, e = _load_json_safe(
        root / "usr/share/pico4/steamvr.vrsettings", "steamvr.vrsettings"
    )
    errors.extend(e or validate_steamvr_settings(vrsettings_doc, require_runtime_flags=True))

    ctrl_prof, e = _load_json_safe(
        root / "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
        "pico4_controller_profile.json",
    )
    errors.extend(e or validate_controller_profile(ctrl_prof))

    if ctrl_prof is not None and not e:
        for bname in ("pico4_vrcompositor_bindings.json", "pico4_vrlink_bindings.json"):
            bdoc, be = _load_json_safe(
                root / "usr/share/steamvr-monado/resources/input" / bname, bname
            )
            errors.extend(be or validate_bindings(ctrl_prof, bdoc, label=bname))

        remap_doc, re_errs = _load_json_safe(
            root / "usr/share/pico4/frame-controller-remapping.json",
            "frame-controller-remapping.json",
        )
        errors.extend(re_errs or validate_remapping(ctrl_prof, remap_doc))

    hmd_prof, e = _load_json_safe(
        root / "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
        "pico4_hmd_profile.json",
    )
    errors.extend(e or validate_hmd_profile(hmd_prof))
    if hmd_prof is not None and not e:
        hmd_bind, hbe = _load_json_safe(
            root / "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
            "pico4_hmd_vrcompositor_bindings.json",
        )
        errors.extend(hbe or validate_bindings(hmd_prof, hmd_bind, label="pico4_hmd_vrcompositor_bindings"))

    basalt_so = root / "usr/lib/libbasalt.so.2.0.1"
    if basalt_so.exists():
        notes["optional_basalt_present"] = True
        errors.extend(inspect_elf_aarch64_so(basalt_so))
        if not (root / "usr/share/pico4-basalt/pico4-vio.json").is_file():
            errors.append("pico4-basalt present but usr/share/pico4-basalt/pico4-vio.json missing")

    return errors, notes


def run_self_test(fixture_dir: Path | None = None) -> int:
    # 1. Negative regression tests (strictly catch real misconfigurations and malformed inputs)
    assert validate_openvrpaths(
        {"jsonid": "vrpathreg", "version": 1, "external_drivers": ["/unrelated/driver"], "runtime": ["/opt/steamvr"]}
    ), "must reject /unrelated/driver without /usr/share/steamvr-monado"

    assert validate_openvrpaths(
        {"jsonid": "vrpathreg", "version": 1, "external_drivers": ["/usr/share/steamvr-monado"]}
    ), "must reject openvrpaths missing runtime"

    assert validate_openvrpaths(["not", "a", "dict"]), "must reject non-dict openvrpaths cleanly"

    assert validate_controller_profile(
        {"jsonid": "input_profile", "controller_type": "pico_controller", "input_source": {}}
    ), "must reject empty input_source profile"

    assert validate_controller_profile(
        {
            "jsonid": "input_profile",
            "controller_type": "pico_controller",
            "input_source": {"/input/trigger": {"type": "trigger", "value": True, "click": True, "touch": True}},
        }
    ), "must reject incomplete controller profile missing essential PICO 4 inputs"

    assert validate_steamvr_settings(None), "must handle None settings cleanly"
    assert validate_steamvr_settings({"jsonid": "vrsettings", "steamvr": None, "driver_monado": True}), (
        "must handle malformed nested settings cleanly without AttributeError"
    )
    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {"forcedDriver": "monado"},
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": True},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        }
    ), "must reject conflicting driver_cv enabled"

    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {"forcedDriver": "monado", "enableLinuxVulkanAsync": False, "activateMultipleDrivers": False},
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": False},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        }
    ), "must reject explicit enableLinuxVulkanAsync=false"

    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {"forcedDriver": "monado", "enableLinuxVulkanAsync": True, "activateMultipleDrivers": True},
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": False},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        }
    ), "must reject explicit activateMultipleDrivers=true"

    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {"forcedDriver": "monado"},
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": False},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        },
        require_runtime_flags=True,
    ), "must reject missing enableLinuxVulkanAsync/activateMultipleDrivers when require_runtime_flags=True"

    assert validate_openvrpaths(
        {
            "jsonid": "vrpathreg",
            "version": 1,
            "external_drivers": ["/usr/share/steamvr-monado"],
            "runtime": ["/opt/steamvr"],
        },
        require_user_dirs=True,
    ), "must reject missing config/log when require_user_dirs=True"

    assert validate_openvrpaths(
        {
            "jsonid": "vrpathreg",
            "version": 1,
            "external_drivers": ["/usr/share/steamvr-monado"],
            "runtime": ["/opt/steamvr"],
            "config": ["/home/steamos/../../etc"],
            "log": ["/home/steamos/.local/share/Steam/logs"],
        },
        require_user_dirs=True,
    ), "must reject parent traversal in openvrpaths config"

    # 2. If pinned 2026.12.6 JSON fixtures are provided, validate every single real file + staging helper
    if fixture_dir is not None:
        vrpath_doc, e = _load_json_safe(fixture_dir / "openvrpaths.vrpath", "openvrpaths.vrpath")
        assert not e and not validate_openvrpaths(vrpath_doc, require_user_dirs=True), (
            f"pinned openvrpaths failed: {e or validate_openvrpaths(vrpath_doc, require_user_dirs=True)}"
        )

        vrset_doc, e = _load_json_safe(fixture_dir / "steamvr.vrsettings", "steamvr.vrsettings")
        assert not e and not validate_steamvr_settings(vrset_doc, require_runtime_flags=True), (
            "pinned steamvr.vrsettings failed"
        )

        drv_doc, e = _load_json_safe(fixture_dir / "driver.vrdrivermanifest", "driver.vrdrivermanifest")
        assert not e and not validate_driver_manifest(drv_doc), "pinned driver.vrdrivermanifest failed"

        oxr_doc, e = _load_json_safe(fixture_dir / "openxr_monado.json", "openxr_monado.json")
        assert not e and not validate_openxr_manifest(oxr_doc), "pinned openxr_monado.json failed"

        ctrl_doc, e = _load_json_safe(fixture_dir / "pico4_controller_profile.json", "pico4_controller_profile.json")
        assert not e and not validate_controller_profile(ctrl_doc), f"pinned controller profile failed: {validate_controller_profile(ctrl_doc)}"

        for bname in ("pico4_vrcompositor_bindings.json", "pico4_vrlink_bindings.json"):
            bdoc, be = _load_json_safe(fixture_dir / bname, bname)
            assert not be and not validate_bindings(ctrl_doc, bdoc, label=bname), f"pinned {bname} failed"

        remap_doc, re_errs = _load_json_safe(
            fixture_dir / "frame-controller-remapping.json", "frame-controller-remapping.json"
        )
        assert not re_errs and not validate_remapping(ctrl_doc, remap_doc), "pinned remapping failed"

        hmd_doc, e = _load_json_safe(fixture_dir / "pico4_hmd_profile.json", "pico4_hmd_profile.json")
        assert not e and not validate_hmd_profile(hmd_doc), "pinned hmd profile failed"

        hmd_bind, e = _load_json_safe(
            fixture_dir / "pico4_hmd_vrcompositor_bindings.json", "pico4_hmd_vrcompositor_bindings.json"
        )
        assert not e and not validate_bindings(hmd_doc, hmd_bind, label="pico4_hmd_vrcompositor_bindings"), (
            "pinned hmd bindings failed"
        )

        # Negative checks against the real pinned profile (wrong hand, undeclared chord, bad remap)
        bad_bindings = {
            "controller_type": "pico_controller",
            "bindings": {"/actions/test": {"sources": [{"path": "/user/hand/left/input/a"}]}},
        }
        assert validate_bindings(ctrl_doc, bad_bindings), "must reject left-hand /input/a"

        bad_chord = {
            "controller_type": "pico_controller",
            "bindings": {
                "/actions/test": {
                    "chords": [{"inputs": [["/user/hand/left/input/nonexistent", "click"]]}]
                }
            },
        }
        assert validate_bindings(ctrl_doc, bad_chord), "must reject undeclared chord input"

        bad_remap = {
            "from_controller_type": "frame_controller",
            "autoremappings": [
                {"from": "/user/hand/right/input/thumbstick", "to": "/user/hand/right/input/thumbstick"}
            ],
        }
        assert validate_remapping(ctrl_doc, bad_remap), "must reject undeclared /input/thumbstick target"

        # Multi-layout default_pico_controller_remapping.json contract regressions
        assert not validate_remapping_collection(ctrl_doc, {})["valid_schema"], "must reject empty {}"
        assert not validate_remapping_collection(
            ctrl_doc,
            {"jsonid": "input_remapping", "from_controller_type": "frame_controller", "autoremappings": []},
        )["valid_schema"], "must reject flat non-layouts schema"
        assert not validate_remapping_collection(ctrl_doc, {"layouts": []})["valid_schema"], (
            "must reject empty layouts array"
        )
        unmerged_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {
                        "from_controller_type": "oculus_touch",
                        "autoremappings": [
                            {"from": "/user/hand/left/input/thumbstick", "to": "/user/hand/left/input/joystick"},
                            {"from": "/user/hand/left/input/legacy_pad", "to": "/user/hand/left/input/legacy_pad"},
                        ],
                    }
                ]
            },
        )
        assert unmerged_col["valid_schema"] and not unmerged_col["frame_controller_found"], (
            "valid unrelated controller layout must pass schema without overconstraining legacy targets"
        )
        bad_side_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {
                        "from_controller_type": "oculus_touch",
                        "autoremappings": [
                            {"from": "/user/hand/left/input/x", "to": "/user/hand/left/input/a"}
                        ],
                    }
                ]
            },
        )
        assert not bad_side_col["valid_schema"], "must reject wrong-hand known target in unrelated layout"

        bad_frame_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {"from_controller_type": "oculus_touch", "autoremappings": []},
                    {"from_controller_type": "frame_controller", "autoremappings": []},
                ]
            },
        )
        assert bad_frame_col["frame_controller_found"] and not bad_frame_col["frame_controller_valid"], (
            "must reject empty frame_controller autoremappings"
        )

        merged_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {
                        "from_controller_type": "oculus_touch",
                        "autoremappings": [
                            {"from": "/user/hand/right/input/a", "to": "/user/hand/right/input/a"}
                        ],
                    },
                    remap_doc,
                ]
            },
        )
        assert (
            merged_col["valid_schema"]
            and merged_col["frame_controller_found"]
            and merged_col["frame_controller_valid"]
        ), f"merged layouts with pinned frame remap failed: {merged_col}"

        # Verify stage_steamvr_user_config: normal fresh private stage + full negative safety regressions
        def _expect_stage_error(stage_path: Path, rel: str = "home/steamos", msg: str = "") -> None:
            try:
                stage_steamvr_user_config(stage_path, rel)
            except ValueError:
                return
            raise AssertionError(f"expected ValueError for {msg}")

        # 2a. Normal fresh private staging tree succeeds with 0644 files and valid content
        with tempfile.TemporaryDirectory(prefix="frico-stage-selftest-") as td:
            stage = Path(td) / "stage"
            (stage / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", stage / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", stage / "usr/share/pico4/steamvr.vrsettings")

            staged = stage_steamvr_user_config(stage)
            vrp_out = Path(staged["openvrpaths"])
            vrs_out = Path(staged["steamvr_vrsettings"])
            assert not vrp_out.is_symlink() and not vrs_out.is_symlink()
            assert (os.lstat(vrp_out).st_mode & 0o777) == 0o644
            assert (os.lstat(vrs_out).st_mode & 0o777) == 0o644
            assert not validate_openvrpaths(json.loads(vrp_out.read_text(encoding="utf-8")))
            assert not validate_steamvr_settings(json.loads(vrs_out.read_text(encoding="utf-8")))

            # Re-running against already-populated tree MUST fail cleanly (fresh-only)
            _expect_stage_error(stage, msg="re-staging into non-fresh populated user tree")

        # 2b. Live host root, system dir, live $HOME, symlinked stage_root, and traversal user_home_rel rejected
        _expect_stage_error(Path("/"), msg="host root /")
        _expect_stage_error(Path("/etc"), msg="system dir /etc")
        _expect_stage_error(Path.home(), msg="live user home")

        with tempfile.TemporaryDirectory(prefix="frico-stage-neg-") as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            outside_sentinel = outside / "owner_file.txt"
            outside_sentinel.write_text("DO NOT TOUCH\n", encoding="utf-8")

            # Symlinked stage_root
            real_stage = base / "real_stage"
            (real_stage / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", real_stage / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", real_stage / "usr/share/pico4/steamvr.vrsettings")
            link_stage = base / "link_stage"
            link_stage.symlink_to(real_stage)
            _expect_stage_error(link_stage, msg="symlinked stage_root")
            _expect_stage_error(real_stage, "../outside", msg="parent traversal in user_home_rel")
            _expect_stage_error(real_stage, "/home/steamos", msg="absolute user_home_rel")

            # Symlinked ancestor under .config escaping stage_root
            s_cfg = base / "stage_cfg_link"
            (s_cfg / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_cfg / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", s_cfg / "usr/share/pico4/steamvr.vrsettings")
            (s_cfg / "home/steamos").mkdir(parents=True)
            (s_cfg / "home/steamos/.config").symlink_to(outside)
            _expect_stage_error(s_cfg, msg="symlinked .config escaping stage_root")
            assert not (outside / "openvr").exists(), "must not create dirs through symlinked .config"
            assert not (s_cfg / "home/steamos/.local").exists(), "must not partially create .local on failure"

            # Symlinked ancestor under .local escaping stage_root
            s_loc = base / "stage_loc_link"
            (s_loc / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_loc / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", s_loc / "usr/share/pico4/steamvr.vrsettings")
            (s_loc / "home/steamos/.local/share").mkdir(parents=True)
            (s_loc / "home/steamos/.local/share/Steam").symlink_to(outside)
            _expect_stage_error(s_loc, msg="symlinked .local/share/Steam escaping stage_root")
            assert not (s_loc / "home/steamos/.config").exists(), "must not partially write .config on .local failure"

            # Symlinked home/ itself escaping stage_root + dangling symlink at steamvr.vrsettings
            s_home_link = base / "stage_home_link"
            (s_home_link / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_home_link / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", s_home_link / "usr/share/pico4/steamvr.vrsettings")
            (s_home_link / "home").symlink_to(outside)
            _expect_stage_error(s_home_link, msg="symlinked home/ escaping stage_root")
            assert not (outside / "steamos").exists(), "must not traverse symlinked home/"

            s_dangling = base / "stage_dangling_target"
            (s_dangling / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_dangling / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", s_dangling / "usr/share/pico4/steamvr.vrsettings")
            (s_dangling / "home/steamos/.local/share/Steam/config").mkdir(parents=True)
            (s_dangling / "home/steamos/.local/share/Steam/config/steamvr.vrsettings").symlink_to(
                outside / "does_not_exist_target.json"
            )
            _expect_stage_error(s_dangling, msg="dangling symlink at steamvr.vrsettings")
            assert not (outside / "does_not_exist_target.json").exists(), "must not create file through dangling symlink"
            assert not (s_dangling / "home/steamos/.config").exists()

            # Existing symlink at openvrpaths.vrpath pointing to outside file MUST NOT be followed/overwritten
            s_file_link = base / "stage_file_link"
            (s_file_link / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_file_link / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", s_file_link / "usr/share/pico4/steamvr.vrsettings")
            (s_file_link / "home/steamos/.config/openvr").mkdir(parents=True)
            (s_file_link / "home/steamos/.config/openvr/openvrpaths.vrpath").symlink_to(outside_sentinel)
            _expect_stage_error(s_file_link, msg="symlinked openvrpaths.vrpath destination")
            assert outside_sentinel.read_text(encoding="utf-8") == "DO NOT TOUCH\n"

            # Existing MALFORMED steamvr.vrsettings MUST be preserved byte-for-byte (never destroyed/replaced!)
            s_malformed = base / "stage_malformed_existing"
            (s_malformed / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_malformed / "usr/share/pico4/openvrpaths.vrpath")
            shutil.copyfile(fixture_dir / "steamvr.vrsettings", s_malformed / "usr/share/pico4/steamvr.vrsettings")
            malformed_cfg = s_malformed / "home/steamos/.local/share/Steam/config/steamvr.vrsettings"
            malformed_cfg.parent.mkdir(parents=True)
            malformed_bytes = "{owner malformed json that must never be clobbered"
            malformed_cfg.write_text(malformed_bytes, encoding="utf-8")
            _expect_stage_error(s_malformed, msg="existing malformed steamvr.vrsettings")
            assert malformed_cfg.read_text(encoding="utf-8") == malformed_bytes, (
                "existing malformed settings must remain untouched byte-for-byte"
            )
            assert not (s_malformed / "home/steamos/.config").exists(), (
                "must not write openvrpaths.vrpath when steamvr.vrsettings preflight fails"
            )

            # Malformed source steamvr.vrsettings rejected before creating any destination dirs
            s_bad_src = base / "stage_bad_source"
            (s_bad_src / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_bad_src / "usr/share/pico4/openvrpaths.vrpath")
            (s_bad_src / "usr/share/pico4/steamvr.vrsettings").write_text("{not valid json", encoding="utf-8")
            _expect_stage_error(s_bad_src, msg="malformed source steamvr.vrsettings")
            assert not (s_bad_src / "home").exists(), "must not create home tree on invalid source config"

            # FIFO (named pipe) source configs & ELF paths MUST fail cleanly without blocking/hanging
            fifo_path = base / "no_writer.fifo"
            os.mkfifo(fifo_path)
            fifo_doc, fifo_errs = _load_json_safe(fifo_path, "fifo_cfg")
            assert fifo_doc is None and fifo_errs, "FIFO config must be rejected cleanly without hanging"
            assert inspect_elf_aarch64_so(fifo_path), "FIFO ELF path must be rejected cleanly without hanging"

            s_fifo_src = base / "stage_fifo_source"
            (s_fifo_src / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(fixture_dir / "openvrpaths.vrpath", s_fifo_src / "usr/share/pico4/openvrpaths.vrpath")
            os.mkfifo(s_fifo_src / "usr/share/pico4/steamvr.vrsettings")
            _expect_stage_error(s_fifo_src, msg="FIFO source steamvr.vrsettings")
            assert not (s_fifo_src / "home").exists(), "must not create home tree on FIFO source"

    print("PASS: strict SteamVR/PICO 4 contract and staging checks succeeded")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate SteamVR / overpressure PICO 4 driver contracts and local staging trees."
    )
    parser.add_argument("--self-test", action="store_true", help="Run built-in strict regression tests")
    parser.add_argument(
        "--fixture-dir",
        type=Path,
        help="Optional directory of pinned 2026.12.6 JSON files to verify in --self-test",
    )
    parser.add_argument(
        "--stage-root",
        type=Path,
        help="Validate an offline staging tree unpacked from pico4-monado + pico4-session",
    )
    parser.add_argument(
        "--stage-user-config",
        action="store_true",
        help="With --stage-root, also stage ~/.config/openvr and steamvr.vrsettings inside the stage tree only",
    )
    parser.add_argument("--user-home-rel", default="home/steamos", help="Relative user home inside --stage-root")
    parser.add_argument("--openvrpaths", type=Path, help="Path to openvrpaths.vrpath")
    parser.add_argument("--vrsettings", type=Path, help="Path to steamvr.vrsettings")
    parser.add_argument("--profile", type=Path, help="Path to pico4_controller_profile.json")
    parser.add_argument("--bindings", type=Path, help="Path to pico4_vrcompositor_bindings.json")
    parser.add_argument("--remapping", type=Path, help="Path to frame-controller-remapping.json")
    args = parser.parse_args(argv)

    if args.self_test:
        return run_self_test(args.fixture_dir)

    if args.stage_root is not None:
        errors, notes = validate_staged_root(args.stage_root)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        if args.stage_user_config:
            try:
                staged_paths = stage_steamvr_user_config(args.stage_root, args.user_home_rel)
                notes["staged_user_config"] = staged_paths
            except (ValueError, OSError) as exc:
                print(f"ERROR: {exc}", file=sys.stderr)
                return 1
        print(json.dumps({"status": "ok", **notes}, indent=2))
        return 0

    errors: list[str] = []
    profile_doc: Any | None = None

    if args.openvrpaths:
        doc, e = _load_json_safe(args.openvrpaths, "openvrpaths.vrpath")
        errors.extend(e or validate_openvrpaths(doc, require_user_dirs=True))
    if args.vrsettings:
        doc, e = _load_json_safe(args.vrsettings, "steamvr.vrsettings")
        errors.extend(e or validate_steamvr_settings(doc, require_runtime_flags=True))
    if args.profile:
        profile_doc, e = _load_json_safe(args.profile, "controller_profile")
        errors.extend(e or validate_controller_profile(profile_doc))
    if args.bindings:
        if profile_doc is None:
            errors.append("--bindings requires --profile")
        else:
            bdoc, e = _load_json_safe(args.bindings, "bindings")
            errors.extend(e or validate_bindings(profile_doc, bdoc))
    if args.remapping:
        if profile_doc is None:
            errors.append("--remapping requires --profile")
        else:
            rdoc, e = _load_json_safe(args.remapping, "remapping")
            errors.extend(e or validate_remapping(profile_doc, rdoc))

    if not any((args.openvrpaths, args.vrsettings, args.profile, args.bindings, args.remapping)):
        parser.error("specify --self-test, --stage-root, or at least one config file path")

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print("PASS: all supplied SteamVR/PICO 4 contract files are valid and mutually consistent")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
