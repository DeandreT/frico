# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""SteamVR and OpenXR configuration contracts and input mapping validation."""

from __future__ import annotations

from typing import Any

EXPECTED_DRIVER_ROOT = "/usr/share/steamvr-monado"
EXPECTED_STEAMVR_RUNTIME = "/opt/steamvr"
EXPECTED_REMAPPING_SYMLINK_TARGET = (
    "/opt/steamvr/resources/input/default_pico_controller_remapping.json"
)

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


def _is_safe_abs_posix_path(raw: object) -> bool:
    if (
        not isinstance(raw, str)
        or not raw.startswith("/")
        or "\x00" in raw
        or "\\" in raw
    ):
        return False
    parts = [p for p in raw.split("/") if p]
    return bool(parts) and not any(p in (".", "..") for p in parts)


def validate_openvrpaths(
    doc: object,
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
        errors.append(
            "openvrpaths.vrpath: external_drivers must be a list of safe absolute paths"
        )
    elif expected_driver_root not in ext:
        errors.append(
            f"openvrpaths.vrpath: external_drivers must register {expected_driver_root!r}"
        )

    runtime = doc.get("runtime")
    if not isinstance(runtime, list) or not all(
        _is_safe_abs_posix_path(p) for p in runtime
    ):
        errors.append(
            "openvrpaths.vrpath: runtime must be a list of safe absolute paths"
        )
    elif expected_runtime and (not runtime or runtime[0] != expected_runtime):
        errors.append(f"openvrpaths.vrpath: runtime[0] must be {expected_runtime!r}")

    for key in ("config", "log"):
        if key in doc or require_user_dirs:
            vals = doc.get(key)
            if (
                not isinstance(vals, list)
                or not vals
                or not all(_is_safe_abs_posix_path(p) for p in vals)
            ):
                errors.append(
                    f"openvrpaths.vrpath: {key} must be a non-empty list of safe absolute paths"
                )
    return errors


def validate_steamvr_settings(
    doc: object,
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
        if (
            "enableLinuxVulkanAsync" in steamvr or require_runtime_flags
        ) and steamvr.get("enableLinuxVulkanAsync") is not True:
            errors.append(
                "steamvr.vrsettings: steamvr.enableLinuxVulkanAsync must be true (required for Turnip compute queue)"
            )
        if (
            "activateMultipleDrivers" in steamvr or require_runtime_flags
        ) and steamvr.get("activateMultipleDrivers") is not False:
            errors.append(
                "steamvr.vrsettings: steamvr.activateMultipleDrivers must be false"
            )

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


def validate_driver_manifest(doc: object) -> list[str]:
    if not isinstance(doc, dict):
        return ["driver.vrdrivermanifest: root JSON value must be an object"]
    errors: list[str] = []
    if doc.get("name") != "monado":
        errors.append(
            f"driver.vrdrivermanifest: expected name 'monado', got {doc.get('name')!r}"
        )
    if doc.get("resourceOnly") is not False:
        errors.append(
            "driver.vrdrivermanifest: resourceOnly must be false for active driver_monado.so"
        )
    return errors


def validate_openxr_manifest(doc: object) -> list[str]:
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
        if not isinstance(lib_path, str) or not lib_path.endswith(
            "libopenxr_monado.so"
        ):
            errors.append(
                f"openxr_monado.json: runtime.library_path must end with 'libopenxr_monado.so', got {lib_path!r}"
            )
    return errors


def validate_controller_profile(profile: object) -> list[str]:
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
            errors.append(
                f"controller_profile: missing required input_source {req_path!r}"
            )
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
                errors.append(
                    f"controller_profile: {req_path!r} must enable {flag!r}: true"
                )

    # Reject unknown non-pose sources or inverted hand metadata.
    for src_path, meta in sources.items():
        if not isinstance(meta, dict):
            errors.append(f"controller_profile: entry {src_path!r} must be an object")
            continue
        if src_path.startswith("/pose/"):
            continue
        if src_path not in ALLOWED_DRIVER_NON_POSE_SOURCES:
            errors.append(
                f"controller_profile: input_source {src_path!r} is not exposed by driver"
            )
            continue
        side = meta.get("side")
        if side == "left" and src_path in ("/input/a", "/input/b"):
            errors.append(
                f"controller_profile: {src_path} marked left but belongs to right hand"
            )
        if side == "right" and src_path in ("/input/x", "/input/y"):
            errors.append(
                f"controller_profile: {src_path} marked right but belongs to left hand"
            )
    return errors


def validate_hmd_profile(profile: object) -> list[str]:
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
            errors.append(
                f"hmd_profile: missing or invalid required source {req_path!r} (type={req_type!r})"
            )
    return errors


def validate_bindings(
    profile: object, bindings: object, label: str = "bindings"
) -> list[str]:
    if not isinstance(profile, dict) or not isinstance(
        profile.get("input_source"), dict
    ):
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
                if not isinstance(entry, dict) or not isinstance(
                    entry.get("path"), str
                ):
                    errors.append(
                        f"{label}[{set_name}].{section}: entry missing string 'path'"
                    )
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
                if (
                    not isinstance(pair, list)
                    or not pair
                    or not isinstance(pair[0], str)
                ):
                    errors.append(
                        f"{label}[{set_name}].chords: malformed chord input pair"
                    )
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


def validate_remapping(profile: object, remapping: object) -> list[str]:
    if not isinstance(profile, dict) or not isinstance(
        profile.get("input_source"), dict
    ):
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
        if (
            not isinstance(from_path, str)
            or not from_path.startswith("/")
            or "\x00" in from_path
        ):
            errors.append("remapping: entry missing valid string 'from' path")
        to_path = item.get("to")
        if (
            not isinstance(to_path, str)
            or not to_path.startswith("/")
            or "\x00" in to_path
        ):
            errors.append("remapping: entry missing valid string 'to' path")
            continue
        role, rel = _strip_user_prefix(to_path)
        if rel not in sources:
            errors.append(
                f"remapping: target {to_path!r} ({rel!r}) absent from controller_profile"
            )
        elif role in ("left", "right") and isinstance(sources[rel], dict):
            declared_side = sources[rel].get("side")
            if declared_side is not None and declared_side != role:
                errors.append(
                    f"remapping: target {to_path!r} violates side={declared_side!r}"
                )
    return errors


def validate_remapping_collection(profile: object, doc: object) -> dict[str, Any]:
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

    if not isinstance(profile, dict) or not isinstance(
        profile.get("input_source"), dict
    ):
        return {
            "valid_schema": False,
            "layout_count": 0,
            "controller_types": [],
            "frame_controller_found": False,
            "frame_controller_valid": False,
            "errors": [
                "remapping_collection: valid controller_profile with input_source object is required"
            ],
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
            "errors": [
                "remapping_collection: 'layouts' must be a non-empty array of layout objects"
            ],
            "frame_errors": [],
        }

    sources = profile["input_source"]
    for idx, layout in enumerate(layouts):
        if not isinstance(layout, dict):
            errors.append(f"remapping_collection: layouts[{idx}] must be a JSON object")
            continue
        ctype = layout.get("from_controller_type")
        if not isinstance(ctype, str) or not ctype.strip() or "\x00" in ctype:
            errors.append(
                f"remapping_collection: layouts[{idx}] missing non-empty string 'from_controller_type'"
            )
            continue
        controller_types.append(ctype)

        if ctype == "frame_controller":
            frame_layouts.append(layout)
            frame_errors.extend(validate_remapping(profile, layout))
            continue

        auto = layout.get("autoremappings")
        if auto is not None:
            if not isinstance(auto, list):
                errors.append(
                    f"remapping_collection: layouts[{idx}] ({ctype}) 'autoremappings' must be a list"
                )
                continue
            for m_idx, item in enumerate(auto):
                if not isinstance(item, dict):
                    errors.append(
                        f"remapping_collection: layouts[{idx}] ({ctype}) autoremappings[{m_idx}] must be an object"
                    )
                    continue
                if "from" in item and (
                    not isinstance(item["from"], str) or not item["from"].strip()
                ):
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
                    if (
                        role in ("left", "right")
                        and rel in sources
                        and isinstance(sources[rel], dict)
                    ):
                        declared_side = sources[rel].get("side")
                        if declared_side is not None and declared_side != role:
                            errors.append(
                                f"remapping_collection: layouts[{idx}] ({ctype}) target {to_val!r} "
                                f"violates side={declared_side!r}"
                            )

    if len(frame_layouts) > 1:
        frame_errors.append(
            "remapping_collection: duplicate 'frame_controller' layout entries found"
        )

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
