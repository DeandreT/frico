# SPDX-License-Identifier: MIT
"""Bounded Devicetree identity parsing and profile matching via paired frico-rs."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
import struct
import sys
from typing import Any, Final, NoReturn

from ._steamos_manager_config import (
    PICO4_PROFILE_RELPATH,
    STEAMOS_MANAGER_TARGET,
    SteamosManagerError,
    render_pico4_identity_profile,
    validate_device_config_toml,
)

FDT_MAGIC: Final = 0xD00DFEED
FDT_BEGIN_NODE: Final = 0x00000001
FDT_END_NODE: Final = 0x00000002
FDT_PROP: Final = 0x00000003
FDT_NOP: Final = 0x00000004
FDT_END: Final = 0x00000009
MAX_DTB_BYTES: Final = 16 * 1024 * 1024
MAX_DTB_TOKENS: Final = 200_000

_PROTOCOL: Final = "frico.steamos-dtb.v1"
_FRAME_PREFIX: Final = b"frico.steamos-dtb.v1\0"
_MAX_META_BYTES: Final = 256 * 1024
_MATCH_OUTPUT_LIMIT: Final = 128 * 1024
_IDENTITY_OUTPUT_LIMIT: Final = 4 * 1024 * 1024
_ENGINE_TIMEOUT_SECONDS: Final = 30.0
_ENGINE_UNAVAILABLE_MSG: Final = (
    "The offline Rust Devicetree engine is unavailable or incompatible."
)

_REFUSAL_MESSAGES: Final[dict[str, str]] = {
    "DTB_SIZE": f"DTB size out of valid bounds (40..{MAX_DTB_BYTES})",
    "DTB_HEADER": "Malformed FDT v17 header or out-of-bounds blocks",
    "DTB_RESERVATIONS": "Malformed or unterminated FDT memory reservation map",
    "DTB_DEPTH": "FDT node nesting exceeds maximum depth",
    "DTB_INVALID_NAME": "Malformed or invalid FDT node or property name",
    "DTB_ROOT": "Malformed FDT: expected a single unnamed root node",
    "DTB_DUPLICATE": "Malformed FDT: duplicate node or property",
    "DTB_STRUCTURE": "Malformed FDT structure block or missing FDT_END",
    "DTB_TOKEN_LIMIT": f"FDT structure exceeds {MAX_DTB_TOKENS} token limit",
    "DTB_OVERLAY": "DTBO overlay is not a compiled board DTB",
    "DTB_PATH_CONFLICT": "Malformed FDT: node and property share the same name",
    "DTB_INVALID_COMPATIBLE": "Malformed FDT: root compatible is not valid UTF-8",
    "DTB_COMPATIBLE_LIMIT": "FDT root compatible property exceeds size limit",
    "DTB_INVALID_MODEL": "Malformed FDT: root model is not valid UTF-8",
    "DTB_MODEL_LIMIT": "FDT root model property exceeds size limit",
    "DTB_MATCH_READ_ERROR": (
        "DTB property read failed during DeviceMatch evaluation "
        "(non-UTF-8 property, directory target, or non-directory path)"
    ),
    "DTB_IDENTITY_LIMIT": "FDT identity extraction exceeds bounded response limit",
    "INVALID_REQUEST": "Invalid Devicetree matcher request",
}


@dataclass(frozen=True)
class FdtDeviceTreeIdentity:
    root_compatible: tuple[str, ...]
    root_model: str | None
    present_paths: frozenset[str]
    string_properties: dict[str, str]


def _align4(offset: int) -> int:
    return (offset + 3) & ~3


def _read_cstr(blob: bytes, start: int) -> tuple[str, int]:
    end = blob.find(b"\x00", start)
    if end == -1:
        raise SteamosManagerError("Unterminated string in FDT blob")
    return blob[start:end].decode("utf-8", errors="replace"), end + 1


def _read_dtb_regular_file(dtb_path: Path) -> bytes:
    """Read one regular non-symlink DTB file through a single descriptor."""

    def open_no_follow(name: str, flags: int) -> int:
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    try:
        with open(dtb_path, "rb", opener=open_no_follow) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise SteamosManagerError("DTB file must be a regular non-symlink file")
            if info.st_size > MAX_DTB_BYTES:
                raise SteamosManagerError(
                    f"DTB file exceeds {MAX_DTB_BYTES} byte limit"
                )
            data = source.read(MAX_DTB_BYTES + 1)
    except SteamosManagerError:
        raise
    except OSError as exc:
        raise SteamosManagerError(
            f"Cannot access DTB file: {exc.strerror or exc}"
        ) from None
    if len(data) > MAX_DTB_BYTES:
        raise SteamosManagerError(f"DTB file exceeds {MAX_DTB_BYTES} byte limit")
    return data


def _select_checkout_engine() -> None:
    checkout_src = Path(__file__).resolve().parents[3] / "src"
    if (checkout_src / "frico" / "_engine.py").is_file():
        entry = str(checkout_src)
        if entry not in sys.path:
            sys.path.insert(0, entry)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate response field")
    return result


def _invalid_constant(value: str) -> NoReturn:
    raise ValueError(f"Invalid JSON number: {value}")


def _call_rust_dtb(
    meta: Mapping[str, object],
    dtb_bytes: bytes,
    *,
    output_limit: int,
) -> dict[str, object]:
    if not isinstance(dtb_bytes, bytes):
        raise SteamosManagerError("DTB input must be raw bytes")
    if len(dtb_bytes) > MAX_DTB_BYTES:
        raise SteamosManagerError(
            f"DTB size {len(dtb_bytes)} bytes out of valid bounds (40..{MAX_DTB_BYTES})"
        )
    try:
        meta_bytes = json.dumps(meta, separators=(",", ":"), ensure_ascii=True).encode(
            "ascii"
        )
    except (TypeError, ValueError):
        raise SteamosManagerError("Invalid Devicetree matcher request") from None
    if not (1 <= len(meta_bytes) <= _MAX_META_BYTES):
        raise SteamosManagerError("Devicetree matcher metadata exceeds size limit")

    frame = (
        _FRAME_PREFIX
        + struct.pack(">I", len(meta_bytes))
        + meta_bytes
        + struct.pack(">I", len(dtb_bytes))
        + dtb_bytes
    )
    _select_checkout_engine()
    from frico._engine import EngineSpec, EngineUnavailable, run_engine

    try:
        completed = run_engine(
            ("steamos-dtb-v1",),
            payload=frame,
            timeout=_ENGINE_TIMEOUT_SECONDS,
            output_limit=output_limit,
            spec=EngineSpec.FRICO_RS,
        )
    except EngineUnavailable:
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG) from None

    try:
        body = json.loads(
            completed.stdout.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
        )
    except (UnicodeDecodeError, ValueError):
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG) from None

    if not isinstance(body, dict) or body.get("protocol") != _PROTOCOL:
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)

    if completed.returncode == 0:
        result = body.get("result")
        if set(body.keys()) == {"protocol", "result"} and isinstance(result, dict):
            validated: dict[str, object] = {}
            for key, value in result.items():
                if not isinstance(key, str):
                    raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
                validated[key] = value
            return validated
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)

    if completed.returncode == 2:
        error = body.get("error")
        if (
            set(body.keys()) == {"protocol", "error"}
            and isinstance(error, dict)
            and set(error.keys()) == {"code"}
            and isinstance(error.get("code"), str)
        ):
            code = error["code"]
            message = _REFUSAL_MESSAGES.get(code)
            if message is not None:
                raise SteamosManagerError(message)
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)

    raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)


def _decode_root_fields(
    result: Mapping[str, object],
) -> tuple[tuple[str, ...], str | None]:
    raw_compat = result.get("root_compatible")
    raw_model = result.get("root_model")
    if not isinstance(raw_compat, list):
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
    compat_items: list[str] = []
    for item in raw_compat:
        if not isinstance(item, str):
            raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
        compat_items.append(item)
    if raw_model is not None and not isinstance(raw_model, str):
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
    return tuple(compat_items), raw_model


def _parse_dtb_root_identity(dtb_bytes: bytes) -> tuple[tuple[str, ...], str | None]:
    """Validate a compiled board DTB in Rust and return only root compatible and model."""
    result = _call_rust_dtb(
        {"operation": "match_profiles", "profiles": []},
        dtb_bytes,
        output_limit=_MATCH_OUTPUT_LIMIT,
    )
    if (
        set(result.keys()) != {"root_compatible", "root_model", "matches"}
        or result.get("matches") != []
    ):
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
    return _decode_root_fields(result)


def parse_fdt_devicetree_identity(dtb_bytes: bytes) -> FdtDeviceTreeIdentity:
    """Validate a compiled Flattened Device Tree (.dtb) in Rust and extract identity.

    Returns root ``compatible`` string list (strict UTF-8, optional single trailing
    NUL stripped, NUL-split), root ``model``, all present relative node/property
    paths under ``/``, and raw UTF-8 property string values (preserving NULs and
    whitespace verbatim).
    """
    result = _call_rust_dtb(
        {"operation": "identity"},
        dtb_bytes,
        output_limit=_IDENTITY_OUTPUT_LIMIT,
    )
    if set(result.keys()) != {
        "root_compatible",
        "root_model",
        "present_paths",
        "string_properties",
    }:
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
    root_compatible, root_model = _decode_root_fields(result)
    raw_present = result.get("present_paths")
    raw_props = result.get("string_properties")
    if not isinstance(raw_present, list) or not all(
        isinstance(item, str) for item in raw_present
    ):
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
    if not isinstance(raw_props, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in raw_props.items()
    ):
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
    return FdtDeviceTreeIdentity(
        root_compatible=root_compatible,
        root_model=root_model,
        present_paths=frozenset(raw_present),
        string_properties=dict(raw_props),
    )


def _has_property_intermediate(rel_path: str, props: Mapping[str, str]) -> bool:
    parts = rel_path.split("/")
    for idx in range(1, len(parts)):
        if "/".join(parts[:idx]) in props:
            return True
    return False


def match_device_config_against_dt(
    parsed_profile: dict[str, Any],
    compatible_list: Sequence[str],
    *,
    present_paths: AbstractSet[str] = frozenset(),
    dt_properties: Mapping[str, str] | None = None,
) -> dict[str, Any] | None:
    """Replicate Valve steamos-manager ``DeviceConfig::device_match()`` Devicetree logic."""
    if not parsed_profile.get("valid_schema", False):
        return None
    props = dt_properties or {}
    compat_tuple = tuple(compatible_list)

    for entry in parsed_profile.get("dt_matchers", []):
        compat = entry.get("dt_compatible")
        if not compat or compat not in compat_tuple:
            continue
        present_missing = False
        for req in entry.get("dt_present", []):
            if _has_property_intermediate(req, props):
                raise SteamosManagerError(_REFUSAL_MESSAGES["DTB_MATCH_READ_ERROR"])
            if req not in present_paths:
                present_missing = True
                break
        if present_missing:
            continue
        req_matches = entry.get("dt_matches", {})
        all_matched = True
        for k, v in req_matches.items():
            if _has_property_intermediate(k, props):
                raise SteamosManagerError(_REFUSAL_MESSAGES["DTB_MATCH_READ_ERROR"])
            if k in present_paths and k not in props:
                raise SteamosManagerError(_REFUSAL_MESSAGES["DTB_MATCH_READ_ERROR"])
            if props.get(k) != v:
                all_matched = False
        if not all_matched:
            continue
        return {
            "profile_path": parsed_profile.get("path"),
            "dt_compatible": compat,
            "device": entry["device"],
            "variant": entry["variant"],
            "friendly_name": entry.get("friendly_name"),
            "identity_only": parsed_profile.get("identity_only", False),
        }
    return None


def _project_profile_for_rust(prof: Mapping[str, object]) -> dict[str, object]:
    if not prof.get("valid_schema", False):
        return {"valid_schema": False, "dt_matchers": []}
    raw_matchers = prof.get("dt_matchers", [])
    if not isinstance(raw_matchers, list):
        raise SteamosManagerError("Invalid parsed steamos-manager profile matchers")
    projected: list[dict[str, object]] = []
    for entry in raw_matchers:
        if not isinstance(entry, Mapping):
            raise SteamosManagerError("Invalid parsed steamos-manager matcher entry")
        compat = entry.get("dt_compatible")
        present = entry.get("dt_present", [])
        matches = entry.get("dt_matches", {})
        if (
            not isinstance(compat, str)
            or not isinstance(present, list)
            or not all(isinstance(path, str) for path in present)
            or not isinstance(matches, Mapping)
            or not all(
                isinstance(key, str) and isinstance(val, str)
                for key, val in matches.items()
            )
        ):
            raise SteamosManagerError("Invalid parsed steamos-manager matcher fields")
        projected.append(
            {
                "compatible": compat,
                "present": list(present),
                "matches": dict(matches),
            }
        )
    return {"valid_schema": True, "dt_matchers": projected}


def evaluate_profiles_against_dtb(
    dtb_path: Path,
    profiles: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate one or more steamos-manager DeviceConfig profiles against a compiled .dtb file."""
    dtb_bytes = _read_dtb_regular_file(dtb_path)

    if profiles is None:
        effective_profiles: list[dict[str, Any]] = [
            validate_device_config_toml(
                f"/{PICO4_PROFILE_RELPATH}", render_pico4_identity_profile()
            )
        ]
    else:
        effective_profiles = list(profiles)

    projected_profiles = [
        _project_profile_for_rust(prof) for prof in effective_profiles
    ]
    result = _call_rust_dtb(
        {"operation": "match_profiles", "profiles": projected_profiles},
        dtb_bytes,
        output_limit=_MATCH_OUTPUT_LIMIT,
    )
    if set(result.keys()) != {"root_compatible", "root_model", "matches"}:
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
    root_compatible, root_model = _decode_root_fields(result)
    raw_matches = result.get("matches")
    if not isinstance(raw_matches, list):
        raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)

    matched: list[dict[str, Any]] = []
    seen_profiles: set[int] = set()
    for item in raw_matches:
        if not isinstance(item, dict) or set(item.keys()) != {
            "profile_index",
            "matcher_index",
        }:
            raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
        p_idx = item.get("profile_index")
        m_idx = item.get("matcher_index")
        if (
            not isinstance(p_idx, int)
            or isinstance(p_idx, bool)
            or not isinstance(m_idx, int)
            or isinstance(m_idx, bool)
        ):
            raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
        if p_idx < 0 or p_idx >= len(effective_profiles) or p_idx in seen_profiles:
            raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
        seen_profiles.add(p_idx)
        prof = effective_profiles[p_idx]
        dt_matchers = prof.get("dt_matchers", [])
        if not isinstance(dt_matchers, list) or m_idx < 0 or m_idx >= len(dt_matchers):
            raise SteamosManagerError(_ENGINE_UNAVAILABLE_MSG)
        entry = dt_matchers[m_idx]
        matched.append(
            {
                "profile_path": prof.get("path"),
                "dt_compatible": entry["dt_compatible"],
                "device": entry["device"],
                "variant": entry["variant"],
                "friendly_name": entry.get("friendly_name"),
                "identity_only": prof.get("identity_only", False),
            }
        )

    ambiguous = len(matched) > 1
    if len(matched) == 1:
        device_model = (matched[0]["device"], matched[0]["variant"])
    else:
        device_model = ("unknown", "unknown")

    return {
        "dtb_path": str(dtb_path),
        "root_model": root_model,
        "root_compatible": list(root_compatible),
        "matched": len(matched) == 1,
        "ambiguous_shadowing": ambiguous,
        "matched_profiles": matched,
        "device_model": list(device_model),
        "target_steamos_manager": dict(STEAMOS_MANAGER_TARGET),
        "boot_ready": False,
    }
