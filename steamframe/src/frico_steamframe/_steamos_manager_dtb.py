# SPDX-License-Identifier: MIT
"""Bounded Devicetree identity parsing and profile matching."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import struct
from typing import Any

from ._steamos_manager_config import (
    PICO4_PROFILE_RELPATH,
    STEAMOS_MANAGER_TARGET,
    SteamosManagerError,
    render_pico4_identity_profile,
    validate_device_config_toml,
)

FDT_MAGIC = 0xD00DFEED
FDT_BEGIN_NODE = 0x00000001
FDT_END_NODE = 0x00000002
FDT_PROP = 0x00000003
FDT_NOP = 0x00000004
FDT_END = 0x00000009
MAX_DTB_BYTES = 16 * 1024 * 1024
MAX_DTB_TOKENS = 200_000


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


def parse_fdt_devicetree_identity(dtb_bytes: bytes) -> FdtDeviceTreeIdentity:
    """Parse a compiled Flattened Device Tree (.dtb) and extract /proc/device-tree identity.

    Returns root ``compatible`` string list (exact NUL-delimited entries), root ``model``,
    all present relative node/property paths under ``/``, and UTF-8 property string values.
    """
    if len(dtb_bytes) < 40 or len(dtb_bytes) > MAX_DTB_BYTES:
        raise SteamosManagerError(
            f"DTB size {len(dtb_bytes)} bytes out of valid bounds (40..{MAX_DTB_BYTES})"
        )
    (
        magic,
        totalsize,
        off_struct,
        off_strings,
        _off_mem,
        version,
        _last_comp,
        _boot_cpu,
        size_strings,
        size_struct,
    ) = struct.unpack_from(">10I", dtb_bytes, 0)
    if magic != FDT_MAGIC:
        raise SteamosManagerError(
            f"Invalid FDT magic: 0x{magic:08x} (expected 0xd00dfeed)"
        )
    if totalsize > len(dtb_bytes) or version < 17:
        raise SteamosManagerError(
            f"Malformed FDT header: totalsize={totalsize}, len={len(dtb_bytes)}, version={version}"
        )
    if off_struct + size_struct > totalsize or off_strings + size_strings > totalsize:
        raise SteamosManagerError("FDT structure or strings block exceeds totalsize")

    struct_end = off_struct + size_struct
    strings_end = off_strings + size_strings
    pos = off_struct
    stack: list[str] = []
    root_compatible: tuple[str, ...] = ()
    root_model: str | None = None
    present_paths: set[str] = set()
    string_properties: dict[str, str] = {}
    saw_end = False

    for _ in range(MAX_DTB_TOKENS):
        if pos + 4 > struct_end:
            raise SteamosManagerError("Unexpected end of FDT structure block")
        token = struct.unpack_from(">I", dtb_bytes, pos)[0]
        pos += 4

        if token == FDT_NOP:
            continue
        if token == FDT_END:
            saw_end = True
            break
        if token == FDT_BEGIN_NODE:
            name, next_pos = _read_cstr(dtb_bytes, pos)
            if next_pos > struct_end:
                raise SteamosManagerError("FDT node name extends past structure block")
            pos = _align4(next_pos)
            stack.append(name)
            rel_node = "/".join(p for p in stack if p)
            if rel_node:
                present_paths.add(rel_node)
        elif token == FDT_END_NODE:
            if not stack:
                raise SteamosManagerError("Unbalanced FDT_END_NODE token")
            stack.pop()
        elif token == FDT_PROP:
            if pos + 8 > struct_end:
                raise SteamosManagerError("Truncated FDT_PROP header")
            prop_len, nameoff = struct.unpack_from(">2I", dtb_bytes, pos)
            pos += 8
            if pos + prop_len > struct_end or off_strings + nameoff >= strings_end:
                raise SteamosManagerError(
                    "FDT_PROP payload or name offset out of bounds"
                )
            prop_name, str_end_pos = _read_cstr(dtb_bytes, off_strings + nameoff)
            if str_end_pos > strings_end:
                raise SteamosManagerError(
                    "FDT property name extends past strings block"
                )
            prop_data = dtb_bytes[pos : pos + prop_len]
            pos = _align4(pos + prop_len)

            if not stack:
                raise SteamosManagerError("FDT_PROP outside of any node")
            parent_rel = "/".join(p for p in stack if p)
            prop_rel = f"{parent_rel}/{prop_name}" if parent_rel else prop_name
            present_paths.add(prop_rel)

            if len(stack) == 1 and stack[0] == "":
                if prop_name == "compatible":
                    trimmed = (
                        prop_data[:-1] if prop_data.endswith(b"\x00") else prop_data
                    )
                    root_compatible = tuple(
                        item.decode("utf-8", errors="replace")
                        for item in trimmed.split(b"\x00")
                        if item
                    )
                elif prop_name == "model":
                    root_model = prop_data.rstrip(b"\x00").decode(
                        "utf-8", errors="replace"
                    )

            try:
                string_properties[prop_rel] = prop_data.decode("utf-8")
            except UnicodeDecodeError:
                pass
        else:
            raise SteamosManagerError(f"Unknown FDT token: 0x{token:08x}")

    if not saw_end or stack:
        raise SteamosManagerError("Malformed FDT: missing FDT_END or unclosed node")

    return FdtDeviceTreeIdentity(
        root_compatible=root_compatible,
        root_model=root_model,
        present_paths=frozenset(present_paths),
        string_properties=string_properties,
    )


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
        if any(req not in present_paths for req in entry.get("dt_present", [])):
            continue
        req_matches = entry.get("dt_matches", {})
        if any(props.get(k) != v for k, v in req_matches.items()):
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


def evaluate_profiles_against_dtb(
    dtb_path: Path,
    profiles: Sequence[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Evaluate one or more steamos-manager DeviceConfig profiles against a compiled .dtb file."""
    try:
        st = os.stat(dtb_path)
    except OSError as exc:
        raise SteamosManagerError(f"Cannot access DTB file {dtb_path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SteamosManagerError(f"DTB path is not a regular file: {dtb_path}")
    if st.st_size > MAX_DTB_BYTES:
        raise SteamosManagerError(
            f"DTB file exceeds {MAX_DTB_BYTES} byte limit: {dtb_path}"
        )

    dtb_bytes = dtb_path.read_bytes()
    dt_id = parse_fdt_devicetree_identity(dtb_bytes)

    if profiles is None:
        profiles = [
            validate_device_config_toml(
                f"/{PICO4_PROFILE_RELPATH}", render_pico4_identity_profile()
            )
        ]

    matched: list[dict[str, Any]] = []
    for prof in profiles:
        hit = match_device_config_against_dt(
            prof,
            dt_id.root_compatible,
            present_paths=dt_id.present_paths,
            dt_properties=dt_id.string_properties,
        )
        if hit is not None:
            matched.append(hit)

    ambiguous = len(matched) > 1
    if len(matched) == 1:
        device_model = (matched[0]["device"], matched[0]["variant"])
    else:
        device_model = ("unknown", "unknown")

    return {
        "dtb_path": str(dtb_path),
        "root_model": dt_id.root_model,
        "root_compatible": list(dt_id.root_compatible),
        "matched": len(matched) == 1,
        "ambiguous_shadowing": ambiguous,
        "matched_profiles": matched,
        "device_model": list(device_model),
        "target_steamos_manager": dict(STEAMOS_MANAGER_TARGET),
        "boot_ready": False,
    }
