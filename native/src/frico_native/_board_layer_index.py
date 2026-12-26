# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Canonical board-layer index wire format, path boundaries, and overlay merging."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import PurePosixPath
import re

from ._board_layer_ext4 import (
    MAX_BOARD_LAYER_ENTRIES,
    MAX_BOARD_LAYER_FILE_BYTES,
    BoardLayerEntry,
)
from ._bundle_files import BundleVerifyError
from ._imports import (
    import_frico_steamframe,
    import_frico_system,
    import_system_audio,
    import_system_network,
)

BOARD_LAYER_INDEX_HEADER = "frico-board-layer-index-v1"
MAX_BOARD_LAYER_INDEX_BYTES = 2 * 1024 * 1024

ALLOWED_FEATURES: tuple[str, ...] = ("audio", "manager", "standalone", "wifi")
ALLOWED_TOP_DIRS: frozenset[str] = frozenset({"etc", "usr"})
REQUIRED_AUDIO_UNITS: tuple[str, ...] = ("pipewire.service", "wireplumber.service")
ALLOWED_AUDIO_UNITS: tuple[str, ...] = (
    "pipewire.service",
    "wireplumber.service",
    "wireplumber@.service",
)

_FORBIDDEN_REL_PREFIXES: tuple[str, ...] = (
    "usr/sbin",
    "usr/lib64",
    "usr/lib/firmware",
    "usr/lib/modules",
    "usr/lib/systemd/system",
    "etc/systemd/system",
    "usr/lib/systemd/system-preset",
    "etc/systemd/system-preset",
    "usr/lib/systemd/user-preset",
    "etc/systemd/user-preset",
    "usr/lib/systemd/logind.conf.d",
    "etc/systemd/logind.conf.d",
    "usr/lib/systemd/system-sleep",
    "etc/systemd/system-sleep",
    "usr/share/libalpm/hooks",
    "usr/lib/spa-0.2",
)
_SYSTEMD_PREFIXES: tuple[str, ...] = ("etc/systemd/", "usr/lib/systemd/")

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MODE4_RE = re.compile(r"^0[0-7]{3}$")
_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")


@dataclass(frozen=True, slots=True)
class ParsedBoardLayerIndex:
    """Validated structured representation of ``board-layer.index``."""

    features: tuple[str, ...]
    audio_units: tuple[str, ...]
    entries: tuple[BoardLayerEntry, ...]


def has_control_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text)


def validate_rel_path(rel_path: str, *, kind: str) -> None:
    if (
        not rel_path
        or rel_path.startswith(("/", "-"))
        or rel_path.endswith("/")
        or "\\" in rel_path
        or '"' in rel_path
        or has_control_chars(rel_path)
    ):
        raise BundleVerifyError(f"Invalid board-layer relative path: {rel_path!r}")
    parts = rel_path.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise BundleVerifyError(f"Non-canonical board-layer path: {rel_path!r}")
    if parts[0] not in ALLOWED_TOP_DIRS:
        raise BundleVerifyError(
            f"Board-layer path /{rel_path} sits outside allowed roots {sorted(ALLOWED_TOP_DIRS)}"
        )
    for prefix in _FORBIDDEN_REL_PREFIXES:
        if rel_path == prefix or rel_path.startswith(prefix + "/"):
            raise BundleVerifyError(
                f"Board-layer path /{rel_path} violates layer boundary ({prefix})"
            )
    for part in parts:
        if part.endswith((".wants", ".requires")):
            raise BundleVerifyError(
                f"Board-layer path /{rel_path} contains forbidden unit activation directory {part!r}"
            )
    if kind == "symlink" and rel_path.startswith(_SYSTEMD_PREFIXES):
        raise BundleVerifyError(
            f"Board-layer forbids symlinks under systemd trees: /{rel_path}"
        )


def validate_symlink_target(rel_path: str, target: str) -> None:
    _, _, _, sys_vfs = import_frico_system()
    if not target or '"' in target or has_control_chars(target):
        raise BundleVerifyError(
            f"Board-layer symlink /{rel_path} has invalid target {target!r}"
        )
    try:
        sys_vfs.resolve_virtual_symlink(rel_path, target)
    except (sys_vfs.VfsError, ValueError) as exc:
        raise BundleVerifyError(
            f"Board-layer symlink /{rel_path} -> {target!r} escapes virtual root: {exc}"
        ) from exc


def audio_dropin_map() -> tuple[dict[str, str], dict[str, str]]:
    audio_mod = import_system_audio()
    unit_to_dropin: dict[str, str] = {}
    dropin_to_unit: dict[str, str] = {}
    for unit_rel, dropin_rel in audio_mod.OPTIN_UNIT_DROPIN_RELS.items():
        unit_name = PurePosixPath(unit_rel).name
        unit_to_dropin[unit_name] = str(dropin_rel)
        dropin_to_unit[str(dropin_rel)] = unit_name
    return unit_to_dropin, dropin_to_unit


def validate_feature_consistency(
    features: tuple[str, ...],
    audio_units: tuple[str, ...],
    entries: tuple[BoardLayerEntry, ...],
) -> None:
    _, _, sf_manager = import_frico_steamframe()
    net_mod = import_system_network()
    audio_mod = import_system_audio()
    from frico_target import dsp_helper_asset, standalone_session
    from frico_target._staged_overlay import IN_OVERLAY_MANIFEST_REL

    entry_map = {entry.rel_path: entry for entry in entries}
    feature_set = set(features)

    dsp_entry = entry_map.get(dsp_helper_asset.DSP_RUNTIME_HELPER_REL)
    if dsp_entry is None or dsp_entry.kind != "file" or dsp_entry.mode != 0o755:
        raise BundleVerifyError(
            f"Board layer missing required /{dsp_helper_asset.DSP_RUNTIME_HELPER_REL} (0755 regular file)"
        )
    target_meta_entry = entry_map.get(IN_OVERLAY_MANIFEST_REL)
    if (
        target_meta_entry is None
        or target_meta_entry.kind != "file"
        or target_meta_entry.mode != 0o644
    ):
        raise BundleVerifyError(
            f"Board layer missing required /{IN_OVERLAY_MANIFEST_REL}"
        )

    mgr_entry = entry_map.get(sf_manager.PICO4_PROFILE_RELPATH)
    if "manager" in feature_set:
        if mgr_entry is None or mgr_entry.kind != "file" or mgr_entry.mode != 0o644:
            raise BundleVerifyError(
                f"Feature 'manager' requires regular 0644 /{sf_manager.PICO4_PROFILE_RELPATH}"
            )
    elif mgr_entry is not None:
        raise BundleVerifyError(
            f"Unexpected /{sf_manager.PICO4_PROFILE_RELPATH} without 'manager' feature"
        )

    wifi_entry = entry_map.get(net_mod.DROPIN_REL_PATH)
    if "wifi" in feature_set:
        if wifi_entry is None or wifi_entry.kind != "file" or wifi_entry.mode != 0o644:
            raise BundleVerifyError(
                f"Feature 'wifi' requires regular 0644 /{net_mod.DROPIN_REL_PATH}"
            )
    elif wifi_entry is not None:
        raise BundleVerifyError(
            f"Unexpected /{net_mod.DROPIN_REL_PATH} without 'wifi' feature"
        )

    ss_helper = entry_map.get(standalone_session.STANDALONE_HELPER_REL)
    client = entry_map.get(standalone_session.IDENTITY_REL)
    ss_unit = entry_map.get(standalone_session.STANDALONE_UNIT_REL)
    if "standalone" in feature_set:
        if ss_helper is None or ss_helper.kind != "file" or ss_helper.mode != 0o755:
            raise BundleVerifyError(
                f"Feature 'standalone' requires regular 0755 /{standalone_session.STANDALONE_HELPER_REL}"
            )
        if ss_unit is None or ss_unit.kind != "file" or ss_unit.mode != 0o644:
            raise BundleVerifyError(
                f"Feature 'standalone' requires regular 0644 /{standalone_session.STANDALONE_UNIT_REL}"
            )
        if client is None or client.kind != "file" or client.mode != 0o755:
            raise BundleVerifyError(
                "Feature 'standalone' requires regular 0755 identity client"
            )
    elif ss_helper is not None or ss_unit is not None or client is not None:
        raise BundleVerifyError(
            "Unexpected standalone session helper or unit without 'standalone' feature"
        )

    unit_to_dropin, dropin_to_unit = audio_dropin_map()
    staged_audio_plugin = entry_map.get(audio_mod.OPTIN_SPA_ALSA_REL)
    present_dropin_units = tuple(
        sorted(dropin_to_unit[rel] for rel in dropin_to_unit if rel in entry_map)
    )
    if "audio" in feature_set:
        if not audio_units:
            raise BundleVerifyError("Feature 'audio' requires non-empty audio_units")
        if any(unit not in ALLOWED_AUDIO_UNITS for unit in audio_units):
            raise BundleVerifyError(f"Unsupported audio_units: {list(audio_units)}")
        for req_unit in REQUIRED_AUDIO_UNITS:
            if req_unit not in audio_units:
                raise BundleVerifyError(
                    f"Feature 'audio' missing required audio unit {req_unit!r}"
                )
        if audio_units != present_dropin_units:
            raise BundleVerifyError(
                f"audio_units {list(audio_units)} does not match staged drop-ins {list(present_dropin_units)}"
            )
        if (
            staged_audio_plugin is None
            or staged_audio_plugin.kind != "file"
            or staged_audio_plugin.mode != 0o755
        ):
            raise BundleVerifyError(
                f"Feature 'audio' requires regular 0755 /{audio_mod.OPTIN_SPA_ALSA_REL}"
            )
        patched_target_plugin = entry_map.get(audio_mod.PATCHED_SPA_ALSA_STAGED_REL)
        if (
            patched_target_plugin is None
            or patched_target_plugin.kind != "file"
            or patched_target_plugin.digest_or_target
            != staged_audio_plugin.digest_or_target
        ):
            raise BundleVerifyError(
                "Audio opt-in plugin digest does not match staged target/overlay overpressure-spa-alsa plugin"
            )
        for unit in audio_units:
            drop_entry = entry_map.get(unit_to_dropin[unit])
            if (
                drop_entry is None
                or drop_entry.kind != "file"
                or drop_entry.mode != 0o644
            ):
                raise BundleVerifyError(
                    f"Feature 'audio' requires regular 0644 /{unit_to_dropin[unit]}"
                )
    else:
        if audio_units:
            raise BundleVerifyError(
                f"audio_units must be empty when 'audio' feature is absent, got {list(audio_units)}"
            )
        if staged_audio_plugin is not None or present_dropin_units:
            raise BundleVerifyError(
                "Unexpected audio-overlay plugin or drop-in without 'audio' feature"
            )
        for rel in entry_map:
            if (
                rel == audio_mod.OPTIN_SPA_PLUGIN_PREFIX
                or rel.startswith(audio_mod.OPTIN_SPA_PLUGIN_PREFIX + "/")
                or rel.endswith("/" + audio_mod.OPTIN_DROPIN_FILENAME)
            ):
                raise BundleVerifyError(
                    f"Unexpected audio-overlay path /{rel} without 'audio' feature"
                )


def merge_overlay_entries(
    overlay_sets: list[tuple[str, dict[str, BoardLayerEntry]]],
) -> tuple[BoardLayerEntry, ...]:
    """Combine disjoint overlays into ASCII-ordered dirs followed by leaves."""
    merged: dict[str, BoardLayerEntry] = {}
    source_by_path: dict[str, str] = {}

    for label, entries in overlay_sets:
        for rel_path, entry in entries.items():
            existing = merged.get(rel_path)
            if existing is None:
                merged[rel_path] = entry
                source_by_path[rel_path] = label
                continue
            if existing.kind == "dir" and entry.kind == "dir":
                if existing.mode != entry.mode:
                    raise BundleVerifyError(
                        f"Directory mode collision at /{rel_path} between {source_by_path[rel_path]} "
                        f"({existing.mode_octal}) and {label} ({entry.mode_octal})"
                    )
                continue
            raise BundleVerifyError(
                f"Additive-only overlay collision at /{rel_path}: "
                f"{source_by_path[rel_path]} ({existing.kind}) vs {label} ({entry.kind})"
            )

    if len(merged) == 0 or len(merged) > MAX_BOARD_LAYER_ENTRIES:
        raise BundleVerifyError(
            f"Merged board-layer entry count {len(merged)} outside 1..{MAX_BOARD_LAYER_ENTRIES}"
        )

    dir_rows = sorted(
        (entry for entry in merged.values() if entry.kind == "dir"),
        key=lambda item: item.rel_path.encode(),
    )
    leaf_rows = sorted(
        (entry for entry in merged.values() if entry.kind != "dir"),
        key=lambda item: item.rel_path.encode(),
    )
    return tuple(dir_rows + leaf_rows)


def format_board_layer_index(
    features: tuple[str, ...],
    audio_units: tuple[str, ...],
    entries: tuple[BoardLayerEntry, ...],
) -> bytes:
    """Serialize the canonical LF-terminated ``board-layer.index`` wire format."""
    sorted_features = tuple(sorted(features))
    sorted_audio_units = tuple(sorted(audio_units))
    if any(feat not in ALLOWED_FEATURES for feat in sorted_features):
        raise BundleVerifyError(
            f"Invalid board-layer features: {list(sorted_features)}"
        )
    if len(entries) == 0 or len(entries) > MAX_BOARD_LAYER_ENTRIES:
        raise BundleVerifyError(
            f"Board-layer entry count {len(entries)} outside 1..{MAX_BOARD_LAYER_ENTRIES}"
        )

    dir_rows = sorted(
        (entry for entry in entries if entry.kind == "dir"),
        key=lambda item: item.rel_path.encode(),
    )
    leaf_rows = sorted(
        (entry for entry in entries if entry.kind != "dir"),
        key=lambda item: item.rel_path.encode(),
    )
    ordered = tuple(dir_rows + leaf_rows)

    lines = [
        BOARD_LAYER_INDEX_HEADER,
        f"features={','.join(sorted_features) if sorted_features else 'none'}",
        f"audio_units={','.join(sorted_audio_units) if sorted_audio_units else 'none'}",
    ]
    for entry in ordered:
        lines.append(
            "\t".join(
                (
                    entry.kind,
                    entry.mode_octal,
                    "0:0",
                    str(entry.size),
                    entry.digest_or_target,
                    entry.rel_path,
                )
            )
        )
    raw = ("\n".join(lines) + "\n").encode()
    if len(raw) > MAX_BOARD_LAYER_INDEX_BYTES:
        raise BundleVerifyError(
            f"board-layer.index exceeds size cap ({len(raw)} > {MAX_BOARD_LAYER_INDEX_BYTES})"
        )
    return raw


def parse_board_layer_index(raw: bytes) -> ParsedBoardLayerIndex:
    """Strictly parse and validate ``board-layer.index`` wire bytes."""
    if not raw or len(raw) > MAX_BOARD_LAYER_INDEX_BYTES:
        raise BundleVerifyError(
            f"board-layer.index size {len(raw)} outside 1..{MAX_BOARD_LAYER_INDEX_BYTES}"
        )
    if b"\r" in raw or b"\x00" in raw or not raw.endswith(b"\n"):
        raise BundleVerifyError(
            "board-layer.index must be LF-terminated UTF-8 without CR or NUL bytes"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BundleVerifyError(f"board-layer.index is not valid UTF-8: {exc}") from exc

    lines = text[:-1].split("\n")
    if len(lines) < 4:
        raise BundleVerifyError(
            "board-layer.index must include the 3-line header and at least one entry"
        )
    if lines[0] != BOARD_LAYER_INDEX_HEADER:
        raise BundleVerifyError(
            f"board-layer.index invalid header {lines[0]!r} (expected {BOARD_LAYER_INDEX_HEADER!r})"
        )
    if not lines[1].startswith("features=") or not lines[2].startswith("audio_units="):
        raise BundleVerifyError(
            "board-layer.index header missing features or audio_units"
        )

    raw_features = lines[1][len("features=") :]
    if raw_features == "none":
        features: tuple[str, ...] = ()
    else:
        feat_parts = raw_features.split(",")
        if (
            not feat_parts
            or any(part not in ALLOWED_FEATURES for part in feat_parts)
            or feat_parts != sorted(set(feat_parts))
        ):
            raise BundleVerifyError(
                f"board-layer.index features must be sorted unique allowed tokens: {raw_features!r}"
            )
        features = tuple(feat_parts)

    raw_audio_units = lines[2][len("audio_units=") :]
    if raw_audio_units == "none":
        audio_units: tuple[str, ...] = ()
    else:
        unit_parts = raw_audio_units.split(",")
        if (
            not unit_parts
            or any(part not in ALLOWED_AUDIO_UNITS for part in unit_parts)
            or unit_parts != sorted(set(unit_parts))
        ):
            raise BundleVerifyError(
                f"board-layer.index audio_units must be sorted unique allowed units: {raw_audio_units!r}"
            )
        audio_units = tuple(unit_parts)

    row_lines = lines[3:]
    if len(row_lines) > MAX_BOARD_LAYER_ENTRIES:
        raise BundleVerifyError(
            f"board-layer.index row count {len(row_lines)} exceeds {MAX_BOARD_LAYER_ENTRIES}"
        )

    entries: list[BoardLayerEntry] = []
    seen_dirs: set[str] = set()
    seen_paths: set[str] = set()
    in_leaves = False
    prev_dir_bytes: bytes | None = None
    prev_leaf_bytes: bytes | None = None

    for line_no, line in enumerate(row_lines, start=4):
        fields = line.split("\t")
        if len(fields) != 6:
            raise BundleVerifyError(
                f"board-layer.index line {line_no}: expected 6 TAB-separated columns"
            )
        kind, mode_str, owner, size_str, digest_or_target, rel_path = fields
        if kind not in ("dir", "file", "symlink"):
            raise BundleVerifyError(
                f"board-layer.index line {line_no}: unsupported kind {kind!r}"
            )
        if not _MODE4_RE.fullmatch(mode_str):
            raise BundleVerifyError(
                f"board-layer.index line {line_no}: invalid mode4 {mode_str!r}"
            )
        mode = int(mode_str, 8)
        if owner != "0:0":
            raise BundleVerifyError(
                f"board-layer.index line {line_no}: owner {owner!r} must be '0:0'"
            )
        if not _DECIMAL_RE.fullmatch(size_str):
            raise BundleVerifyError(
                f"board-layer.index line {line_no}: non-canonical decimal size {size_str!r}"
            )
        size = int(size_str)

        validate_rel_path(rel_path, kind=kind)
        if rel_path in seen_paths:
            raise BundleVerifyError(
                f"board-layer.index line {line_no}: duplicate path /{rel_path}"
            )

        path_bytes = rel_path.encode()
        if kind == "dir":
            if in_leaves:
                raise BundleVerifyError(
                    f"board-layer.index line {line_no}: directory /{rel_path} appears after leaf entries"
                )
            if prev_dir_bytes is not None and path_bytes <= prev_dir_bytes:
                raise BundleVerifyError(
                    f"board-layer.index line {line_no}: directory /{rel_path} out of ASCII byte order"
                )
            if size != 0 or digest_or_target != "-":
                raise BundleVerifyError(
                    f"board-layer.index line {line_no}: directory /{rel_path} must have size 0 and '-'"
                )
            if "/" in rel_path:
                parent_dir = rel_path.rsplit("/", 1)[0]
                if parent_dir not in seen_dirs:
                    raise BundleVerifyError(
                        f"board-layer.index line {line_no}: missing parent directory /{parent_dir}"
                    )
            seen_dirs.add(rel_path)
            prev_dir_bytes = path_bytes
        else:
            in_leaves = True
            if prev_leaf_bytes is not None and path_bytes <= prev_leaf_bytes:
                raise BundleVerifyError(
                    f"board-layer.index line {line_no}: leaf /{rel_path} out of ASCII byte order"
                )
            if "/" not in rel_path:
                raise BundleVerifyError(
                    f"board-layer.index line {line_no}: leaf /{rel_path} cannot sit directly under /overlay"
                )
            parent_dir = rel_path.rsplit("/", 1)[0]
            if parent_dir not in seen_dirs:
                raise BundleVerifyError(
                    f"board-layer.index line {line_no}: missing parent directory /{parent_dir}"
                )
            if kind == "file":
                if size > MAX_BOARD_LAYER_FILE_BYTES:
                    raise BundleVerifyError(
                        f"board-layer.index line {line_no}: file /{rel_path} size {size} exceeds {MAX_BOARD_LAYER_FILE_BYTES}"
                    )
                if not SHA256_RE.fullmatch(digest_or_target):
                    raise BundleVerifyError(
                        f"board-layer.index line {line_no}: invalid SHA-256 for /{rel_path}"
                    )
            else:
                if mode != 0o777 or size != 0:
                    raise BundleVerifyError(
                        f"board-layer.index line {line_no}: symlink /{rel_path} must use mode 0777 and size 0"
                    )
                validate_symlink_target(rel_path, digest_or_target)
            prev_leaf_bytes = path_bytes

        seen_paths.add(rel_path)
        entries.append(
            BoardLayerEntry(
                kind=kind,
                mode=mode,
                size=size,
                digest_or_target=digest_or_target,
                rel_path=rel_path,
            )
        )

    entry_tuple = tuple(entries)
    validate_feature_consistency(features, audio_units, entry_tuple)
    return ParsedBoardLayerIndex(
        features=features,
        audio_units=audio_units,
        entries=entry_tuple,
    )
