# SPDX-License-Identifier: MIT
"""Offline image inspection via the paired Rust engine; no boot authorization."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Final, TypedDict, cast

from ._engine import EngineUnavailable, run_engine
from .sanitize import sanitize_text

SCHEMA_VERSION: Final = "frico.image_inspect.v1"
MAX_HEADER_READ_BYTES: Final = 1024 * 1024
DEFAULT_MAX_HASH_BYTES: Final = 64 * 1024 * 1024
_PROTOCOL: Final = "frico.image_inspect.bridge.v1"
_INVALID: Final = "The offline Rust image inspector is unavailable or incompatible."
_REFUSALS: Final = {
    "MISSING": "Artifact path does not exist.",
    "UNSAFE_PATH": "Refusing to follow symlinks or traverse a non-directory component.",
    "SYMLINK": "Refusing to follow symlinks or traverse a non-directory component.",
    "NON_REGULAR": (
        "Refusing to inspect non-regular file (block devices, character devices, FIFOs, "
        "and directories are blocked for safety)."
    ),
    "EMPTY": "Artifact file is empty (0 bytes).",
    "READ_FAILED": "Cannot read artifact safely.",
    "CHANGED": "Artifact changed during inspection.",
    "INVALID_REQUEST": "Invalid artifact inspection request.",
}
_FIELDS: Final = {
    "unknown_or_compressed": "",
    "linux_arm64_image": (
        "architecture endianness page_size_hint text_offset declared_image_size "
        "image_size_semantics compatible_with_arm64_le"
    ),
    "android_boot_image": "header_version kernel_size ramdisk_size page_size expected_aligned_size",
    "flattened_device_tree": "version last_compatible_version totalsize root_model root_compatible",
    "gpt_disk_image": (
        "lba_size gpt_revision disk_guid current_lba backup_lba first_usable_lba last_usable_lba "
        "header_crc32_valid partition_array_crc32_valid partition_count has_arm64_root_guid "
        "has_x86_64_root_guid partitions"
    ),
}
_ANDROID_EXTRA: Final = frozenset(
    {"second_size", "recovery_dtbo_size", "dtb_size", "header_size", "signature_size"}
)


class ImageInspectionError(ValueError):
    """Raised when a local artifact cannot be safely inspected."""


class HashResult(TypedDict):
    computed: bool
    sha256: str | None
    reason: str | None


class ImageReport(TypedDict):
    schema_version: str
    artifact_name: str
    file_size_bytes: int
    hash: HashResult
    inspection: dict[str, object]
    licensing_notice: str


def _mapping(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise ImageInspectionError(_INVALID)
    return cast(dict[str, object], value)


def _strings(value: object) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise ImageInspectionError(_INVALID)
    return cast(list[str], value)


def _inspection(value: object) -> dict[str, object]:
    data = _mapping(value).copy()
    kind = data.get("format")
    if not isinstance(kind, str) or kind not in _FIELDS:
        raise ImageInspectionError(_INVALID)
    required = {"format", "warnings", *_FIELDS[kind].split()}
    extra = _ANDROID_EXTRA if kind == "android_boot_image" else frozenset()
    if not required <= data.keys() or data.keys() - required - extra:
        raise ImageInspectionError(_INVALID)
    _strings(data["warnings"])
    for key, field in data.items():
        if key in {"format", "warnings", "root_model", "root_compatible", "partitions"}:
            continue
        if key in {
            "architecture",
            "endianness",
            "page_size_hint",
            "image_size_semantics",
            "disk_guid",
            "gpt_revision",
        }:
            valid = isinstance(field, str)
        elif (
            key.startswith("has_")
            or key.endswith("_valid")
            or key == "compatible_with_arm64_le"
        ):
            valid = type(field) is bool or (
                key == "partition_array_crc32_valid" and field is None
            )
        else:
            valid = type(field) is int or (
                kind == "android_boot_image" and field is None
            )
        if not valid:
            raise ImageInspectionError(_INVALID)
    if kind == "flattened_device_tree":
        model = data["root_model"]
        if model is not None:
            if not isinstance(model, str):
                raise ImageInspectionError(_INVALID)
            data["root_model"] = sanitize_text(model, max_len=120)
        data["root_compatible"] = [
            sanitize_text(item, max_len=96)
            for item in _strings(data["root_compatible"])[:12]
        ]
    if kind == "gpt_disk_image":
        partitions = data["partitions"]
        if not isinstance(partitions, list) or len(partitions) > 4096:
            raise ImageInspectionError(_INVALID)
        for part in partitions:
            row = _mapping(part)
            if row.keys() != {
                "index",
                "name",
                "type_guid",
                "type_label",
                "first_lba",
                "last_lba",
                "size_bytes",
                "attributes",
            } or not isinstance(name := row.get("name"), str):
                raise ImageInspectionError(_INVALID)
            row["name"] = sanitize_text(name, max_len=72)
    return data


def inspect_local_artifact(
    artifact_path: str | Path, *, full_hash: bool = False
) -> ImageReport:
    """Inspect a regular local artifact, optionally hashing the whole opened file."""
    path = Path(artifact_path)
    payload = json.dumps(
        {"path_hex": os.fsencode(path).hex(), "full_hash": full_hash}
    ).encode("ascii")
    try:
        response = run_engine(
            ("inspect-image-v1",),
            payload=payload,
            timeout=3600 if full_hash else 60,
            output_limit=8 * 1024 * 1024,
        )
        body = _mapping(json.loads(response.stdout))
    except (EngineUnavailable, ValueError, RecursionError) as exc:
        raise ImageInspectionError(_INVALID) from exc
    if body.get("protocol") != _PROTOCOL:
        raise ImageInspectionError(_INVALID)
    if response.returncode == 2 and body.keys() == {"protocol", "error"}:
        code = body["error"]
        raise ImageInspectionError(
            _REFUSALS.get(code, _INVALID) if isinstance(code, str) else _INVALID
        )
    if response.returncode != 0 or body.keys() != {"protocol", "result"}:
        raise ImageInspectionError(_INVALID)
    data = _mapping(body["result"])
    if data.keys() != {"file_size_bytes", "sha256", "inspection"}:
        raise ImageInspectionError(_INVALID)
    size = data["file_size_bytes"]
    if not isinstance(size, int) or isinstance(size, bool) or not 0 < size < 1 << 64:
        raise ImageInspectionError(_INVALID)
    digest = data["sha256"]
    if full_hash or size <= DEFAULT_MAX_HASH_BYTES:
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise ImageInspectionError(_INVALID)
        hash_result = HashResult(computed=True, sha256=digest, reason=None)
    else:
        if digest is not None:
            raise ImageInspectionError(_INVALID)
        hash_result = HashResult(
            computed=False,
            sha256=None,
            reason=(
                f"File size ({size} bytes) exceeds default {DEFAULT_MAX_HASH_BYTES} byte auto-hash cap; "
                "pass --full-hash to hash large images."
            ),
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "artifact_name": sanitize_text(path.name, max_len=128),
        "file_size_bytes": size,
        "hash": hash_result,
        "inspection": _inspection(data["inspection"]),
        "licensing_notice": (
            "Offline local inspection only. Do not redistribute proprietary Valve Steam Frame OS "
            "recovery images, Steam Client/SteamVR binaries, or PICO/Qualcomm firmware blobs."
        ),
    }
