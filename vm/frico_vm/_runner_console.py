# SPDX-License-Identifier: MIT
"""Decode bounded guest console transcripts and their JSON evidence."""

from __future__ import annotations

from dataclasses import dataclass
import json
import re
from typing import Any

POWEROFF_PATTERN = re.compile(r"reboot:\s+Power down")


ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")


MAX_MONADO_STDERR_CHARS = 4096


@dataclass(frozen=True)
class ParsedConsole:
    fields: dict[str, str]
    ldd_bash_lines: tuple[str, ...]
    xr_ldd_loader_lines: tuple[str, ...]
    xr_ldd_probe_lines: tuple[str, ...]
    xr_pos_json_raw: str | None
    xr_neg_json_raw: str | None
    handshake_ready_seen: bool
    kernel_poweroff_seen: bool
    truncated: bool
    xr_ldd_monado_lines: tuple[str, ...] = ()
    xr_monado_json_raw: str | None = None
    xr_monado_stderr_raw: str | None = None
    xr_driver_json_raw: str | None = None
    xr_vit_json_raw: str | None = None
    xr_ldd_monado_service_lines: tuple[str, ...] = ()
    xr_ldd_monado_service_stderr_raw: str | None = None


def parse_guest_console(console_text: str, *, truncated: bool = False) -> ParsedConsole:
    """Parse structured FRICO_VM_* markers, delimited blocks, and kernel poweroff message."""
    fields: dict[str, str] = {}
    ldd_bash_lines: list[str] = []
    xr_ldd_loader_lines: list[str] = []
    xr_ldd_probe_lines: list[str] = []
    xr_ldd_monado_lines: list[str] = []
    xr_ldd_monado_service_lines: list[str] = []
    xr_ldd_monado_service_stderr_lines: list[str] = []
    xr_pos_json_lines: list[str] = []
    xr_neg_json_lines: list[str] = []
    xr_monado_json_lines: list[str] = []
    xr_monado_stderr_lines: list[str] = []
    xr_driver_json_lines: list[str] = []
    xr_vit_json_lines: list[str] = []
    xr_pos_seen = False
    xr_neg_seen = False
    xr_monado_seen = False
    xr_monado_stderr_seen = False
    xr_driver_seen = False
    xr_vit_seen = False
    xr_ldd_monado_service_stderr_seen = False

    active_block: str | None = None
    handshake_ready_seen = False
    kernel_poweroff_seen = False

    block_markers = {
        "FRICO_VM_LDD_BASH_BEGIN": ("ldd_bash", True),
        "FRICO_VM_LDD_BASH_END": ("ldd_bash", False),
        "FRICO_VM_XR_LDD_LOADER_BEGIN": ("xr_ldd_loader", True),
        "FRICO_VM_XR_LDD_LOADER_END": ("xr_ldd_loader", False),
        "FRICO_VM_XR_LDD_PROBE_BEGIN": ("xr_ldd_probe", True),
        "FRICO_VM_XR_LDD_PROBE_END": ("xr_ldd_probe", False),
        "FRICO_VM_XR_LDD_MONADO_BEGIN": ("xr_ldd_monado", True),
        "FRICO_VM_XR_LDD_MONADO_END": ("xr_ldd_monado", False),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_BEGIN": ("xr_ldd_monado_service", True),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_END": ("xr_ldd_monado_service", False),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_BEGIN": (
            "xr_ldd_monado_service_stderr",
            True,
        ),
        "FRICO_VM_XR_LDD_MONADO_SERVICE_STDERR_END": (
            "xr_ldd_monado_service_stderr",
            False,
        ),
        "FRICO_VM_XR_POS_JSON_BEGIN": ("xr_pos_json", True),
        "FRICO_VM_XR_POS_JSON_END": ("xr_pos_json", False),
        "FRICO_VM_XR_NEG_JSON_BEGIN": ("xr_neg_json", True),
        "FRICO_VM_XR_NEG_JSON_END": ("xr_neg_json", False),
        "FRICO_VM_XR_MONADO_JSON_BEGIN": ("xr_monado_json", True),
        "FRICO_VM_XR_MONADO_JSON_END": ("xr_monado_json", False),
        "FRICO_VM_XR_MONADO_STDERR_BEGIN": ("xr_monado_stderr", True),
        "FRICO_VM_XR_MONADO_STDERR_END": ("xr_monado_stderr", False),
        "FRICO_VM_XR_DRIVER_JSON_BEGIN": ("xr_driver_json", True),
        "FRICO_VM_XR_DRIVER_JSON_END": ("xr_driver_json", False),
        "FRICO_VM_XR_VIT_JSON_BEGIN": ("xr_vit_json", True),
        "FRICO_VM_XR_VIT_JSON_END": ("xr_vit_json", False),
    }

    for raw_line in console_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw_line).rstrip("\r")
        stripped_line = line.strip()
        if POWEROFF_PATTERN.search(line):
            kernel_poweroff_seen = True
        if stripped_line == "FRICO_VM_HANDSHAKE_READY" or stripped_line.startswith(
            "FRICO_VM_HANDSHAKE_READY"
        ):
            handshake_ready_seen = True
            continue
        if stripped_line in block_markers:
            bname, is_begin = block_markers[stripped_line]
            if is_begin:
                active_block = bname
                if bname == "xr_pos_json":
                    xr_pos_seen = True
                elif bname == "xr_neg_json":
                    xr_neg_seen = True
                elif bname == "xr_monado_json":
                    xr_monado_seen = True
                elif bname == "xr_monado_stderr":
                    xr_monado_stderr_seen = True
                elif bname == "xr_driver_json":
                    xr_driver_seen = True
                elif bname == "xr_vit_json":
                    xr_vit_seen = True
                elif bname == "xr_ldd_monado_service_stderr":
                    xr_ldd_monado_service_stderr_seen = True
            elif active_block == bname:
                active_block = None
            continue

        if active_block == "ldd_bash":
            if stripped_line:
                ldd_bash_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_loader":
            if stripped_line:
                xr_ldd_loader_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_probe":
            if stripped_line:
                xr_ldd_probe_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_monado":
            if stripped_line:
                xr_ldd_monado_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_monado_service":
            if stripped_line:
                xr_ldd_monado_service_lines.append(stripped_line)
            continue
        if active_block == "xr_ldd_monado_service_stderr":
            xr_ldd_monado_service_stderr_lines.append(line)
            continue
        if active_block == "xr_pos_json":
            xr_pos_json_lines.append(line)
            continue
        if active_block == "xr_neg_json":
            xr_neg_json_lines.append(line)
            continue
        if active_block == "xr_monado_json":
            xr_monado_json_lines.append(line)
            continue
        if active_block == "xr_monado_stderr":
            xr_monado_stderr_lines.append(line)
            continue
        if active_block == "xr_driver_json":
            xr_driver_json_lines.append(line)
            continue
        if active_block == "xr_vit_json":
            xr_vit_json_lines.append(line)
            continue

        marker_idx = line.find("FRICO_VM_")
        if marker_idx != -1:
            candidate = line[marker_idx:]
            if "=" in candidate:
                key, val = candidate.split("=", 1)
                if re.fullmatch(r"FRICO_VM_[A-Z0-9_]+", key):
                    fields[key] = val

    monado_stderr_raw: str | None = None
    if xr_monado_stderr_seen:
        monado_stderr_raw = "\n".join(xr_monado_stderr_lines).strip()[
            :MAX_MONADO_STDERR_CHARS
        ]
    monado_svc_stderr_raw: str | None = None
    if xr_ldd_monado_service_stderr_seen:
        monado_svc_stderr_raw = "\n".join(xr_ldd_monado_service_stderr_lines).strip()[
            :MAX_MONADO_STDERR_CHARS
        ]

    return ParsedConsole(
        fields=fields,
        ldd_bash_lines=tuple(ldd_bash_lines),
        xr_ldd_loader_lines=tuple(xr_ldd_loader_lines),
        xr_ldd_probe_lines=tuple(xr_ldd_probe_lines),
        xr_pos_json_raw="\n".join(xr_pos_json_lines).strip() if xr_pos_seen else None,
        xr_neg_json_raw="\n".join(xr_neg_json_lines).strip() if xr_neg_seen else None,
        handshake_ready_seen=handshake_ready_seen,
        kernel_poweroff_seen=kernel_poweroff_seen,
        truncated=truncated,
        xr_ldd_monado_lines=tuple(xr_ldd_monado_lines),
        xr_monado_json_raw="\n".join(xr_monado_json_lines).strip()
        if xr_monado_seen
        else None,
        xr_monado_stderr_raw=monado_stderr_raw,
        xr_driver_json_raw="\n".join(xr_driver_json_lines).strip()
        if xr_driver_seen
        else None,
        xr_vit_json_raw="\n".join(xr_vit_json_lines).strip() if xr_vit_seen else None,
        xr_ldd_monado_service_lines=tuple(xr_ldd_monado_service_lines),
        xr_ldd_monado_service_stderr_raw=monado_svc_stderr_raw,
    )


def _try_parse_json_object(raw: str | None) -> tuple[dict[str, Any] | None, str | None]:
    if raw is None or not raw.strip():
        return None, "missing JSON payload"
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, f"invalid JSON: {exc}"
    if not isinstance(parsed, dict):
        return None, "JSON root is not an object"
    return parsed, None
