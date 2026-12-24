# SPDX-License-Identifier: MIT
"""Capture bounded generic Kconfig and device-tree evidence for the Rust assessor."""

from __future__ import annotations

from pathlib import Path
import re
import struct
from typing import TypedDict, cast

from frico_board.fdt import DtNode, FdtParseError, load_devicetree
from frico_board.kconfig import load_kconfig, summarize_config_evidence
from power_bridge import PowerCheck, request_power
from power_contract import (
    REQUIRED_BATTERY_CHARGE_END_DT_PROPS,
    REQUIRED_BATTERY_JEITA_DT_PROPS,
    REQUIRED_KERNEL_KCONFIGS,
    PowerPrereqError,
    _ensure_private_offline_path,
)

from frico_system.integrity import sha256_file_bounded


class _FileEvidence(TypedDict):
    path: str
    sha256: str
    size_bytes: int


class _ConfigEvidence(_FileEvidence):
    arch: str | None
    kernel_version: str | None
    evidence_kind: str
    is_resolved_dotconfig: bool
    note: str


class _DtEvidence(_FileEvidence):
    source_kind: str
    root_model: str | None
    root_compatibles: list[str]


class _ConfigInput(TypedDict):
    report: _ConfigEvidence
    symbols: dict[str, str]
    thermal_delay_ms: int | None


class _Node(TypedDict):
    path: str
    name: str
    label: str | None
    enabled: bool
    compatibles: list[str]
    trip_type: str | None
    temperature: int | None
    cells: dict[str, list[int]]


class _DtInput(TypedDict):
    report: _DtEvidence
    nodes: list[_Node]
    serial1_alias: str
    node_refs: list[str]


class _KernelEvidence(TypedDict):
    config: _ConfigEvidence | None
    devicetree: _DtEvidence | None


class KernelReport(TypedDict):
    schema_version: int
    audit_kind: str
    passed: bool
    kernel_protections_sufficient_alone: bool
    userspace_daemons_still_required: list[str]
    real_hardware_safety_verified: bool
    evidence: _KernelEvidence
    checks: list[PowerCheck]
    blocking_reasons: list[str]
    warnings: list[str]


def _file(path: Path) -> _FileEvidence:
    digest, size = sha256_file_bounded(
        path, max_bytes=16 * 1024 * 1024, follow_symlinks=False
    )
    return {"path": str(path), "sha256": digest, "size_bytes": size}


def _config(path: Path) -> _ConfigInput:
    path = _ensure_private_offline_path(path, label="kernel config")
    file = _file(path)
    config = load_kconfig(path)
    shape = summarize_config_evidence(config)
    symbols = (
        *[symbol for group in REQUIRED_KERNEL_KCONFIGS.values() for symbol in group],
        "CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE",
        "CONFIG_SENSORS_PWM_FAN",
    )
    return {
        "report": {
            **file,
            "arch": config.arch,
            "kernel_version": config.kernel_version,
            "evidence_kind": shape["evidence_kind"],
            "is_resolved_dotconfig": shape["is_resolved_dotconfig"],
            "note": shape["note"],
        },
        "symbols": {
            symbol: value
            for symbol in symbols
            if (value := config.get(symbol)) is not None
        },
        "thermal_delay_ms": config.get_int(
            "CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS"
        ),
    }


def _extract_u32_cells(raw: object) -> list[int]:
    if isinstance(raw, list):
        return [int(item) for item in raw if isinstance(item, int)]
    if not isinstance(raw, str):
        return []
    cells: list[int] = []
    for group in re.findall(r"<([^>]+)>", raw):
        for token in group.replace("(", " ").replace(")", " ").split():
            try:
                cells.append(int(token, 0) & 0xFFFFFFFF)
            except ValueError:
                continue
    return cells


def _decode_trip_type(raw: object) -> str:
    if isinstance(raw, str):
        if raw == "<9 bytes>":
            # Compatibility with the board parser's packed 'critical' representation.
            return "critical"
        match = re.search(r'"([^"]+)"', raw)
        return cast("str", match.group(1)) if match else raw.strip()
    if isinstance(raw, list) and raw and all(isinstance(item, int) for item in raw):
        packed = b"".join(struct.pack(">I", item & 0xFFFFFFFF) for item in raw)
        return packed.split(b"\0", 1)[0].decode("ascii", errors="replace")
    return ""


_COMPATIBLES = frozenset(
    {
        "pico,phoenix-pm8150b-battery",
        "qcom,pm8150b-typec",
        "pico,phoenix-ls026b3sa",
        "pwm-fan",
    }
)
_CELLS = (
    *REQUIRED_BATTERY_JEITA_DT_PROPS,
    *REQUIRED_BATTERY_CHARGE_END_DT_PROPS,
    "qcom,jeita-fv-ranges",
)


def _node(node: DtNode, serial1: str) -> _Node | None:
    thermal = node.path.startswith("/thermal-zones/")
    compatibles = [value for value in node.compatibles if value in _COMPATIBLES]
    if not (
        thermal
        or compatibles
        or node.label == "uart1"
        or node.path == serial1
        or node.name in ("caps-0", "caps-1")
        or "bcl" in node.name.lower()
        or "limits-dcvs" in node.name.lower()
    ):
        return None
    temperatures = (
        _extract_u32_cells(node.properties.get("temperature")) if thermal else []
    )
    cells = (
        {
            name: _extract_u32_cells(node.properties[name])
            for name in _CELLS
            if name in node.properties
        }
        if "pico,phoenix-pm8150b-battery" in compatibles
        else {}
    )
    return {
        "path": node.path,
        "name": node.name,
        "label": node.label,
        "enabled": node.is_enabled,
        "compatibles": compatibles,
        "cells": cells,
        "trip_type": _decode_trip_type(node.properties.get("type"))
        if thermal
        else None,
        "temperature": temperatures[0] if temperatures else None,
    }


def _devicetree(path: Path) -> _DtInput:
    path = _ensure_private_offline_path(path, label="devicetree")
    file = _file(path)
    try:
        doc = load_devicetree(path)
    except FdtParseError as exc:
        raise PowerPrereqError(f"Failed to parse devicetree {path}: {exc}") from exc
    serial1 = doc.aliases.get("serial1", "")
    return {
        "report": {
            **file,
            "source_kind": doc.source_kind,
            "root_model": doc.root_model,
            "root_compatibles": list(doc.root_compatibles),
        },
        "nodes": [
            record for node in doc.nodes if (record := _node(node, serial1)) is not None
        ],
        "serial1_alias": serial1,
        "node_refs": sorted(doc.node_refs.intersection(("pm8150b_typec", "uart1"))),
    }


def assess_kernel_artifacts(
    *,
    config_path: Path | None = None,
    dtb_path: Path | None = None,
    verify_pinned_hashes: bool = False,
) -> KernelReport:
    if config_path is None and dtb_path is None:
        raise PowerPrereqError("Supply at least one of config_path or dtb_path")
    report = request_power(
        "audit_power_kernel",
        {
            "config": _config(config_path) if config_path is not None else None,
            "devicetree": _devicetree(dtb_path) if dtb_path is not None else None,
            "verify_pinned_hashes": verify_pinned_hashes,
        },
        "kernel-power-prerequisites",
    )
    return cast("KernelReport", report)
