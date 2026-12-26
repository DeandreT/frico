# SPDX-License-Identifier: MIT
"""Typed, bounded adapter for the paired host boot-image executable."""

from __future__ import annotations

import json
import os
from pathlib import Path
import re
from typing import Final, Literal, TypedDict, cast

from frico._engine import EngineSpec, EngineUnavailable, run_engine

KernelFormat = Literal["raw", "gzip"]
PROTOCOL: Final = "frico.boot-image.bridge.v1"
_AUDITED: Final = frozenset(("Image", "Image.gz", "sm8250-pico4-phoenix.dtb", "config"))
_PAYLOADS: Final = frozenset(("Image", "initramfs.cpio.gz", "sm8250-pico4-phoenix.dtb"))
_SPAN_NAMES: Final = frozenset(("kernel", "ramdisk", "dtb"))
_LAYOUT_NUMBERS: Final = frozenset(
    (
        "page_size",
        "kernel_addr",
        "ramdisk_addr",
        "tags_addr",
        "dtb_addr",
        "window_start",
        "window_size",
    )
)
_MAX_REQUEST: Final = 128 * 1024
_MAX_REPLY: Final = 16 * 1024
_MAX_PATH: Final = 4096
_MAX_DTB: Final = 2 * 1024 * 1024
_PHYSICAL_LIMIT: Final = 1 << 48
_UNAVAILABLE: Final = (
    "the offline Rust boot image engine is unavailable or incompatible"
)

_MESSAGES: Final = {
    "DTB_STRUCTURE": "DTB: expected one complete v17 FDT with bounded blocks",
    "DTB_ARGUMENT_TEXT": "DTB: boot arguments are not valid ascii",
    "INIT_DIGEST": "init: SHA-256 must match the explicit production digest",
    "INIT_FIXTURE": "init: QEMU fixture marker is forbidden",
    "INIT_ENTRY_ALIGNMENT": "init: AArch64 entry point must be four-byte aligned",
    "INIT_ENTRY_BACKING": "init: entry point needs four file-backed executable bytes",
    "OUTPUT_EXISTS": "output already exists",
    "OUTPUT_PRIVATE": "output parent must be caller-owned with mode 0700",
    "OUTPUT_ABSOLUTE": "output path must be absolute",
    "OUTPUT_REPOSITORY": "output must be outside the repository and Git worktrees",
    "AUDIT_DIGEST": "kernel bundle audit digest mismatch",
    "ARCHIVE_CONTENT": "ramdisk newc differs from the exact six-entry production archive",
    "ARCHIVE_ENCODING": "ramdisk gzip differs from the deterministic encoding",
    "HANDOFF_RANGES": "handoff evidence: invalid input, overlapping load ranges, or outside supplied RAM",
    "HANDOFF_DTB_FLAGS": "handoff DTB: requires --handoff-evidence in read-only verify without --extract-to",
    "HANDOFF_DTB_FILE": "handoff DTB: expected a readable bounded regular file",
    "HANDOFF_DTB_STRUCTURE": "handoff DTB: expected one complete v17 FDT with bounded blocks",
    "HANDOFF_DTB_POLICY": "handoff DTB: invalid or disallowed final diagnostic device tree",
    "HANDOFF_DTB_SHUTDOWN": "handoff DTB: required Phoenix shutdown declarations are missing or changed",
    "HANDOFF_DTB_THERMAL": "handoff DTB: required Phoenix thermal declarations are missing or changed",
    "HANDOFF_DTB_CONFLICT": "handoff DTB: final DTB contradicts the supplied handoff evidence or verified payloads",
    "AUDIT_RECEIPT": "kernel bundle audit did not verify the bundle",
    "BOOT_ARGS": "boot args must use unique rdinit=/init, debugfs=off, and optional loglevel=0..8",
    "DTB_POLICY": "DTB: invalid or disallowed diagnostic device tree",
    "INIT_ELF": "init: invalid production AArch64 ELF",
    "CONFIG_POLICY": "config: missing required diagnostic settings or prohibited options enabled",
    "LAYOUT_POLICY": "layout: invalid or conflicting diagnostic layout",
    "LAYOUT_DTB_CONFLICT": "layout: DTB memory contradicts the reference (reserved overlap or outside DT RAM)",
    "GZIP_POLICY": "gzip: invalid or nonmatching diagnostic payload",
    "KERNEL_POLICY": "Image: invalid ARM64 header or footprint",
    "CONTAINER_POLICY": "boot image: invalid or nonmatching Android v2 container",
    "FILE_REFUSED": "a local input or output was refused",
    "INPUT_REGULAR": "expected a bounded nonempty regular file",
    "PATH_DIRECTORY": "path must use existing non-symlink directories",
}


class BootImageError(ValueError):
    """A safe, fixed public diagnostic message."""


class AuditReceipt(TypedDict):
    verified: Literal[True]
    sha256: dict[str, str]


class PackRequest(TypedDict):
    mode: Literal["pack"]
    output: list[int]


class VerifyRequest(TypedDict):
    mode: Literal["verify"]
    boot_image: list[int]
    extract_to: list[int] | None
    handoff_evidence: list[int] | None
    handoff_dtb: list[int] | None


Action = PackRequest | VerifyRequest


class _RequestCore(TypedDict):
    protocol: Literal["frico.boot-image.bridge.v1"]
    kernel_bundle: list[int]
    receipt: AuditReceipt
    init: list[int]
    init_sha256: str
    kernel_format: KernelFormat
    layout: list[int] | None
    cmdline: str
    action: Action


class Request(_RequestCore, total=False):
    phoenix_stock_header: Literal[True]


class PhoenixHeaderReport(TypedDict):
    kind: Literal["phoenix-stock-header"]
    fields: dict[str, int]
    dtb_ram_banks: int
    dtb_static_reservations: int
    dtb_dynamic_reservations: int
    physical_handoff_verified: Literal[False]


class LayoutReport(TypedDict):
    kind: Literal["synthetic-file-test", "caller-numeric-reference"]
    fields: dict[str, int]
    load_intervals_end_exclusive: dict[str, list[int]]
    dtb_mapping_interval_end_exclusive: list[int]
    dtb_ram_banks: int
    dtb_ram_coverage: Literal["unknown", "covered", "conflicting"]
    outside_described_dtb_ram: list[str]
    dtb_static_reservations: int
    dtb_reservation_overlaps: list[str]
    dtb_dynamic_reservations: int
    physical_handoff_verified: Literal[False]


class HandoffDtbReport(TypedDict):
    consistency_only: Literal[True]
    dtb_bytes: int
    ram_banks: int
    memreserve_entries: int
    static_reserved_memory_entries: int
    dynamic_reservations: int
    chosen_bootargs_present: bool
    physical_handoff_verified: Literal[False]


class _HandoffReportCore(TypedDict):
    kind: Literal[
        "caller-supplied-range-comparison",
        "caller-supplied-final-dtb-consistency",
    ]
    load_intervals_end_exclusive: dict[str, list[int]]
    ramdisk_page_interval_end_exclusive: list[int]
    dtb_mapping_interval_end_exclusive: list[int]
    supplied_ram_banks: int
    supplied_reserved_ranges: int
    physical_handoff_verified: Literal[False]


class HandoffReport(_HandoffReportCore, total=False):
    final_dtb: HandoffDtbReport


class _ReportCore(TypedDict):
    verified: Literal[True]
    offline_only: Literal[True]
    header_version: Literal[2]
    boot_size: int
    boot_sha256: str
    kernel_format: KernelFormat
    kernel_arm64_image_size: int
    kernel_efi_image_size: int | None
    layout: LayoutReport | PhoenixHeaderReport
    kernel_bundle_sha256: dict[str, str]
    init_sha256: str
    payload_sha256: dict[str, str]
    cmdline: str


class Report(_ReportCore, total=False):
    handoff_comparison: HandoffReport


def _object(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        return None
    return cast(dict[str, object], value)


def _sha(value: object) -> bool:
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _hashes(value: object, expected: frozenset[str]) -> dict[str, str] | None:
    result = _object(value)
    if (
        result is None
        or result.keys() != expected
        or not all(_sha(item) for item in result.values())
    ):
        return None
    return cast(dict[str, str], result)


def checked_receipt(value: object) -> AuditReceipt:
    report = _object(value)
    if report is None or report.get("verified") is not True:
        raise BootImageError("kernel bundle audit did not verify the bundle")
    hashes = _hashes(report.get("sha256"), _AUDITED)
    if hashes is None:
        raise BootImageError(
            "kernel bundle audit did not return the four checked digests"
        )
    return {"verified": True, "sha256": hashes}


def at_path(path: Path) -> list[int]:
    raw = os.fsencode(path)
    if not raw or len(raw) > _MAX_PATH or b"\0" in raw:
        raise BootImageError("invalid or oversized local path")
    return list(raw)


def _uint(value: object, upper: int = _PHYSICAL_LIMIT) -> bool:
    return type(value) is int and 0 <= value <= upper


def _span(value: object) -> bool:
    return (
        isinstance(value, list)
        and len(value) == 2
        and type(value[0]) is int
        and type(value[1]) is int
        and 0 <= value[0] < value[1] <= _PHYSICAL_LIMIT
    )


def _regions(value: object, *, tags: bool = False) -> bool:
    regions = _object(value)
    return (
        regions is not None
        and _SPAN_NAMES
        <= regions.keys()
        <= (_SPAN_NAMES | ({"tags"} if tags else set()))
        and all(_span(span) for span in regions.values())
    )


def _region_names(value: object, *, kernel_base: bool = False) -> bool:
    names = _SPAN_NAMES | {"tags"} | ({"kernel-base"} if kernel_base else set())
    return isinstance(value, list) and all(
        isinstance(item, str) and item in names for item in value
    )


def _layout(value: object, request: Request) -> bool:
    result = _object(value)
    if request.get("phoenix_stock_header"):
        if result is None or result.keys() != PhoenixHeaderReport.__required_keys__:
            return False
        fields = _object(result["fields"])
        return (
            request["layout"] is None
            and result["kind"] == "phoenix-stock-header"
            and fields is not None
            and fields
            == {
                "page_size": 4096,
                "kernel_addr": 0x8000,
                "ramdisk_addr": 0x01000000,
                "tags_addr": 0x100,
                "dtb_addr": 0x01F00000,
            }
            and all(_uint(item) for item in fields.values())
            and _uint(result["dtb_ram_banks"])
            and _uint(result["dtb_static_reservations"])
            and _uint(result["dtb_dynamic_reservations"])
            and result["physical_handoff_verified"] is False
        )
    if result is None or result.keys() != LayoutReport.__required_keys__:
        return False
    fields = _object(result["fields"])
    return (
        result["kind"]
        == (
            "synthetic-file-test"
            if request["layout"] is None
            else "caller-numeric-reference"
        )
        and fields is not None
        and fields.keys() == _LAYOUT_NUMBERS
        and all(_uint(item) for item in fields.values())
        and fields["page_size"] == 4096
        and _regions(result["load_intervals_end_exclusive"], tags=True)
        and _span(result["dtb_mapping_interval_end_exclusive"])
        and _uint(result["dtb_ram_banks"])
        and result["dtb_ram_coverage"] in ("unknown", "covered", "conflicting")
        and _region_names(result["outside_described_dtb_ram"], kernel_base=True)
        and _uint(result["dtb_static_reservations"])
        and _region_names(result["dtb_reservation_overlaps"])
        and _uint(result["dtb_dynamic_reservations"])
        and result["physical_handoff_verified"] is False
    )


def _handoff_dtb(value: object, dtb_span: object) -> bool:
    result = _object(value)
    if (
        result is None
        or result.keys() != HandoffDtbReport.__required_keys__
        or not _span(dtb_span)
    ):
        return False
    dtb_bytes = result["dtb_bytes"]
    if isinstance(dtb_bytes, bool) or not isinstance(dtb_bytes, int):
        return False
    span = cast(list[int], dtb_span)
    return (
        result["consistency_only"] is True
        and 40 <= dtb_bytes <= _MAX_DTB
        and dtb_bytes == span[1] - span[0]
        and _uint(result["ram_banks"], _MAX_DTB // 8)
        and result["ram_banks"] != 0
        and _uint(result["memreserve_entries"], _MAX_DTB // 16)
        and _uint(result["static_reserved_memory_entries"], _MAX_DTB // 8)
        and _uint(result["dynamic_reservations"], _MAX_DTB // 4)
        and isinstance(result["chosen_bootargs_present"], bool)
        and result["physical_handoff_verified"] is False
    )


def _handoff(value: object, *, with_dtb: bool) -> bool:
    result = _object(value)
    if result is None:
        return False
    expected_keys = _HandoffReportCore.__required_keys__ | (
        {"final_dtb"} if with_dtb else set()
    )
    expected_kind = (
        "caller-supplied-final-dtb-consistency"
        if with_dtb
        else "caller-supplied-range-comparison"
    )
    if not (
        result.keys() == expected_keys
        and result["kind"] == expected_kind
        and _regions(result["load_intervals_end_exclusive"])
        and _span(result["ramdisk_page_interval_end_exclusive"])
        and _span(result["dtb_mapping_interval_end_exclusive"])
        and _uint(result["supplied_ram_banks"], 128)
        and result["supplied_ram_banks"] != 0
        and _uint(result["supplied_reserved_ranges"], 128)
        and result["physical_handoff_verified"] is False
    ):
        return False
    if not with_dtb:
        return True
    regions = _object(result["load_intervals_end_exclusive"])
    return regions is not None and _handoff_dtb(result["final_dtb"], regions.get("dtb"))


def _report(value: object, request: Request) -> Report:
    action = request["action"]
    handoff = action["mode"] == "verify" and action["handoff_evidence"] is not None
    handoff_dtb = action["mode"] == "verify" and action["handoff_dtb"] is not None
    if handoff_dtb and not handoff:
        raise BootImageError(_UNAVAILABLE)
    keys = Report.__required_keys__ | ({"handoff_comparison"} if handoff else set())
    result = _object(value)
    payload_names = _PAYLOADS | (
        {"Image.gz"} if request["kernel_format"] == "gzip" else set()
    )
    if (
        result is not None
        and result.keys() == keys
        and result["verified"] is True
        and result["offline_only"] is True
        and _uint(result["header_version"])
        and result["header_version"] == 2
        and _uint(result["boot_size"], 96 * 1024 * 1024)
        and result["boot_size"] != 0
        and _sha(result["boot_sha256"])
        and result["kernel_format"] == request["kernel_format"]
        and _uint(result["kernel_arm64_image_size"], 256 * 1024 * 1024)
        and (
            result["kernel_efi_image_size"] is None
            or _uint(result["kernel_efi_image_size"], 256 * 1024 * 1024)
        )
        and _layout(result["layout"], request)
        and _hashes(result["kernel_bundle_sha256"], _AUDITED)
        == request["receipt"]["sha256"]
        and _sha(result["init_sha256"])
        and result["init_sha256"] == request["init_sha256"]
        and _hashes(result["payload_sha256"], payload_names) is not None
        and result["cmdline"] == request["cmdline"]
        and (
            not handoff
            or _handoff(result.get("handoff_comparison"), with_dtb=handoff_dtb)
        )
    ):
        return cast(Report, result)
    raise BootImageError(_UNAVAILABLE)


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def invoke(request: Request) -> Report:
    data = json.dumps(
        request, ensure_ascii=True, allow_nan=False, separators=(",", ":")
    ).encode("ascii")
    if len(data) > _MAX_REQUEST:
        raise BootImageError("boot image request exceeds its size limit")
    try:
        reply = run_engine(
            ("python-v1",),
            payload=data,
            timeout=90,
            output_limit=_MAX_REPLY,
            spec=EngineSpec.BOOT_IMAGE,
        )
        decoded: object = json.loads(reply.stdout, object_pairs_hook=_unique)
        envelope = _object(decoded)
    except (EngineUnavailable, ValueError, RecursionError):
        raise BootImageError(_UNAVAILABLE) from None
    if envelope is not None and envelope.get("protocol") == PROTOCOL:
        if reply.returncode == 0 and envelope.keys() == {"protocol", "result"}:
            return _report(envelope["result"], request)
        if reply.returncode == 1 and envelope.keys() == {"protocol", "stop_code"}:
            code = envelope["stop_code"]
            if isinstance(code, str) and code in _MESSAGES:
                raise BootImageError(_MESSAGES[code])
    raise BootImageError(_UNAVAILABLE)
