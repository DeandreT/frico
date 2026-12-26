# SPDX-License-Identifier: MIT
"""Bounded typed transport for the prebuilt firmware-image engine."""

from __future__ import annotations

import json
import os
import stat
from typing import BinaryIO, Final, Literal, TypedDict, cast

from ._engine import EngineSpec, EngineUnavailable, run_engine

TARGET: Final = "phoenix_ovs"
VERSION: Final = "5.13.8"
MAX_FILE: Final = 32 * 1024 * 1024
_PROTOCOL: Final = "frico.firmware-image.bridge.v1"
_MAX_JSON: Final = 24 * 1024
_MAX_PATH: Final = 4096
_MAX_REPLY: Final = 16 * 1024
_HEADER: Final = 52
_TABLE: Final = 3200
_EXTERNAL: Final = (
    "per-unit SLPI registry and registry version",
    "per-unit camera, IMU, and lens calibration",
    "runtime P4AC audio export and optional per-unit audio profile",
)
_GROUPS: Final = frozenset(
    (
        "adreno650",
        "audio",
        "dsp-adsp",
        "dsp-cdsp",
        "dsp-slpi",
        "sensors",
        "wifi-qca6390",
    )
)
_UNAVAILABLE: Final = "The offline Rust firmware engine is unavailable or incompatible."
_STOPS: Final = {
    (
        1,
        "FIRMWARE_REFUSED",
    ): "The offline Rust firmware engine refused the firmware input or output.",
    (1, "INVALID_MDT"): "The offline Rust firmware engine refused the MDT structure.",
    (2, "INVALID_REQUEST"): "The offline Rust firmware engine refused the request.",
}

ComponentSet = Literal["b10102", "b10113"]
Mode = Literal["inventory", "stage", "compare"]


class FirmwareEngineError(ValueError):
    """Transport and policy failures have only fixed public labels."""


class WholePin(TypedDict):
    kind: Literal["whole-archive"]
    sha256: str


class ComponentPin(TypedDict):
    kind: Literal["component-set"]
    set: ComponentSet


class Input(TypedDict):
    ota_hex: str
    target: str
    version: str
    bluetooth: bool
    verification: WholePin | ComponentPin


class Inventory(TypedDict):
    operation: Literal["inventory"]
    input: Input


class Stage(TypedDict):
    operation: Literal["stage"]
    output_hex: str
    input: Input


class Compare(TypedDict):
    operation: Literal["compare"]
    firmware_stage_hex: str
    input: Input


class StageHeader(TypedDict):
    operation: Literal["stage-sqe", "stage-board"]
    length: int


class MdtLayout(TypedDict):
    operation: Literal["mdt-layout"]
    length: int


class MdtSegments(TypedDict):
    operation: Literal["mdt-segments"]
    length: int


class Summary(TypedDict):
    schema: Literal["frico.private_firmware.v1"]
    mode: Mode
    target: Literal["phoenix_ovs"]
    version: Literal["5.13.8"]
    files_by_subsystem: dict[str, int]
    external_inputs: list[str]


class ComponentDigestStatus(TypedDict):
    scope: Literal["firmware_component_sha256"]
    component_set: ComponentSet
    whole_zip_sha256_verified: Literal[False]


class ComponentSummary(Summary):
    verification: ComponentDigestStatus


def encode_path(path: str) -> str:
    raw = os.fsencode(path)
    if not raw or len(raw) > _MAX_PATH or b"\0" in raw:
        raise FirmwareEngineError("Invalid or oversized firmware path.")
    return raw.hex()


def _unique(pairs: list[tuple[str, object]]) -> dict[str, object]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate firmware reply key")
    return data


def _object(value: object) -> dict[str, object]:
    if not isinstance(value, dict) or not all(isinstance(key, str) for key in value):
        raise FirmwareEngineError(_UNAVAILABLE)
    return cast(dict[str, object], value)


def _call(
    command: Inventory | Stage | Compare | StageHeader | MdtLayout | MdtSegments,
    evidence: bytes = b"",
) -> dict[str, object]:
    header = json.dumps(
        {"protocol": _PROTOCOL, "command": command},
        ensure_ascii=True,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("ascii")
    if len(header) > _MAX_JSON or len(evidence) > _HEADER + _TABLE:
        raise FirmwareEngineError("Firmware request exceeds its size limit.")
    try:
        result = run_engine(
            ("python-v1",),
            payload=len(header).to_bytes(4, "big") + header + evidence,
            timeout=300
            if command["operation"] in ("inventory", "stage", "compare")
            else 15,
            output_limit=_MAX_REPLY,
            spec=EngineSpec.FIRMWARE_IMAGE,
        )
        envelope = _object(json.loads(result.stdout, object_pairs_hook=_unique))
    except (EngineUnavailable, ValueError, RecursionError):
        raise FirmwareEngineError(_UNAVAILABLE) from None
    if envelope.get("protocol") == _PROTOCOL:
        if result.returncode == 0 and envelope.keys() == {"protocol", "result"}:
            return _object(envelope["result"])
        if envelope.keys() == {"protocol", "stop_code"}:
            code = envelope["stop_code"]
            if (
                isinstance(code, str)
                and (message := _STOPS.get((result.returncode, code))) is not None
            ):
                raise FirmwareEngineError(message)
    raise FirmwareEngineError(_UNAVAILABLE)


def firmware(command: Inventory | Stage | Compare) -> Summary | ComponentSummary:
    result = _call(command)
    verification = command["input"]["verification"]
    count_keys = _GROUPS | (
        {"bluetooth-qca6390"} if command["input"]["bluetooth"] else set()
    )
    fields = set(Summary.__required_keys__)
    if verification["kind"] == "component-set":
        fields.add("verification")
        proof = _object(result.get("verification"))
        if (
            proof.keys() != ComponentDigestStatus.__required_keys__
            or proof["scope"] != "firmware_component_sha256"
            or proof["component_set"] != verification["set"]
            or proof["whole_zip_sha256_verified"] is not False
        ):
            raise FirmwareEngineError(_UNAVAILABLE)
    counts = _object(result.get("files_by_subsystem"))
    bounded_counts = tuple(counts.values())
    if (
        result.keys() != fields
        or result["schema"] != "frico.private_firmware.v1"
        or result["mode"] != command["operation"]
        or result["target"] != TARGET
        or result["version"] != VERSION
        or result["external_inputs"] != list(_EXTERNAL)
        or counts.keys() != count_keys
        or not all(
            type(count) is int and 1 <= count <= 1024 for count in bounded_counts
        )
        or sum(cast(tuple[int, ...], bounded_counts)) > 1024
    ):
        raise FirmwareEngineError(_UNAVAILABLE)
    return cast(Summary | ComponentSummary, result)


def _stamp(info: os.stat_result) -> tuple[int, int, int, int, int]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def staged_header_compatible(
    file: BinaryIO,
    state: os.stat_result,
    operation: Literal["stage-sqe", "stage-board"],
) -> bool:
    """Send only a bounded prefix and the size of the already confined stage entry."""
    fd = file.fileno()
    width = 8 if operation == "stage-sqe" else 4
    if not stat.S_ISREG(state.st_mode) or not width <= state.st_size <= MAX_FILE:
        return False
    header = os.pread(fd, width, 0)
    if len(header) != width:
        return False
    reply = _call({"operation": operation, "length": state.st_size}, header)
    if _stamp(os.fstat(fd)) != _stamp(state) or reply.keys() != {"compatible"}:
        raise FirmwareEngineError(_UNAVAILABLE)
    return reply["compatible"] is True


def mdt_segments(file: BinaryIO, size: int) -> dict[int, int]:
    """Read only the fixed header and Rust-selected table from an already confined descriptor."""
    fd = file.fileno()
    state = os.fstat(fd)
    if (
        not stat.S_ISREG(state.st_mode)
        or state.st_size != size
        or not _HEADER <= size <= MAX_FILE
    ):
        raise FirmwareEngineError("Invalid confined MDT file.")
    header = os.pread(fd, _HEADER, 0)
    if len(header) != _HEADER:
        raise FirmwareEngineError("Short confined MDT read.")
    window = _call({"operation": "mdt-layout", "length": size}, header)
    offset, length = window.get("offset"), window.get("length")
    if (
        window.keys() != {"offset", "length"}
        or type(offset) is not int
        or type(length) is not int
        or offset < _HEADER
        or not 32 <= length <= _TABLE
        or length % 32
        or offset + length > size
    ):
        raise FirmwareEngineError(_UNAVAILABLE)
    table = os.pread(fd, length, offset)
    if len(table) != length:
        raise FirmwareEngineError("Short confined MDT table read.")
    reply = _call({"operation": "mdt-segments", "length": size}, header + table)
    if _stamp(os.fstat(fd)) != _stamp(state):
        raise FirmwareEngineError("Confined MDT changed while it was being read.")
    segments = reply.get("segments")
    if (
        reply.keys() != {"segments"}
        or not isinstance(segments, list)
        or len(segments) > length // 32
    ):
        raise FirmwareEngineError(_UNAVAILABLE)
    result: dict[int, int] = {}
    previous = -1
    for row in segments:
        if not isinstance(row, list) or len(row) != 2:
            raise FirmwareEngineError(_UNAVAILABLE)
        index, amount = row
        if (
            type(index) is not int
            or type(amount) is not int
            or not previous < index < length // 32
            or not 1 <= amount <= MAX_FILE
        ):
            raise FirmwareEngineError(_UNAVAILABLE)
        result[index] = amount
        previous = index
    return result
