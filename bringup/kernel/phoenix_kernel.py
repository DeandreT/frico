#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and audit the offline Frico Phoenix no-storage diagnostics kernel."""

from __future__ import annotations

import argparse
from collections.abc import Callable
import gzip
import hashlib
import importlib
import io
import itertools
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import Protocol, TypedDict, cast, overload
import zlib

HERE = Path(__file__).resolve().parent
_BOARD_DIR = str(HERE.parents[1] / "board")
if _BOARD_DIR not in sys.path:
    sys.path.insert(0, _BOARD_DIR)

from frico_board.audit import audit_abl_dtbo_safety
from frico_board.fdt import DtNode, parse_dtb_bytes
from frico_board.kbuild import (
    TESTED_KBUILD_PROVENANCE,
    _assert_arm64_le_4k_image,
    _parse_arm64_image_bytes,
    build_sandbox_command,
    plan_kernel_build,
)
from frico_board.kconfig import parse_kconfig_text


class FdtProperty(Protocol):
    def as_str(self) -> str: ...
    def __bytes__(self) -> bytes: ...


class FdtTree(Protocol):
    def path_offset(self, path: str, quiet: tuple[int, ...] = ()) -> int: ...
    @overload
    def getprop(self, nodeoffset: int, prop_name: str) -> FdtProperty: ...
    @overload
    def getprop(
        self, nodeoffset: int, prop_name: str, quiet: tuple[int, ...]
    ) -> FdtProperty | int: ...
    def setprop(
        self, nodeoffset: int, prop_name: str, val: bytes, quiet: tuple[int, ...] = ()
    ) -> int: ...
    def setprop_str(
        self, nodeoffset: int, prop_name: str, val: str, quiet: tuple[int, ...] = ()
    ) -> int: ...
    def setprop_u32(
        self, nodeoffset: int, prop_name: str, val: int, quiet: tuple[int, ...] = ()
    ) -> int: ...
    def resize(self, size: int, quiet: tuple[int, ...] = ()) -> int: ...
    def pack(self, quiet: tuple[int, ...] = ()) -> int: ...
    def as_bytearray(self) -> bytearray: ...
    def first_subnode(self, nodeoffset: int, quiet: tuple[int, ...] = ()) -> int: ...
    def next_subnode(self, nodeoffset: int, quiet: tuple[int, ...] = ()) -> int: ...
    def get_name(self, nodeoffset: int) -> str: ...
    def set_name(self, nodeoffset: int, name: str) -> int: ...
    def add_subnode(self, parentoffset: int, name: str) -> int: ...
    def del_node(self, nodeoffset: int, quiet: tuple[int, ...] = ()) -> int: ...
    def delprop(self, nodeoffset: int, prop_name: str) -> int: ...


class LibFdtModule(Protocol):
    NOTFOUND: int
    FdtException: type[Exception]

    def Fdt(self, data: bytes) -> FdtTree: ...
    def check_err(self, val: int, quiet: tuple[int, ...] = ()) -> int: ...
    def fdt_check_full(self, fdt: bytearray, bufsize: int) -> int: ...


class _SafetyFields(TypedDict):
    battery: str
    physical_usb: str
    physical_init: str
    physical_validation: bool


class PhoenixAuditReport(_SafetyFields):
    verified: bool
    sha256: dict[str, str]
    sizes: dict[str, int]
    kernel_footprint_bytes: int
    kernel_text_offset: int
    declared_thermal_zones: dict[str, int]


libfdt: LibFdtModule = cast(LibFdtModule, importlib.import_module("libfdt"))

COMMIT = TESTED_KBUILD_PROVENANCE["commit"]
TAG = TESTED_KBUILD_PROVENANCE["tag"]
SOURCE_SHA256 = "32ba66d6f174bbf20c4f582eac26d94cfa922d929686ed4eb30fb01b5f840092"
SOURCE_MAX_BYTES = 400_000_000
LLVM = Path("/usr/lib/llvm21")
FRAGMENT = HERE / "diagnostic.config"
TRIAL_FRAGMENT = HERE / "bootloader-trial.config"
DT_SOURCE = HERE / "phoenix-diagnostic.dts"
DT_NAME = "sm8250-pico4-phoenix.dtb"
RECORD = "artifacts.json"
LIMITS = {
    "Image": 192 * 1024 * 1024,
    "Image.gz": 64 * 1024 * 1024,
    DT_NAME: 2 * 1024 * 1024,
    "config": 512 * 1024,
    RECORD: 16 * 1024,
}
COMPATIBLES = ["pico,phoenix", "qcom,sm8250"]
MODEL = "PICO 4 (phoenix)"
SAFETY: _SafetyFields = {
    "battery": "unavailable: PM8150B battery driver and node disabled",
    "physical_usb": "blocked by mandatory battery guard",
    "physical_init": "expected to fail closed and request poweroff before USB",
    "physical_validation": False,
}
TSENS0 = "/soc@0/thermal-sensor@c263000"
TSENS1 = "/soc@0/thermal-sensor@c265000"
PMIC_PATH = "/soc@0/spmi@c440000"
TSENS_PROVIDERS = {TSENS0: 16, TSENS1: 9}
# Pinned sm8250.dtsi channel indices; the channels skipped here are used by
# other SoC zones, not by the 14-zone diagnostic inventory.
TSENS_ZONES = {
    **{f"cpu{i}-thermal": (TSENS0, i + 1) for i in range(4)},
    **{f"cpu{i}-top-thermal": (TSENS0, i + 3) for i in range(4, 8)},
    **{f"cpu{i}-bottom-thermal": (TSENS0, i + 7) for i in range(4, 8)},
    "gpu-top-thermal": (TSENS0, 15),
    "gpu-bottom-thermal": (TSENS1, 8),
}
PMIC_ZONES = {
    f"{model}-thermal": (f"{PMIC_PATH}/pmic@{sid}/temp-alarm@2400",)
    for model, sid in (("pm8150", 0), ("pm8150b", 2), ("pm8150l", 4))
}
UFS_HOST = "/soc@0/ufshc@1d84000"
UFS_PHY = "/soc@0/phy@1d87000"
ADSP_RPC_HEAP = "/reserved-memory/adsp-rpc-heap"
ADSP_FASTRPC = "/soc@0/remoteproc@17300000/glink-edge/fastrpc"
USB_WRAPPER = "/soc@0/usb@a6f8800"
USB_CONTROLLER = USB_WRAPPER + "/usb@a600000"
USB2_PHY = "/soc@0/phy@88e3000"
USB3_PHY = "/soc@0/phy@88e8000"


class AuditError(ValueError):
    """A diagnostic artifact or input failed verification."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AuditError(message)


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def audit_config(data: bytes, *, trial: bool = False) -> None:
    cfg = parse_kconfig_text(data.decode("utf-8"))
    require(
        cfg.evidence_kind == "resolved-dotconfig"
        and cfg.arch == "arm64"
        and cfg.kernel_version == "7.2.0"
        and cfg.get("CONFIG_ARM64") == "y"
        and cfg.get("CONFIG_CC_IS_CLANG") == "y"
        and cfg.get_int("CONFIG_CLANG_VERSION") == 210108,
        "expected the LLVM 21.1.8-resolved ARM64 Linux 7.2.0 config",
    )
    expected = dict(parse_kconfig_text(FRAGMENT.read_text(encoding="utf-8")).entries)
    if trial:
        expected.update(
            parse_kconfig_text(TRIAL_FRAGMENT.read_text(encoding="utf-8")).entries
        )
    mismatches = [
        name for name, entry in expected.items() if cfg.get(name) != entry.value
    ]
    require(not mismatches, f"config policy mismatch: {', '.join(sorted(mismatches))}")
    require(
        cfg.is_explicitly_disabled("CONFIG_BLOCK"),
        "CONFIG_BLOCK must explicitly be off",
    )
    require(
        not any(entry.value == "m" for entry in cfg.entries.values()),
        "loadable modules are forbidden",
    )
    charging = sorted(
        name
        for name, entry in cfg.entries.items()
        if name.startswith(("CONFIG_BATTERY_", "CONFIG_CHARGER_"))
        and entry.value == "y"
    )
    require(
        not charging,
        f"battery and charger drivers are forbidden: {', '.join(charging)}",
    )
    require(
        cfg.get("CONFIG_CPU_BIG_ENDIAN") is None
        and cfg.get("CONFIG_ARM64_16K_PAGES") is None
        and cfg.get("CONFIG_ARM64_64K_PAGES") is None,
        "expected little-endian ARM64, 4 KiB pages",
    )


def _phandle_paths(
    nodes: dict[str, DtNode], prop: Callable[[str, str], bytes | None]
) -> dict[bytes, str | None]:
    # Include disabled nodes in collision checks, just as in the final DT.
    refs: dict[bytes, str | None] = {}
    for path, node in nodes.items():
        if not {"phandle", "linux,phandle"}.intersection(node.properties):
            continue
        aliases = {
            raw
            for name in ("phandle", "linux,phandle")
            if (raw := prop(path, name)) is not None
        }
        for raw in aliases:
            if len(raw) < 4:
                continue
            key = raw[:4]
            valid = len(aliases) == 1 and len(raw) == 4 and key not in refs
            refs[key] = path if valid and key not in (bytes(4), b"\xff" * 4) else None
    return refs


def _audit_adsp_heap(
    nodes: dict[str, DtNode],
    prop: Callable[[str, str], bytes | None],
    refs: dict[bytes, str | None],
) -> None:
    heap = ADSP_RPC_HEAP
    require(
        heap in nodes and prop(heap, "status") == b"disabled\0",
        "ADSP RPC heap must be present and explicitly disabled",
    )
    link = prop(ADSP_FASTRPC, "memory-region") if ADSP_FASTRPC in nodes else None
    require(
        prop(heap, "compatible") == b"shared-dma-pool\0"
        and prop(heap, "reusable") == b""
        and prop(heap, "no-map") is None
        and prop(heap, "reg") is None
        and prop(heap, "size") == struct.pack(">Q", 0xC00000)
        and prop(heap, "alignment") == struct.pack(">Q", 0x400000)
        and prop(heap, "alloc-ranges") == struct.pack(">QQ", 0, 0xFFFFFFFF)
        and link is not None
        and refs.get(link) == heap
        and prop(heap, "phandle") == link,
        "expected the Phoenix ADSP RPC heap geometry and FastRPC reference",
    )
    # Early OF scans each direct child independently of its consumers.
    for path, node in nodes.items():
        if path.rpartition("/")[0] == "/reserved-memory" and "size" in node.properties:
            require(
                prop(path, "status") == b"disabled\0",
                "unexpected active dynamic reservation",
            )


def _audit_pmic_adc(
    nodes: dict[str, DtNode],
    prop: Callable[[str, str], bytes | None],
    refs: dict[bytes, str | None],
) -> None:
    # A missing IIO input can leave the alarm reporting a stage estimate.
    def available(path: str) -> bool:
        return path in nodes and prop(path, "status") in (None, b"ok\0", b"okay\0")

    die = struct.pack(">I", 6)
    for (alarm,) in PMIC_ZONES.values():
        pmic = alarm.rsplit("/", 1)[0]
        adc = pmic + "/adc@3100"
        link = prop(alarm, "io-channels") if alarm in nodes else None
        require(
            all(available(p) for p in ("/", "/soc@0", PMIC_PATH, pmic, alarm, adc))
            and prop(alarm, "compatible") == b"qcom,spmi-temp-alarm\0"
            and prop(alarm, "reg") == struct.pack(">I", 0x2400)
            and refs.get(prop(alarm, "phandle") or b"") == alarm
            and prop(alarm, "io-channel-names") == b"thermal\0"
            and link is not None
            and link[4:] == die
            and refs.get(link[:4]) == adc
            and prop(adc, "compatible") == b"qcom,spmi-adc5\0"
            and prop(adc, "reg") == struct.pack(">I", 0x3100)
            and prop(adc, "#io-channel-cells") == struct.pack(">I", 1),
            f"invalid PMIC ADC5 thermal input: {alarm}",
        )
        # ADC5 matches the first u32 of reg, independent of the node name.
        claims = [
            path
            for path in nodes
            if path.rpartition("/")[0] == adc
            and (prop(path, "reg") or b"").startswith(die)
            and (prop(path, "status") or b"ok\0").split(b"\0", 1)[0] in (b"ok", b"okay")
        ]
        require(
            len(claims) == 1
            and available(claims[0])
            and prop(claims[0], "reg") == die
            and prop(claims[0], "qcom,pre-scaling") == struct.pack(">II", 1, 1),
            f"invalid PMIC ADC5 die channel: {adc}",
        )


def audit_dtb(data: bytes, *, trial: bool = False) -> None:
    doc = parse_dtb_bytes(data)
    require(
        doc.total_size == len(data) and not doc.is_overlay,
        "expected exactly one base DTB",
    )
    libfdt.check_err(libfdt.fdt_check_full(bytearray(data), len(data)))
    tree = libfdt.Fdt(data)
    nodes = {node.path: node for node in doc.nodes}
    require(len(nodes) == len(doc.nodes), "duplicate DT node paths")

    def enabled(path: str) -> bool:
        if not path.startswith("/"):
            return False
        while path != "/":
            if path not in nodes or nodes[path].status not in ("okay", "ok"):
                return False
            path = path.rsplit("/", 1)[0] or "/"
        return True

    def prop(path: str, name: str) -> bytes | None:
        value = tree.getprop(tree.path_offset(path), name, quiet=(libfdt.NOTFOUND,))
        return None if isinstance(value, int) else bytes(value)

    require(
        doc.root_compatibles == doc.backup_compatibles == COMPATIBLES
        and doc.root_model == doc.backup_model == MODEL,
        "wrong Phoenix root or backup identity",
    )
    abl = audit_abl_dtbo_safety(doc)
    require(
        abl["identity_verified"] is True
        and bool(doc.symbols)
        and all(
            path.startswith("/pico4-dtbo-sink/") and path in nodes
            for path in doc.symbols.values()
        ),
        "Phoenix board matching identifiers or pinned DT symbols are missing or unsafe",
    )
    require(
        "/chosen" not in nodes or prop("/chosen", "bootargs") in (None, b"\0"),
        "diagnostic DTB must not supply a kernel command line",
    )
    require(
        UFS_HOST in nodes
        and UFS_PHY in nodes
        and nodes[UFS_HOST].status == nodes[UFS_PHY].status == "disabled",
        "UFS controller and UFS PHY must each be explicitly disabled",
    )
    require(
        all(enabled(path) for path in (USB_WRAPPER, USB_CONTROLLER, USB2_PHY))
        # The legacy Qualcomm glue matches the fallback and populates the child.
        and prop(USB_WRAPPER, "compatible") == b"qcom,sm8250-dwc3\0qcom,dwc3\0"
        and prop(USB_WRAPPER, "qcom,select-utmi-as-pipe-clk") == b""
        and prop(USB_WRAPPER, "status") in (None, b"ok\0", b"okay\0")
        and "snps,dwc3" in nodes[USB_CONTROLLER].compatibles
        and "qcom,sm8250-usb-hs-phy" in nodes[USB2_PHY].compatibles
        and "qcom,usb-snps-hs-7nm-phy" in nodes[USB2_PHY].compatibles
        and USB3_PHY in nodes
        and nodes[USB3_PHY].status == "disabled",
        "expected one available DWC3 USB2 peripheral path and a disabled USB3 PHY",
    )
    require(
        prop(USB_CONTROLLER, "dr_mode") == b"peripheral\0"
        and prop(USB_CONTROLLER, "maximum-speed") == b"high-speed\0"
        and prop(USB_CONTROLLER, "phy-names") == b"usb2-phy\0"
        and prop(USB_CONTROLLER, "phys") == prop(USB2_PHY, "phandle")
        and prop(USB_CONTROLLER, "phys") is not None
        and prop(USB_CONTROLLER, "usb-role-switch") is None
        and USB_CONTROLLER + "/ports" not in nodes,
        "DWC3 must be fixed peripheral, with exactly the USB2 PHY and no role graph",
    )
    # These classes are checked by binding, independently of individual node addresses.
    forbidden = {
        "qcom,sm8250-ufshc": "UFS host",
        "qcom,sm8250-qmp-ufs-phy": "UFS PHY",
        "qcom,pm8150b-typec": "Type-C/PD",
        "qcom,pm8150b-vbus-reg": "VBUS booster",
        "pico,phoenix-pm8150b-battery": "battery charger",
        "qcom,pm8941-rtc": "RTC",
        "qcom,sm8250-mdss": "display power",
        "qcom,sm8250-dp": "DisplayPort",
        "qcom,sm8250-venus": "video codec",
        "qcom,sm8250-adsp-pas": "ADSP",
        "qcom,sm8250-cdsp-pas": "CDSP",
        "qcom,sm8250-slpi-pas": "SLPI",
        "qcom,adreno": "GPU",
        "qcom,adreno-gmu": "GPU management",
        "gpio-sbu-mux": "SBU mux",
        "ramoops": "persistent RAM logging",
        "regulator-output": "userspace power switch",
    }
    for node in doc.nodes:
        require(
            not {"pico4,on-command", "pico4,off-command"}.intersection(node.properties),
            "stock-derived panel command sequences must not be carried by the diagnostic DT",
        )
        if not enabled(node.path):
            continue
        for compatible in node.compatibles:
            require(
                compatible not in forbidden,
                f"unsafe enabled DT hardware: {forbidden.get(compatible)}",
            )
        require("usb-role-switch" not in node.properties, "enabled USB role switching")
        if node.path != USB_CONTROLLER:
            require(
                "snps,dwc3" not in node.compatibles,
                "unexpected enabled DWC3 controller",
            )
    for compatible in (
        "qcom,pm8150b-typec",
        "qcom,pm8150b-vbus-reg",
        "pico,phoenix-pm8150b-battery",
    ):
        matches = [node for node in doc.nodes if compatible in node.compatibles]
        require(
            len(matches) == 1 and matches[0].status == "disabled",
            f"expected one explicitly disabled {forbidden[compatible]} node",
        )
    require(
        any(
            enabled(node.path) and "qcom,pshold" in node.compatibles
            for node in doc.nodes
        )
        and any(
            enabled(node.path) and "arm,psci-1.0" in node.compatibles
            for node in doc.nodes
        ),
        "missing Phoenix PS_HOLD or PSCI poweroff declarations",
    )
    pon = f"{PMIC_PATH}/pmic@0/pon@800"
    if trial:
        require(
            enabled(pon)
            and prop(pon, "compatible") == b"qcom,pm8998-pon\0"
            and prop(pon, "mode-bootloader") == (2).to_bytes(4, "big")
            and enabled(pon + "/pwrkey")
            and prop(pon + "/pwrkey", "compatible") == b"qcom,pm8941-pwrkey\0",
            "trial requires the Phoenix PM8150 bootloader mode and power key",
        )
    else:
        require(not enabled(pon), "unexpected diagnostic PON activation")
    fan_uart = doc.aliases.get("serial1", "")
    require(
        enabled(fan_uart) and "qcom,geni-uart" in nodes[fan_uart].compatibles,
        "missing the fan MCU UART registration",
    )
    require(
        "/chosen" not in nodes or prop("/chosen", "stdout-path") is None,
        "Phoenix DT must not configure any UART as a console",
    )
    refs = _phandle_paths(nodes, prop)
    _audit_adsp_heap(nodes, prop, refs)
    _audit_pmic_adc(nodes, prop, refs)
    seen_providers = set()
    seen_sensors = set()
    for prefix, zones, compatible in (
        ("TSENS", TSENS_ZONES, "qcom,sm8250-tsens"),
        ("PMIC", PMIC_ZONES, "qcom,spmi-temp-alarm"),
    ):
        expected_paths = {path for path, *_ in zones.values()}
        actual_paths = {
            node.path
            for node in doc.nodes
            if enabled(node.path) and compatible in node.compatibles
        }
        require(
            actual_paths == expected_paths,
            f"{prefix} thermal providers missing or unexpected",
        )
        providers: dict[str, bytes] = {}
        for path in expected_paths:
            phandle = prop(path, "phandle")
            channels = TSENS_PROVIDERS.get(path)
            if (
                phandle is None
                or len(phandle) != 4
                or phandle in (b"\0" * 4, b"\xff" * 4)
                or phandle in seen_providers
            ):
                raise AuditError(
                    f"{prefix} thermal provider has an invalid or duplicate phandle: {path}"
                )
            require(
                prop(path, "#thermal-sensor-cells")
                == struct.pack(">I", int(channels is not None))
                and (
                    channels is None
                    or prop(path, "#qcom,sensors") == struct.pack(">I", channels)
                ),
                f"{prefix} thermal provider has an invalid specifier arity or channel count: {path}",
            )
            providers[path] = phandle
            seen_providers.add(phandle)
        for name, (provider_path, *arguments) in zones.items():
            path = f"/thermal-zones/{name}"
            require(enabled(path), f"{prefix} thermal zone missing: {name}")
            sensors = prop(path, "thermal-sensors")
            expected_specifier = providers[provider_path] + struct.pack(
                f">{len(arguments)}I", *arguments
            )
            require(
                sensors == expected_specifier and sensors not in seen_sensors,
                f"{prefix} thermal zone has an invalid or duplicate sensor mapping: {name}",
            )
            seen_sensors.add(expected_specifier)
            critical = [
                node
                for node in doc.nodes
                if node.path.startswith(path + "/trips/")
                and prop(node.path, "type") == b"critical\0"
            ]
            require(
                len(critical) == 1 and enabled(critical[0].path),
                f"missing critical thermal cutoff: {name}",
            )
            ceiling = 110_000 if prefix == "TSENS" else 145_000
            temperature = prop(critical[0].path, "temperature")
            if (
                temperature is None
                or len(temperature) != 4
                or not (0 < int.from_bytes(temperature, "big") <= ceiling)
            ):
                raise AuditError(f"invalid critical thermal cutoff: {name}")


def read_member(directory_fd: int, name: str, limit: int) -> bytes:
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
    try:
        meta = os.fstat(fd)
        require(
            stat.S_ISREG(meta.st_mode)
            and meta.st_nlink == 1
            and 0 < meta.st_size <= limit,
            f"invalid artifact type or size: {name}",
        )
        with open(f"/proc/self/fd/{fd}", "rb") as handle:
            data = handle.read(limit + 1)
            after = os.fstat(handle.fileno())
        require(
            len(data) == meta.st_size
            and (after.st_size, after.st_mtime_ns, after.st_ctime_ns)
            == (meta.st_size, meta.st_mtime_ns, meta.st_ctime_ns),
            f"artifact changed during read: {name}",
        )
        return data
    finally:
        os.close(fd)


def verify_payloads(
    files: dict[str, bytes], *, trial: bool = False
) -> PhoenixAuditReport:
    config = files["config"]
    audit_config(config, trial=trial)
    audit_dtb(files[DT_NAME], trial=trial)
    image = files["Image"]
    header = _parse_arm64_image_bytes(image, "Image")
    _assert_arm64_le_4k_image(header)
    suffix = "bootloader-trial" if trial else "diag"
    require(
        len(image) <= header["image_size_bytes"] <= LIMITS["Image"]
        and str(header["banner"]).startswith(f"Linux version 7.2.0-frico-{suffix} "),
        "unexpected ARM64 Image footprint or version",
    )
    with gzip.GzipFile(fileobj=io.BytesIO(files["Image.gz"])) as wrapped:
        # Compare in bounded pieces rather than retaining another uncompressed Image.
        image_view = memoryview(image)
        for offset in range(0, len(image), 1024 * 1024):
            part = image_view[offset : offset + 1024 * 1024]
            require(wrapped.read(len(part)) == part, "Image.gz does not contain Image")
        require(not wrapped.read(1), "Image.gz has extra decompressed bytes")
    start = image.find(b"IKCFG_ST")
    end = image.find(b"IKCFG_ED", start + 8)
    require(0 <= start < end, "Image does not embed a Kbuild config")
    decompressor = zlib.decompressobj(wbits=31)
    config_in_image = decompressor.decompress(
        image[start + 8 : end], LIMITS["config"] + 1
    )
    require(
        decompressor.eof and not decompressor.unused_data and config_in_image == config,
        "Image embedded config does not equal config",
    )
    return {
        "verified": True,
        "sha256": {name: digest(data) for name, data in files.items()},
        "sizes": {name: len(data) for name, data in files.items()},
        "kernel_footprint_bytes": int(header["image_size_bytes"]),
        "kernel_text_offset": int(header["text_offset"], 16),
        "declared_thermal_zones": {"tsens": len(TSENS_ZONES), "pmic": len(PMIC_ZONES)},
        "battery": SAFETY["battery"],
        "physical_usb": "trial ACM/NCM; hardware unverified"
        if trial
        else SAFETY["physical_usb"],
        "physical_init": "bootloader trial only; return unverified"
        if trial
        else SAFETY["physical_init"],
        "physical_validation": SAFETY["physical_validation"],
    }


def audit_bundle_fd(directory_fd: int, *, trial: bool = False) -> PhoenixAuditReport:
    """Verify a caller-held directory without reopening a bundle path."""
    with os.scandir(directory_fd) as entries:
        members = {entry.name for entry in itertools.islice(entries, len(LIMITS) + 1)}
    require(members == set(LIMITS), "unexpected bundle members")
    files = {
        name: read_member(directory_fd, name, limit) for name, limit in LIMITS.items()
    }
    record = json.loads(files.pop(RECORD))
    require(
        isinstance(record, dict) and record.get("source_commit") == COMMIT,
        "wrong source pin",
    )
    report = verify_payloads(files, trial=trial)
    require(
        record.get("sha256") == report["sha256"],
        "artifact record mismatch: sha256",
    )
    require(
        record.get("sizes") == report["sizes"],
        "artifact record mismatch: sizes",
    )
    return report


def audit_bundle(bundle: Path, *, trial: bool = False) -> PhoenixAuditReport:
    """Verify exact artifact bytes and local build record; raise on any failure."""
    directory_fd = os.open(bundle, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        return audit_bundle_fd(directory_fd, trial=trial)
    finally:
        os.close(directory_fd)


def extract_source(archive: Path, work: Path) -> None:
    system_src = str(HERE.parents[1] / "system" / "src")
    if system_src not in sys.path:
        sys.path.insert(0, system_src)
    try:
        from frico_system._file_integrity import (
            DigestMismatchError,
            verified_package_snapshot,
        )
    except ImportError as exc:
        raise AuditError(
            "The offline Rust artifact adapter is unavailable or incompatible."
        ) from exc

    # Source aliases have always been accepted. Resolve them before passing the
    # regular file to the snapshot engine, whose final open does not follow links.
    source = archive.resolve(strict=True)
    try:
        with (
            verified_package_snapshot(
                source, SOURCE_SHA256, max_bytes=SOURCE_MAX_BYTES, directory=work
            ) as (verified, _),
            tarfile.open(fileobj=verified, mode="r:gz") as tar,
        ):
            require(
                tar.pax_headers.get("comment") == COMMIT,
                "source archive commit ID mismatch",
            )
            tar.extractall(work, filter="data")
    except DigestMismatchError as exc:
        raise AuditError(
            "source archive does not match the pinned codeload archive"
        ) from exc


def build(
    archive: Path, workspace: Path, bundle: Path, jobs: int, *, trial: bool = False
) -> None:
    require(1 <= jobs <= 4, "jobs must be between 1 and 4")
    require(
        not bundle.exists() and not bundle.is_symlink(), "bundle path already exists"
    )
    require(
        workspace.is_dir()
        and workspace.stat().st_uid == os.getuid()
        and stat.S_IMODE(workspace.stat().st_mode) == 0o700,
        "build workspace must be an owned, private 0700 directory",
    )
    with tempfile.TemporaryDirectory(prefix="kbuild-", dir=workspace) as temporary:
        work = Path(temporary)
        extract_source(archive, work)
        tree = work / f"linux-{COMMIT}"
        output = work / "output"
        output.mkdir(mode=0o700)
        plan = plan_kernel_build(
            tree,
            output,
            fragments=[FRAGMENT, TRIAL_FRAGMENT] if trial else [FRAGMENT],
            targets=["Image", "Image.gz"],
            jobs=jobs,
            llvm_dir=LLVM,
            build_host="phoenix-diag",
        )
        subprocess.run(plan.sandbox_config_cmd, check=True)
        config = (output / ".config").read_bytes()
        audit_config(config, trial=trial)

        # The source include wrapper is bind-mounted read-only. This is a base DTB,
        # not a runtime overlay, and must retain the upstream explicit symbol table.
        dts = "/src/arch/arm64/boot/dts/qcom"
        define = "-DFRICO_BOOTLOADER_TRIAL" if trial else ""
        dt_cmd = build_sandbox_command(
            tree,
            output,
            [
                "/usr/bin/sh",
                "-ceu",
                (
                    f"/usr/bin/cpp -nostdinc -undef -D__DTS__ {define} -x assembler-with-cpp "
                    f"-I {dts} -I /src/scripts/dtc/include-prefixes -I /src/include "
                    f"/frico-inputs/diagnostic.dts /build/diagnostic.pp.dts\n"
                    f"/usr/bin/dtc -I dts -O dtb -o /build/{DT_NAME} /build/diagnostic.pp.dts"
                ),
            ],
            ro_extra_binds={"/frico-inputs/diagnostic.dts": DT_SOURCE},
        )
        subprocess.run(dt_cmd, check=True)
        dtb = (output / DT_NAME).read_bytes()
        audit_dtb(dtb, trial=trial)
        subprocess.run(plan.sandbox_build_cmd, check=True)
        require(
            (output / ".config").read_bytes() == config,
            "Kbuild changed the audited config",
        )
        files = {
            "Image": (output / "arch/arm64/boot/Image").read_bytes(),
            "Image.gz": (output / "arch/arm64/boot/Image.gz").read_bytes(),
            DT_NAME: dtb,
            "config": config,
        }
        require(
            all(0 < len(data) <= LIMITS[name] for name, data in files.items()),
            "artifact too large",
        )
        report = verify_payloads(files, trial=trial)
        record = {"source_commit": COMMIT, "source_tag": TAG, **report}
        bundle.mkdir(mode=0o700)
        try:
            for name, data in files.items():
                (bundle / name).write_bytes(data)
                (bundle / name).chmod(0o600)
            (bundle / RECORD).write_text(
                json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
            )
            (bundle / RECORD).chmod(0o600)
        except OSError:
            for name in LIMITS:
                (bundle / name).unlink(missing_ok=True)
            bundle.rmdir()
            raise


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Offline Phoenix diagnostics kernel; battery unavailable, physical USB blocked.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    auditor = sub.add_parser("audit", help="verify a built five-file diagnostic bundle")
    auditor.add_argument("--bundle", type=Path, required=True)
    builder = sub.add_parser(
        "build", help="build offline from the fixed public source-only archive"
    )
    builder.add_argument("--source-archive", type=Path, required=True)
    builder.add_argument("--workspace", type=Path, required=True)
    builder.add_argument("--bundle", type=Path, required=True)
    builder.add_argument("--jobs", type=int, default=2)
    for command in (builder, auditor):
        command.add_argument(
            "--bootloader-trial",
            action="store_true",
            help="separate PM8150 bootloader-return trial only",
        )
    args = parser.parse_args()
    try:
        if args.command == "build":
            build(
                args.source_archive,
                args.workspace,
                args.bundle,
                args.jobs,
                trial=args.bootloader_trial,
            )
        print(
            json.dumps(
                audit_bundle(args.bundle, trial=args.bootloader_trial), sort_keys=True
            )
        )
    except (
        ValueError,
        RuntimeError,
        OSError,
        EOFError,
        zlib.error,
        libfdt.FdtException,
        subprocess.CalledProcessError,
        tarfile.TarError,
    ) as exc:
        print(f"phoenix-kernel: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
