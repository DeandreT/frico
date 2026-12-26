# SPDX-License-Identifier: MIT
"""Offline tests for optional read-only `--handoff-dtb` consistency checks."""

from __future__ import annotations

from functools import partial
import importlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
from typing import Protocol, cast
import unittest
from unittest.mock import patch

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parents[1]
sys.path[:0] = [str(_HERE), str(_ROOT / "src"), str(_ROOT)]

import _bridge
import _thermal_fixture as thermal
import _usb_fixture as usb_fixture
import test_bootimg as base_tests

from frico import _engine

_DTB = base_tests._DTB
_USB = usb_fixture.COMPAT
Fixture = base_tests.Fixture
_invoke = base_tests._invoke
_run = base_tests._run

_CONFLICT = "handoff DTB: final DTB contradicts the supplied handoff evidence or verified payloads"
_POLICY = "handoff DTB: invalid or disallowed final diagnostic device tree"
_SHUTDOWN = "handoff DTB: required Phoenix shutdown declarations are missing or changed"
_STRUCTURE = "handoff DTB: expected one complete v17 FDT with bounded blocks"
_FLAGS_ERR = (
    "handoff DTB: requires --handoff-evidence in read-only verify without --extract-to"
)


def _handoff_dtb(
    *,
    initrd: tuple[int, int] | None = None,
    initrd_start_fmt: str = ">Q",
    initrd_end_fmt: str | None = None,
    bootargs: bytes | None = b"rdinit=/init debugfs=off loglevel=7\0",
    chosen_extra: tuple[tuple[bytes, bytes], ...] = (),
    chosen_child: bool = False,
    chosen_name: bytes = b"chosen",
    banks: tuple[tuple[int, int], ...] = (),
    extra_memory_node: tuple[tuple[int, int], ...] = (),
    memory_extra: tuple[tuple[bytes, bytes], ...] = (),
    memory_status: bytes | None = None,
    reservations: tuple[tuple[int, int], ...] = (),
    reserved_regs: tuple[tuple[int, int], ...] = (),
    disabled_reserved: tuple[int, int] | None = None,
    dynamic_size: int | None = None,
    dynamic_align: int | None = None,
    dynamic_alloc_ranges: tuple[tuple[int, int], ...] = (),
    reserved_ranges_prop: bytes | None = b"",
    reserved_ac: int = 2,
    reserved_sc: int = 2,
    reserved_extra_child: bool = False,
    reserved_both_reg_and_size: bool = False,
    board: bytes = b"pico,phoenix",
    ufs_status: bytes = b"disabled",
    phy_status: bytes = b"disabled",
    include_phy: bool = True,
    root_extra: tuple[tuple[bytes, bytes], ...] = (),
    overlay_node: bytes | None = None,
    method: bytes = b"smc\0",
    psci_status: bytes = b"okay\0",
    bus_status: bytes = b"ok\0",
    hold_status: bytes = b"okay\0",
    hold_reg: bytes | None = struct.pack(">QQ", 0xC264000, 4),
    translation: bytes = struct.pack(">QQQ", 0, 0, 1 << 36),
    competing: bytes | None = None,
    sensors: thermal.Thermal | None = None,
    usb: bytes | None = _USB,
    usb_status: bytes = b"okay\0",
    utmi: bytes | None = b"",
    child_utmi: bool = False,
    path: usb_fixture.Usb | None = None,
) -> bytes:
    """Build a synthetic, nonbootable packaged or final v17 FDT."""
    strings = bytearray()
    body = bytearray()

    def cells(*values: int) -> bytes:
        return struct.pack(">" + "I" * len(values), *values)

    def emit(value: bytes) -> None:
        body.extend(value + b"\0" * (-len(value) % 4))

    def node(name: bytes) -> None:
        emit(cells(1) + name + b"\0")

    def prop(name: bytes, value: bytes) -> None:
        emit(cells(3, len(value), len(strings)) + value)
        strings.extend(name + b"\0")

    node(b"")
    prop(b"compatible", board + b"\0qcom,sm8250\0")
    prop(b"#address-cells", cells(2))
    prop(b"#size-cells", cells(2))
    for key, value in root_extra:
        prop(key, value)
    if overlay_node is not None:
        node(overlay_node)
        emit(cells(2))
    if initrd is not None or bootargs is not None or chosen_extra or chosen_child:
        node(chosen_name)
        if bootargs is not None:
            prop(b"bootargs", bootargs)
        if initrd is not None:
            end_fmt = initrd_start_fmt if initrd_end_fmt is None else initrd_end_fmt
            prop(b"linux,initrd-start", struct.pack(initrd_start_fmt, initrd[0]))
            prop(b"linux,initrd-end", struct.pack(end_fmt, initrd[1]))
        for key, value in chosen_extra:
            prop(key, value)
        if chosen_child:
            node(b"child")
            emit(cells(2))
        emit(cells(2))
    if banks:
        node(b"memory@100000000")
        prop(b"device_type", b"memory\0")
        prop(b"reg", b"".join(struct.pack(">QQ", *bank) for bank in banks))
        if memory_status is not None:
            prop(b"status", memory_status)
        for key, value in memory_extra:
            prop(key, value)
        emit(cells(2))
    if extra_memory_node:
        node(b"memory@200000000")
        prop(b"device_type", b"memory\0")
        prop(b"reg", b"".join(struct.pack(">QQ", *bank) for bank in extra_memory_node))
        emit(cells(2))
    if (
        reserved_regs
        or disabled_reserved is not None
        or dynamic_size is not None
        or reserved_extra_child
        or reserved_both_reg_and_size
    ):
        node(b"reserved-memory")
        prop(b"#address-cells", cells(reserved_ac))
        prop(b"#size-cells", cells(reserved_sc))
        if reserved_ranges_prop is not None:
            prop(b"ranges", reserved_ranges_prop)
        if reserved_regs:
            node(b"static-tz@100900000")
            prop(
                b"reg",
                b"".join(struct.pack(">QQ", *region) for region in reserved_regs),
            )
            prop(b"no-map", b"")
            if reserved_both_reg_and_size:
                prop(b"size", struct.pack(">Q", 0x1000))
            if reserved_extra_child:
                node(b"nested")
                emit(cells(2))
            emit(cells(2))
        if disabled_reserved is not None:
            node(b"ramoops@b0000000")
            prop(b"reg", struct.pack(">QQ", *disabled_reserved))
            prop(b"status", b"disabled\0")
            emit(cells(2))
        if dynamic_size is not None:
            node(b"dynamic-cma")
            prop(b"size", struct.pack(">Q", dynamic_size))
            if dynamic_align is not None:
                prop(b"alignment", struct.pack(">Q", dynamic_align))
            if dynamic_alloc_ranges:
                prop(
                    b"alloc-ranges",
                    b"".join(
                        struct.pack(">QQ", *span) for span in dynamic_alloc_ranges
                    ),
                )
            prop(b"reusable", b"")
            emit(cells(2))
        emit(cells(2))
    if competing is not None:
        node(b"another")
        prop(b"compatible", competing)
        prop(b"status", b"disabled\0")
        emit(cells(2))
    sensors = sensors or thermal.Thermal()
    sensors.root.emit(node, prop, lambda: emit(cells(2)))
    node(b"psci")
    prop(b"compatible", b"arm,psci-1.0\0")
    prop(b"method", method)
    prop(b"status", psci_status)
    emit(cells(2))
    node(b"soc@0")
    prop(b"compatible", b"simple-bus\0")
    prop(b"#address-cells", cells(2))
    prop(b"#size-cells", cells(2))
    prop(b"ranges", translation)
    prop(b"status", bus_status)
    sensors.soc.emit(node, prop, lambda: emit(cells(2)))
    if usb is not None:
        path = path or usb_fixture.Usb()
        path.wrapper.props.update(compatible=usb, status=usb_status)
        if utmi is None:
            path.wrapper.props.pop(usb_fixture.UTMI, None)
        else:
            path.wrapper.props[usb_fixture.UTMI] = utmi
        if child_utmi:
            path.core.props[usb_fixture.UTMI] = b""
        path.soc.emit(node, prop, lambda: emit(cells(2)))
    if hold_reg is not None:
        node(b"restart@c264000")
        prop(b"compatible", b"qcom,pshold\0")
        prop(b"reg", hold_reg)
        prop(b"status", hold_status)
        emit(cells(2))
    node(b"ufshc@1d84000")
    prop(b"compatible", b"qcom,sm8250-ufshc\0jedec,ufs-2.0\0")
    prop(b"status", ufs_status + b"\0")
    emit(cells(2))
    if include_phy:
        node(b"phy@1d87000")
        prop(b"compatible", b"qcom,sm8250-qmp-ufs-phy\0")
        prop(b"status", phy_status + b"\0")
        emit(cells(2))
    emit(cells(2, 2, 9))
    reserved = b"".join(struct.pack(">QQ", *region) for region in reservations) + bytes(
        16
    )
    structure = 40 + len(reserved)
    return (
        cells(
            0xD00DFEED,
            structure + len(body) + len(strings),
            structure,
            structure + len(body),
            40,
            17,
            16,
            0,
            len(strings),
            len(body),
        )
        + reserved
        + body
        + strings
    )


class HandoffDtbWrapperTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        try:
            _engine.require_engine(_engine.EngineSpec.BOOT_IMAGE)
        except _engine.EngineUnavailable:
            raise RuntimeError(
                "bringup-image requires the paired host boot-image executable"
            ) from None

    def _refused(
        self, result: tuple[int, str, str], detail: str = "frico bootimg:"
    ) -> None:
        code, stdout, stderr = result
        self.assertEqual((code, stdout), (1, ""))
        self.assertIn(detail, stderr)
        self.assertNotIn("Traceback", stderr)
        self.assertNotIn("do-not-echo", stderr)

    def _exact_refusal(self, result: tuple[int, str, str], detail: str) -> None:
        self.assertEqual(result, (1, "", f"frico bootimg: {detail}\n"))

    def test_safety_declarations_only_gate_final_tree_comparison(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            f = Fixture(root)
            packaged = _handoff_dtb(bootargs=None)
            f.replace(_DTB, packaged)
            _run(f.pack(), f.fake_audit)
            start = 1 << 32
            rd = start + 0x01000000
            span = (rd, rd + struct.unpack_from("<I", f.image.read_bytes(), 16)[0])
            banks = ((start, 0x02400000),)
            dt = start + 0x02000000
            evidence = root / "ranges.json"
            final = root / "final.dtb"
            args = [*f.verify(), "--handoff-evidence", str(evidence)]

            def compare(tree: bytes) -> tuple[int, str, str]:
                final.write_bytes(tree)
                evidence.write_text(
                    json.dumps(
                        {
                            "kernel_addr": start + 0x80000,
                            "ramdisk_span": span,
                            "dtb_span": [dt, dt + len(tree)],
                            "ram_banks": [[start, start + banks[0][1]]],
                            "reserved_ranges": [],
                        }
                    ),
                    encoding="ascii",
                )
                return _invoke([*args, "--handoff-dtb", str(final)], f.fake_audit)

            tree = partial(_handoff_dtb, initrd=span, banks=banks)
            good = tree()
            self.assertEqual(compare(good)[0], 0)
            self.assertEqual(compare(tree(usb_status=b"ok\0"))[0], 0)
            for changed in (
                tree(usb=None),
                tree(usb_status=b"disabled\0"),
                tree(usb=b"qcom,sm8250-dwc3\0"),
                tree(usb=b"qcom,dwc3\0qcom,sm8250-dwc3\0"),
                tree(usb=_USB[:-1]),
                tree(usb=_USB + b"do-not-echo\0"),
                tree(utmi=None),
                tree(utmi=None, child_utmi=True),
                tree(utmi=b"\0"),
                tree(utmi=struct.pack(">I", 1)),
            ):
                self._exact_refusal(compare(changed), _POLICY)
            for path in usb_fixture.accepted():
                self.assertEqual(compare(tree(path=path))[0], 0)
            for case, path in usb_fixture.refusals():
                with self.subTest(usb=case):
                    self._exact_refusal(compare(tree(path=path)), _POLICY)
            for sensors in thermal.accepted():
                self.assertEqual(compare(tree(sensors=sensors))[0], 0)
            for case, sensors in thermal.refusals():
                with self.subTest(thermal=case):
                    changed = tree(sensors=sensors)
                    if case == "aoss":
                        self.assertNotEqual(good, changed)
                        self.assertEqual(len(good), len(changed))
                    self._exact_refusal(compare(changed), thermal.ERROR)
            hvc = good.replace(b"smc\0", b"hvc\0")
            self.assertNotEqual(good, hvc)
            self.assertEqual(len(good), len(hvc))
            for changed in (
                hvc,
                good.replace(b"method\0", b"absent\0"),
                good.replace(b"psci\0", b"lost\0"),
                good.replace(b"arm,psci-1.0", b"arm,psci-0.2"),
                good.replace(b"qcom,pshold", b"qcom,absent"),
                good.replace(b"simple-bus", b"other-bus!"),
                good.replace(b"restart@", b"renamed@"),
                tree(method=b"smc\0hvc\0"),
                tree(psci_status=b"disabled\0"),
                tree(bus_status=b"disabled\0"),
                tree(hold_status=b"disabled\0"),
                tree(hold_reg=None),
                tree(hold_reg=bytes(16)),
                tree(hold_reg=struct.pack(">QQ", 0xC264000, 8)),
                tree(hold_reg=struct.pack(">QQ", 0xC264000, 4) * 2),
                tree(hold_reg=struct.pack(">QQ", 4, 4)),
                tree(translation=bytes(24)),
                tree(translation=struct.pack(">QQQ", 0, 4, 1 << 36)),
                tree(competing=b"arm,psci\0"),
                tree(competing=b"arm,psci-0.2\0"),
                tree(competing=b"other\0qcom,pshold\0"),
            ):
                self._exact_refusal(compare(changed), _SHUTDOWN)

            # An identical wrong conduit in both trees cannot establish the pin.
            f.image.unlink()
            f.replace(_DTB, packaged.replace(b"smc\0", b"hvc\0"))
            _run(f.pack(), f.fake_audit)
            self._exact_refusal(compare(good), _SHUTDOWN)
            self._exact_refusal(compare(hvc), _SHUTDOWN)
            _run(f.verify(), f.fake_audit)
            _run(args, f.fake_audit)

    def test_handoff_dtb_consistency_controls_and_refusals(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            base = 1 << 32
            pkg_rsv = (base + 0x00800000, 0x1000)
            f.replace(_DTB, _handoff_dtb(bootargs=None, reserved_regs=(pkg_rsv,)))
            _run(f.pack(), f.fake_audit)
            before_image = f.image.read_bytes()
            rd_len = struct.unpack_from("<I", before_image, 16)[0]
            rd_start = base + 0x01000010
            rd_end = rd_start + rd_len
            dt_start = base + 0x01FFFFF8
            evidence = f.root / "handoff-do-not-echo.json"
            final_dtb = f.root / "final-do-not-echo.dtb"

            make_good = partial(
                _handoff_dtb,
                initrd=(rd_start, rd_end),
                banks=((base, 0x00100000), (base + 0x00100000, 0x02300000)),
                reservations=((base + 0x00900000, 0x1000),),
                reserved_regs=(pkg_rsv, (base + 0x00A00000, 0x2000)),
                disabled_reserved=(0xB0000000, 0x00100000),
                dynamic_size=0x00200000,
                dynamic_align=0x00100000,
                dynamic_alloc_ranges=((base + 0x01200000, 0x00800000),),
            )

            def write_pair(
                tree: bytes,
                *,
                kernel_addr: int = base + 0x00080000,
                ramdisk_span: list[int] | None = None,
                dtb_span: list[int] | None = None,
                ram_banks: list[list[int]] | None = None,
                reserved_ranges: list[list[int]] | None = None,
            ) -> list[str]:
                final_dtb.write_bytes(tree)
                payload = {
                    "kernel_addr": kernel_addr,
                    "ramdisk_span": [rd_start, rd_end]
                    if ramdisk_span is None
                    else ramdisk_span,
                    "dtb_span": [dt_start, dt_start + len(tree)]
                    if dtb_span is None
                    else dtb_span,
                    "ram_banks": [[base, base + 0x02400000]]
                    if ram_banks is None
                    else ram_banks,
                    "reserved_ranges": (
                        [
                            [pkg_rsv[0], pkg_rsv[0] + pkg_rsv[1]],
                            [base + 0x00900000, base + 0x00901000],
                            [base + 0x00A00000, base + 0x00A02000],
                        ]
                        if reserved_ranges is None
                        else reserved_ranges
                    ),
                }
                evidence.write_text(json.dumps(payload), encoding="ascii")
                return [
                    *f.verify(),
                    "--handoff-evidence",
                    str(evidence),
                    "--handoff-dtb",
                    str(final_dtb),
                ]

            good_tree = make_good()
            compat = b"pico,phoenix\0qcom,sm8250\0"
            model = b"PICO 4 (phoenix)\0"
            saved = b"pico4,compatible"
            identity = ((saved, compat), (b"model", model), (b"pico4,model", model))
            exact = make_good(root_extra=identity)
            self.assertEqual(_invoke(write_pair(exact), f.fake_audit)[0], 0)
            wrong_soc = make_good(
                root_extra=((saved, compat.replace(b"8250", b"8650")), *identity[1:])
            )
            self.assertEqual(len(wrong_soc), len(exact))
            for tree in (
                wrong_soc,
                make_good(root_extra=((saved, compat + b"arm,psci-1.0\0"),)),
                make_good(root_extra=((saved, compat[:-1]),)),
                make_good(root_extra=((b"model", model[:-1]),)),
                make_good(root_extra=((b"pico4,model", b"do-not-echo\0"),)),
                make_good(root_extra=((b"model", model), (b"pico4,model", model[:-1]))),
                make_good(root_extra=((b"model", model + b"extra\0"),)),
                make_good(board=b"pico,phoenix\0qcom,kona-mtp"),
                make_good(board=b"qcom,kona-mtp", root_extra=identity),
                good_tree.replace(compat, compat[:-1] + b"!"),
            ):
                self._exact_refusal(_invoke(write_pair(tree), f.fake_audit), _POLICY)

            self.assertNotEqual(len(good_tree), len(f.files[_DTB]))
            args = write_pair(good_tree)
            with patch.object(
                _engine.subprocess, "Popen", wraps=subprocess.Popen
            ) as launch:
                code, output, error = _invoke(args, f.fake_audit)
            self.assertEqual((code, error), (0, ""))
            self.assertNotIn("do-not-echo", output)
            launch.assert_called_once()
            self.assertEqual(launch.call_args.args, (("boot-image", "python-v1"),))
            report = json.loads(output)
            hc = report["handoff_comparison"]
            self.assertEqual(hc["kind"], "caller-supplied-final-dtb-consistency")
            self.assertIs(hc["physical_handoff_verified"], False)
            self.assertEqual(
                hc["dtb_mapping_interval_end_exclusive"],
                [base + 0x01E00000, base + 0x02200000],
            )
            self.assertEqual(
                hc["ramdisk_page_interval_end_exclusive"],
                [base + 0x01000000, base + 0x01001000],
            )
            self.assertEqual(
                hc["final_dtb"],
                {
                    "consistency_only": True,
                    "dtb_bytes": len(good_tree),
                    "ram_banks": 2,
                    "memreserve_entries": 1,
                    "static_reserved_memory_entries": 2,
                    "dynamic_reservations": 1,
                    "chosen_bootargs_present": True,
                    "physical_handoff_verified": False,
                },
            )
            # JSON-only mode remains unchanged when --handoff-dtb is omitted.
            json_only = _run(
                [*f.verify(), "--handoff-evidence", str(evidence)], f.fake_audit
            )
            json_hc = json_only["handoff_comparison"]
            assert isinstance(json_hc, dict)
            self.assertEqual(json_hc["kind"], "caller-supplied-range-comparison")
            self.assertNotIn("final_dtb", json_hc)

            # 32-bit initrd encoding, multi-bank gap outside footprints, duplicate reservation
            # coalescing across /memreserve/ and /reserved-memory, and omitted bootargs succeed.
            low = 0x80000000
            low_rd_start = low + 0x01000000
            low_rd_end = low_rd_start + rd_len
            low_dt_start = low + 0x02000000
            low_tree = _handoff_dtb(
                initrd=(low_rd_start, low_rd_end),
                initrd_start_fmt=">I",
                bootargs=None,
                banks=((low, 0x01800000),),
                extra_memory_node=((low + 0x01C00000, 0x00800000),),
                reservations=(pkg_rsv, (low + 0x00900000, 0x1000)),
                reserved_regs=(pkg_rsv, (low + 0x00900000, 0x1000)),
            )
            low_args = write_pair(
                low_tree,
                kernel_addr=low + 0x00080000,
                ramdisk_span=[low_rd_start, low_rd_end],
                dtb_span=[low_dt_start, low_dt_start + len(low_tree)],
                ram_banks=[
                    [low, low + 0x01800000],
                    [low + 0x01C00000, low + 0x02400000],
                ],
                reserved_ranges=[
                    [low + 0x00900000, low + 0x00901000],
                    [pkg_rsv[0], pkg_rsv[0] + pkg_rsv[1]],
                ],
            )
            low_hc = _run(low_args, f.fake_audit)["handoff_comparison"]
            assert isinstance(low_hc, dict)
            low_final = low_hc["final_dtb"]
            assert isinstance(low_final, dict)
            self.assertEqual(low_final["chosen_bootargs_present"], False)
            self.assertEqual(low_final["dynamic_reservations"], 0)
            self.assertEqual(low_final["memreserve_entries"], 2)
            self.assertEqual(low_final["static_reserved_memory_entries"], 2)

            # Empty /chosen/bootargs (`b"\0"`) is allowed and reports chosen_bootargs_present=False.
            empty_args_hc = _run(write_pair(make_good(bootargs=b"\0")), f.fake_audit)[
                "handoff_comparison"
            ]
            assert isinstance(empty_args_hc, dict)
            empty_args_final = empty_args_hc["final_dtb"]
            assert isinstance(empty_args_final, dict)
            self.assertEqual(empty_args_final["chosen_bootargs_present"], False)

            # Changed final byte length and wrong /chosen initrd endpoints.
            self._exact_refusal(
                _invoke(
                    write_pair(
                        good_tree, dtb_span=[dt_start, dt_start + len(good_tree) + 1]
                    ),
                    f.fake_audit,
                ),
                _CONFLICT,
            )
            self._exact_refusal(
                _invoke(
                    write_pair(
                        good_tree, dtb_span=[dt_start, dt_start + len(f.files[_DTB])]
                    ),
                    f.fake_audit,
                ),
                _CONFLICT,
            )
            for bad_initrd in (
                (rd_start + 1, rd_end),
                (rd_start, rd_end - 1),
                (rd_start, rd_start + 512),
            ):
                self._exact_refusal(
                    _invoke(write_pair(make_good(initrd=bad_initrd)), f.fake_audit),
                    _CONFLICT,
                )

            # Missing/partial RAM, RAM gap across footprint, extraneous/omitted JSON RAM.
            for bad_banks, json_banks in (
                (((base, 0x02100000),), None),
                (((base, 0x00100000), (base + 0x00101000, 0x022FF000)), None),
                (((base + 0x00080000, 0x02380000),), None),
                (((base, 0x02400000),), [[base, base + 0x02500000]]),
                (
                    ((base, 0x02400000), (base + 0x03000000, 0x00200000)),
                    [[base, base + 0x02400000]],
                ),
            ):
                self._exact_refusal(
                    _invoke(
                        write_pair(make_good(banks=bad_banks), ram_banks=json_banks),
                        f.fake_audit,
                    ),
                    _CONFLICT,
                )

            # Omitted /memreserve/, omitted /reserved-memory child, extraneous JSON exclusion,
            # dropped packaged exclusion, payload-owned reservation, mapped padding collisions.
            for tree, rsv_override in (
                (
                    good_tree,
                    [
                        [pkg_rsv[0], pkg_rsv[0] + pkg_rsv[1]],
                        [base + 0x00A00000, base + 0x00A02000],
                    ],
                ),
                (
                    good_tree,
                    [
                        [pkg_rsv[0], pkg_rsv[0] + pkg_rsv[1]],
                        [base + 0x00900000, base + 0x00901000],
                    ],
                ),
                (
                    good_tree,
                    [
                        [pkg_rsv[0], pkg_rsv[0] + pkg_rsv[1]],
                        [base + 0x00900000, base + 0x00901000],
                        [base + 0x00A00000, base + 0x00A02000],
                        [base + 0x00B00000, base + 0x00B01000],
                    ],
                ),
                (
                    make_good(reserved_regs=((base + 0x00A00000, 0x2000),)),
                    [
                        [base + 0x00900000, base + 0x00901000],
                        [base + 0x00A00000, base + 0x00A02000],
                    ],
                ),
                (
                    make_good(
                        reservations=(
                            (base + 0x00900000, 0x1000),
                            (dt_start, len(good_tree) + 16),
                        )
                    ),
                    None,
                ),
                (
                    make_good(
                        reservations=((base + 0x00900000, 0x1000), (rd_start, rd_len))
                    ),
                    None,
                ),
                (
                    make_good(
                        reservations=(
                            (base + 0x00900000, 0x1000),
                            (base + 0x02100000, 0x1000),
                        )
                    ),
                    None,
                ),
                (
                    make_good(
                        reservations=(
                            (base + 0x00900000, 0x1000),
                            (base + 0x01000800, 0x0800),
                        )
                    ),
                    None,
                ),
                (
                    make_good(
                        reservations=((base + 0x00900000, 0x1000), (base, 0x1000))
                    ),
                    None,
                ),
            ):
                self._exact_refusal(
                    _invoke(
                        write_pair(tree, reserved_ranges=rsv_override), f.fake_audit
                    ),
                    _CONFLICT,
                )

            # Policy refusals: remapped exclusions, unsafe storage, identity, disallowed /chosen,
            # unusable memory limits, placeholder/overlapping RAM, invalid dynamic reservation.
            for bad_tree in (
                make_good(reserved_ranges_prop=struct.pack(">QQ", 0, 0x1000)),
                make_good(reserved_ranges_prop=None),
                make_good(reserved_ac=1),
                make_good(reserved_extra_child=True),
                make_good(reserved_both_reg_and_size=True),
                make_good(ufs_status=b"okay"),
                make_good(phy_status=b"okay"),
                make_good(include_phy=False),
                make_good(board=b"qemu,virt"),
                make_good(overlay_node=b"__fixups__"),
                make_good(overlay_node=b"__local_fixups__"),
                make_good(overlay_node=b"fragment@0"),
                make_good(initrd=None, bootargs=None),
                make_good(initrd=None),
                make_good(
                    initrd=(0x81000000, 0x81000000 + rd_len),
                    initrd_start_fmt=">I",
                    initrd_end_fmt=">Q",
                ),
                make_good(chosen_name=b"chosen@0"),
                make_good(chosen_child=True),
                make_good(
                    chosen_extra=(
                        (
                            b"linux,usable-memory-range",
                            struct.pack(">QQ", base, 0x02400000),
                        ),
                    )
                ),
                make_good(chosen_extra=((b"stdout-path", b"serial0\0"),)),
                make_good(
                    chosen_extra=(
                        (b"linux,uefi-system-table", struct.pack(">Q", base)),
                    )
                ),
                make_good(chosen_extra=((b"bootconfig", b"do-not-echo\0"),)),
                make_good(bootargs=b"rdinit=/init debugfs=off mem=2G\0"),
                make_good(bootargs=b"rdinit=/init debugfs=on\0"),
                make_good(bootargs=b"rdinit=/init\0"),
                make_good(bootargs=b"rdinit=/init debugfs=off\0do-not-echo\0"),
                make_good(bootargs=b"\xff\0"),
                make_good(banks=()),
                make_good(banks=((base, 0),)),
                make_good(banks=((base, 0x01000000), (base + 0x00800000, 0x01C00000))),
                make_good(memory_status=b"disabled\0"),
                make_good(
                    memory_extra=(
                        (b"linux,usable-memory", struct.pack(">QQ", base, 0x02400000)),
                    )
                ),
                make_good(memory_extra=((b"hotpluggable", b""),)),
                make_good(root_extra=((b"ranges", b""),)),
                make_good(dynamic_size=0),
                make_good(dynamic_align=0x3000),
                make_good(dynamic_alloc_ranges=((base, 0),)),
                make_good(dynamic_alloc_ranges=((0, 1),)),
            ):
                self._exact_refusal(
                    _invoke(write_pair(bad_tree), f.fake_audit), _POLICY
                )

            # The first eligible byte with omitted alignment is header + 64.
            for length, code in ((63, 0), (64, 1)):
                tree = make_good(
                    dynamic_size=1,
                    dynamic_align=None,
                    dynamic_alloc_ranges=((base + 0x00900001, length),),
                )
                self.assertEqual(_invoke(write_pair(tree), f.fake_audit)[0], code)

            # Malformed / truncated / trailing bytes FDT structure refusals.
            for corrupt in (
                good_tree[:-4],
                good_tree + b"\0\0\0\0",
                good_tree * 2,
                b"not-an-fdt-blob",
            ):
                self._exact_refusal(
                    _invoke(write_pair(corrupt), f.fake_audit), _STRUCTURE
                )

            # File boundary & privacy refusals (symlink, FIFO, empty, oversize, symlink dir, missing, ..).
            write_pair(good_tree)
            link_dtb = f.root / "symlink-do-not-echo.dtb"
            link_dtb.symlink_to(final_dtb)
            fifo_dtb = f.root / "fifo-do-not-echo.dtb"
            os.mkfifo(fifo_dtb)
            empty_dtb = f.root / "empty-do-not-echo.dtb"
            empty_dtb.write_bytes(b"")
            big_dtb = f.root / "oversize-do-not-echo.dtb"
            with big_dtb.open("xb") as stream:
                stream.truncate((2 << 20) + 1)
            for bad_file in (link_dtb, fifo_dtb, empty_dtb, big_dtb):
                self._exact_refusal(
                    _invoke(
                        [
                            *f.verify(),
                            "--handoff-evidence",
                            str(evidence),
                            "--handoff-dtb",
                            str(bad_file),
                        ],
                        f.fake_audit,
                    ),
                    "expected a bounded nonempty regular file",
                )
            alias_dir = f.root / "alias-dir-do-not-echo"
            alias_dir.symlink_to(f.root, target_is_directory=True)
            self._exact_refusal(
                _invoke(
                    [
                        *f.verify(),
                        "--handoff-evidence",
                        str(evidence),
                        "--handoff-dtb",
                        str(alias_dir / final_dtb.name),
                    ],
                    f.fake_audit,
                ),
                "path must use existing non-symlink directories",
            )
            (f.root / "sub").mkdir(mode=0o700)
            for bad_path in (
                str(f.root / "missing-do-not-echo.dtb"),
                str(f.root / "sub" / ".." / final_dtb.name),
            ):
                self._exact_refusal(
                    _invoke(
                        [
                            *f.verify(),
                            "--handoff-evidence",
                            str(evidence),
                            "--handoff-dtb",
                            bad_path,
                        ],
                        f.fake_audit,
                    ),
                    "handoff DTB: expected a readable bounded regular file",
                )

            # Incompatible flag combinations (no writes or extraction).
            extract = f.root / "never-extracted-do-not-echo"
            spare = f.root / "never-packed-do-not-echo.img"
            for bad_flags, expected_msg in (
                ([*f.verify(), "--handoff-dtb", str(final_dtb)], _FLAGS_ERR),
                (
                    [
                        *f.verify(),
                        "--extract-to",
                        str(extract),
                        "--handoff-dtb",
                        str(final_dtb),
                    ],
                    _FLAGS_ERR,
                ),
                (
                    [
                        *f.verify(),
                        "--extract-to",
                        str(extract),
                        "--handoff-evidence",
                        str(evidence),
                        "--handoff-dtb",
                        str(final_dtb),
                    ],
                    "handoff evidence: requires read-only verify without --extract-to",
                ),
                (
                    [
                        *f.pack(),
                        "--output",
                        str(spare),
                        "--handoff-dtb",
                        str(final_dtb),
                    ],
                    _FLAGS_ERR,
                ),
                (
                    [
                        *f.pack(),
                        "--output",
                        str(spare),
                        "--handoff-evidence",
                        str(evidence),
                        "--handoff-dtb",
                        str(final_dtb),
                    ],
                    "handoff evidence: requires read-only verify without --extract-to",
                ),
            ):
                self._exact_refusal(_invoke(bad_flags, f.fake_audit), expected_msg)
            self.assertFalse(extract.exists())
            self.assertFalse(spare.exists())

            # Untrusted bridge replies with inconsistent final_dtb metadata fail closed.
            bad_report = json.loads(output)
            for mutate in (
                lambda r: r["handoff_comparison"].pop("final_dtb"),
                lambda r: r["handoff_comparison"].__setitem__(
                    "kind", "caller-supplied-range-comparison"
                ),
                lambda r: r["handoff_comparison"]["final_dtb"].__setitem__(
                    "consistency_only", False
                ),
                lambda r: r["handoff_comparison"]["final_dtb"].__setitem__(
                    "physical_handoff_verified", True
                ),
                lambda r: r["handoff_comparison"]["final_dtb"].__setitem__(
                    "dtb_bytes", len(good_tree) + 4
                ),
            ):
                tampered = json.loads(json.dumps(bad_report))
                mutate(tampered)
                fake_reply = _engine.EngineResult(
                    0,
                    json.dumps(
                        {"protocol": _bridge.PROTOCOL, "result": tampered}
                    ).encode("ascii"),
                )
                with patch.object(_bridge, "run_engine", return_value=fake_reply):
                    self._refused(
                        _invoke(args, f.fake_audit), "unavailable or incompatible"
                    )

            self.assertEqual(f.image.read_bytes(), before_image)

    def test_efi_kernel_footprint_cross_checked_against_final_dtb(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            f.replace(_DTB, _handoff_dtb(bootargs=None))
            f.replace_kernel(base_tests._kernel(efi=True))
            _run(f.pack(), f.fake_audit)
            rd_len = struct.unpack_from("<I", f.image.read_bytes(), 16)[0]
            base = 1 << 32
            rd_start = base + 0x01000010
            rd_end = rd_start + rd_len
            dt_start = base + 0x01FFFFF8
            evidence = f.root / "efi-ev-do-not-echo.json"
            final_dtb = f.root / "efi-final-do-not-echo.dtb"

            # EFI SizeOfImage is 8 MiB ([base+0x80000, base+0x880000)); a reservation at
            # base+0x580000 is outside the 4 MiB ARM64 image_size yet inside EFI SizeOfImage.
            colliding = _handoff_dtb(
                initrd=(rd_start, rd_end),
                banks=((base, 0x02400000),),
                reservations=((base + 0x00580000, 0x1000),),
            )
            final_dtb.write_bytes(colliding)
            evidence.write_text(
                json.dumps(
                    {
                        "kernel_addr": base + 0x00080000,
                        "ramdisk_span": [rd_start, rd_end],
                        "dtb_span": [dt_start, dt_start + len(colliding)],
                        "ram_banks": [[base, base + 0x02400000]],
                        "reserved_ranges": [],
                    }
                ),
                encoding="ascii",
            )
            self._exact_refusal(
                _invoke(
                    [
                        *f.verify(),
                        "--handoff-evidence",
                        str(evidence),
                        "--handoff-dtb",
                        str(final_dtb),
                    ],
                    f.fake_audit,
                ),
                _CONFLICT,
            )

            clear = _handoff_dtb(
                initrd=(rd_start, rd_end),
                banks=((base, 0x02400000),),
                reservations=((base + 0x00900000, 0x1000),),
            )
            final_dtb.write_bytes(clear)
            evidence.write_text(
                json.dumps(
                    {
                        "kernel_addr": base + 0x00080000,
                        "ramdisk_span": [rd_start, rd_end],
                        "dtb_span": [dt_start, dt_start + len(clear)],
                        "ram_banks": [[base, base + 0x02400000]],
                        "reserved_ranges": [[base + 0x00900000, base + 0x00901000]],
                    }
                ),
                encoding="ascii",
            )
            report = _run(
                [
                    *f.verify(),
                    "--handoff-evidence",
                    str(evidence),
                    "--handoff-dtb",
                    str(final_dtb),
                ],
                f.fake_audit,
            )
            hc = report["handoff_comparison"]
            assert isinstance(hc, dict)
            self.assertEqual(
                hc["load_intervals_end_exclusive"]["kernel"],
                [base + 0x00080000, base + 0x00880000],
            )
            self.assertIs(hc["physical_handoff_verified"], False)


class _FdtProp(Protocol):
    def as_uint64(self) -> int: ...
    def __bytes__(self) -> bytes: ...


class _FdtRo(Protocol):
    def totalsize(self) -> int: ...
    def path_offset(self, path: str) -> int: ...
    def getprop(self, nodeoffset: int, prop_name: str) -> _FdtProp: ...
    def num_mem_rsv(self) -> int: ...
    def get_mem_rsv(self, index: int) -> list[int]: ...


class _LibFdtModule(Protocol):
    def FdtRo(self, data: bytes) -> _FdtRo: ...


class HandoffDtbCompiledTests(unittest.TestCase):
    def test_dtc_compiled_final_dtb_cross_checked_with_libfdt(self) -> None:
        libfdt = cast(_LibFdtModule, importlib.import_module("libfdt"))

        dtc = shutil.which("dtc")
        self.assertIsNotNone(
            dtc, "installed dtc is required for compiled final-DTB proof"
        )
        assert dtc is not None
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            f.replace(_DTB, _handoff_dtb(bootargs=None))
            _run(f.pack(), f.fake_audit)
            rd_len = struct.unpack_from("<I", f.image.read_bytes(), 16)[0]
            base = 0x100000000
            rd_start = base + 0x01000010
            rd_end = rd_start + rd_len
            compiled = f.root / "realistic-final-do-not-echo.dtb"
            sensors = thermal.Thermal(20)
            window = "alloc-ranges = <0x1 0x01200000 0x0 0x00800000>;"
            source = f"""/dts-v1/;
/memreserve/ 0x0000000100900000 0x0000000000001000;
/ {{
    model = "PICO 4 (phoenix)";
    compatible = "pico,phoenix", "qcom,sm8250";
    pico4,model = "PICO 4 (phoenix)";
    pico4,compatible = "pico,phoenix", "qcom,sm8250";
    #address-cells = <2>;
    #size-cells = <2>;

    {sensors.root.dts()}
    chosen {{
        bootargs = "rdinit=/init debugfs=off loglevel=7";
        linux,initrd-start = <0x{(rd_start >> 32):08x} 0x{(rd_start & 0xFFFFFFFF):08x}>;
        linux,initrd-end = <0x{(rd_end >> 32):08x} 0x{(rd_end & 0xFFFFFFFF):08x}>;
    }};

    memory@100000000 {{
        device_type = "memory";
        reg = <0x1 0x00000000 0x0 0x01800000>;
    }};

    memory@101800000 {{
        device_type = "memory";
        reg = <0x1 0x01800000 0x0 0x00c00000>;
    }};

    reserved-memory {{
        #address-cells = <2>;
        #size-cells = <2>;
        ranges;

        hyp_mem@100a00000 {{
            reg = <0x1 0x00a00000 0x0 0x00002000>;
            no-map;
        }};

        ramoops@b0000000 {{
            reg = <0x0 0xb0000000 0x0 0x00100000>;
            status = "disabled";
        }};

        adsp_cma {{
            {window}
            size = <0x0 0x00200000>;
            alignment = <0x0 0x00100000>;
            reusable;
        }};
    }};

    psci {{
        compatible = "arm,psci-1.0";
        method = "smc";
    }};
    soc@0 {{
        compatible = "simple-bus";
        #address-cells = <2>;
        #size-cells = <2>;
        ranges = <0 0 0 0 0x10 0>;
        SENSOR_FIXTURE
        USB_FIXTURE
        restart@c264000 {{
            compatible = "qcom,pshold";
            reg = <0 0xc264000 0 4>;
        }};
        ufshc@1d84000 {{
            compatible = "qcom,sm8250-ufshc", "jedec,ufs-2.0";
            status = "disabled";
        }};
        phy@1d87000 {{
            compatible = "qcom,sm8250-qmp-ufs-phy";
            status = "disabled";
        }};
    }};
}};
"""

            def compile_tree(path: usb_fixture.Usb, sensors: thermal.Thermal) -> bytes:
                text = source.replace("SENSOR_FIXTURE", sensors.soc.dts())
                subprocess.run(
                    [dtc, "-I", "dts", "-O", "dtb", "-o", compiled],
                    input=text.replace("USB_FIXTURE", path.soc.dts()).encode("ascii"),
                    check=True,
                    capture_output=True,
                    timeout=15,
                )
                return compiled.read_bytes()

            blob = compile_tree(usb_fixture.Usb(), sensors)
            parsed = libfdt.FdtRo(blob)
            usb = parsed.path_offset("/soc@0/usb@a6f8800")
            self.assertEqual(bytes(parsed.getprop(usb, "compatible")), _USB)
            self.assertEqual(bytes(parsed.getprop(usb, usb_fixture.UTMI)), b"")
            self.assertEqual(parsed.totalsize(), len(blob))
            chosen_off = parsed.path_offset("/chosen")
            self.assertEqual(
                parsed.getprop(chosen_off, "linux,initrd-start").as_uint64(), rd_start
            )
            self.assertEqual(
                parsed.getprop(chosen_off, "linux,initrd-end").as_uint64(), rd_end
            )
            self.assertEqual(parsed.num_mem_rsv(), 1)
            self.assertEqual(list(parsed.get_mem_rsv(0)), [base + 0x00900000, 0x1000])
            hyp_off = parsed.path_offset("/reserved-memory/hyp_mem@100a00000")
            self.assertEqual(
                struct.unpack(">QQ", bytes(parsed.getprop(hyp_off, "reg"))),
                (base + 0x00A00000, 0x2000),
            )

            dt_start = base + 0x01FFFFF8
            evidence = f.root / "compiled-ev-do-not-echo.json"

            def write_evidence(size: int) -> None:
                ranges = {
                    "kernel_addr": base + 0x00080000,
                    "ramdisk_span": [rd_start, rd_end],
                    "dtb_span": [dt_start, dt_start + size],
                    "ram_banks": [[base, base + 0x02400000]],
                    "reserved_ranges": [
                        [base + 0x00900000, base + 0x00901000],
                        [base + 0x00A00000, base + 0x00A02000],
                    ],
                }
                evidence.write_text(json.dumps(ranges), encoding="ascii")

            write_evidence(len(blob))
            args = [
                *f.verify(),
                "--handoff-evidence",
                str(evidence),
                "--handoff-dtb",
                str(compiled),
            ]
            report = _run(args, f.fake_audit)
            hc = report["handoff_comparison"]
            assert isinstance(hc, dict)
            self.assertEqual(hc["kind"], "caller-supplied-final-dtb-consistency")
            self.assertEqual(
                hc["final_dtb"],
                {
                    "consistency_only": True,
                    "dtb_bytes": len(blob),
                    "ram_banks": 2,
                    "memreserve_entries": 1,
                    "static_reserved_memory_entries": 1,
                    "dynamic_reservations": 1,
                    "chosen_bootargs_present": True,
                    "physical_handoff_verified": False,
                },
            )

            def compare(data: bytes, valid: bool, error: str) -> None:
                write_evidence(len(data))
                result = _invoke(args, f.fake_audit)
                if valid:
                    self.assertEqual(result[0], 0)
                else:
                    self.assertEqual(result, (1, "", f"frico bootimg: {error}\n"))

            for case, path, valid in usb_fixture.compiled_cases():
                with self.subTest(usb=case):
                    compare(compile_tree(path, sensors), valid, _POLICY)
            for case, t, valid in thermal.adc_cases(20):
                with self.subTest(adc=case):
                    compare(compile_tree(usb_fixture.Usb(), t), valid, thermal.ERROR)

            # Unrestricted [base+8 MiB, base+10 MiB) can cover the header at +9 MiB.
            source = source.replace(window, "")
            compare(compile_tree(usb_fixture.Usb(), sensors), False, _POLICY)


if __name__ == "__main__":
    unittest.main()
