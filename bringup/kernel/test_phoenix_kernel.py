# SPDX-License-Identifier: MIT
"""Offline gates; set FRICO_KERNEL_TEST_BUNDLE to exercise the actual build."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import struct
import unittest

import phoenix_kernel as kernel


def set_config(config: bytes, symbol: str, value: bytes) -> bytes:
    key = symbol.encode("ascii")
    lines = [
        line
        for line in config.splitlines()
        if not line.startswith(key + b"=") and line != b"# " + key + b" is not set"
    ]
    lines.append(key + b"=" + value)
    return b"\n".join(lines) + b"\n"


def _set_prop(prop_name: str, value: bytes) -> Callable[[kernel.FdtTree, int], object]:
    return lambda tree, node: tree.setprop(node, prop_name, value)


class ConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        self.config = (
            b"# Linux/arm64 7.2.0 Kernel Configuration\n"
            b"CONFIG_ARM64=y\n"
            b"CONFIG_CC_IS_CLANG=y\n"
            b"CONFIG_CLANG_VERSION=210108\n" + kernel.FRAGMENT.read_bytes()
        )

    def test_required_config(self) -> None:
        kernel.audit_config(self.config)

    def test_trial_and_diagnostic_profiles_are_disjoint(self) -> None:
        trial = self.config
        for line in kernel.TRIAL_FRAGMENT.read_bytes().splitlines():
            if line.startswith(b"CONFIG_"):
                key, value = line.split(b"=", 1)
                trial = set_config(trial, key.decode("ascii"), value)
        kernel.audit_config(trial, trial=True)
        with self.assertRaises(kernel.AuditError):
            kernel.audit_config(trial)
        with self.assertRaises(kernel.AuditError):
            kernel.audit_config(self.config, trial=True)
        for name in ("POWER_RESET_QCOM_PON", "REBOOT_MODE", "INPUT_PM8941_PWRKEY"):
            with self.subTest(name=name), self.assertRaises(kernel.AuditError):
                kernel.audit_config(
                    set_config(trial, "CONFIG_" + name, b"n"), trial=True
                )
        with self.assertRaises(kernel.AuditError):
            kernel.audit_config(
                set_config(trial, "CONFIG_NVMEM_REBOOT_MODE", b"y"), trial=True
            )

    def test_unsafe_config(self) -> None:
        for symbol in (
            "CONFIG_BLOCK",
            "CONFIG_SCSI_UFS_QCOM",
            "CONFIG_USB",
            "CONFIG_USB_DWC3_DUAL_ROLE",
            "CONFIG_USB_CONFIGFS_MASS_STORAGE",
            "CONFIG_TYPEC_QCOM_PMIC",
            "CONFIG_REGULATOR_QCOM_USB_VBUS",
            "CONFIG_BATTERY_PICO4_PM8150B",
            "CONFIG_CHARGER_OTHER",
            "CONFIG_NVMEM_REBOOT_MODE",
            "CONFIG_PSTORE",
            "CONFIG_DEBUG_FS_ALLOW_ALL",
            "CONFIG_INET",
            "CONFIG_IPV6",
            "CONFIG_BRIDGE",
            "CONFIG_MODULES",
        ):
            with self.subTest(symbol=symbol), self.assertRaises(kernel.AuditError):
                kernel.audit_config(set_config(self.config, symbol, b"y"))

    def test_unresolved_fragment(self) -> None:
        with self.assertRaisesRegex(kernel.AuditError, "resolved"):
            kernel.audit_config(kernel.FRAGMENT.read_bytes())


class AdspHeapTests(unittest.TestCase):
    def test_disabled_heap_contract(self) -> None:
        heap = "/reserved-memory/adsp-rpc-heap"
        rpc = "/soc@0/remoteproc@17300000/glink-edge/fastrpc"
        handle = struct.pack(">I", 17)
        props = {
            "status": b"disabled\0",
            "compatible": b"shared-dma-pool\0",
            "reusable": b"",
            "size": struct.pack(">Q", 12 << 20),
            "alignment": struct.pack(">Q", 4 << 20),
            "alloc-ranges": struct.pack(">QQ", 0, (1 << 32) - 1),
            "phandle": handle,
        }
        base = {
            heap: props,
            rpc: {"memory-region": handle},
            "/reserved-memory/memory@8a100000": {
                "reg": struct.pack(">QQ", 0x8A100000, 40 << 20)
            },
        }

        def audit(raw: dict[str, dict[str, bytes]]) -> None:
            nodes = {
                path: kernel.DtNode(path, path.split("/")[-1], properties=dict(values))
                for path, values in raw.items()
            }

            def prop(path: str, name: str) -> bytes | None:
                return raw[path].get(name)

            kernel._audit_adsp_heap(nodes, prop, kernel._phandle_paths(nodes, prop))

        audit(base)
        with self.assertRaisesRegex(kernel.AuditError, "explicitly disabled"):
            audit({rpc: base[rpc]})
        for key in props:
            with self.subTest(missing=key), self.assertRaises(kernel.AuditError):
                audit({**base, heap: {k: v for k, v in props.items() if k != key}})
        for status in (b"ok\0", b"okay\0", b"disabled\0okay\0"):
            with self.subTest(status=status), self.assertRaises(kernel.AuditError):
                audit({**base, heap: {**props, "status": status}})
        for path, change in (
            (heap, {"size": struct.pack(">Q", 8 << 20)}),
            (heap, {"reg": struct.pack(">QQ", 0, 12 << 20)}),
            (rpc, {"memory-region": struct.pack(">I", 18)}),
            ("/other", {"phandle": handle}),
            ("/reserved-memory/extra", {"size": props["size"]}),
        ):
            with (
                self.subTest(path=path, change=change),
                self.assertRaises(kernel.AuditError),
            ):
                audit({**base, path: {**base.get(path, {}), **change}})


@unittest.skipUnless(
    os.environ.get("FRICO_KERNEL_TEST_BUNDLE"), "real build bundle not supplied"
)
class RealBundleTests(unittest.TestCase):
    bundle: Path
    dtb: bytes
    nodes: dict[str, str]

    @classmethod
    def setUpClass(cls) -> None:
        cls.bundle = Path(os.environ["FRICO_KERNEL_TEST_BUNDLE"])
        cls.dtb = (cls.bundle / kernel.DT_NAME).read_bytes()
        cls.nodes = {
            node.compatibles[0]: node.path
            for node in kernel.parse_dtb_bytes(cls.dtb).nodes
            if node.compatibles
        }

    def mutate(
        self, path: str, change: Callable[[kernel.FdtTree, int], object]
    ) -> bytes:
        tree = kernel.libfdt.Fdt(self.dtb)
        tree.resize(len(self.dtb) + 1024)
        change(tree, tree.path_offset(path))
        tree.pack()
        return bytes(tree.as_bytearray())

    def test_real_build(self) -> None:
        report = kernel.audit_bundle(self.bundle)
        self.assertTrue(report["verified"])
        self.assertEqual(set(report["sha256"]), set(kernel.LIMITS) - {kernel.RECORD})
        self.assertEqual(report["declared_thermal_zones"], {"tsens": 14, "pmic": 3})
        self.assertFalse(report["physical_validation"])
        self.assertIn("blocked", report["physical_usb"])

    def test_compiled_adsp_heap_status(self) -> None:
        kernel.audit_dtb(self.dtb)
        changes: tuple[Callable[[kernel.FdtTree, int], object], ...] = (
            lambda f, n: f.del_node(n),
            lambda f, n: f.delprop(n, "status"),
            _set_prop("status", b"okay\0"),
        )
        for change in changes:
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(kernel.AuditError, "explicitly disabled"),
            ):
                kernel.audit_dtb(self.mutate(kernel.ADSP_RPC_HEAP, change))

    def test_dt_cannot_reenable_storage_or_power_drivers(self) -> None:
        paths = [
            kernel.UFS_HOST,
            kernel.UFS_PHY,
            self.nodes["qcom,pm8150b-typec"],
            self.nodes["qcom,pm8150b-vbus-reg"],
            self.nodes["pico,phoenix-pm8150b-battery"],
            kernel.USB3_PHY,
        ]
        for path in paths:
            with self.subTest(path=path), self.assertRaises(kernel.AuditError):
                kernel.audit_dtb(
                    self.mutate(path, lambda f, n: f.setprop_str(n, "status", "okay"))
                )

    def test_usb_wrapper_compatible(self) -> None:
        kernel.audit_dtb(self.dtb)
        for value in (
            b"qcom,sm8250-dwc3\0",
            b"qcom,dwc3\0qcom,sm8250-dwc3\0",
            b"qcom,sm8250-dwc3\0qcom,dwc3",
            b"qcom,sm8250-dwc3\0qcom,dwc3\0do-not-echo\0",
        ):
            with (
                self.subTest(value=value),
                self.assertRaises(kernel.AuditError) as error,
            ):
                kernel.audit_dtb(
                    self.mutate(kernel.USB_WRAPPER, _set_prop("compatible", value))
                )
            self.assertEqual(
                str(error.exception),
                "expected one available DWC3 USB2 peripheral path and a disabled USB3 PHY",
            )

    def test_usb_wrapper_utmi_selector(self) -> None:
        key = "qcom,select-utmi-as-pipe-clk"
        kernel.audit_dtb(self.dtb)

        def child_only(tree: kernel.FdtTree, node: int) -> None:
            tree.delprop(node, key)
            tree.setprop(tree.path_offset(kernel.USB_CONTROLLER), key, b"")

        changes: tuple[Callable[[kernel.FdtTree, int], object], ...] = (
            lambda tree, node: tree.delprop(node, key),
            child_only,
            _set_prop(key, b"\0"),
            _set_prop(key, struct.pack(">I", 1)),
        )
        for change in changes:
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(kernel.AuditError, "DWC3 USB2 peripheral"),
            ):
                kernel.audit_dtb(self.mutate(kernel.USB_WRAPPER, change))

    def test_wrong_usb_role_or_phy(self) -> None:
        changes: tuple[Callable[[kernel.FdtTree, int], object], ...] = (
            lambda f, n: f.setprop_str(n, "dr_mode", "otg"),
            lambda f, n: f.setprop(n, "usb-role-switch", b""),
            lambda f, n: f.setprop_str(n, "phy-names", "usb3-phy"),
            lambda f, n: f.setprop_u32(n, "phys", 0),
        )
        for change in changes:
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(kernel.AuditError, "fixed peripheral"),
            ):
                kernel.audit_dtb(self.mutate(kernel.USB_CONTROLLER, change))

    def test_wrong_identity(self) -> None:
        mutated = self.mutate(
            "/", lambda f, n: f.setprop_str(n, "model", "Wrong board")
        )
        with self.assertRaisesRegex(kernel.AuditError, "identity"):
            kernel.audit_dtb(mutated)

    def test_pmic_adc5_inputs(self) -> None:
        kernel.audit_dtb(self.dtb)
        tree = kernel.libfdt.Fdt(self.dtb)
        alarms = [path for (path,) in kernel.PMIC_ZONES.values()]
        inputs = [
            bytes(tree.getprop(tree.path_offset(p), "io-channels")) for p in alarms
        ]
        for i, path in enumerate(alarms):
            for change in (
                lambda f, n: f.delprop(n, "io-channels"),
                _set_prop("io-channels", inputs[(i + 1) % 3]),
            ):
                with (
                    self.subTest(alarm=path),
                    self.assertRaisesRegex(kernel.AuditError, "ADC5"),
                ):
                    kernel.audit_dtb(self.mutate(path, change))

        alarm = alarms[0]
        adc = alarm.rsplit("/", 1)[0] + "/adc@3100"
        die = adc + "/channel@6"
        kernel.audit_dtb(self.mutate(die, lambda f, n: f.set_name(n, "die@6")))

        def renumber(f: kernel.FdtTree, n: int) -> None:
            handle = struct.pack(">I", 0x70000001)
            f.setprop(n, "phandle", handle)
            f.setprop(n, "linux,phandle", handle)
            f.setprop(f.path_offset(alarm), "io-channels", handle + inputs[0][4:])

        kernel.audit_dtb(self.mutate(adc, renumber))

        def duplicate(f: kernel.FdtTree, n: int) -> None:
            child = f.add_subnode(n, "other")
            f.setprop(child, "reg", struct.pack(">II", 6, 0))

        changes: tuple[tuple[str, Callable[[kernel.FdtTree, int], object]], ...] = (
            (alarm, lambda f, n: f.delprop(n, "io-channel-names")),
            (alarm, _set_prop("io-channel-names", b"thermal")),
            (alarm, _set_prop("io-channels", inputs[0] + bytes(4))),
            (alarm, _set_prop("io-channels", inputs[0][:4] + bytes(4))),
            (adc, lambda f, n: f.del_node(n)),
            (adc, _set_prop("status", b"disabled\0")),
            (adc, _set_prop("compatible", b"qcom,spmi-adc5\0extra\0")),
            (adc, _set_prop("reg", bytes(4))),
            (adc, _set_prop("#io-channel-cells", bytes(4))),
            (adc, _set_prop("linux,phandle", inputs[1][:4])),
            (adc, duplicate),
            (die, _set_prop("linux,phandle", inputs[0][:4])),
            (die, _set_prop("reg", struct.pack(">II", 6, 0))),
            (die, _set_prop("status", b"disabled\0")),
            (die, lambda f, n: f.del_node(n)),
            (die, lambda f, n: f.delprop(n, "qcom,pre-scaling")),
            (die, _set_prop("qcom,pre-scaling", struct.pack(">II", 1, 3))),
        )
        for path, change in changes:
            with (
                self.subTest(path=path, change=change),
                self.assertRaisesRegex(kernel.AuditError, "ADC5"),
            ):
                kernel.audit_dtb(self.mutate(path, change))

    def test_thermal_specifiers_must_be_complete_and_distinct(self) -> None:
        tree = kernel.libfdt.Fdt(self.dtb)
        cpu0 = "/thermal-zones/cpu0-thermal"
        cpu1 = "/thermal-zones/cpu1-thermal"
        pmic = "/thermal-zones/pm8150-thermal"

        def specifier(path: str) -> bytes:
            return bytes(tree.getprop(tree.path_offset(path), "thermal-sensors"))

        for path, data in (
            (cpu0, specifier(cpu0)[:4]),  # missing TSENS index
            (
                cpu0,
                specifier(cpu0)[:4] + struct.pack(">I", 16),
            ),  # outside TSENS0's range
            (cpu0, specifier(cpu1)),  # duplicate CPU1 channel
            (
                pmic,
                specifier(pmic) + struct.pack(">I", 0),
            ),  # PMIC has no argument cells
            (pmic, specifier("/thermal-zones/pm8150b-thermal")),  # wrong PMIC die
        ):
            mutated = self.mutate(path, _set_prop("thermal-sensors", data))
            with (
                self.subTest(path=path, data=data),
                self.assertRaisesRegex(kernel.AuditError, "sensor mapping"),
            ):
                kernel.audit_dtb(mutated)

    def test_thermal_provider_arity_is_pinned(self) -> None:
        mutated = self.mutate(
            kernel.TSENS0,
            lambda f, n: f.setprop_u32(n, "#thermal-sensor-cells", 0),
        )
        with self.assertRaisesRegex(kernel.AuditError, "specifier arity"):
            kernel.audit_dtb(mutated)

    def test_cutoff_cannot_be_missing_or_raised(self) -> None:
        zone = "/thermal-zones/cpu0-thermal/trips"
        tree = kernel.libfdt.Fdt(self.dtb)
        node = tree.first_subnode(tree.path_offset(zone))
        while tree.getprop(node, "type").as_str() != "critical":
            node = tree.next_subnode(node)
        trip = f"{zone}/{tree.get_name(node)}"
        changes: tuple[Callable[[kernel.FdtTree, int], object], ...] = (
            lambda f, n: f.setprop(n, "temperature", struct.pack(">I", 120_000)),
            lambda f, n: f.del_node(n),
        )
        for change in changes:
            with (
                self.subTest(change=change),
                self.assertRaisesRegex(kernel.AuditError, "critical thermal"),
            ):
                kernel.audit_dtb(self.mutate(trip, change))

    def test_extra_bytes_after_the_fdt_are_refused(self) -> None:
        with self.assertRaisesRegex(kernel.AuditError, "exactly one"):
            kernel.audit_dtb(self.dtb + b"\0")


if __name__ == "__main__":
    unittest.main()
