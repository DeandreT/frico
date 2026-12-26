# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native boot scripts regression cases."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
import gzip
import hashlib
import io
import json
from pathlib import Path
import re
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import _native_boot_bootstrap as bootstrap
from frico_vm._native_boot_init import _validate_init_elf
from frico_vm.cli import main as cli_main
from frico_vm.manifest import RuntimeManifest, load_manifest
from frico_vm.native_boot import (
    NATIVE_BOOT_TARGET,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    NativeBootError,
    NativeBootVerification,
    _render_ephemeral_systemd_units,
    build_native_boot_qemu_command,
    build_native_probe_args,
)


def _synthetic_static_elf() -> bytes:
    data = bytearray(128)
    data[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHHHHH", data, 16, 2, 183, 1, 0x400078, 64, 0, 0, 64, 56, 1, 0, 0, 0
    )
    struct.pack_into(
        "<IIQQQQQQ", data, 64, 1, 5, 0, 0x400000, 0, len(data), len(data), 4096
    )
    return bytes(data)


class NativeBootScriptCases(unittest.TestCase):
    def test_vendor_default_observes_without_starting_core_services(self) -> None:
        cmd = build_native_boot_qemu_command(
            qemu_bin="/usr/bin/qemu-system-aarch64",
            kernel_path=Path("Image"),
            initramfs_path=Path("initrd"),
            ext4_root_path=Path("root.ext4"),
            vendor_default=True,
        )
        self.assertNotIn("systemd.unit=", cmd[cmd.index("-append") + 1])
        units = _render_ephemeral_systemd_units(
            ephemeral_overlay=True, request_logind=True, vendor_default=True
        )
        self.assertNotIn(NATIVE_BOOT_TARGET, units)
        self.assertIn("graphical.target", units["frico-native-probe.service"])
        for unit in units.values():
            for line in unit.splitlines():
                if line.startswith(("Wants=", "Requires=")):
                    self.assertTrue(
                        all(
                            name.startswith("frico-native-")
                            for name in line.split("=")[1].split()
                        )
                    )

    def test_qemu_command_and_external_bootstrap_scripts_isolation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            cmd = build_native_boot_qemu_command(
                qemu_bin="/usr/bin/qemu-system-aarch64",
                kernel_path=p / "Image",
                initramfs_path=p / "ephemeral-bootstrap.cpio.gz",
                ext4_root_path=p / "pico4-native-combined.ext4",
            )
            self.assertIn("-initrd", cmd)
            self.assertIn("-nic", cmd)
            self.assertEqual(cmd[cmd.index("-nic") + 1], "none")
            self.assertIn("-no-reboot", cmd)
            bdev_args = [cmd[i + 1] for i, tok in enumerate(cmd) if tok == "-blockdev"]
            self.assertEqual(len(bdev_args), 2)
            for b in bdev_args:
                obj = json.loads(b)
                self.assertTrue(obj["read-only"])
            append = cmd[cmd.index("-append") + 1]
            self.assertIn("rdinit=/init", append)
            self.assertIn(f"systemd.unit={NATIVE_BOOT_TARGET}", append)

        probe_args = build_native_probe_args(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_xr_probe=False,
            has_driver_probe=False,
        )
        self.assertEqual(probe_args, ["strict", "--digests=0001", "--ld=003"])
        with self.assertRaises(NativeBootError):
            build_native_probe_args(expected_digest_paths=("etc/shadow",))
        with self.assertRaises(NativeBootError):
            build_native_probe_args(ld_list_targets=("/usr/bin/unknown",))
        with self.assertRaises(NativeBootError):
            build_native_probe_args(
                ld_list_targets=(
                    NATIVE_LD_LIST_BASE_TARGETS[1],
                    NATIVE_LD_LIST_BASE_TARGETS[0],
                )
            )

    def test_ephemeral_overlay_scripts_units_and_default_ro_unchanged(self) -> None:
        # Default strict RO scripts & units remain free of overlay/D-Bus/DynamicUser wiring.
        ro_units = _render_ephemeral_systemd_units(
            ephemeral_overlay=False, has_standalone_session=True, request_logind=True
        )
        self.assertNotIn("frico-native-standalone-unpriv.service", ro_units)
        self.assertNotIn("dbus.service", ro_units[NATIVE_BOOT_TARGET])
        self.assertNotIn("systemd-logind.service", ro_units[NATIVE_BOOT_TARGET])
        self.assertIn(
            "\nExecStart=/run/frico-native-check/probe strict --digests=0000 --ld=000 --standalone\n",
            ro_units["frico-native-probe.service"],
        )
        self.assertIn(
            "\nExecStart=/run/frico-native-check/report strict\n",
            ro_units["frico-native-report.service"],
        )

        legacy_units = _render_ephemeral_systemd_units(ephemeral_overlay=True)
        self.assertIn(
            "\nExecStart=/run/frico-native-check/probe overlay --digests=0000 --ld=000\n",
            legacy_units["frico-native-probe.service"],
        )
        self.assertIn(
            "\nExecStart=/run/frico-native-check/report overlay\n",
            legacy_units["frico-native-report.service"],
        )
        self.assertNotIn("systemd-logind.service", legacy_units[NATIVE_BOOT_TARGET])
        ov_units = _render_ephemeral_systemd_units(
            ephemeral_overlay=True, has_standalone_session=True, request_logind=True
        )
        self.assertIn(
            "Wants=dbus.socket dbus.service systemd-logind.service ",
            ov_units[NATIVE_BOOT_TARGET],
        )
        self.assertRegex(
            ov_units["frico-native-probe.service"],
            r"(?m)^After=.*\bsystemd-logind\.service\b",
        )
        self.assertNotIn("systemd-logind.service", ov_units)
        self.assertIn("frico-native-standalone-unpriv.service", ov_units)
        unpriv_unit = ov_units["frico-native-standalone-unpriv.service"]
        self.assertIn("DynamicUser=yes", unpriv_unit)
        self.assertIn("RuntimeDirectory=frico-standalone-xdg", unpriv_unit)
        self.assertIn("RuntimeDirectoryMode=0700", unpriv_unit)
        self.assertIn(
            "\nExecStart=/run/frico-native-check/standalone-unpriv check\n",
            unpriv_unit,
        )
        self.assertIn(
            "Before=frico-native-probe.service frico-native-report.service", unpriv_unit
        )
        report = ov_units["frico-native-report.service"]
        self.assertIn(
            "\nExecStart=/run/frico-native-check/report overlay --logind --standalone\n",
            report,
        )
        self.assertIn("SuccessAction=poweroff\nFailureAction=poweroff\n", report)
        self._check_overlay_probe()

    def test_bootstrap_packages_static_init_and_fixed_options(self) -> None:
        manifest = replace(load_manifest(), packages=())
        init = _synthetic_static_elf()
        _validate_init_elf(init)
        for index, bad_value in ((18, 62), (64, 2), (64, 3), (68, 4), (24, 121)):
            invalid = bytearray(init)
            invalid[index] = bad_value
            with (
                self.subTest(index=index, value=bad_value),
                self.assertRaises(NativeBootError),
            ):
                _validate_init_elf(bytes(invalid))

        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            probe = root / "probe"
            probe.write_bytes(init)
            for overlay in (False, True):
                with (
                    self.subTest(overlay=overlay),
                    patch.object(
                        bootstrap, "_build_native_guest_init", return_value=init
                    ) as build,
                    patch.object(
                        bootstrap, "encode_cpio_newc", wraps=bootstrap.encode_cpio_newc
                    ) as encode,
                ):
                    path, _, _, disclosure = bootstrap.build_native_bootstrap_initramfs(
                        manifest,
                        root,
                        root / f"boot-{overlay}.gz",
                        expected_digest_paths=(),
                        ld_list_targets=(),
                        ephemeral_overlay=overlay,
                        has_standalone_session=True,
                        xr_probe_bin=probe,
                        xr_driver_probe_bin=probe,
                    )
                    build.assert_called_once_with(root)
                    entries = {entry.path: entry for entry in encode.call_args.args[0]}
                    self.assertEqual(entries["init"].data, init)
                    self.assertEqual(entries["init"].mode, stat.S_IFREG | 0o755)
                    self.assertNotIn(
                        "ephemeral-run/frico-native-check/probe.sh", entries
                    )
                    self.assertNotIn("ephemeral-run/frico-native-check/probe", entries)
                    self.assertIn(
                        "/run/frico-native-check/probe",
                        disclosure["run_tmpfs_artifacts"],
                    )
                    probe_service = entries[
                        "ephemeral-run/systemd/system/frico-native-probe.service"
                    ].data
                    self.assertIn(
                        b"ExecStart=/run/frico-native-check/probe "
                        + (b"overlay " if overlay else b"strict ")
                        + b"--digests=0000 --ld=000 --standalone --ext-xr --ext-driver\n",
                        probe_service,
                    )
                    self.assertNotIn(
                        "ephemeral-run/frico-native-check/report.sh", entries
                    )
                    self.assertNotIn("ephemeral-run/frico-native-check/report", entries)
                    self.assertIn(
                        "/run/frico-native-check/report",
                        disclosure["run_tmpfs_artifacts"],
                    )
                    report_service = entries[
                        "ephemeral-run/systemd/system/frico-native-report.service"
                    ].data
                    self.assertIn(
                        b"ExecStart=/run/frico-native-check/report "
                        + (b"overlay --standalone\n" if overlay else b"strict\n"),
                        report_service,
                    )
                    self.assertEqual(
                        entries["native-boot-options-v1"].data,
                        bytes([15 if overlay else 6]),
                    )
                    self.assertEqual(
                        entries["native-boot-options-v1"].mode, stat.S_IFREG | 0o400
                    )
                    self.assertEqual("ephemeral-state" in entries, overlay)
                    self.assertNotIn(
                        "ephemeral-run/frico-native-check/standalone-unpriv.sh", entries
                    )
                    self.assertNotIn(
                        "ephemeral-run/frico-native-check/standalone-unpriv", entries
                    )
                    self.assertEqual(
                        "/run/frico-native-check/standalone-unpriv"
                        in disclosure["run_tmpfs_artifacts"],
                        overlay,
                    )
                    if overlay:
                        unpriv_service = entries[
                            "ephemeral-run/systemd/system/frico-native-standalone-unpriv.service"
                        ].data
                        self.assertIn(
                            b"\nExecStart=/run/frico-native-check/standalone-unpriv check\n",
                            unpriv_service,
                        )
                    self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_native_cli_provisions_init_only_after_live_preflight(self) -> None:
        manifest: RuntimeManifest = replace(load_manifest(), packages=())
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            kernel = root / "Image.gz"
            kernel.write_bytes(gzip.compress(b"synthetic kernel fixture"))
            disk = root / "root.ext4"
            disk.write_bytes(b"synthetic disk fixture")
            verification = NativeBootVerification(
                passed=True,
                bundle_dir=temp,
                kernel_path=str(kernel),
                kernel_sha256="0" * 64,
                ext4_path=str(disk),
                ext4_manifest_path=None,
                ext4_sha256=hashlib.sha256(disk.read_bytes()).hexdigest(),
                ext4_size_bytes=disk.stat().st_size,
                ext4_entry_count=1,
                bundle_manifest_sha256=None,
                profile_capabilities={},
                expected_guest_digests={},
                ld_list_targets=(),
                static_profile_gaps=(),
                external_probe_digests={},
                bootstrap_packages=(),
                errors=(),
            )
            args = [
                "native-boot",
                "--bundle-dir",
                temp,
                "--inputs-dir",
                temp,
                "--qemu-bin",
                "/unused/qemu",
                "--workdir",
                temp,
                "--format",
                "json",
            ]
            with (
                patch("frico_vm.cli.load_manifest", return_value=manifest),
                patch(
                    "frico_vm.cli.verify_native_boot_inputs", return_value=verification
                ),
                patch(
                    "frico_vm.native_boot.verify_native_boot_inputs",
                    return_value=verification,
                ) as verify,
                patch.object(
                    bootstrap,
                    "_build_native_guest_init",
                    side_effect=NativeBootError("fixture build refusal"),
                ) as build,
            ):
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(cli_main([*args, "--verify-only"]), 0)
                build.assert_not_called()
                with (
                    redirect_stderr(io.StringIO()) as error,
                    redirect_stdout(io.StringIO()),
                    patch("frico_vm.native_boot.subprocess.Popen") as start_qemu,
                ):
                    self.assertEqual(cli_main(args), 1)
                self.assertIn("fixture build refusal", error.getvalue())
                verify.assert_called_once()
                build.assert_called_once()
                start_qemu.assert_not_called()

    def _check_overlay_probe(self) -> None:
        ov_args = build_native_probe_args(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_standalone_session=True,
            ephemeral_overlay=True,
        )
        self.assertEqual(
            ov_args,
            ["overlay", "--digests=0001", "--ld=003", "--standalone"],
        )

    def test_guest_bus_probe_checks_reply_types_and_redacts_list_names(self) -> None:
        # Confirm Rust fixed probe tables stay in exact 1:1 order with Python contract tables.
        rust_probe = (
            Path(__file__).resolve().parents[2] / "native-boot-init/src/probe/mod.rs"
        ).read_text(encoding="utf-8")
        constants = dict(re.findall(r'const (\w+_REL): &str = "([^"]+)";', rust_probe))
        table = rust_probe.split("const KEY_DIGESTS:", 1)[1].split("];", 1)[0]
        pairs = re.findall(r'\(("[^"]+"|\w+), "(\w+)"\)', table)
        self.assertEqual(
            [(constants.get(path, path.strip('"')), field) for path, field in pairs],
            [(rel, field) for rel, field, _ in NATIVE_KEY_DIGEST_CHECKS],
        )
        all_ld = (*NATIVE_LD_LIST_BASE_TARGETS, *NATIVE_LD_LIST_XR_EXTENDED_TARGETS)
        positions = [rust_probe.index(f'"{target}"') for target in all_ld]
        self.assertEqual(positions, sorted(positions))
        self.assertEqual(
            build_native_probe_args(
                expected_digest_paths=tuple(
                    rel for rel, _, req in NATIVE_KEY_DIGEST_CHECKS if req
                ),
                ld_list_targets=all_ld,
                ephemeral_overlay=True,
            ),
            ["overlay", "--digests=03ff", "--ld=fff"],
        )
