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
import stat
import struct
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import _native_boot_bootstrap as bootstrap
from frico_vm._native_boot_init import _validate_init_elf
from frico_vm.cli import main as cli_main
from frico_vm.manifest import RuntimeManifest, load_manifest
from frico_vm.native_boot import (
    NATIVE_BOOT_TARGET,
    NATIVE_LD_LIST_BASE_TARGETS,
    STANDALONE_HELPER_REL,
    NativeBootError,
    NativeBootVerification,
    _render_ephemeral_systemd_units,
    build_native_boot_qemu_command,
    render_native_guest_probe_script,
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

        probe_sh = render_native_guest_probe_script(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_xr_probe=False,
            has_driver_probe=False,
        )
        code = "\n".join(
            l for l in probe_sh.splitlines() if not l.lstrip().startswith("#")
        )
        self.assertNotIn("poweroff", code)
        self.assertNotIn(
            "frico_mock_runtime",
            code.replace("/etc/openxr/frico_mock_runtime.json", ""),
        )
        self.assertNotIn("monado-service &", code)
        self.assertIn(
            "LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list", code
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
            "\nExecStart=/run/frico-native-check/report strict\n",
            ro_units["frico-native-report.service"],
        )

        legacy_units = _render_ephemeral_systemd_units(ephemeral_overlay=True)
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
        ov_probe = render_native_guest_probe_script(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_standalone_session=True,
            ephemeral_overlay=True,
        )
        self.assertIn("FRICO_NATIVE_LOWER_WRITE_RC=", ov_probe)
        self.assertIn("FRICO_NATIVE_OVERLAY_WRITE_RC=", ov_probe)
        self.assertIn("getent passwd dbus", ov_probe)
        self.assertIn("FRICO_NATIVE_LD_SO_CACHE_SIZE=", ov_probe)
        self.assertIn("FRICO_NATIVE_RANDOM_SEED_SIZE=", ov_probe)
        self.assertIn(
            "dbus-send --system --print-reply --dest=org.freedesktop.DBus --reply-timeout=3000",
            ov_probe,
        )
        self.assertEqual(
            ov_probe.count("busctl --system --timeout=3s --auto-start=no call"), 2
        )
        self.assertIn(
            "org.freedesktop.DBus.Properties Get ss org.freedesktop.systemd1.Manager Architecture",
            ov_probe,
        )
        self.assertIn(
            "org.freedesktop.DBus.Properties Get ss org.freedesktop.login1.Manager IdleHint",
            ov_probe,
        )
        # Never print raw invocation ID, machine-id, or random-seed bytes
        self.assertIn('echo "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=present"', ov_probe)
        self.assertNotIn("cat /etc/machine-id", ov_probe)
        self.assertNotIn("cat /var/lib/systemd/random-seed", ov_probe)
        # Inline root standalone check is delegated to DynamicUser service in overlay mode
        self.assertNotIn(f"/{STANDALONE_HELPER_REL} --check --format json", ov_probe)

    def test_guest_bus_probe_checks_reply_types_and_redacts_list_names(self) -> None:
        script = render_native_guest_probe_script(
            expected_digest_paths=(), ld_list_targets=(), ephemeral_overlay=True
        )
        start = script.index("dbus_names=")
        end = script.index("handshake_ok=", start)
        probe = (
            script[start:end]
            .replace("/usr/bin/dbus-send", "fixture_list_names")
            .replace("/usr/bin/busctl", "fixture_get_property")
        )
        fixture = """
fixture_list_names() {
    echo 'method return sender=org.freedesktop.DBus -> destination=:1.42'
    echo '   string ":1.42"'
    echo '   string "org.example.Unrelated"'
    echo '   string "org.freedesktop.DBus"'
    echo '   string "org.freedesktop.systemd1"'
    echo '   string "org.freedesktop.login1"'
}
fixture_get_property() {
    case "${!#}" in
        Architecture) echo "$systemd1_reply" ;;
        IdleHint) echo "$login1_reply" ;;
        *) return 1 ;;
    esac
}
systemd1_reply=$1
login1_reply=$2
"""
        for architecture, idle_hint, expected in (
            ('v s "arm64"', "v b false", (1, 1)),
            ('v s "x86-64"', 'v s "true"', (0, 0)),
        ):
            with self.subTest(expected=expected):
                result = subprocess.run(
                    [
                        "bash",
                        "-eu",
                        "-c",
                        fixture + probe,
                        "guest-bus-probe",
                        architecture,
                        idle_hint,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=True,
                )
                self.assertIn(
                    f"FRICO_NATIVE_SYSTEMD1_REPLY_VALID={expected[0]}", result.stdout
                )
                self.assertIn(
                    f"FRICO_NATIVE_LOGIN1_REPLY_VALID={expected[1]}", result.stdout
                )
                self.assertIn("unique connections: 1", result.stdout)
                for raw_value in (
                    ":1.42",
                    "org.example.Unrelated",
                    architecture,
                    idle_hint,
                ):
                    self.assertNotIn(raw_value, result.stdout)
