# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native boot scripts regression cases."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import tempfile
import unittest

from frico_vm.native_boot import (
    NATIVE_BOOT_TARGET,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_SYSTEMD_PATH,
    STANDALONE_HELPER_REL,
    _render_ephemeral_systemd_units,
    build_native_boot_qemu_command,
    render_native_bootstrap_init_script,
    render_native_guest_probe_script,
    render_native_guest_report_script,
    render_native_standalone_unpriv_script,
)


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

        init_sh = render_native_bootstrap_init_script(has_xr_probe=False, has_driver_probe=False)
        self.assertIn("mount -t ext4 -o ro,noload /dev/nvme0n1 /sysroot", init_sh)
        self.assertIn("missing_native_systemd_on_disk", init_sh)
        self.assertIn("mount --move /run /sysroot/run", init_sh)
        self.assertIn(f"exec \"$BB\" switch_root /sysroot {NATIVE_SYSTEMD_PATH}", init_sh)

        probe_sh = render_native_guest_probe_script(
            expected_digest_paths=("usr/lib/systemd/systemd",),
            ld_list_targets=NATIVE_LD_LIST_BASE_TARGETS,
            has_xr_probe=False,
            has_driver_probe=False,
        )
        code = "\n".join(l for l in probe_sh.splitlines() if not l.lstrip().startswith("#"))
        self.assertNotIn("poweroff", code)
        self.assertNotIn("frico_mock_runtime", code.replace("/etc/openxr/frico_mock_runtime.json", ""))
        self.assertNotIn("monado-service &", code)
        self.assertIn("LD_WARN=yes LD_BIND_NOW=yes /usr/lib/ld-linux-aarch64.so.1 --list", code)

    def test_ephemeral_overlay_scripts_units_and_default_ro_unchanged(self) -> None:
        # 1. Default strict RO scripts & units remain free of overlay/D-Bus/DynamicUser wiring
        ro_init = render_native_bootstrap_init_script(
            has_xr_probe=False, has_driver_probe=False, ephemeral_overlay=False
        )
        self.assertIn("mount -t ext4 -o ro,noload /dev/nvme0n1 /sysroot", ro_init)
        self.assertNotIn("-t overlay", ro_init)
        self.assertNotIn("standalone-unpriv.sh", ro_init)
        ro_units = _render_ephemeral_systemd_units(
            ephemeral_overlay=False, has_standalone_session=True, request_logind=True
        )
        self.assertNotIn("frico-native-standalone-unpriv.service", ro_units)
        self.assertNotIn("dbus.service", ro_units[NATIVE_BOOT_TARGET])
        self.assertNotIn("systemd-logind.service", ro_units[NATIVE_BOOT_TARGET])
        ro_rep = render_native_guest_report_script(ephemeral_overlay=False, has_standalone_session=True)
        self.assertNotIn("DBUSBROKER", ro_rep)

        # 2. Opt-in --ephemeral-overlay mounts empty RAM upper over RO NVMe ext4 lower
        ov_init = render_native_bootstrap_init_script(
            has_xr_probe=False,
            has_driver_probe=False,
            ephemeral_overlay=True,
            has_standalone_session=True,
        )
        self.assertIn("mount -t ext4 -o ro,noload /dev/nvme0n1 /run/frico-native-lower", ov_init)
        self.assertIn("FRICO_NATIVE_OVERLAY_UPPER_EMPTY=1", ov_init)
        self.assertIn(
            'mount -t overlay -o "lowerdir=/run/frico-native-lower,upperdir=/ephemeral-state/upper,workdir=/ephemeral-state/work" overlay /sysroot',
            ov_init,
        )
        self.assertIn("standalone-unpriv.sh", ov_init)
        self.assertIn(f"exec \"$BB\" switch_root /sysroot {NATIVE_SYSTEMD_PATH}", ov_init)

        legacy_units = _render_ephemeral_systemd_units(ephemeral_overlay=True)
        self.assertNotIn("systemd-logind.service", legacy_units[NATIVE_BOOT_TARGET])
        ov_units = _render_ephemeral_systemd_units(
            ephemeral_overlay=True, has_standalone_session=True, request_logind=True
        )
        self.assertIn("Wants=dbus.socket dbus.service systemd-logind.service ", ov_units[NATIVE_BOOT_TARGET])
        self.assertRegex(ov_units["frico-native-probe.service"], r"(?m)^After=.*\bsystemd-logind\.service\b")
        self.assertNotIn("systemd-logind.service", ov_units)
        self.assertIn("frico-native-standalone-unpriv.service", ov_units)
        unpriv_unit = ov_units["frico-native-standalone-unpriv.service"]
        self.assertIn("DynamicUser=yes", unpriv_unit)
        self.assertIn("RuntimeDirectory=frico-standalone-xdg", unpriv_unit)
        self.assertIn("RuntimeDirectoryMode=0700", unpriv_unit)
        self.assertIn("Before=frico-native-probe.service frico-native-report.service", unpriv_unit)

        unpriv_sh = render_native_standalone_unpriv_script()
        self.assertIn("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO=", unpriv_sh)
        self.assertIn("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE=", unpriv_sh)
        self.assertIn(f'XDG_RUNTIME_DIR="$xdg_dir" LC_ALL=C /{STANDALONE_HELPER_REL} --check --format json', unpriv_sh)
        self.assertIn('printf \'FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE=%s\\n\' "$line"', unpriv_sh)
        self.assertNotIn("systemctl start", unpriv_sh)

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
        self.assertIn("dbus-send --system --print-reply --dest=org.freedesktop.DBus --reply-timeout=3000", ov_probe)
        self.assertEqual(ov_probe.count("busctl --system --timeout=3s --auto-start=no call"), 2)
        self.assertIn("org.freedesktop.DBus.Properties Get ss org.freedesktop.systemd1.Manager Architecture", ov_probe)
        self.assertIn("org.freedesktop.DBus.Properties Get ss org.freedesktop.login1.Manager IdleHint", ov_probe)
        # Never print raw invocation ID, machine-id, or random-seed bytes
        self.assertIn('echo "FRICO_NATIVE_SYSTEMD_INVOCATION_ID=present"', ov_probe)
        self.assertNotIn("cat /etc/machine-id", ov_probe)
        self.assertNotIn("cat /var/lib/systemd/random-seed", ov_probe)
        # Inline root standalone check is delegated to DynamicUser service in overlay mode
        self.assertNotIn(f"/{STANDALONE_HELPER_REL} --check --format json", ov_probe)

        ov_rep = render_native_guest_report_script(ephemeral_overlay=True, has_standalone_session=True)
        for tag in ("SYSUSERS", "LDCONFIG", "RANDOMSEED", "DBUSSOCK", "DBUSBROKER", "LOGIND", "UNPRIVSA"):
            self.assertIn(f'"{tag}:', ov_rep)

    def test_guest_bus_probe_checks_reply_types_and_redacts_list_names(self) -> None:
        script = render_native_guest_probe_script(
            expected_digest_paths=(), ld_list_targets=(), ephemeral_overlay=True
        )
        start = script.index("dbus_names=")
        end = script.index("handshake_ok=", start)
        probe = script[start:end].replace("/usr/bin/dbus-send", "fixture_list_names").replace(
            "/usr/bin/busctl", "fixture_get_property"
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
                    ["bash", "-eu", "-c", fixture + probe, "guest-bus-probe", architecture, idle_hint],
                    capture_output=True, text=True, timeout=5, check=True,
                )
                self.assertIn(f"FRICO_NATIVE_SYSTEMD1_REPLY_VALID={expected[0]}", result.stdout)
                self.assertIn(f"FRICO_NATIVE_LOGIN1_REPLY_VALID={expected[1]}", result.stdout)
                self.assertIn("unique connections: 1", result.stdout)
                for raw_value in (":1.42", "org.example.Unrelated", architecture, idle_hint):
                    self.assertNotIn(raw_value, result.stdout)
