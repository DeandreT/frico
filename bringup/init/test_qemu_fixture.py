# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors

import gzip
import json
from pathlib import Path
import stat
import unittest

import qemu_fixture as fixture


class FixtureTests(unittest.TestCase):
    def test_trial_needs_linux_bootloader_argument_after_detach(self) -> None:
        console = b"FRICO_DIAG IMAGE=" + fixture.TRIAL_FIXTURE + b"\n"
        passed = console + fixture.TRIAL_PASS + b"\n"
        reason = b"[    2.930] reboot: Restarting system with command 'bootloader'\n"
        reboot = b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}\n'
        fixture.check_result(passed + reason, reboot, fixture.TRIAL_FIXTURE, "", False)
        for output in (
            passed,
            reason + passed,
            passed + reason.replace(b"bootloader", b"recovery"),
            passed.replace(fixture.TRIAL_PASS, fixture.RETURN_PASS) + reason,
        ):
            with self.assertRaises(fixture.FixtureError):
                fixture.check_result(output, reboot, fixture.TRIAL_FIXTURE, "", False)

    def test_return_needs_complete_exchange_and_guest_reset(self) -> None:
        console = b"FRICO_DIAG IMAGE=" + fixture.RETURN_FIXTURE + b"\n"
        passed = console + fixture.RETURN_PASS + b"\n"
        reboot = b'{"event":"SHUTDOWN","data":{"guest":true,"reason":"guest-reset"}}\n'
        fixture.check_result(passed, reboot, fixture.RETURN_FIXTURE, "", False)
        for output, events in (
            (console, reboot),
            (passed + fixture.RETURN_PASS, reboot),
            (passed.replace(fixture.RETURN_FIXTURE, fixture.USB_FIXTURE), reboot),
            (passed, reboot.replace(b"guest-reset", b"guest-shutdown")),
            (passed, reboot + reboot),
            (passed, b'{"event":"GUEST_PANICKED"}\n' + reboot),
        ):
            with self.assertRaises(fixture.FixtureError):
                fixture.check_result(output, events, fixture.RETURN_FIXTURE, "", False)
        with self.assertRaises(fixture.FixtureError):
            fixture.check_result(passed, reboot, fixture.USB_FIXTURE, "deadline", False)

    def test_archive_is_deterministic_and_has_only_fixture_paths(self) -> None:
        image = fixture.archive(b"sample-elf", "missing-battery")
        self.assertEqual(image, fixture.archive(b"sample-elf", "missing-battery"))
        raw = gzip.decompress(image)
        entries = {}
        offset = 0
        while offset < len(raw):
            self.assertEqual(raw[offset : offset + 6], b"070701")
            header = raw[offset + 6 : offset + 110]
            field = [int(header[i : i + 8], 16) for i in range(0, 104, 8)]
            name = raw[offset + 110 : offset + 110 + field[11] - 1].decode("ascii")
            body = (offset + 110 + field[11] + 3) & ~3
            entries[name] = (field[1], field[9:11], raw[body : body + field[6]])
            offset = (body + field[6] + 3) & ~3
        self.assertEqual(
            set(entries),
            {
                "dev",
                "proc",
                "sys",
                "init",
                "frico-fixture-case",
                "dev/console",
                "TRAILER!!!",
            },
        )
        self.assertEqual(entries["dev/console"], (stat.S_IFCHR | 0o600, [5, 1], b""))
        self.assertEqual(entries["init"], (stat.S_IFREG | 0o755, [0, 0], b"sample-elf"))
        self.assertEqual(entries["frico-fixture-case"][2], b"missing-battery\n")
        self.assertNotIn(
            b"frico-fixture-case", gzip.decompress(fixture.archive(b"sample-elf", None))
        )

    def test_only_typed_stop_and_guest_shutdown_pass(self) -> None:
        console = (
            b"FRICO_DIAG IMAGE="
            + fixture.FIXTURE
            + b"\r\nFRICO_DIAG STOP=missing_battery\r\n"
        )
        shutdown = (
            b'{"event":"SHUTDOWN","data":{"reason":"guest-shutdown","guest":true}}\n'
        )
        fixture.check_result(
            console, shutdown, fixture.FIXTURE, "missing_battery", False
        )
        for event in ("guest-reset", "host-error", "guest-panic"):
            qmp = json.dumps(
                {"event": "SHUTDOWN", "data": {"guest": True, "reason": event}}
            ).encode()
            with self.assertRaises(fixture.FixtureError):
                fixture.check_result(
                    console, qmp, fixture.FIXTURE, "missing_battery", False
                )
        with self.assertRaises(fixture.FixtureError):
            fixture.check_result(
                console, shutdown, fixture.PRODUCTION, "missing_battery", False
            )
        with self.assertRaises(fixture.FixtureError):
            fixture.check_result(
                console, shutdown, fixture.FIXTURE, "missing_battery", True
            )
        with self.assertRaisesRegex(
            fixture.FixtureError, "missing_battery, no USB records"
        ):
            fixture.check_result(console, shutdown, fixture.FIXTURE, "deadline", False)
        with self.assertRaises(fixture.FixtureError):
            fixture.check_result(
                console + b"FRICO_DIAG USB udc=configured\n",
                shutdown,
                fixture.FIXTURE,
                "missing_battery",
                False,
            )

    def test_command_disables_implicit_devices_without_a_host_backend(self) -> None:
        argv = fixture.qemu_command("qemu", Path("Image"), Path("fixture.cpio.gz"), 7)
        self.assertIn("virt,gic-version=3", argv)
        self.assertEqual(argv[argv.index("-nic") + 1], "none")
        self.assertIn("-nodefaults", argv)
        self.assertEqual(
            [
                token
                for token in argv[argv.index("-append") + 1].split()
                if token.startswith("debugfs=")
            ],
            ["debugfs=off"],
        )
        for option in (
            "-drive",
            "-blockdev",
            "-netdev",
            "-device",
            "-fsdev",
            "-dtb",
            "-bios",
        ):
            self.assertNotIn(option, argv)

    def test_usb_requires_virtual_host_receipt_not_just_gadget_enumeration(
        self,
    ) -> None:
        console = (
            b"FRICO_DIAG IMAGE=" + fixture.USB_FIXTURE + b"\n"
            b"FRICO_DIAG USB udc=configured ncm=registered_down carrier=unmeasured\n"
            b"FRICO_LOOPBACK_PAYLOAD=v1\nFRICO_DIAG STOP=deadline\n"
        )
        shutdown = (
            b'{"event":"SHUTDOWN","data":{"reason":"guest-shutdown","guest":true}}\n'
        )
        with self.assertRaises(fixture.FixtureError):
            fixture.check_result(
                console, shutdown, fixture.USB_FIXTURE, "deadline", False
            )
        fixture.check_result(
            console + fixture.USB_PASS + b"\n",
            shutdown,
            fixture.USB_FIXTURE,
            "deadline",
            False,
        )
        failed = console.replace(b"STOP=deadline", b"STOP=gadget")
        failed += b"FRICO_USB_FAILURE=detach_binding_set\nFRICO_USB_FAILURE=other\n"
        with self.assertRaisesRegex(
            fixture.FixtureError, r"fixture phase: detach_binding_set$"
        ):
            fixture.check_result(
                failed, shutdown, fixture.USB_FIXTURE, "deadline", False
            )


if __name__ == "__main__":
    unittest.main()
