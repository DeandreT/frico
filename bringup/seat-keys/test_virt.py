# SPDX-License-Identifier: MIT
"""Generated DTs and QMP transcripts only."""

import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import virt


class Controls(unittest.TestCase):
    def test_disposable_cmdline(self) -> None:
        self.assertEqual(
            virt.SEAT_CMDLINE.split(),
            [
                "frico.seat-keys=once",
                "systemd.unit=seat-keys-boot.service",
                "systemd.getty_auto=no",
                "sch_teql.max_equalizers=0",
            ],
        )

    def test_tree(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            for machine in ("linux,dummy-virt", "actual-board"):
                for keys in ("", 'gpio-keys { compatible = "gpio-keys"; };'):
                    dts = f'/dts-v1/; / {{ compatible = "{machine}"; {keys} }};'
                    blob = subprocess.check_output(
                        ["dtc", "-I", "dts", "-O", "dtb"], input=dts.encode()
                    )
                    if machine == "actual-board":
                        with self.assertRaises(ValueError):
                            virt.isolated_tree(blob, Path(tmp))
                    else:
                        output = virt.isolated_tree(blob, Path(tmp))
                        self.assertEqual(b"disabled\0" in output, bool(keys))
                    self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_masks(self) -> None:
        links = virt.masks(["dbus.socket", "oobe-migration.service"])
        self.assertNotIn("/etc/systemd/system/dbus.socket", links)
        self.assertEqual(
            links["/etc/systemd/system/oobe-migration.service"], "/dev/null"
        )
        self.assertIn("/etc/systemd/user/pipewire.socket", links)
        with self.assertRaises(ValueError):
            virt.masks(["../bad.service"])

    def test_shutdown(self) -> None:
        console = b"KEYS workers=ok\r\nKEYS retire=0 service=success\r\n"
        hello = {"QMP": {}}
        ack = {"return": {}}
        end = {"event": "SHUTDOWN", "data": {"guest": True, "reason": "guest-shutdown"}}

        def transcript(*events: object) -> bytes:
            return b"\n".join(json.dumps(e).encode() for e in events)

        good = transcript(hello, ack, end)
        virt.shutdown(console, good)
        for bad in (
            transcript(hello, end),
            transcript(hello, end, ack),
            transcript(hello, ack),
            transcript(hello, ack, end, end),
            transcript(hello, ack, {"event": "RESET"}, end),
            transcript(hello, ack, {"event": "GUEST_PANICKED"}, end),
            transcript(
                hello, ack, dict(end, data={"guest": False, "reason": "host-quit"})
            ),
        ):
            with self.assertRaises(ValueError):
                virt.shutdown(console, bad)
        for bad in (
            b"",
            console * 2,
            console.replace(b"success", b"timeout"),
            console.replace(b"retire=0", b"retire=1"),
        ):
            with self.assertRaises(ValueError):
                virt.shutdown(bad, good)
        guest = Mock()
        guest.poll.return_value = None
        with (
            patch.object(virt, "read_guest", side_effect=TimeoutError),
            self.assertRaises(TimeoutError),
        ):
            virt.collect(guest, Mock(), 0)
        guest.kill.assert_called_once()
        guest.wait.assert_called_once_with(timeout=5)


if __name__ == "__main__":
    unittest.main()
