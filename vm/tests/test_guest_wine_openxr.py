# SPDX-License-Identifier: MIT
"""Offline controls for Win32 OpenXR loader and live service evidence."""

from __future__ import annotations

import unittest

from frico_vm import guest_wine_openxr as win


class WindowsXRTests(unittest.TestCase):
    def test_windows_evidence(self) -> None:
        log = (
            b"FRICO_KERNEL=7.2.0-pico4\nFRICO_NO_NETWORK_OR_GPU=yes\n"
            b"FRICO_UDMABUF_NODE=0:992:660\n"
            b"WINXR absent XR_ERROR_RUNTIME_FAILURE\n"
            b"Using builder simulated: Simulated devices builder\n"
            b"head: Simulated HMD (Simulated HMD), view count: 2\n"
            b"WINXR live 41 39 00:15 14 0 2 81234567 64000 0\n"
            b"WINXR live 42 39 00:15 15 0 2 91234567 64000 2\n"
            b"WINXR destroyed drained stopped\nFRICO_INIT_RESULT=0\n"
            b"FRICO_SHUTDOWN=poweroff\n[  13.10] reboot: Power down\n"
        )
        self.assertEqual(win.evaluate(0, log)["separation_um"], 64000)
        for value, change in [
            (b"WINXR live", b"FXR live"),
            (b"Using builder simulated", b"Using builder unknown"),
            (b"41 39", b"39 39"),
            (b"42 39", b"41 39"),
            (b"42 39", b"42 40"),
            (b"64000 2", b"64000 1"),
            (b"14 0 2", b"0 0 2"),
            (b"14 0 2", b"14 0 1"),
            (b"64000", b"0"),
            (b"64000", b"300000"),
            (b"drained", b"failed"),
            (b"Power down", b"guest stopped"),
        ]:
            with self.subTest(change=change), self.assertRaises(win.g.SmokeError):
                win.evaluate(0, log.replace(value, change))
        with self.assertRaises(win.g.SmokeError):
            win.evaluate(1, log)
