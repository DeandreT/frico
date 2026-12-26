# SPDX-License-Identifier: MIT
"""Exercise fixed Android verifier pairing without opening a real tool."""

from contextlib import nullcontext
from pathlib import Path
import subprocess
from typing import cast
import unittest
from unittest.mock import Mock, patch

from frico_vm import _native_android as a

_OLD = (540184, "b7e42a32b16093987e2e924162cb13c4e7a04a3115ad30560e168206db6af73b")
_NEW = (540016, "26bb84fd868ee8dc1aaa807c6ba16837ed2eae9c49e69f755098be1aabd8429a")


class UsbPairing(unittest.TestCase):
    def setUp(self) -> None:
        self.tools = {path: (1, pin) for path, pin in a._TOOLS.items()}
        self.tools[a._VERIFY] = _OLD
        identity = patch.object(a, "_tool_identity", side_effect=self.tools.__getitem__)
        identity.start()
        self.addCleanup(identity.stop)

    def test_fixed_choices_and_shared_tools(self) -> None:
        original = dict(a._TOOLS)
        self.assertEqual(a._VERIFY, "/inputs/android-verify")
        self.assertEqual(original[a._VERIFY], _OLD[1])
        self.assertEqual(a.check_tools(), _OLD[1])
        self.assertEqual(a.check_tools(usb_root=True), _OLD[1])
        self.tools[a._VERIFY] = _NEW
        self.assertEqual(a.check_tools(usb_root=True), _NEW[1])
        for invalid in (False, 1, "usb"):
            with self.assertRaises(a.NativeBootError):
                a.check_tools(usb_root=cast(bool, invalid))
        self.assertEqual(a._TOOLS, original)
        for path, identity in self.tools.items():
            for usb in (False, True):
                self.tools[a._VERIFY] = _OLD if not usb else _NEW
                self.tools[path] = (identity[0], "0" * 64)
                with self.assertRaises(a.NativeBootError):
                    a.check_tools(usb_root=usb)
                self.tools[path] = identity
        self.tools[a._VERIFY] = (_OLD[0], _NEW[1])
        with self.assertRaises(a.NativeBootError):
            a.check_tools(usb_root=True)

    def test_image_preflight_selects_before_packing(self) -> None:
        self.tools[a._VERIFY] = _NEW
        capture = a.AndroidCapture(initrd_bytes=1)
        with patch.object(
            a, "_generated", side_effect=RuntimeError("fixture")
        ) as generate:
            with (
                self.assertRaises(a.NativeBootError),
                a._image(capture, Path("k"), Path("i")),
            ):
                self.fail()
            generate.assert_not_called()
            with (
                self.assertRaisesRegex(RuntimeError, "fixture"),
                a._image(capture, Path("k"), Path("i"), usb_root=True),
            ):
                self.fail()
            self.assertEqual(capture.verifier_sha256, _NEW[1])

    def test_change_between_preflight_and_pack_is_rejected(self) -> None:
        def pack(*_args: object) -> nullcontext[Mock]:
            self.tools[a._VERIFY] = _NEW
            return nullcontext(Mock())

        with (
            patch.object(a, "_generated", side_effect=pack),
            patch.object(a, "_snapshot", return_value=nullcontext(3)),
            patch.object(a, "_sha", side_effect=[a._DT, "image"]),
            patch.object(a.os, "fstat", return_value=Mock(st_size=100)),
            patch.object(subprocess, "run") as run,
            self.assertRaisesRegex(a.NativeBootError, "changed"),
            a._image(
                a.AndroidCapture(initrd_bytes=1), Path("k"), Path("i"), usb_root=True
            ),
        ):
            self.fail()
        run.assert_not_called()

    def test_transcript_rechecks_pair_and_profile(self) -> None:
        c = a.AndroidCapture(
            console=bytearray(
                b"Hit any key to stop autoboot: 1\n"
                + b"".join(b"=> " + cmd + b"\n" for cmd in a._SETUP)
            ),
            qmp=bytearray(b'{"timestamp":{"seconds":2,"microseconds":0}}\n'),
            launched_ns=10**9,
            completed_ns=3 * 10**9,
            exit_code=0,
            sent=True,
            nonce="current",
            initrd_bytes=1,
        )
        with (
            patch.object(a.virt_boot, "shutdown"),
            patch.object(
                subprocess, "run", return_value=Mock(stdout=b"fixture\n")
            ) as run,
        ):
            for identity in (_OLD, _NEW):
                self.tools[a._VERIFY] = identity
                c.verifier_sha256 = a.check_tools(usb_root=True)
                a.validate(c, usb_root=True)
                self.assertEqual(
                    run.call_args.args[0][-4:], [a._VERIFY, "serial", "1", "current"]
                )
            run.reset_mock()
            with self.assertRaises(a.NativeBootError):
                a.validate(c)
            for other in (_OLD, (540016, "f" * 64)):
                self.tools[a._VERIFY] = other
                with self.assertRaises(a.NativeBootError):
                    a.validate(c, usb_root=True)
            c.verifier_sha256 = "f" * 64
            with self.assertRaises(a.NativeBootError):
                a.validate(c, usb_root=True)
            run.assert_not_called()


class MissingTool(unittest.TestCase):
    def test_missing_verifier_never_reaches_execution(self) -> None:
        for usb in (False, True):
            with (
                patch.object(Path, "open", side_effect=FileNotFoundError) as opened,
                self.assertRaises(a.NativeBootError),
            ):
                a.check_tools(usb_root=usb)
            opened.assert_called_once_with("rb")
