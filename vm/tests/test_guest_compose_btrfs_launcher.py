# SPDX-License-Identifier: MIT
"""Tests for the selector success gate, descriptor isolation, and cleanup."""

from __future__ import annotations

from array import array
from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_compose_btrfs_launcher as launcher
from frico_vm.guest_compose import ComposeError
from frico_vm.guest_compose_btrfs_receiver import SelectionPins


class LauncherTests(unittest.TestCase):
    def setUp(self) -> None:
        self.pins = SelectionPins("1" * 64, 512, 4096, "2" * 64, 5)
        self.selector = launcher.Selector(
            Path("/private/selector"),
            "3" * 64,
            Path("/private/system.img"),
            "demo-system",
            self.pins,
        )
        self.report = json.dumps(
            {
                "schema_version": 1,
                "source_sha256": self.pins.source_sha256,
                "source_bytes": 8192,
                "disk_bytes": 8192,
                "partition_offset_bytes": 512,
                "volume_bytes": 4096,
                "volume_sha256": self.pins.volume_sha256,
                "filesystem": "btrfs",
                "geometry": {"num_devices": 1},
            }
        ).encode()

    def test_nonzero_exit_after_well_formed_receipt_never_yields_volume(self) -> None:
        children: list[subprocess.Popen[bytes]] = []
        with tempfile.TemporaryFile() as synthetic:

            def sender(
                _executable: Path, _selection: launcher.Selector, peer: socket.socket
            ) -> subprocess.Popen[bytes]:
                peer.sendmsg(
                    [self.report],
                    [
                        (
                            socket.SOL_SOCKET,
                            socket.SCM_RIGHTS,
                            array("i", [synthetic.fileno()]).tobytes(),
                        )
                    ],
                )
                proc = subprocess.Popen(
                    [sys.executable, "-I", "-S", "-c", "raise SystemExit(7)"]
                )
                children.append(proc)
                return proc

            with (
                patch.object(launcher, "_start_selector", side_effect=sender),
                self.assertRaisesRegex(ComposeError, "selector_failed"),
                launcher._select_volume(
                    self.selector.executable, self.selector, timeout=5
                ),
            ):
                self.fail("a failed producer yielded a volume")
            self.assertEqual(len(children), 1)
            self.assertEqual(children[0].returncode, 7)

    def test_receipt_timeout_reaps_the_selector_child(self) -> None:
        children: list[subprocess.Popen[bytes]] = []

        def sender(
            _executable: Path, _selection: launcher.Selector, peer: socket.socket
        ) -> subprocess.Popen[bytes]:
            proc = subprocess.Popen(
                [sys.executable, "-I", "-S", "-c", "import time; time.sleep(45)"],
                pass_fds=(peer.fileno(),),
                start_new_session=True,
            )
            children.append(proc)
            return proc

        with (
            patch.object(launcher, "_start_selector", side_effect=sender),
            self.assertRaisesRegex(ComposeError, "handoff_timeout"),
            launcher._select_volume(self.selector.executable, self.selector, timeout=1),
        ):
            self.fail("a silent producer yielded a volume")
        self.assertEqual(len(children), 1)
        self.assertIsNotNone(children[0].returncode)

    def test_child_has_only_the_role_socket_and_parent_fds_are_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            scratch = Path(name)
            # Exercise the private spawn mechanism, not the public ELF pin gate.
            observer = scratch / "observer"
            observer.write_text(
                f"#!{sys.executable}\n"
                "import os, socket\n"
                "fds = []\n"
                "for n in os.listdir('/proc/self/fd'):\n"
                "    try: os.fstat(int(n))\n"
                "    except OSError: continue\n"
                "    fds.append(int(n))\n"
                "socket.socket(fileno=3).send(str(sorted(fds)).encode())\n",
                encoding="ascii",
            )
            observer.chmod(0o500)
            probe_dir = scratch / "inherited"
            probe_dir.mkdir(mode=0o700)
            inherited = os.open(probe_dir, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.set_inheritable(inherited, True)
                original = os.fstat(inherited)
                sender, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                with (
                    sender,
                    peer,
                    launcher._start_selector(observer, self.selector, sender) as proc,
                ):
                    sender.close()
                    peer.settimeout(5)
                    self.assertEqual(peer.recv(100), b"[0, 1, 2, 3]")
                    self.assertEqual(proc.wait(timeout=5), 0)
                self.assertEqual(os.fstat(inherited), original)
                self.assertTrue(os.get_inheritable(inherited))
            finally:
                os.close(inherited)

    def test_invalid_arguments_are_json_without_private_paths(self) -> None:
        output, errors = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(errors):
            result = launcher.main(["--private-invalid", "/private/path"])
        self.assertEqual(result, 2)
        self.assertEqual(errors.getvalue(), "")
        self.assertNotIn("/private", output.getvalue())
        report = json.loads(output.getvalue())
        self.assertEqual(report["error"], "invalid_arguments")
        self.assertFalse(report["qemu_started"])
