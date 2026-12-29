# SPDX-License-Identifier: MIT
import os
from pathlib import Path
import socket
import sys
import tempfile
import unittest
from unittest.mock import patch

import client

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "full"))
from state_spec import StateSpec
import trial_persistence as probe

SPEC = StateSpec("1" * 32, "2" * 64, 8192).encode()
FIRST = "a" * 32
SECOND = "b" * 32


class Trial(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.home, self.var = [Path(work.name) / key for key in ("home", "var")]
        self.home.mkdir()
        self.var.mkdir()
        self.h, self.v = [
            os.open(path, os.O_RDONLY | os.O_DIRECTORY)
            for path in (self.home, self.var)
        ]
        self.addCleanup(os.close, self.h)
        self.addCleanup(os.close, self.v)
        self.enterContext(patch.object(probe, "TRIAL", "c" * 32))
        # Model root and user ownership with one unprivileged fixture identity.
        read = probe.read

        def local(directory: int, name: str, uid: int) -> bytes:
            self.assertEqual(uid, 1000 if directory == self.h else 0)
            return read(directory, name, os.getuid())

        self.enterContext(patch.object(probe, "read", local))
        self.chown = self.enterContext(patch("os.fchown"))
        for name in ("setgroups", "setgid", "setuid"):
            self.enterContext(patch.object(os, name))

    def test_starts(self) -> None:
        self.assertEqual(probe.probe(self.h, self.v, SPEC, FIRST), b"written\n")
        self.chown.assert_called_once_with(unittest.mock.ANY, 1000, 1000)
        for spec, boot in ((SPEC, FIRST), (SPEC.replace(b"1", b"3", 1), SECOND)):
            with self.assertRaises(ValueError):
                probe.probe(self.h, self.v, spec, boot)
        with patch.object(probe, "TRIAL", "d" * 32), self.assertRaises(ValueError):
            probe.probe(self.h, self.v, SPEC, SECOND)
        self.assertEqual(probe.probe(self.h, self.v, SPEC, SECOND), b"verified\n")
        for path in (self.home, self.var):
            self.assertEqual(list(path.iterdir()), [])

    def test_preserve(self) -> None:
        home, var = self.home / probe.MARK, self.var / probe.MARK
        home.symlink_to("missing")
        with self.assertRaises(ValueError):
            probe.probe(self.h, self.v, SPEC, FIRST)
        self.assertTrue(home.is_symlink())
        self.assertFalse(var.exists())
        home.unlink()
        probe.probe(self.h, self.v, SPEC, FIRST)
        original = var.read_bytes()
        home.write_bytes(b"other")
        with self.assertRaises(ValueError):
            probe.probe(self.h, self.v, SPEC, SECOND)
        self.assertEqual(home.read_bytes(), b"other")
        self.assertEqual(var.read_bytes(), original)
        home.unlink()
        with self.assertRaises(ValueError):
            probe.probe(self.h, self.v, SPEC, SECOND)
        self.assertEqual(var.read_bytes(), original)

    def test_unprotected_or_unsynced(self) -> None:
        with self.assertRaises(ValueError):
            probe.probe(self.h, self.v, StateSpec("1" * 32, "2" * 64).encode(), FIRST)
        with patch("os.fsync", side_effect=OSError), self.assertRaises(ValueError):
            probe.probe(self.h, self.v, SPEC, FIRST)
        self.assertFalse((self.var / probe.MARK).exists())

    def test_mounts(self) -> None:
        rows = (
            b"1 5 8:1 /home /home rw - ext4 /dev/x rw\n"
            b"2 5 8:1 /home /run/frico-home rw - ext4 /dev/x rw\n"
            b"3 5 0:1 / / rw - overlay overlay rw,upperdir=/ram/upper\n"
            b"4 5 0:2 / /run rw - tmpfs tmpfs rw\n"
        )
        ids = {1: "1", 2: "2", 3: "3", 4: "4", 5: "3"}
        self.enterContext(patch.object(probe, "mount_id", ids.__getitem__))
        self.enterContext(patch("os.fstat", return_value=os.fstat(self.h)))
        for old, new in (
            (b"", b""),
            (b"ext4", b"tmpfs"),
            (b"/ram/upper", b"/other"),
            (b"rw", b"ro"),
        ):
            with patch(
                "builtins.open",
                unittest.mock.mock_open(read_data=rows.replace(old, new)),
            ):
                if not old:
                    probe.mounts(1, 2, 5, 3, 4)
                    with self.assertRaises(ValueError):
                        probe.mounts(1, 2, 4, 3, 4)
                else:
                    with self.assertRaises(ValueError):
                        probe.mounts(1, 2, 5, 3, 4)


class Client(unittest.TestCase):
    def test_strict_read_only(self) -> None:
        for result in (
            "written",
            "verified",
            "unavailable",
            "failed",
            "other",
            "written\nextra",
        ):
            with self.subTest(result=result):
                host, peer = socket.socketpair()
                with (
                    host,
                    peer,
                    patch.object(client.secrets, "token_hex", return_value=FIRST[:16]),
                ):
                    peer.sendall(
                        f"FRICO_PERSISTENCE_V1 {FIRST[:16]} {result}\n".encode()
                    )
                    if result in ("other", "written\nextra"):
                        with self.assertRaises(ValueError):
                            client.persistence(host.fileno())
                    else:
                        self.assertEqual(client.persistence(host.fileno()), result)
                    self.assertEqual(
                        peer.recv(256),
                        f"\nFRICO_OS_PERSISTENCE {FIRST[:16]}\n".encode(),
                    )
