# SPDX-License-Identifier: MIT
"""Generated local files and unnamed sockets only. No kit or device."""

from dataclasses import replace
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest.mock import Mock, patch

import frame_plan as plan
import frame_sender as sender
import frame_wire as fw
import installer
from installer import BLOCK, HEADER, sha
from state_spec import StateSpec
from storage import verity_digest
from test_frame_plan import GEOMETRY, LINKS, REFS, SOURCE
from test_frame_wire import session


class Files(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.directory / "selected"
        self.frame = self.directory / "previous"
        self.frame.write_bytes(b"O" * 4096)
        self.state = StateSpec(
            bytes(range(16)).hex(), verity_digest(self.frame), 106 << 30
        )
        self.images = self.directory / "images"
        self.images.mkdir()
        # Inert stamp targets for the paired verifier boundary.
        for name in (
            "geometry.txt",
            "installed.json",
            "boot.img",
            "recovery.img",
            "dtbo.img",
            "vbmeta.img",
        ):
            (self.images / name).touch()
        for name in ("boot.img", "initramfs.gz", "state.spec"):
            (self.directory / name).touch()
        self.pins = plan.Predecessor(
            sha(GEOMETRY).hex(),
            sha(b"generated capture").hex(),
            sha(self.state.encode()).hex(),
            sha(b"generated prefix").hex(),
            sha(self.frame.read_bytes()).hex(),
            LINKS,
            False,
        )
        self.enterContext(
            patch.object(
                plan.measure,
                "paired_references",
                return_value=(GEOMETRY, REFS, self.state),
            )
        )

    def prepare(self, reviewed: bytes, candidate: plan.Candidate) -> sender.Sender:
        return sender.prepare(
            self.path,
            candidate,
            reviewed=reviewed,
            images=self.images,
            media=self.directory,
            frame=self.frame,
            pins=self.pins,
        )


class Preflight(Files):
    def test_copy_of_installed_root(self) -> None:
        self.path.write_bytes(self.frame.read_bytes())
        self.assertFalse(self.path.samefile(self.frame))
        old = fw.Expected(
            4096, sha(self.path.read_bytes()), bytes.fromhex(self.state.measurement)
        )
        for expected in (
            old,
            replace(old, sha256=sha(b"x")),
            replace(old, measurement=sha(b"x")),
        ):
            with self.assertRaisesRegex(ValueError, "matches installed"):
                self.prepare(self.raw, plan.Candidate(SOURCE, expected))

    def setUp(self) -> None:
        super().setUp()
        data = b"X" * 4096 + bytes(BLOCK)
        self.path.write_bytes(data)
        self.candidate = plan.Candidate(
            SOURCE,
            fw.Expected(len(data), sha(data), bytes.fromhex(verity_digest(self.path))),
        )
        self.raw = plan.prepare(
            self.path,
            self.candidate,
            images=self.images,
            media=self.directory,
            frame=self.frame,
            pins=self.pins,
        )

    def test_exact_rebuild(self) -> None:
        for i in (0, 8, 9, 17, 49, 65, 97, 129, 161, 193, -1):
            changed = bytearray(self.raw)
            changed[i] ^= 1
            with self.subTest(offset=i), self.assertRaisesRegex(ValueError, "reviewed"):
                self.prepare(bytes(changed), self.candidate)
        for wrong in (self.raw[:-1], self.raw + b"x", b"FRICOI02\0" + self.raw[9:]):
            with self.assertRaisesRegex(ValueError, "reviewed"):
                self.prepare(wrong, self.candidate)
        with self.assertRaisesRegex(ValueError, "reviewed"):
            self.prepare(self.raw, replace(self.candidate, provenance=sha(b"other")))
        with (
            patch.object(
                plan.measure,
                "paired_references",
                side_effect=ValueError("pair refused"),
            ),
            self.assertRaisesRegex(ValueError, "pair refused"),
        ):
            self.prepare(self.raw, self.candidate)
        for size in (BLOCK, BLOCK + 8192, BLOCK + 4096):
            with self.path.open("r+b") as file:
                file.truncate(size)
                file.write(b"Y")
            with self.assertRaises(ValueError):
                self.prepare(self.raw, self.candidate)

    def test_no_greeting_or_reuse(self) -> None:
        for case in ("short key", "blocking", "changed zero", "replaced", "evidence"):
            send = self.prepare(self.raw, self.candidate)
            host, peer = socket.socketpair()
            with host, peer, self.subTest(case=case):
                host.setblocking(case == "blocking")
                peer.setblocking(False)
                key = fw.TEST_KEY
                if case == "short key":
                    key = key[:-1]
                elif case == "changed zero":
                    with self.path.open("r+b") as f:
                        f.seek(BLOCK)
                        f.write(b"x")
                elif case == "replaced":
                    copy = self.directory / "copy"
                    copy.write_bytes(self.path.read_bytes())
                    copy.replace(self.path)
                elif case == "evidence":
                    (self.images / "geometry.txt").write_bytes(b"x")
                callback = Mock()
                with self.assertRaises(ValueError):
                    send(host.fileno(), key, before_write=callback)
                with self.assertRaisesRegex(ValueError, "consumed"):
                    send(host.fileno(), fw.TEST_KEY, before_write=callback)
                callback.assert_not_called()
                with self.assertRaises(BlockingIOError):
                    peer.recv(1)
                if case == "changed zero":
                    self.path.write_bytes(b"X" * 4096 + bytes(BLOCK))


@unittest.skipUnless(os.environ.get("FRAME_WIRE_EXAMPLE"), "native Frame peer required")
class Peer(Files):
    def fixture(self, size: int = fw.SMALL) -> tuple[sender.Sender, bytes]:
        with self.path.open("w+b") as f:
            raw = fw._fill(f, size, False)
        end = HEADER.size + 32 * ((size + BLOCK - 1) // BLOCK)
        geometry, identity, binding = fw.context()
        candidate = plan.Candidate(
            binding[:32],
            fw.Expected(size, raw[end : end + 32], raw[end + 32 : end + 64]),
        )
        # The socket peer pins the original synthetic labels. Adapt only the
        # predecessor context; retain real file hashing, encoding and transport.
        with patch.object(
            plan, "_binding", return_value=(geometry, identity, binding[32:])
        ):
            return self.prepare(raw, candidate), raw

    def test_readback(self) -> None:
        for mode, size in (("small", fw.SMALL), ("large", fw.LARGE)):
            send, raw = self.fixture(size)
            with self.subTest(mode=mode), session(mode) as (host, child):
                callback = Mock()
                fd = host.fileno()
                self.assertEqual(
                    send(fd, fw.TEST_KEY, before_write=callback),
                    sender.AckWritten(sha(raw)),
                )
                callback.assert_called_once_with()
                self.assertEqual(
                    child.communicate(timeout=10),
                    (b"generated readback and ACK\n", b""),
                )
                self.assertEqual(child.returncode, 0)
                self.assertFalse(os.get_blocking(fd))
                with self.assertRaisesRegex(ValueError, "consumed"):
                    send(fd, fw.TEST_KEY, before_write=callback)

    def test_authorization(self) -> None:
        for case in ("key", "plan", "refuse", "mutate"):
            send, _ = self.fixture()
            with (
                self.subTest(case=case),
                session("large" if case == "plan" else "small") as (host, child),
            ):

                def before(case: str = case) -> None:
                    if case == "refuse":
                        raise ValueError("callback refused")
                    self.path.write_bytes(b"changed")

                callback = Mock(side_effect=before)
                key = bytes(32) if case == "key" else fw.TEST_KEY
                with patch.object(installer, "send", wraps=installer.send) as writes:
                    with self.assertRaises(ValueError):
                        send(host.fileno(), key, before_write=callback)
                    self.assertEqual(writes.call_count, 1)  # greeting only
                    self.assertEqual(
                        callback.call_count, int(case in ("refuse", "mutate"))
                    )
                host.shutdown(socket.SHUT_WR)
                child.communicate(timeout=10)
                self.assertNotEqual(child.returncode, 0)

    def test_failures(self) -> None:
        for case in ("transfer", "zero", "damage", "invalid", "late", "ack"):
            with self.subTest(case=case):
                self.failure(case)

    def failure(self, case: str) -> None:
        send, _ = self.fixture()
        original_send = installer.send
        original_read = installer.read
        acks: list[bytes] = []

        def write(fd: int, data: bytes) -> None:
            if data == b".":
                acks.append(data)
                if case == "ack":
                    raise BrokenPipeError("ACK failure")
            if len(data) == BLOCK:
                if case == "transfer":
                    raise BrokenPipeError("transfer failure")
                if case == "zero":
                    with self.path.open("r+b") as f:
                        f.seek(BLOCK)
                        f.write(b"!")
            original_send(fd, data)

        def read(fd: int, size: int, timeout: int = 90) -> bytes:
            result = original_read(fd, size, timeout)
            if timeout == 7200:
                if case == "invalid":
                    return bytes([result[0] ^ 1]) + result[1:]
                if case == "late":
                    self.frame.touch()
            return result

        failure = {
            "transfer": BrokenPipeError,
            "damage": EOFError,
            "invalid": ValueError,
            "zero": ValueError,
            "late": sender.AckUnconfirmed,
            "ack": sender.AckUnconfirmed,
        }[case]
        with session("damage" if case == "damage" else "small") as (host, child):
            with (
                patch.object(installer, "send", write),
                patch.object(installer, "read", read),
                self.assertRaises(failure),
            ):
                send(host.fileno(), fw.TEST_KEY, before_write=lambda: None)
            self.assertEqual(acks, [b"."] if case == "ack" else [])
            host.close()
            child.communicate(timeout=10)
            self.assertNotEqual(child.returncode, 0)
