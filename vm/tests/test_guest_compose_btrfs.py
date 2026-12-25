# SPDX-License-Identifier: MIT
"""Offline tests of the Btrfs handoff boundary; QEMU is only in the opt-in fixture."""

from __future__ import annotations

from array import array
from dataclasses import replace
import fcntl
import hashlib
import json
import os
from pathlib import Path
import socket
import stat
import tempfile
import unittest
from unittest.mock import patch

from frico_vm import guest_compose_btrfs as compose
from frico_vm import guest_compose_btrfs_receiver as receiver
from frico_vm._session_binding import PATHS, SessionBinding
from frico_vm.guest_compose import ComposeError
from frico_vm.initramfs import CpioEntry

from tests.guest_compose_btrfs_fixture import F_ADD_SEALS

TARGET = compose.TargetSnapshot(
    (CpioEntry("target/inert", stat.S_IFREG | 0o644, b"inert"),),
    b"file\t644\tunused\tinert\n",
    1,
    0,
)


class SealedHandoffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = b"Unbootable bytes for sealed FD validation"
        self.writer = os.memfd_create(
            "compose-test", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC
        )
        self.addCleanup(os.close, self.writer)
        self.assertEqual(os.write(self.writer, self.data), len(self.data))
        self.readonly = os.open(
            f"/proc/self/fd/{self.writer}", os.O_RDONLY | os.O_CLOEXEC
        )
        self.addCleanup(os.close, self.readonly)
        self.volume = compose.VerifiedVolume(
            self.readonly, len(self.data), hashlib.sha256(self.data).hexdigest(), 5
        )
        self.bootstrap = compose.Bootstrap(Path("unused"), Path("unused"), "f" * 64)

    def test_accepts_exact_bytes_of_immutable_read_only_memfd(self) -> None:
        fcntl.fcntl(self.writer, F_ADD_SEALS, compose.REQUIRED_SEALS)
        with self.assertRaises(PermissionError):
            os.pwrite(self.writer, b"x", 0)
        first = compose._fingerprint(self.readonly, self.volume)
        self.assertEqual(first, compose._fingerprint(self.readonly, self.volume))
        self.assertEqual(os.lseek(self.readonly, 0, os.SEEK_CUR), 0)

    def test_rejects_named_file_even_with_matching_bytes(self) -> None:
        with tempfile.TemporaryFile() as file:
            file.write(self.data)
            file.flush()
            with (
                open(f"/proc/self/fd/{file.fileno()}", "rb") as readonly,
                self.assertRaisesRegex(ComposeError, "not_sealed_memfd"),
            ):
                compose._fingerprint(readonly.fileno(), self.volume)

    def test_fails_closed_before_bootstrap_on_bad_handoff(self) -> None:
        with (
            patch.object(compose, "_kernel_image") as unpack,
            patch.object(compose, "run_bounded") as run,
        ):
            report = compose.compose_verified_volume(
                self.volume, self.bootstrap, TARGET, Path.cwd()
            )
            self.assertEqual(report["error"], "not_sealed_memfd")
            fcntl.fcntl(self.writer, F_ADD_SEALS, compose.REQUIRED_SEALS)
            for changes, expected in (
                ({"length": self.volume.length + 1}, "volume_length"),
                ({"length": compose.MAX_VOLUME_BYTES + 1}, "volume_length"),
                ({"sha256": "F" * 64}, "volume_digest"),
                ({"sha256": "0" * 64}, "volume_digest"),
                ({"subvolid": 0}, "subvolid"),
                ({"subvolid": 6}, "subvolid"),
                ({"subvolid": True}, "subvolid"),
                ({"fd": self.writer}, "not_read_only_regular_fd"),
            ):
                with self.subTest(expected=expected, changes=changes):
                    result = compose.compose_verified_volume(
                        replace(self.volume, **changes),
                        self.bootstrap,
                        TARGET,
                        Path.cwd(),
                    )
                    self.assertEqual(result["error"], expected)
                    self.assertFalse(result["qemu_started"])
            unpack.assert_not_called()
            run.assert_not_called()

    def test_all_seals_are_required(self) -> None:
        fcntl.fcntl(self.writer, F_ADD_SEALS, compose.REQUIRED_SEALS & ~0x0001)
        with self.assertRaisesRegex(ComposeError, "not_sealed_memfd"):
            compose._fingerprint(self.readonly, self.volume)

    def test_target_cpio_cannot_modify_the_initramfs_bootstrap(self) -> None:
        for entries in (
            (CpioEntry("init", stat.S_IFREG | 0o755, b""),),
            (CpioEntry("target/../compose-options", stat.S_IFREG | 0o644, b""),),
            (CpioEntry("target/device", stat.S_IFCHR | 0o600),),
            (CpioEntry("target/missing/leaf", stat.S_IFREG | 0o644),),
        ):
            with self.assertRaisesRegex(ComposeError, "target_cpio_boundary"):
                replace(TARGET, entries=entries).check_cpio_boundary()

    def test_nonce_result_counts_and_subvolume_bind_shutdown(self) -> None:
        nonce = "a" * 32
        marker = f"FRICO_COMPOSE_BTRFS {nonce} ".encode()
        poweroff = b"[    2.000000] reboot: Power down\n"
        shutdown = marker + b"shutdown\n" + poweroff
        valid = marker + b"pass 5 1 1 1\n" + shutdown
        self.assertEqual(
            compose._evidence(valid, nonce, 5, TARGET, True).result, "pass"
        )
        self.assertFalse(
            compose._evidence(
                poweroff + valid.removesuffix(poweroff), nonce, 5, TARGET, True
            ).shutdown
        )
        for invalid in (
            b"pass 6 1 1 1",
            b"pass 5 2 1 1",
            b"pass 5 1 2 1",
            b"pass 5 1 1 0",
        ):
            evidence = compose._evidence(
                marker + invalid + b"\n" + shutdown, nonce, 5, TARGET, True
            )
            self.assertEqual(evidence.result, "invalid_evidence")

    def test_loader_fixture_digest_requires_a_single_pre_result_metadata_marker(
        self,
    ) -> None:
        nonce = "a" * 32
        marker = f"FRICO_COMPOSE_BTRFS {nonce} ".encode()
        receipt = f"FRICO_LOADER_FIXTURE {nonce} ".encode()
        digest = b"7" * 64
        note = receipt + digest + b"\n"
        terminal = marker + b"pass 5 1 1 1\n"
        shutdown = marker + b"shutdown\nreboot: Power down\n"
        accepted = compose._evidence(note + terminal + shutdown, nonce, 5, TARGET, True)
        self.assertEqual(accepted.result, "pass")
        self.assertEqual(accepted.loader_fixture_sha256, digest.decode())
        for output, metadata in (
            (note + note + terminal + shutdown, True),
            (terminal + note + shutdown, True),
            (note + terminal.replace(b"1 1 1", b"1 1 0") + shutdown, False),
            (receipt + b"bad\n" + terminal + shutdown, True),
        ):
            refused = compose._evidence(output, nonce, 5, TARGET, metadata)
            self.assertEqual(refused.result, "invalid_evidence")
            self.assertIsNone(refused.loader_fixture_sha256)

    def test_session_receipt_rejects_stale_forged_reordered_and_unrequested_results(
        self,
    ) -> None:
        nonce = "a" * 32
        marker = f"FRICO_COMPOSE_BTRFS {nonce} ".encode()
        finish = marker + b"pass 5 1 1 0\n" + marker + b"shutdown\nreboot: Power down\n"
        pins = "".join(f"{'1' * 64} {path}\n" for path in PATHS).encode()
        selection = SessionBinding(pins, hashlib.sha256(pins).hexdigest(), "b" * 64)
        request = selection.request(nonce, "c" * 64, 5, TARGET.index)
        digest = hashlib.sha256(request.context + b"pass\n").hexdigest()
        receipt = f"FRICO_SESSION_BINDING {nonce} pass {digest}\n".encode()
        observed = compose._evidence(receipt + finish, nonce, 5, TARGET, False, request)
        self.assertEqual(observed.session_binding, ("pass", digest))
        for raw in (
            finish,
            receipt + receipt + finish,
            finish + receipt,
            receipt.replace(nonce.encode(), b"d" * 32) + finish,
            receipt.replace(b" pass ", b" wrong_main ") + finish,
            receipt.replace(b" pass ", b" sensitive_value ") + finish,
        ):
            refused = compose._evidence(raw, nonce, 5, TARGET, False, request)
            self.assertEqual(refused.result, "invalid_evidence")
            self.assertIsNone(refused.session_binding)
        for stale in (
            selection.request(nonce, "d" * 64, 5, TARGET.index),
            selection.request(nonce, "c" * 64, 257, TARGET.index),
            replace(selection, target_sha256="d" * 64).request(
                nonce, "c" * 64, 5, TARGET.index
            ),
            selection.request(nonce, "c" * 64, 5, b"replacement-index"),
            replace(selection, sha256="d" * 64).request(
                nonce, "c" * 64, 5, TARGET.index
            ),
        ):
            self.assertEqual(
                compose._evidence(
                    receipt + finish, nonce, 5, TARGET, False, stale
                ).result,
                "invalid_evidence",
            )
        self.assertEqual(
            compose._evidence(receipt + finish, nonce, 5, TARGET, False).result,
            "invalid_evidence",
        )
        # A mount or composition refusal occurs before a loader receipt is due.
        failed = finish.replace(b"pass 5 1 1 0", b"fail lower_mount")
        self.assertEqual(
            compose._evidence(failed, nonce, 5, TARGET, False, request).result,
            "lower_mount",
        )

    def _selector_case(self) -> tuple[receiver.SelectionPins, dict[str, object]]:
        pins = receiver.SelectionPins(
            "1" * 64, 16384, len(self.data), self.volume.sha256, 5
        )
        report = {
            "schema_version": 1,
            "source_sha256": pins.source_sha256,
            "source_bytes": 65536,
            "disk_bytes": 65536,
            "partition_offset_bytes": pins.partition_offset_bytes,
            "volume_bytes": pins.volume_bytes,
            "volume_sha256": pins.volume_sha256,
            "filesystem": "btrfs",
            "geometry": {"num_devices": 1},
        }
        return pins, report

    @staticmethod
    def _send(sender: socket.socket, raw: bytes, *fds: int) -> None:
        control = (
            [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array("i", fds).tobytes())]
            if fds
            else []
        )
        sender.sendmsg([raw], control)

    def test_receiver_owns_exactly_one_close_on_exec_right_until_postcheck(
        self,
    ) -> None:
        fcntl.fcntl(self.writer, F_ADD_SEALS, compose.REQUIRED_SEALS)
        pins, report = self._selector_case()
        sender, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with sender, peer:
            self._send(sender, json.dumps(report).encode(), self.readonly)
            sender.shutdown(socket.SHUT_WR)
            with receiver._receive(peer, pins, timeout=2) as volume:
                self.assertFalse(os.get_inheritable(volume.fd))
                self.assertEqual(
                    compose._fingerprint(volume.fd, volume),
                    compose._fingerprint(self.readonly, self.volume),
                )
            with self.assertRaises(OSError):
                os.fstat(volume.fd)

    def test_receiver_refuses_truncation_duplication_and_unpinned_reports_without_fd_leaks(
        self,
    ) -> None:
        pins, report = self._selector_case()
        valid = json.dumps(report).encode()
        for payload, fds, extra, expected in (
            (valid, (), b"", "handoff_descriptor"),
            (valid, (self.readonly,) * 3, b"", "handoff_packet"),
            (
                valid + b" " * receiver.MAX_REPORT_BYTES,
                (self.readonly,),
                b"",
                "handoff_packet",
            ),
            (valid, (self.readonly,), b"another packet", "handoff_packet"),
            (
                valid[:-1] + b', "schema_version": 1}',
                (self.readonly,),
                b"",
                "handoff_schema",
            ),
            (
                json.dumps({**report, "volume_bytes": True}).encode(),
                (self.readonly,),
                b"",
                "handoff_schema",
            ),
            (
                json.dumps(
                    {**report, "volume_bytes": compose.MAX_VOLUME_BYTES + 512}
                ).encode(),
                (self.readonly,),
                b"",
                "handoff_schema",
            ),
            (
                json.dumps({**report, "volume_sha256": "0" * 64}).encode(),
                (self.readonly,),
                b"",
                "handoff_pin",
            ),
        ):
            with self.subTest(expected=expected, extra=extra):
                count = len(os.listdir("/proc/self/fd"))
                sender, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                with sender, peer:
                    self._send(sender, payload, *fds)
                    if extra:
                        self._send(sender, extra, self.readonly)
                    sender.shutdown(socket.SHUT_WR)
                    with (
                        self.assertRaisesRegex(ComposeError, expected),
                        receiver._receive(peer, pins, timeout=2),
                    ):
                        self.fail("unexpected handoff")
                self.assertEqual(len(os.listdir("/proc/self/fd")), count)
