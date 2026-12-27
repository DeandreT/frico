# SPDX-License-Identifier: MIT
"""Private PTY and synthetic records for the optional transfer receiver."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
import hashlib
from importlib.util import find_spec
import io
import os
from pathlib import Path
import select
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

import feed
import root_acm
from test_root_acm import RootAcmFixture, client
import transfer


class CaptureOptions(RootAcmFixture):
    def test_isolated_optional_dependency(self) -> None:
        script = Path(transfer.__file__).resolve()
        command = [sys.executable, "-IBS", str(script)]
        help_text = subprocess.check_output(
            [*command, "--help"], cwd=self.root, text=True
        )
        self.assertIn("--capture-ufs DIRECTORY", help_text)
        result = subprocess.run(
            [*command, *self.command("--wait", "--capture-ufs", str(self.root))],
            check=False,
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=5,
            stdin=subprocess.DEVNULL,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("cryptography", result.stderr)
        self.assertNotIn("Inputs ready", result.stdout)

    def test_feed_only_excluded(self) -> None:
        with (
            patch.object(root_acm, "open_root") as opened,
            redirect_stderr(io.StringIO()),
        ):
            with self.assertRaises(SystemExit):
                transfer.main(
                    self.command("--feed-only", "--capture-ufs", str(self.root))
                )
            opened.assert_not_called()


@unittest.skipUnless(find_spec("cryptography"), "optional capture dependency")
class CaptureTests(RootAcmFixture):
    def setUp(self) -> None:
        super().setUp()
        sys.path.insert(0, str(Path(transfer.__file__).resolve().parents[1] / "ufs"))
        try:
            import receive
        finally:
            sys.path.pop(0)
        self.receiver = receive
        self.directory = self.root / "capture"
        self.directory.mkdir(mode=0o700)
        receive.prepare(self.directory)
        (self.device / "devnum").write_text("17\n")

    def wire(self, inventory: bool) -> bytes:
        # Only synthetic bytes, encrypted for this test's disposable recipient.
        r = self.receiver
        key = r.load_recipient(self.directory).public_key()
        secret = r.AESGCM.generate_key(bit_length=256)
        cipher = r.AESGCM(secret)
        blob = bytearray(r.MAGIC)
        blob.extend(
            key.encrypt(
                secret,
                r.padding.OAEP(
                    r.padding.MGF1(r.hashes.SHA256()), r.hashes.SHA256(), None
                ),
            )
        )
        geometry = b"sda 1 2048 128 boot\n"
        if not inventory:
            geometry += (
                b"sda 2 4096 1 recovery\nsda 3 8192 1 dtbo\nsda 4 16384 1 vbmeta\n"
            )
        records = [geometry, b"inventory-only" if inventory else b"images"]
        if not inventory:
            for i, length in enumerate((65536, 512, 512, 512)):
                data = bytes([i]) * length
                records.extend([data, hashlib.sha256(data).digest()])
            records.append(b"complete")
        for seq, record in enumerate(records):
            encrypted = cipher.encrypt(seq.to_bytes(12, "big"), record, None)
            blob.extend(len(encrypted).to_bytes(4, "big") + encrypted)
        return bytes(blob)

    def test_preflight_precedes_wait_and_open(self) -> None:
        args = self.command("--wait", "--capture-ufs", str(self.directory))
        with (
            patch("builtins.input") as prompt,
            patch.object(root_acm, "open_root") as opened,
            redirect_stderr(io.StringIO()),
        ):
            for name in ("images", "inventory-only", "installed.json.sha256"):
                path = self.directory / name
                path.symlink_to("missing")
                self.assertEqual(transfer.main(args), 1)
                path.unlink()
            self.assertEqual(transfer.main([*args[:-1], "relative"]), 1)
            self.directory.chmod(0o755)
            self.assertEqual(transfer.main(args), 1)
            self.directory.chmod(0o700)
            key = self.directory / "owner.pem"
            key.chmod(0o644)
            self.assertEqual(transfer.main(args), 1)
            key.chmod(0o600)
            key.write_bytes(b"invalid")
            self.assertEqual(transfer.main(args), 1)
            prompt.assert_not_called()
            opened.assert_not_called()

    def test_isolated_preflight_without_transition(self) -> None:
        args = self.command("--wait", "--capture-ufs", str(self.directory))
        result = subprocess.run(
            [sys.executable, "-IB", str(Path(transfer.__file__).resolve()), *args],
            cwd=self.root,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("Inputs ready", result.stdout)
        self.assertNotIn("Waiting for Phoenix", result.stdout)

    def exchange(self, case: str) -> None:
        args = self.command("--capture-ufs", str(self.directory))
        probes = case not in ("images", "inventory_alone")
        inventory = case in ("inventory", "inventory_alone")
        if probes:
            args.extend(["--hands", "--reboot-bootloader"])
        if case == "inventory":
            args.extend(["--return-on-unavailable", "--login-samples", "3"])
        elapsed: list[int] = []
        blob = self.wire(inventory)

        def peer() -> None:
            self.accept_root()
            first = self.token(b"STATUS")
            self.reply(b"FRICO_OS_V1 " + first + b" pid1=systemd state=degraded")
            self.login_samples(elapsed, 3 if case == "inventory" else 2)
            if probes:
                hands = b"unavailable" if case == "inventory" else b"unknown away"
                self.reply(b"FRICO_HANDS_V1 " + self.token(b"HANDS") + b" " + hands)
            self.assertEqual(self.read(13), b"FRICO_UFS_V2\n")
            if case == "denied":
                os.write(self.master, b"FRICO_UFS_NO\n")
                return
            if case == "lost":
                self.master_file.close()
                return
            remaining = memoryview(
                blob if case != "corrupt" else blob[:-1] + bytes([blob[-1] ^ 1])
            )
            while remaining:
                window = remaining[:65536]
                remaining = remaining[len(window) :]
                while window:
                    window = window[os.write(self.master, window) :]
                if remaining:
                    self.assertEqual(self.read(1), b"\x06")
            if case == "corrupt":
                return
            second = self.token(b"STATUS")
            self.assertNotEqual(first, second)
            if case == "bad_status":
                self.reply(b"FRICO_OS_V1 " + first + b" pid1=systemd state=running")
                return
            if case == "inventory":
                self.assertFalse(select.select([self.master], [], [], 1.1)[0])
            self.reply(b"FRICO_OS_V1 " + second + b" pid1=systemd state=running")
            if case in ("inventory", "return"):
                challenge = self.token(b"STATUS_BOOTLOADER")
                self.assertNotIn(challenge, (first, second))
                self.reply(
                    b"FRICO_OS_BOOTLOADER_V1 "
                    + challenge
                    + b" pid1=systemd state=running"
                )
                command = b"FRICO_OS_REBOOT_BOOTLOADER " + challenge + b"\n"
                self.assertEqual(self.read(len(command)), command)
                self.link.unlink()

        with (
            patch.object(transfer, "time", wraps=time) as clock,
            patch.object(root_acm, "open_root", wraps=root_acm.open_root) as opened,
            patch.object(feed, "feed", wraps=feed.feed) as sender,
            patch.object(
                self.receiver, "receive", wraps=self.receiver.receive
            ) as capture,
            patch.object(client, "_query", wraps=client._query) as queries,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()) as error,
            ThreadPoolExecutor(1) as pool,
        ):
            clock.sleep.side_effect = lambda delay: (
                elapsed.append(30) if delay == 30 else time.sleep(delay)
            )
            future = pool.submit(peer)
            code = transfer.main(args)
            future.result()
            self.assertEqual(
                code, int(case not in ("images", "return")), error.getvalue()
            )
            opened.assert_called_once()
            fd = sender.call_args.args[0]
            capture.assert_called_once_with(fd, self.directory, paced=True)
            self.assertTrue(all(c.args[0] == fd for c in queries.call_args_list))
        if case != "lost":
            self.assertFalse(select.select([self.master], [], [], 0)[0])
        text = output.getvalue()
        self.assertEqual("root USB detached" in text, case in ("inventory", "return"))
        self.assertEqual(
            "post-capture systemd state=running" in text,
            inventory or case in ("return", "images"),
        )
        digest = self.directory / "installed.json.sha256"
        images = self.directory / "images"
        if case in ("images", "return", "bad_status"):
            expected = hashlib.sha256(
                (images / "installed.json").read_bytes()
            ).hexdigest()
            self.assertEqual(digest.read_text(), expected + "\n")
            self.assertFalse(digest.stat().st_mode & 0o077)
            self.assertNotIn(expected, text + error.getvalue())
            self.assertIn("trial boot", text)
        else:
            self.assertFalse(images.exists() or digest.exists())
        if inventory:
            self.assertIn("inventory-only", text)
            self.assertTrue((self.directory / "inventory-only/geometry.txt").is_file())
        if case in ("corrupt", "lost", "denied"):
            self.assertIn("UFS capture:", error.getvalue())

    def test_images_without_return(self) -> None:
        self.exchange("images")

    def test_images_before_challenge(self) -> None:
        self.exchange("return")

    def test_inventory_after_unavailable_station(self) -> None:
        self.exchange("inventory")

    def test_inventory_alone_is_incomplete_without_return(self) -> None:
        self.exchange("inventory_alone")

    def test_invalid_encrypted_completion(self) -> None:
        self.exchange("corrupt")

    def test_denied(self) -> None:
        self.exchange("denied")

    def test_disconnected(self) -> None:
        self.exchange("lost")

    def test_stale_post_capture_status(self) -> None:
        self.exchange("bad_status")
