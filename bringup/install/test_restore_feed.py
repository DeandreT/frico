# SPDX-License-Identifier: MIT
"""Generated guarded boot return with a private PTY and synthetic peer."""

import hmac
import json
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import termios
import unittest

from installer import plan, read, sha
from restore import LIMITS, restore_plan
from state_spec import StateSpec
from storage import verity_digest
from test_prefix import wrap_fixture

READY = b"Ready for boot return: enter the new ACM path\n"


class RestoreFeed(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        media = Path(tmp.name).resolve()
        images = media / "images"
        images.mkdir()
        root = media / "seed/frame.btrfs"
        root.parent.mkdir()
        root.write_bytes(b"F" * 4096)
        identity = bytes(range(16))
        spec = StateSpec(identity.hex(), verity_digest(root), 64 << 20).encode()
        pin = sha(spec).hex()
        (media / "state.spec").write_bytes(spec)
        wrap_fixture(media, spec)
        geometry = b"sda 1 2048 131072 userdata\n"
        records = {}
        for i, role in enumerate(LIMITS):
            data = b"ANDROID!" + bytes([i + 1]) * (65536 - 8)
            (images / f"{role}.img").write_bytes(data)
            records[role] = {"bytes": len(data), "sha256": sha(data).hex()}
            geometry += f"sd{chr(98 + i)} 1 2048 128 {role}\n".encode()
        manifest = json.dumps(records, indent=2).encode()
        (images / "installed.json").write_bytes(manifest)
        (images / "geometry.txt").write_bytes(geometry)
        receipt = sha(
            plan(media / "boot.img", True, geometry, identity, spec=spec)
        ).hex()
        raw = restore_plan(
            images,
            sha(manifest).hex(),
            media,
            receipt,
            root=root,
            state_spec_sha256=pin,
        )
        self.digest = sha(raw)
        self.stock = (images / "boot.img").read_bytes()
        self.key = os.urandom(32)
        (media / "install.plan").write_bytes(raw)
        (media / "install.key").write_bytes(self.key)
        self.command = [
            sys.executable,
            "-B",
            str(Path(__file__).with_name("restore.py")),
            "feed",
            "--images",
            str(images),
            "--media",
            str(media),
            "--installer",
            str(media),
            "--root",
            str(root),
            "--state-spec-sha256",
            pin,
            "--capture-sha256",
            sha(manifest).hex(),
            "--boot-receipt",
            receipt,
        ]
        self.master, self.slave = os.openpty()
        self.addCleanup(os.close, self.master)
        self.addCleanup(os.close, self.slave)
        self.path = os.ttyname(self.slave)
        self.original = termios.tcgetattr(self.slave)

    def untouched(self) -> None:
        self.assertEqual(termios.tcgetattr(self.slave), self.original)
        self.assertFalse(select.select([self.master], [], [], 0)[0])

    def test_refusals(self) -> None:
        for path in ("-", self.path):
            bad = subprocess.run(
                [*self.command[:-1], "0" * 64, "--acm", path],
                input=(self.path + "\n").encode(),
                check=False,
                capture_output=True,
                timeout=10,
            )
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn(b"wrong final boot installation receipt", bad.stderr)
            self.assertEqual(bad.stdout, b"")
            self.untouched()
        for missing in (b"", b"  \n", self.path.encode()):
            empty = subprocess.run(
                [*self.command, "--acm", "-"],
                input=missing,
                check=False,
                capture_output=True,
                timeout=10,
            )
            self.assertEqual(empty.returncode, 2)
            self.assertEqual(empty.stdout, READY)
            self.assertIn(b"expected one ACM path", empty.stderr)
            self.untouched()

    def test_deferred_and_direct(self) -> None:
        for path, ending in (("-", "\n"), ("-", "\r\n"), (self.path, "")):
            with subprocess.Popen(
                [*self.command, "--acm", path],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            ) as proc:
                try:
                    assert proc.stdout and proc.stdin
                    if path == "-":
                        self.assertEqual(
                            read(proc.stdout.fileno(), len(READY), 10), READY
                        )
                        self.untouched()
                        proc.stdin.write((self.path + ending).encode())
                        proc.stdin.flush()
                    request = read(self.master, 33, 10)
                    self.assertEqual(request[:1], b"!")
                    nonce = os.urandom(32)

                    tags = {
                        label: hmac.digest(
                            self.key,
                            label + self.digest + request[1:] + nonce,
                            "sha256",
                        )
                        for label in (b"hello", b"write", b"verified")
                    }

                    os.write(
                        self.master,
                        b"FRICO_INSTALL_V1\n" + self.digest + nonce + tags[b"hello"],
                    )
                    self.assertEqual(read(self.master, 32, 5), tags[b"write"])
                    self.assertEqual(read(self.master, len(self.stock), 5), self.stock)
                    os.write(self.master, tags[b"verified"])
                    self.assertEqual(read(self.master, 1, 5), b".")
                    self.assertEqual(proc.wait(timeout=5), 0)
                    self.assertEqual(
                        proc.stdout.read(),
                        f"Verified on target: boot {self.digest.hex()}\n".encode(),
                    )
                finally:
                    if proc.poll() is None:
                        proc.kill()
