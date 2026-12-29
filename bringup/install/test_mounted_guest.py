# SPDX-License-Identifier: MIT
"""Generated offline controls for the mounted recovery verdict."""

from pathlib import Path
import subprocess
import tempfile
import unittest
from uuid import UUID

from mounted_guest import committed, verdict


class Mounted(unittest.TestCase):
    def test_transaction(self) -> None:
        head = "Journal starts at block 4, transaction 9\n"
        body = "Found expected sequence 9, type 1 (descriptor block) at block 4\n  FS block 80 logged at 5\n"
        end = "Found expected sequence 9, type 2 (commit block) at block 6\n"
        committed(head + body + end, 4, 9)
        for dump in (
            head,
            head + body,
            head + end,
            head + body + end.replace("9", "8"),
            head + body + end,
        ):
            with self.assertRaises(RuntimeError):
                committed(dump, 4 if dump != head + body + end else 5, 9)

    def test_decoder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "generated"
            subprocess.run(["mkfs.ext4", "-q", "-b", "4096", path, "32M"], check=True)
            (Path(tmp) / "page").write_bytes(b"Z" * 4096)
            subprocess.run(
                ["debugfs", "-w", "-f", "-", path],
                cwd=tmp,
                input=b"journal_open\njournal_write -b 4000 page\njournal_close\n",
                check=True,
            )
            dump = subprocess.check_output(
                ["debugfs", "-R", "logdump -a", path], text=True
            )
            committed(dump, 1, 1)

    def test_recovery(self) -> None:
        identity = UUID(int=55)
        log = f"""FRICO_STATE_V2 guard verified
EXT4-fs (sda1): recovery complete
EXT4-fs (sda1): mounted filesystem {identity} r/w with ordered data mode
phoenix-root: persistent Frame root measured
Reached target Graphical Interface.
FRICO_LAYER_OK
FRICO_USER_SERVICE_OK
FRICO_MOUNTED readback {UUID(int=2)} token
EXT4-fs (sda1): unmounting filesystem {identity}.
All loop devices detached.
Restarting system
""".encode()
        self.assertEqual(verdict(log, "readback", "token", identity), UUID(int=2))
        for missing in (
            b"guard verified",
            b"recovery complete",
            b"FRICO_USER_SERVICE_OK",
            b"Frame root measured",
            b"unmounting filesystem",
            b"All loop devices detached.",
        ):
            with self.assertRaises(RuntimeError):
                verdict(log.replace(missing, b""), "readback", "token", identity)
        for changed in (
            log.replace(b"sda1", b"sdb1", 1),
            b"building first-boot verity tree\n" + log,
        ):
            with self.assertRaises(RuntimeError):
                verdict(changed, "readback", "token", identity)
