# SPDX-License-Identifier: MIT
import gzip
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from seat_archive import verify


class SeatArchive(unittest.TestCase):
    def test_closed_inputs_and_displaced_tail(self) -> None:
        with TemporaryDirectory() as folder:
            base, guest, final = (Path(folder) / n for n in ("base.gz", "guest", "ram"))
            raw = encode_cpio_newc([CpioEntry("init", 0o100755, b"base")])
            base.write_bytes(gzip.compress(raw))
            aligned = raw + bytes(-len(raw) % 512)
            extra = encode_cpio_newc(
                [CpioEntry(n, 0o100755, b"guest") for n in ("guest-start", "busybox")]
            )
            guest.write_bytes(extra)
            final.write_bytes(aligned + extra)
            self.assertEqual(verify(base, guest, final)[0]["init"], 0o100755)
            for bad in (
                aligned[:64] + extra + aligned[64:],
                aligned[:-1] + b"x" + extra,
                aligned + extra[:-1],
                aligned + extra + b"\0",
            ):
                final.write_bytes(bad)
                with self.assertRaises(ValueError):
                    verify(base, guest, final)
            guest.write_bytes(extra.replace(b"000081ed", b"000081a4"))
            final.write_bytes(aligned + guest.read_bytes())
            with self.assertRaisesRegex(ValueError, "mode"):
                verify(base, guest, final)
