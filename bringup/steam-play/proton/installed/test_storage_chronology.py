# SPDX-License-Identifier: MIT
"""Synthetic console input only. No emulator or storage device."""

from contextlib import redirect_stdout
import io
import unittest

import early


class Chronology(unittest.TestCase):
    def test_journal_abort_without_jbd2_prefix(self) -> None:
        trace = early.Trace()
        line = b"[  123.456789] Aborting journal on device nvme0n1p1-8.\n"
        with redirect_stdout(io.StringIO()) as output:
            trace.read(line, None, 7.5)
            self.assertFalse(trace.report())
        self.assertEqual(trace.events, {"journal-abort": 1})
        point = "host=7.500 kernel=123.456789 after=unknown"
        self.assertIn(
            f"storage journal-abort unknown first {point} last {point}\n",
            output.getvalue(),
        )
        self.assertNotIn("nvme0n1p1-8", output.getvalue())
        self.assertEqual(
            early.storage_fields(line.replace(b"on device ", b"on path ")),
            ("unknown", "unknown"),
        )

    def test_original_counts_and_endpoints(self) -> None:
        trace = early.Trace()
        output = io.StringIO()
        with redirect_stdout(output):
            for name, _ in early.SITES:
                trace.read(f"FRICO_EARLY {name}\n".encode(), None, 1)
                if name == "probe":
                    trace.read(b"building first-boot verity tree\n", "tree", 2)
            trace.read(
                b"[  107.520000] nvme nvme0: I/O tag 2 opcode 0x2 (Read) QID 1 "
                b"timeout, aborting req_op:READ(0) size:4096 PRIVATE\r\n",
                None,
                3.25,
            )
            trace.read(b"persistent Frame root measured\n", "measure", 4)
            trace.read(b"LOGIN_GATE_PASSED\n", None, 5)
            trace.read(b"nvme nvme0: timed out req_op:READ(0)\n", None, 6)
            trace.read(
                b"OBS 310.123 qualified flags 9 paint True stable 93.5\n", None, 7
            )
            trace.read(
                b"[  320.123456] nvme nvme0: opcode 0x2 (Read) QID 1 timeout, reset controller\n",
                None,
                8.75,
            )
            trace.read(b"OBS 405.000 invocation-timeout False\n", None, 9)
            trace.read(b"I/O error, dev nvme0n1, sector 1 op 0x1:(WRITE)\n", None, 10)
            trace.read(b"SEAT_FINISH\n", None, 11)
            trace.read(b"nvme nvme0: timeout, aborting req_op:FLUSH(2)\n", None, 12)
            self.assertTrue(trace.report())
        self.assertEqual(
            trace.events, {"nvme-timeout": 4, "nvme-reset": 1, "io-error": 1}
        )
        text = output.getvalue()
        self.assertIn(
            "early measure stop None events " + str(dict(trace.events)) + "\n", text
        )
        self.assertIn(
            "storage nvme-timeout read first host=3.250 kernel=107.520000 after=tree "
            "last host=8.750 kernel=320.123456 after=qualified\n",
            text,
        )
        self.assertIn("storage nvme-reset read first host=8.750", text)
        self.assertIn(
            "storage io-error write first host=10.000 kernel=unknown after=collected",
            text,
        )
        self.assertIn(
            "storage nvme-timeout flush first host=12.000 kernel=unknown after=finish",
            text,
        )
        self.assertNotIn("PRIVATE", text)

    def test_incomplete_and_ambiguous(self) -> None:
        for line in (
            b"PRIVATE [ 1.123456] nvme timeout req_op:READ(0)\n",
            b"[ 1.123456] nvme timeout [ 2.123456] nvme reset\n",
            b"[ 1.123456] nvme timeout req_op:READ(0)",
            b"[ 1.123456] nvme timeout\rPRIVATE\n",
            b"[ 1.123456] nvme timeout " + b"x" * 1024 + b"\n",
            b"[ 1.1] nvme timeout\n",
            b"OBS 100.001 I/O error\n",
        ):
            with self.subTest(line=line):
                self.assertEqual(early.storage_fields(line), ("unknown", "unknown"))
        self.assertEqual(
            early.storage_fields(
                b"[ 2.123456] nvme timeout req_op:READ(0) op 0x1:(WRITE)\n"
            ),
            ("unknown", "2.123456"),
        )

    def test_buffered_fragments_and_lost_tail(self) -> None:
        trace = early.Trace()
        output = io.StringIO()
        data = b"[ 9.123456] nvme nvme0: timeout, read PRIVATE\nnvme reset PRIVATE"
        with redirect_stdout(output), io.BufferedReader(io.BytesIO(data), 5) as stream:
            for line in stream:
                trace.read(line, None, 0.75)
            self.assertFalse(trace.report())
        self.assertEqual(trace.events, {"nvme-timeout": 1, "nvme-reset": 1})
        self.assertIn("kernel=9.123456 after=unknown", output.getvalue())
        self.assertIn(
            "storage nvme-reset unknown first host=0.750 kernel=unknown",
            output.getvalue(),
        )
        self.assertNotIn("PRIVATE", output.getvalue())

    def test_bounded_and_in_arrival_order(self) -> None:
        trace = early.Trace()
        output = io.StringIO()
        with redirect_stdout(output):
            trace.read(b"Unmounted /home.\n", "home", 0)
            for i in range(1000):
                trace.read(
                    f"[ {1000 - i}.000000] I/O error, dev PRIVATE{i}\n".encode(),
                    None,
                    i,
                )
            trace.read(b"All loop devices detached.\n", "detach", 1000)
            trace.read(b"Restarting system\n", "reboot", 1001)
            self.assertFalse(trace.report())
        self.assertEqual(
            trace.events, {"home": 1, "io-error": 1000, "detach": 1, "reboot": 1}
        )
        self.assertEqual(len(trace.storage), 1)
        self.assertIn(
            "first host=0.000 kernel=1000.000000 after=home last host=999.000 kernel=1.000000 after=home",
            output.getvalue(),
        )
        self.assertNotIn("PRIVATE", output.getvalue())
