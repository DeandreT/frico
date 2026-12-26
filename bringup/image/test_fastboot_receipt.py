# SPDX-License-Identifier: MIT
"""Synthetic Fastboot 37 output captured with an isolated stub peer."""

from dataclasses import asdict
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fastboot_receipt import parse

SEND = b"Sending 'boot' (1024 KB)                           "
WRITE = b"Writing 'boot'                                     "
ACK = b"OKAY [  0.003s]\n"
END = b"Finished. Total time: 0.004s\n"
DENIED = b"FAILED (remote: 'not allowed')\nfastboot: error: Command failed\n"
INFO = b"(bootloader) Checking image\n(bootloader) serial: PRIVATE12345\n"
SENT = SEND + ACK
SUCCESS = SENT + WRITE + b"OKAY [  0.000s]\n" + END


class ReceiptTests(unittest.TestCase):
    def test_same_reason_different_stages(self) -> None:
        for prefix, stage, last in (
            (
                SEND + b"(bootloader) Download refused by device\n",
                "download",
                "unknown",
            ),
            (SENT + WRITE + INFO, "write", "download"),
            (b"", "unknown", "unknown"),
        ):
            r = parse(prefix + DENIED, 1)
            self.assertEqual((r.stage, r.last_ack), (stage, last))
            self.assertEqual(
                (r.outcome, r.remote_reason), ("remote_failed", "not allowed")
            )
            self.assertEqual(r.client_status, 1)

    def test_unknown_command_at_write(self) -> None:
        receipt = parse(SENT + WRITE + b"FAILED (remote: 'unknown command')\n", 1)
        self.assertEqual((receipt.stage, receipt.last_ack), ("write", "download"))
        self.assertEqual((receipt.outcome, receipt.client_status), ("remote_failed", 1))
        self.assertEqual(receipt.remote_reason, "unknown command")

    def test_interrupted(self) -> None:
        prefix = SENT + WRITE
        lost = (
            prefix
            + b"FAILED (Status read failed (Success))\nfastboot: error: Command failed\n"
        )
        self.assertEqual(parse(lost, 1).outcome, "link_loss")
        self.assertEqual(parse(b"", None).outcome, "missing")
        r = parse(prefix, -15, timed_out=True)
        self.assertEqual(r.stage, "write")
        self.assertEqual(parse(SEND, None, timed_out=True).stage, "download")
        self.assertEqual(
            (r.outcome, r.last_ack, r.client_status), ("timeout", "download", -15)
        )
        self.assertEqual(parse(SUCCESS, 0, timed_out=True).outcome, "timeout")

    def test_accept_only_complete_ordered_client_result(self) -> None:
        self.assertEqual(parse(SUCCESS, 0).outcome, "accepted")
        r = parse(SENT + WRITE + INFO + ACK + END, 0)
        self.assertEqual((r.outcome, r.last_ack), ("accepted", "write"))
        self.assertEqual(r.info, (("write", "Checking image"), ("write", "[redacted]")))
        self.assertNotIn("PRIVATE", json.dumps(asdict(r)))
        for status in (None, 1, -9):
            self.assertEqual(parse(SUCCESS, status).outcome, "unconfirmed")
        for output in (
            SENT,
            WRITE + ACK + END,
            SENT + SENT + WRITE + ACK + END,
            SEND + WRITE + ACK + END,
            SENT + WRITE + ACK,
            SUCCESS.replace(b"'boot'", b"'boot_a'"),
            SUCCESS + ACK,
            SUCCESS.replace(b"OKAY", b"NOT OKAY"),
            SENT + END + WRITE + ACK,
        ):
            self.assertEqual(parse(output, 0).outcome, "unconfirmed")

    def test_remote_text_is_data(self) -> None:
        for msg in (
            b"/private/path",
            b"ABC123",
            b"\x1b[31m",
            b"\xff",
            b"OKAY [  0.003s]",
            b"FAILED (remote: 'not allowed')",
        ):
            r = parse(
                SEND + b"(bootloader) " + msg + b"\nFAILED (remote: '" + msg + b"')\n",
                1,
            )
            self.assertEqual(r.info, (("download", "[redacted]"),))
            self.assertEqual((r.last_ack, r.remote_reason), ("unknown", "[redacted]"))
            self.assertNotIn(msg, json.dumps(asdict(r)).encode())

    def test_flash_authorization_category_discards_device_text(self) -> None:
        for suffix in (
            b"synthetic detail",
            b"fixture') OKAY [  0.003s]",
            b"fixture/extra",
        ):
            message = b"CmdFlash is not allowed without fixture authority for " + suffix
            r = parse(SENT + WRITE + b"FAILED (remote: '" + message + b"')\n", 1)
            self.assertEqual((r.stage, r.last_ack), ("write", "download"))
            self.assertEqual((r.outcome, r.client_status), ("remote_failed", 1))
            self.assertEqual(r.remote_reason, "flash_authorization_required")
            self.assertNotIn("fixture", json.dumps(asdict(r)))
            self.assertNotIn(suffix, json.dumps(asdict(r)).encode())

    def test_flash_category_requires_complete_clean_write_refusal(self) -> None:
        prefix = b"CmdFlash is not allowed without example authority for "
        for detail in (
            b"",
            b" ",
            b"fake\x00",
            b"fake\r",
            b"fake\nextra",
            b"\x1b[31m",
            b"\xff",
        ):
            r = parse(
                SENT + WRITE + b"FAILED (remote: '" + prefix + detail + b"')\n", 1
            )
            self.assertEqual(r.remote_reason, "[redacted]")
        failure = b"FAILED (remote: '" + prefix + b"fiction')\n"
        for output in (
            failure,
            SEND + failure,
            WRITE + failure,
            SENT + WRITE + failure[:-3],
            SENT + WRITE + failure.replace(b"authority", b"unknown"),
            SENT + WRITE + failure.replace(b"CmdFlash", b"Other"),
        ):
            self.assertEqual(parse(output, 1).remote_reason, "[redacted]")
        r = parse(SENT + WRITE + b"(bootloader) " + prefix + b"fiction\n" + DENIED, 1)
        self.assertEqual(r.info, (("write", "[redacted]"),))
        self.assertEqual(r.remote_reason, "not allowed")
