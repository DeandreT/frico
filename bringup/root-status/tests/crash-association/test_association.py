# SPDX-License-Identifier: MIT
import json
import unittest

import association as c

Record = dict[str, str | list[str] | None]


def encode(items: list[Record]) -> bytes:
    return b"".join(json.dumps(row).encode() + b"\n" for row in items)


class Controls(unittest.TestCase):
    def setUp(self) -> None:
        self.a = c.Anchor(
            "a" * 32, "b" * 32, "b" * 32, 101, 101, 10, 20, 35, 5100000, 5300000
        )
        self.next = self.a._replace(
            before="c" * 32,
            after="c" * 32,
            main=201,
            exec_main=201,
            start=50,
            witnessed=60,
            end=80,
        )
        base: Record = {
            "_BOOT_ID": self.a.boot,
            "_UID": "1000",
            "_TRANSPORT": "journal",
        }
        self.main = dict(
            base,
            _SYSTEMD_USER_UNIT=c.UNIT,
            _TRANSPORT="stdout",
            _STREAM_ID="d" * 32,
            _SYSTEMD_INVOCATION_ID=self.a.before,
            _EXE=c.EXE,
            _PID="101",
            MESSAGE=c.MISMATCH,
            __MONOTONIC_TIMESTAMP="25",
        )
        self.child = dict(self.main, _PID="102", MESSAGE=c.LOSS)
        self.exit = dict(
            base,
            _PID="40",
            _COMM="systemd",
            USER_UNIT=c.UNIT,
            USER_INVOCATION_ID=self.a.before,
            COMMAND="ExecStart",
            MESSAGE_ID=c.EXIT,
            EXIT_CODE="dumped",
            EXIT_STATUS="6",
            __MONOTONIC_TIMESTAMP="34",
        )
        self.core: Record = {
            "_BOOT_ID": self.a.boot,
            "_PID": "302",
            "_TRANSPORT": "journal",
            "MESSAGE_ID": c.CORE,
            "COREDUMP_USER_UNIT": c.UNIT,
            "COREDUMP_UID": "1000",
            "COREDUMP_PID": "101",
            "COREDUMP_EXE": c.EXE,
            "COREDUMP_SIGNAL": "6",
            "COREDUMP_TIMESTAMP": "5000000",
            "__MONOTONIC_TIMESTAMP": "95",
        }
        self.control = dict(self.exit, COMMAND="ExecStopPost")
        self.forward = dict(
            base,
            _SYSTEMD_USER_UNIT="steamvr-logs.service",
            _SYSTEMD_INVOCATION_ID=self.a.before,
            SYSLOG_IDENTIFIER="vrstartup",
            MESSAGE=c.FORWARDED,
            __MONOTONIC_TIMESTAMP="24",
        )
        self.out = [self.main, self.child]
        self.meta = [self.exit, self.control, self.core]

    def result(self, anchors: list[c.Anchor] | None = None) -> str:
        return c.classify(
            encode(self.out),
            encode(self.meta),
            anchors if anchors is not None else [self.a, self.next],
            0,
            40,
        )

    def test_delayed_across_restart(self) -> None:
        self.out.append(self.forward)
        self.assertEqual(self.result(), "compatible-late")
        self.assertEqual(self.result([self.next]), "unknown")
        self.core["__MONOTONIC_TIMESTAMP"] = "33"
        self.assertEqual(self.result(), "compatible")

    def test_victim_invocation(self) -> None:
        self.core["_SYSTEMD_INVOCATION_ID"] = self.next.before
        self.assertNotIn("COREDUMP_INVOCATION_ID", self.core)
        self.assertEqual(self.result(), "compatible-late")
        self.core["COREDUMP_INVOCATION_ID"] = self.a.before
        self.assertEqual(self.result(), "compatible-late")
        self.core["_SYSTEMD_INVOCATION_ID"] = self.a.before
        for bad in (self.next.before, "", "0" * 32, "malformed", None, [self.a.before]):
            with self.subTest(value=bad):
                self.meta[-1] = dict(self.core, COREDUMP_INVOCATION_ID=bad)
                self.assertEqual(self.result(), "unknown")

    def test_reuse_either_target(self) -> None:
        for target, anchor in enumerate((self.a, self.next)):
            with self.subTest(target=target):
                for row in self.out:
                    row["_SYSTEMD_INVOCATION_ID"] = anchor.before
                    row["__MONOTONIC_TIMESTAMP"] = str(anchor.witnessed)
                self.main["_PID"] = self.core["COREDUMP_PID"] = str(anchor.main)
                self.exit["USER_INVOCATION_ID"] = anchor.before
                self.exit["__MONOTONIC_TIMESTAMP"] = str(anchor.end)
                out, meta = encode(self.out), encode(self.meta)
                anchors = [self.a, self.next]
                self.assertEqual(
                    c.classify(out, meta, anchors, target, 40), "compatible-late"
                )
                anchors[1 - target] = anchors[1 - target]._replace(
                    main=anchor.main, exec_main=anchor.main
                )
                self.assertEqual(c.classify(out, meta, anchors, target, 40), "unknown")

    def test_no_guesses(self) -> None:
        for w in [
            self.a._replace(after=self.next.before),
            self.a._replace(main=40, exec_main=40),
            self.a._replace(exec_main=102),
            self.a._replace(start=30),
        ]:
            self.assertEqual(self.result([w]), "unknown")
        self.assertEqual(self.result([]), "unknown")

    def test_competing_and_forwarded(self) -> None:
        self.out.append(dict(self.main, MESSAGE=c.X11))
        self.assertEqual(self.result(), "unknown")
        self.out = [self.forward, self.child]
        self.assertEqual(self.result(), "unknown")
        self.out = [self.forward, self.main, self.child]
        self.meta.remove(self.exit)
        self.assertEqual(self.result(), "unknown")

    def test_wrong_source(self) -> None:
        for record, key, bad in [
            (self.main, "_PID", "102"),
            (self.main, "_LINE_BREAK", "pid-change"),
            (self.child, "_STREAM_ID", "e" * 32),
            (self.child, "_PID", "101"),
            (self.main, "_SYSTEMD_INVOCATION_ID", self.next.before),
            (self.main, "_EXE", None),
            (self.exit, "USER_INVOCATION_ID", self.next.before),
            (self.exit, "_PID", "101"),
            (self.exit, "EXIT_CODE", "killed"),
            (self.core, "COREDUMP_PID", "40"),
            (self.core, "COREDUMP_PID", ["101"]),
            (self.core, "COREDUMP_TIMESTAMP", "6000000"),
            (self.core, "_BOOT_ID", "f" * 32),
        ]:
            original = record.copy()
            record[key] = bad
            with self.subTest(key=key):
                self.assertEqual(self.result(), "unknown")
            record.clear()
            record.update(original)

    def test_incomplete(self) -> None:
        out, meta = encode(self.out), encode(self.meta)
        for bad in (
            b"",
            out[:-1],
            out + b"{\n",
            out * 256,
            b" " * c.LIMIT + out,
            out.replace(b'"_PID":', b'"_PID":"101","_PID":', 1),
        ):
            self.assertEqual(c.classify(bad, meta, [self.a], 0, 40), "unknown")
        for bad in (meta[:-1], encode(self.meta[:-1]), meta * 2):
            self.assertEqual(c.classify(out, bad, [self.a], 0, 40), "unknown")
