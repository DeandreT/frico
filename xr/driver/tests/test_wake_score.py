# SPDX-License-Identifier: MIT
"""Generated public API records only. No runtime, devices or guest."""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import struct
import sys
import tempfile
import unittest

import wake_score as wake


def generate(root: Path, *, native: bool = False) -> None:
    tick = 349012347 if native else 10 * wake.HZ
    ns = 18178259001 if native else 10_000 * wake.MS
    if not native:
        (root / "start.tick").write_text(f"{tick}\n")
    base = ns - 250 * wake.MS
    raw = [f"{base - 100} {tick - wake.HZ // 4} {base + 100}"]
    digital = []
    transport = []
    radio = []
    previous = [False, False]
    for i in range(4500):
        cycle, phase = divmod(i // 125, 18)
        t = tick + (4 * i + 1) * (wake.HZ // 1000)
        stamp = ns + (4 * i + 1) * wake.MS
        packet = wake.payload(i)
        header = b"\x5a\x01\x00\x00" + struct.pack("<QB", t * 10 // 192, len(packet))
        event = f" {t}:{(header + packet).hex()}" if packet else ""
        transport.append(f"{t} {stamp} {t}{event}")
        if i % 5:
            continue
        on = int(phase not in (0, 16))
        slot = " 0" * 18
        roles = "1 2" if on else "4294967295 4294967295"
        row = f"{stamp} {stamp} {roles} | 0 1 0 1 1 200{slot}"
        action = f"{stamp} {stamp} {cycle} 0"
        for hand in range(2):
            role = hand + 1
            target = hand == cycle
            radio.append(f"{t} {role} {on}")
            valid = int(2 <= phase <= 15 and not (target and phase in (5, 6, 9, 11)))
            result = 200 if valid else 201 if on else 1
            row += f" | {role} 2 {role} {on} {valid} {result}{slot}"
            down = phase == 5 or (target and phase in (1, 4, 8, 9, 10, 11, 15))
            down |= target and phase == 12 and i % 125 < 90
            changed = on and down != previous[hand]
            previous[hand] = down
            action += f" 0 1 {int(down)} {int(changed)} 0 1 {role}"
        raw.append(row)
        digital.append(f"{action} {stamp}")
    for name, rows in (
        ("hands.txt", raw),
        ("wake.txt", digital),
        ("radio", radio),
        ("transport", transport),
    ):
        if not native or name.endswith(".txt"):
            (root / name).write_text("\n".join(rows) + "\n")


def rejected(root: Path) -> str:
    out = StringIO()
    with redirect_stdout(out), unittest.TestCase().assertRaises(wake.Rejected):
        wake.score(root, root)
    text = out.getvalue()
    for forbidden in (
        "PRIVATE",
        str(root),
        "ValueError",
        "paired coverage complete",
        "PASS",
    ):
        unittest.TestCase().assertNotIn(forbidden, text)
    return text


class WakeTests(unittest.TestCase):
    def test_short_pulse_identity(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate(root)
            path = root / "hands.txt"
            rows = path.read_text().splitlines()
            for cycle in (0, 1):
                lost = "4294967295 2" if cycle == 0 else "1 4294967295"
                for phase in (12, 13, 14):
                    # Only one query changes roles. The locked poses stay valid.
                    for offset, roles in ((201, lost), (201, "2 1"), (401, lost)):
                        with self.subTest(
                            cycle=cycle, phase=phase, offset=offset, roles=roles
                        ):
                            index = 1 + (18 * cycle + phase) * 25 + offset // 20
                            edited = rows.copy()
                            edited[index] = rows[index].replace(
                                " 1 2 |", f" {roles} |", 1
                            )
                            path.write_text("\n".join(edited) + "\n")
                            text = rejected(root)
                            self.assertIn("raw unqualified 899 {'identity': 1}", text)
                            self.assertIn("pair unqualified 899", text)
                            self.assertIn("digital observed 1800", text)
                            self.assertIn("transport observed 3750", text)
                            count = 8 if offset == 201 else 9
                            self.assertIn(
                                f"WAKE {cycle} {wake.PHASES[phase]} {cycle + 1} raw "
                                f"{{(1, 1, 200): {count}}}",
                                text,
                            )

    def test_independent_streams(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate(root)
            for name, marker, survivor in (
                ("radio", "radio", "digital observed 1800"),
                ("transport", "transport", "raw observed 900"),
                ("wake.txt", "digital", "raw observed 900"),
                ("hands.txt", "origin", "radio observed 1800"),
                ("start.tick", "start", "digital observed 1800"),
            ):
                path = root / name
                data = path.read_bytes()
                for bad in (None, b"", b"PRIVATE\xff\n", data[:-1]):
                    with self.subTest(name=name, size=len(bad or b"")):
                        if bad is None:
                            path.unlink()
                        else:
                            path.write_bytes(bad)
                        text = rejected(root)
                        self.assertIn(survivor, text)
                        if bad == data[:-1]:
                            self.assertIn("'partial'", text)
                        else:
                            self.assertIn(f"WAKE {marker} unavailable", text)
                        path.write_bytes(data)

    def test_no_shift_or_inferred_edges(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate(root)
            path = root / "hands.txt"
            data = path.read_bytes()
            rows = data.split(b"\n")
            rows[101] = b"PRIVATE"
            path.write_bytes(b"\n".join(rows))
            text = rejected(root)
            self.assertIn("edge-unavailable", text)
            self.assertIn("(2001.0, 2001.0, (1, 1, 1, 4))", text)
            self.assertIn("(3001.0, 3001.0, (1, 0, 1, 1))", text)
            path.write_bytes(data)
            path = root / "wake.txt"
            rows = path.read_bytes().split(b"\n")
            rows[100] = rows[100].replace(b" ", b"\r", 1)
            path.write_bytes(b"\n".join(rows))
            text = rejected(root)
            self.assertIn("digital unqualified 1798", text)
            self.assertNotIn("(2021.0, 2021.0,", text)
            self.assertIn("raw observed 900", text)

    def test_clocks_and_poll_windows(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate(root)
            for name, pos, field, value, reason in (
                ("transport", 0, 1, "10003000001", "clock"),
                ("transport", 0, 2, "192057601", "bracket"),
                ("radio", 0, 2, "1", "state"),
                ("radio", -1, 0, str(28 * wake.HZ), "window"),
                ("start.tick", 0, 0, str(10 * wake.HZ + 1), "epoch-mismatch"),
            ):
                path = root / name
                data = path.read_text()
                rows = data.split("\n")
                fields = rows[pos if pos >= 0 else pos - 1].split()
                fields[field] = value
                rows[pos if pos >= 0 else pos - 1] = " ".join(fields)
                path.write_text("\n".join(rows))
                text = rejected(root)
                self.assertIn(reason, text)
                self.assertIn("digital observed 1800", text)
                path.write_text(data)

    def test_raw_slots(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate(root)
            path = root / "hands.txt"
            records = path.read_text().splitlines()
            # Reject a missing fixed slot even before the first role is assigned.
            head, hmd, left, right = records[1].split("|")
            for bad in (
                [head, hmd, left],
                [head, hmd, left, right, right],
                [head, hmd, left, right.rsplit(" ", 1)[0]],
                [head.replace("4294967295", "7", 1), hmd, left, right],
            ):
                records[1] = "|".join(bad)
                path.write_text("\n".join(records) + "\n")
                with (
                    redirect_stdout(StringIO()),
                    self.assertRaisesRegex(ValueError, "raw slots"),
                ):
                    wake.score(root, root)

    def test_edge_origins_and_brackets(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate(root)
            path = root / "wake.txt"
            rows = path.read_text().splitlines()
            # The following held sample has the correct origin in each case.
            for pos, err, match in ((100, 0, 0), (150, -1, 0), (200, 4, 0)):
                fields = rows[pos].split()
                fields[8:10] = [str(err), str(match)]
                rows[pos] = " ".join(fields)
            path.write_text("\n".join(rows) + "\n")
            out = StringIO()
            with redirect_stdout(out):
                wake.score(root, root)
            for period, why in ((4, "mismatch"), (6, "absent"), (8, "lookup-failed")):
                self.assertIn(f"({period}, 0, 'edge-{why}')", out.getvalue())
                self.assertIn(f"({period}, 0, 'edge')", out.getvalue())

            generate(root)
            rows = path.read_text().splitlines()
            hands = root / "hands.txt"
            raw = hands.read_text().splitlines()
            # Raw entry 1999 ms, returned 1999.5; update 2001..2002.
            raw[101] = raw[101].replace(
                "12001000000 12001000000", "11999000000 11999500000"
            )
            hands.write_text("\n".join(raw) + "\n")
            rows[100] = (
                "11999000000 "
                + rows[100].split(" ", 1)[1].rsplit(" ", 1)[0]
                + " 12002000000"
            )
            path.write_text("\n".join(rows) + "\n")
            out = StringIO()
            with redirect_stdout(out):
                wake.score(root, root)
            text = out.getvalue()
            self.assertIn("semantic gaps []", text)
            self.assertIn(
                "(2001.0, 2002.0, (1, 1, 1, 1))",
                text.split("WAKE 1 action transitions")[1].splitlines()[0],
            )
            self.assertIn("WAKE 0 hold 1 raw", text)
            rows[100] = rows[100].replace("12001000000", "11999700000")
            path.write_text("\n".join(rows) + "\n")
            out = StringIO()
            with redirect_stdout(out):
                wake.score(root, root)
            self.assertIn("unbinned 1 [(1999.7, 2002.0", out.getvalue())
            self.assertIn("(4, 0, 'edge')", out.getvalue())

    def test_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            generate(root)
            out = StringIO()
            with redirect_stdout(out):
                wake.score(root, root)
            self.assertIn("semantic gaps []", out.getvalue())
            self.assertIn("omit-wake", out.getvalue())
            raw = root / "hands.txt"
            original = raw.read_text()
            records = original.splitlines()
            # A claimed disconnect with both slots still connected is unusable.
            drop = 1 + 16 * 25 + 18
            records[drop] = records[drop].replace("| 1 2 1 0 0 1 ", "| 1 2 1 1 0 201 ")
            raw.write_text("\n".join(records) + "\n")
            with (
                redirect_stdout(StringIO()),
                self.assertRaisesRegex(ValueError, "disconnect"),
            ):
                wake.score(root, root)
            raw.write_text(original)
            path = root / "wake.txt"
            rows = path.read_text().splitlines()
            for field, value in ((0, "1"), (2, "1"), (3, "4"), (4, "2"), (18, "0")):
                with self.subTest(field=field):
                    fields = rows[100].split()
                    fields[field] = value
                    edited = rows.copy()
                    edited[100] = " ".join(fields)
                    path.write_text("\n".join(edited) + "\n")
                    with redirect_stdout(StringIO()), self.assertRaises(ValueError):
                        wake.score(root, root)
            path.write_text("\n".join(rows[:-1]))
            with redirect_stdout(StringIO()), self.assertRaises(ValueError):
                wake.score(root, root)
            path.write_text("\n".join(rows[:-1]) + "\n")
            with redirect_stdout(StringIO()), self.assertRaises(ValueError):
                wake.score(root, root)
            # A mismatched origin is a measured gap, not a missing observation.
            fields = rows[118].split()  # primary hold, settled
            fields[9] = "0"
            rows[118] = " ".join(fields)
            fields = rows[150].split()  # missing primary release edge
            fields[7] = "0"
            rows[150] = " ".join(fields)
            path.write_text("\n".join(rows) + "\n")
            out = StringIO()
            with redirect_stdout(out):
                wake.score(root, root)
            self.assertIn("'origin'", out.getvalue())
            self.assertIn("'edge'", out.getvalue())
            stream = root / "transport"
            stream.write_text(stream.read_text().replace(":5a01", ":5a00", 1))
            with (
                redirect_stdout(StringIO()),
                self.assertRaisesRegex(ValueError, "payload"),
            ):
                wake.score(root, root)

    def test_omission(self) -> None:
        for phase in (9, 10):
            self.assertEqual(len(wake.payload(125 * phase)), 30 if phase == 9 else 51)


if __name__ == "__main__":
    control = Path(sys.argv[1])
    case = unittest.TestCase()
    case.assertEqual(
        (control / "wake.txt").read_text().splitlines(),
        [
            "1 42 0 0 0 1 1 1 0 1 1 0 1 0 0 0 1 2 42",
            "8999999999 9000000001 1 0 0 1 0 0 0 1 1 0 1 1 1 0 1 2 9000000001",
            "9000000001 9000000001 1 1 -1 0 0 0 -1 0 0 -1 0 0 0 -1 0 0 9000000001",
        ],
    )
    for i, row in zip(
        range(4500), (control / "packets").read_text().splitlines(), strict=True
    ):
        on = int(i // 125 % 18 not in (0, 16))
        body = wake.payload(i)
        header = struct.pack("<BB2xQB", 90, 1, 10_001_000 + 4000 * i, len(body))
        case.assertEqual(row, f"{on}:" + ((header + body).hex() if body else ""))
    for mode in ("normal", "gap"):
        folder = control / mode
        generate(folder, native=True)
        if mode == "gap":
            report = rejected(folder)
            case.assertIn("radio unqualified 3860 {'terminal-gap': 2}", report)
        else:
            output = StringIO()
            with redirect_stdout(output):
                wake.score(folder, folder)
            report = output.getvalue()
            case.assertIn("radio observed 3872", report)
            case.assertIn("paired coverage complete", report)
        for marker in (
            "transport observed 3750",
            "raw observed 900",
            "digital observed 1800",
            "(3001.0, 3001.0, (1, 0, 1, 1))",
        ):
            case.assertIn(marker, report)
