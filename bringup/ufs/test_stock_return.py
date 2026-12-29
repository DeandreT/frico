# SPDX-License-Identifier: MIT
"""Stock-stage return on self-generated regular files. No device or wire entry."""

from argparse import Namespace
from collections.abc import Callable
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass, replace
from functools import partial
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import installer
import measure as m
import measure_peer as p
import preserve
import receive
import stock_measure as stock
import stock_measure_peer as fixture
import whole_return

LINKS = bytes([2, 5, 3, 0, 1, 4])
PURPOSE = "generated initial stock-stage return"


@dataclass(frozen=True)
class Observation:
    report: Path
    pin: str
    target: os.stat_result
    purpose: str = PURPOSE


class StockReturn(unittest.TestCase):
    def setUp(self) -> None:
        self.assertEqual(
            divmod(preserve.CAPACITY, m.BLOCK), (27152, p.TOTAL - p.PREFIX)
        )
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        self.addCleanup(os.umask, os.umask(0o077))
        self.enterContext(patch.object(preserve, "CAPACITY", p.TOTAL))
        media = root / "media"
        self.enterContext(
            patch.multiple(
                p,
                ROOT=root,
                IMAGES=root / "images",
                SAVED=root / "preserved",
                MEDIA=media,
                FRAME=media / "seed/frame.btrfs",
                CURRENT=root / "current",
            )
        )
        self.enterContext(
            patch.multiple(fixture, STAGE=root / "stage", DISK=media / "state.ext4")
        )
        fixture.setup()
        self.args = Namespace(
            root=p.FRAME,
            installer=fixture.STAGE,
            images=p.IMAGES,
            preserved=p.SAVED,
            media=p.MEDIA,
            root_sha256=p.pin(p.FRAME),
            installed_sha256=p.pin(p.IMAGES / "installed.json"),
            geometry_sha256=p.pin(p.IMAGES / "geometry.txt"),
            state_spec_sha256=p.pin(media / "state.spec"),
            manifest_sha256=p.pin(p.SAVED / "manifest.json"),
        )
        self.saved = p.SAVED / "userdata.img"
        self.live = root / "live"
        shutil.copytree(p.IMAGES, self.live)
        self.links = LINKS
        self.entry = "independent"
        self.opens = 0
        self.writes: list[tuple[int, int]] = []
        self.consumed: set[str] = set()
        self.receipts: set[str] = set()
        self.acks: set[str] = set()
        self.inputs = {
            path: (p.pin(path), path.stat().st_ctime_ns)
            for folder in (p.SAVED, p.IMAGES, media, fixture.STAGE)
            for path in folder.rglob("*")
            if path.is_file()
        }

    def tearDown(self) -> None:
        for path, stamp in self.inputs.items():
            self.assertEqual((p.pin(path), path.stat().st_ctime_ns), stamp)

    def stage(self, cut: int) -> None:
        # Fault injection only. The observation and return never receive this cut.
        shutil.copyfile(self.saved, p.CURRENT)
        with fixture.DISK.open("rb") as src, p.CURRENT.open("r+b") as dst:
            dst.write(src.read(cut))

    def observe(self) -> Observation:
        # Substitute the generated range oracle for RAM acquisition. Retain the
        # real request and report layout, with a distinct pin for each observation.
        geometry, expected, _, unchanged = stock.reference(self.args)
        request = os.urandom(16) + expected
        with patch.object(p, "CUT", m.BLOCK):
            fields = p.oracle()
        with p.CURRENT.open("rb") as disk:
            disk.seek(1024)
            sb = disk.read(1024)
        fields["layout"] = sha256(
            b"".join(
                sb[a:b] for a, b in ((56, 58), (104, 120), (24, 28), (4, 8), (336, 340))
            )
        ).digest()
        header = m.HEADER.pack(
            b"MSR1",
            sha256(request).digest(),
            sha256(geometry).digest(),
            self.links,
            p.TOTAL,
        )
        path = p.ROOT / request[:16].hex()
        path.write_bytes(request + header + b"".join(fields[k] for k in m.FIELDS))
        unchanged()
        return Observation(path, p.pin(path), p.CURRENT.stat())

    def context(self, obs: Observation) -> None:
        if (
            self.entry != "independent"
            or self.links != LINKS
            or not os.path.samestat(obs.target, p.CURRENT.lstat())
            or (self.live / "geometry.txt").read_bytes() != p.GEOMETRY
        ):
            raise ValueError("entry or placement")
        for role in receive.LIMITS:
            name = role + ".img"
            if p.pin(self.live / name) != p.pin(p.IMAGES / name):
                raise ValueError("stock reference")

    def return_stock(
        self,
        obs: Observation,
        *,
        before: Callable[[], None] | None = None,
        late: Callable[[], None] | None = None,
        interrupt: bool = False,
        loss: str = "",
    ) -> int:
        if obs.purpose != PURPOSE or obs.pin in self.consumed:
            raise ValueError("wrong or consumed operation")
        geometry, expected, prefix, unchanged = stock.reference(self.args)
        report = m.retained(obs.report, obs.pin, geometry, expected)
        if report["links"] != LINKS or prefix != p.PREFIX:
            raise ValueError("observation context")
        self.context(obs)
        # Reconstruct each candidate independently of current userdata. The
        # stock comparator appends the entire saved tail and checks all fields.
        matches = []
        candidate = p.ROOT / "candidate"
        for end in (0, m.BLOCK, p.END, prefix):
            with (
                fixture.DISK.open("rb") as fresh,
                self.saved.open("rb") as saved,
                candidate.open("wb") as out,
            ):
                saved.seek(end)
                out.write(fresh.read(end))
                out.write(saved.read(prefix - end))
            if stock.matches(report, candidate, prefix, self.saved, prefix):
                matches.append(end)
        if len(matches) != 1:
            raise ValueError("ambiguous or unknown")
        end = matches[0]
        if before:
            before()
        if m.retained(
            obs.report, obs.pin, geometry, expected
        ) != report or not stock.matches(report, p.CURRENT, p.TOTAL, p.CURRENT, prefix):
            raise ValueError("stale observation")
        self.context(obs)
        unchanged()
        if not end:
            return 0
        self.consumed.add(obs.pin)
        # Exclusive custody of this private fixture is assumed. This is the
        # operation's only writable target, never boot or a saved image.
        self.opens += 1
        with p.CURRENT.open("r+b", buffering=0) as dst, self.saved.open("rb") as src:
            if not os.path.samestat(obs.target, os.fstat(dst.fileno())):
                raise ValueError("target changed")
            for at in range(0, end, m.BLOCK):
                length = min(m.BLOCK, end - at)
                data = src.read(length)
                self.assertEqual(len(data), length)
                current = os.pread(dst.fileno(), length, at)
                self.assertEqual(len(current), length)
                # Leave even coincidentally equal bytes alone. The generated
                # file permits byte writes; this models no device granularity.
                start = 0
                for i, (old, new) in enumerate(zip(current, data, strict=True)):
                    if old == new:
                        if start < i:
                            self.write_run(dst.fileno(), at + start, data[start:i])
                        start = i + 1
                if start < length:
                    self.write_run(dst.fileno(), at + start, data[start:])
                os.fsync(dst.fileno())
                if interrupt:
                    raise InterruptedError
        if late:
            late()
        # Independent reopened byte comparison, including EOF and the part
        # never opened for transfer. No substituted guard, no tail write.
        with self.saved.open("rb") as src, p.CURRENT.open("rb") as dst:
            while chunk := src.read(65537):
                if dst.read(len(chunk)) != chunk:
                    raise ValueError("readback")
            if dst.read(1):
                raise ValueError("readback")
        self.context(obs)
        unchanged()
        # Exercise the existing host completion boundary with a disposable
        # sentinel, never an installation receipt or a new wire protocol.
        sentinel = os.urandom(32)
        with tempfile.TemporaryFile(dir=p.ROOT, buffering=0) as wire:
            if loss != "reply":
                wire.write(sentinel)
                wire.seek(0)
            installer.finish(wire.fileno(), sentinel)
            self.receipts.add(obs.pin)
            if loss != "ack" and os.pread(wire.fileno(), 1, 32) == b".":
                self.acks.add(obs.pin)
        return end

    def write_run(self, fd: int, at: int, data: bytes) -> None:
        self.assertEqual(os.pwrite(fd, data, at), len(data))
        self.writes.append((at, at + len(data)))

    def test_compare_capture(self) -> None:
        def compare(capture: Path, pin: str, obs: Observation, success: bool) -> None:
            args = Namespace(
                **vars(self.args),
                capture=capture,
                capture_manifest_sha256=pin,
                report=obs.report,
                report_sha256=obs.pin,
            )
            argv = ["stock_measure.py", "compare-capture"]
            for name, value in vars(args).items():
                argv.extend(["--" + name.replace("_", "-"), str(value)])
            output = StringIO()
            with (
                patch.object(sys, "argv", argv),
                redirect_stdout(output),
                redirect_stderr(StringIO()),
            ):
                self.assertEqual(stock.main(), 0 if success else 1)
            self.assertEqual("bytes only" in output.getvalue(), success)

        def trial(number: int, prior: str) -> str:
            subprocess.run(
                ["debugfs", "-w", "-R", f"mkdir /trial{number}", p.CURRENT],
                check=True,
                capture_output=True,
            )
            current = p.pin(p.CURRENT)
            self.assertNotEqual(prior, current)
            return current

        self.stage(p.PREFIX)
        prior = trial(1, p.pin(p.CURRENT))
        first = self.observe()
        trial(2, prior)
        capture = fixture.identical_backup()
        pin = p.pin(capture / "manifest.json")
        second = self.observe()
        args = Namespace(
            report=second.report, report_sha256=second.pin, **vars(self.args)
        )
        geometry, expected, prefix, unchanged = stock.reference(self.args)
        self.assertEqual(stock.compare(args, geometry, expected, prefix), "unknown")
        unchanged()
        stamps = {f: f.stat().st_ctime_ns for f in (*capture.iterdir(), second.report)}
        compare(capture, pin, second, True)
        compare(capture, pin, first, False)
        compare(capture, self.args.manifest_sha256, second, False)
        # A correct whole hash cannot excuse a different interior field.
        bad = p.ROOT / "bad-report"
        data = bytearray(second.report.read_bytes())
        data[-65] ^= 1
        bad.write_bytes(data)
        compare(capture, pin, replace(second, report=bad, pin=p.pin(bad)), False)
        for path, stamp in stamps.items():
            self.assertEqual(path.stat().st_ctime_ns, stamp)
        # Both later records agree, including their changed final byte.
        capture.parent.rename(p.ROOT / "second")
        with p.CURRENT.open("r+b") as disk:
            disk.seek(-1, os.SEEK_END)
            byte = disk.read(1)[0]
            disk.seek(-1, os.SEEK_END)
            disk.write(bytes([byte ^ 1]))
        changed = fixture.identical_backup()
        compare(changed, p.pin(changed / "manifest.json"), self.observe(), False)

    def test_exact_extents_and_delivery(self) -> None:
        boot = self.live / "boot.img"
        stamp = boot.stat().st_ctime_ns
        for cut, loss in ((0, ""), (m.BLOCK, ""), (p.END, "reply"), (p.PREFIX, "ack")):
            with self.subTest(cut=cut):
                self.stage(cut)
                obs = self.observe()
                opens = self.opens
                self.writes.clear()
                if loss == "reply":
                    with self.assertRaises(EOFError):
                        self.return_stock(obs, loss=loss)
                else:
                    self.assertEqual(self.return_stock(obs, loss=loss), cut)
                self.assertEqual(self.opens - opens, int(bool(cut)))
                self.assertEqual(bool(self.writes), bool(cut))
                self.assertTrue(all(0 <= lo < hi <= cut for lo, hi in self.writes))
                self.assertEqual(self.writes, sorted(self.writes))
                self.assertEqual(p.pin(p.CURRENT), p.pin(self.saved))
                self.assertEqual(
                    obs.pin in self.receipts, bool(cut) and loss != "reply"
                )
                self.assertEqual(obs.pin in self.acks, bool(cut) and not loss)
                self.assertEqual(boot.stat().st_ctime_ns, stamp)
                if cut:
                    with self.assertRaisesRegex(ValueError, "consumed"):
                        self.return_stock(obs)
                    self.assertEqual(self.return_stock(self.observe()), 0)
                    self.assertEqual(self.opens, opens + 1)

    def test_unknown_and_ambiguous(self) -> None:
        for cut in (257, m.BLOCK + 512, p.CUT, p.END + 512):
            self.stage(cut)
            with self.assertRaisesRegex(ValueError, "unknown"):
                self.return_stock(self.observe())
        self.stage(p.PREFIX)
        self.args.preserved = fixture.identical_backup()
        self.saved = self.args.preserved / "userdata.img"
        self.args.manifest_sha256 = p.pin(self.args.preserved / "manifest.json")
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.return_stock(self.observe())
        self.assertEqual(self.opens, 0)

    def test_surviving_guard_and_tail(self) -> None:
        for offset in (m.BLOCK, p.TOTAL - 1):
            self.stage(p.PREFIX)
            with p.CURRENT.open("r+b") as disk, self.saved.open("rb") as saved:
                disk.seek(offset)
                saved.seek(offset)
                if offset == m.BLOCK:
                    self.assertEqual(disk.read(512), bytes(512))
                    disk.seek(offset)
                    disk.write(saved.read(512))
                else:
                    disk.write(b"?")
                disk.seek(p.END)
                self.assertEqual(disk.read(m.PAGE), m.GUARD)
            with self.assertRaisesRegex(ValueError, "unknown"):
                self.return_stock(self.observe())
        self.assertEqual(self.opens, 0)

    def test_context_and_staleness(self) -> None:
        self.stage(m.BLOCK)
        obs = self.observe()
        for entry in ("Android first", "unknown"):
            self.entry = entry
            with self.assertRaisesRegex(ValueError, "entry"):
                self.return_stock(obs)
        self.entry = "independent"
        with self.assertRaisesRegex(ValueError, "wrong"):
            self.return_stock(replace(obs, purpose="FRICOU01"))
        with self.assertRaises(ValueError):
            self.return_stock(replace(obs, pin="0" * 64))
        with self.assertRaisesRegex(ValueError, "stale"):
            self.return_stock(obs, before=lambda: self.stage(p.END))
        twin = p.ROOT / "twin"
        shutil.copyfile(p.CURRENT, twin)

        def replace_current() -> None:
            twin.replace(p.CURRENT)

        with self.assertRaisesRegex(ValueError, "placement"):
            self.return_stock(self.observe(), before=replace_current)
        geometry = self.live / "geometry.txt"
        with self.assertRaisesRegex(ValueError, "placement"):
            self.return_stock(self.observe(), before=lambda: damage_last(geometry))
        geometry.write_bytes(p.GEOMETRY)
        for role in ("boot", "recovery"):
            path = self.live / (role + ".img")
            with self.assertRaisesRegex(ValueError, "stock reference"):
                self.return_stock(self.observe(), before=partial(damage_last, path))
            shutil.copyfile(p.IMAGES / path.name, path)
        with self.assertRaisesRegex(ValueError, "placement"):
            self.return_stock(
                self.observe(), before=lambda: setattr(self, "links", LINKS[::-1])
            )
        self.assertEqual(self.opens, 0)

    def test_interrupted_and_late(self) -> None:
        self.stage(p.PREFIX)
        obs = self.observe()
        with self.assertRaises(InterruptedError):
            self.return_stock(obs, interrupt=True)
        with p.CURRENT.open("rb") as disk, self.saved.open("rb") as saved:
            self.assertEqual(disk.read(m.BLOCK), saved.read(m.BLOCK))
            self.assertEqual(disk.read(m.BLOCK), bytes(m.BLOCK))
        with self.assertRaisesRegex(ValueError, "consumed"):
            self.return_stock(obs)
        with self.assertRaisesRegex(ValueError, "unknown"):
            self.return_stock(self.observe())
        self.assertEqual(self.opens, 1)
        self.stage(p.END)
        with self.assertRaisesRegex(ValueError, "readback"):
            self.return_stock(self.observe(), late=lambda: damage_last(p.CURRENT))
        self.assertFalse(self.receipts or self.acks)

    def test_paired_return_still_refuses(self) -> None:
        self.stage(p.PREFIX)
        obs = self.observe()
        op = whole_return.Operation(
            self.args.geometry_sha256,
            self.args.installed_sha256,
            self.args.manifest_sha256,
            self.args.state_spec_sha256,
            "",
            obs.pin,
            LINKS,
            m.BLOCK,
        )
        with (
            m.quiet_tools(),
            self.assertRaisesRegex(ValueError, "final boot installation receipt"),
        ):
            whole_return.prepare(p.IMAGES, p.SAVED, p.MEDIA, p.FRAME, obs.report, op)


def damage_last(path: Path) -> None:
    with path.open("r+b") as f:
        f.seek(-1, os.SEEK_END)
        f.write(b"?")
