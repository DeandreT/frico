# SPDX-License-Identifier: MIT
"""Synthetic only. No reference header, real rank lock, generator or build."""

import itertools
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import host_order as order


def fake(key: str, value: int) -> bytes:
    return f"template<> struct guest_layout<{key}> {{ int n{value}; }};\n".encode()


class Structure(unittest.TestCase):
    def test_permutations(self) -> None:
        raw = [fake("Z", 0) + fake("Z", 1), fake("A", 2), fake("M", 3), fake("D", 4)]
        reference = b"".join(raw)
        lock = b"003\n000\n002\n001\n"
        self.assertEqual(order.encode(raw), lock)
        signature = order.ledger(order.partition(reference)[0])
        for permutation in itertools.permutations(raw):
            groups, total = order.partition(b"".join(permutation))
            self.assertEqual((len(groups), total), (4, 5))
            self.assertEqual(order.ledger(groups), signature)
            self.assertEqual(order.reorder(list(groups.values()), lock), reference)
        self.assertNotEqual(order.reorder(raw, b"000\n001\n002\n003\n"), reference)

    def test_mutations(self) -> None:
        a, b, c = fake("A", 0), fake("A", 1), fake("B", 2)
        exact = order.ledger(order.partition(a + b + c)[0])
        for mutation in (
            a + c,
            b + a + c,
            a + b + b + c,
            a + b + fake("C", 2),
            a + b + c.replace(b"n2", b"n8"),
            a + b + c + b" " + fake("D", 0),
        ):
            self.assertNotEqual(order.ledger(order.partition(mutation)[0]), exact)
        for invalid in (
            a + c + b,
            a + b + c + a,
            a[:-1],
            b"};\n",
            a + b"\n",
            a.replace(b"\n", b"\r\n"),
            a.replace(b"A", b"A,B"),
            a.replace(b"{", b"{{"),
            b"int n;\n",
            b"\0\n",
        ):
            with self.assertRaises(ValueError):
                order.partition(invalid)
        with self.assertRaises(ValueError):
            order.encode([a, a])
        with self.assertRaises(ValueError):
            order.reorder([a, a], b"000\n001\n")

    def test_lock_validation(self) -> None:
        for invalid in (
            b"",
            b"000\n",
            b"000\n000\n",
            b"001\n002\n",
            b"000\n-01\n",
            b" 00\n001\n",
            b"000\r001\n",
            b"000\n001 ",
            b"00\n0001\n",
            b"000\n001\n002\n",
            b"000\n00\xff\n",
        ):
            with self.assertRaises(ValueError):
                order.decode(invalid, 2)

    def test_full_dimensions_cannot_authorize(self) -> None:
        blocks = [
            b"".join(fake(f"T{i}", j) for j in range(6 if i < 470 else 5))
            for i in range(order.COUNT)
        ]
        generated = b"".join(reversed(blocks))
        groups, count = order.partition(generated)
        self.assertEqual((len(groups), count), (620, 3570))
        self.assertNotEqual(order.ledger(groups), order.BLOCKS)
        lock = order.encode(blocks)
        self.assertEqual(len(lock), 2480)
        self.assertEqual(order.reorder(list(groups.values()), lock), b"".join(blocks))
        for invalid in (
            generated,
            generated.ljust(order.SIZE, b"x"),
            generated.ljust(order.SIZE, b"y"),
        ):
            with self.assertRaises(ValueError):
                order.restore(invalid, lock)
            with self.assertRaises(ValueError):
                order.verify_reference(invalid, lock)


class Paths(unittest.TestCase):
    def setUp(self) -> None:
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()

    def test_final_identity_before_publication(self) -> None:
        blocks = [
            b"".join(fake(f"T{i:03d}", j) for j in range(6 if i < 470 else 5))
            for i in range(620)
        ]
        suffix = b"synthetic tail\n"
        expected = b"".join(blocks) + suffix
        staged = b"".join(reversed(blocks)) + suffix
        end = len(expected) - len(suffix)
        source, lock, dest = (self.root / n for n in ("source", "lock", "dest"))
        source.write_bytes(staged)
        ranks = [f"{i:03d}\n".encode() for i in range(620)]
        argv = ["host_order.py", "order", str(source), str(lock), str(dest)]
        with (
            patch.object(sys, "argv", argv),
            patch.multiple(
                order,
                SIZE=len(expected),
                PREFIX=end,
                BLOCKS=order.ledger(order.partition(expected[:end])[0]),
                TAIL=((len(expected), order.digest(suffix)),),
                PIN=order.digest(expected),
            ),
        ):
            self.assertEqual(order.checked_blocks(staged), blocks[::-1])
            lock.write_bytes(b"".join(ranks[1:] + ranks[:1]))
            with self.assertRaisesRegex(ValueError, "^final header identity$"):
                order.main()
            self.assertFalse(os.path.lexists(dest))
            lock.write_bytes(b"".join(ranks))
            order.main()
            self.assertEqual(order.read(dest, len(expected)), expected)
            self.assertEqual(source.read_bytes(), staged)

    def test_exclusive(self) -> None:
        p = self.root / "output"
        order.publish(p, b"ok")
        self.assertEqual(order.read(p, 2), b"ok")
        self.assertEqual(p.stat().st_mode & 0o777, 0o400)
        with self.assertRaises(FileExistsError):
            order.publish(p, b"bad")
        self.assertEqual(p.read_bytes(), b"ok")
        with self.assertRaises(ValueError):
            order.read(p, 1)
        os.link(p, self.root / "other")
        with self.assertRaises(ValueError):
            order.read(p, 2)

    def test_reject_unsafe(self) -> None:
        p = self.root / "input"
        p.write_bytes(b"x")
        link = self.root / "alias"
        link.symlink_to(p)
        parent = self.root / "dir"
        parent.symlink_to(self.root)
        fifo = self.root / "fifo"
        os.mkfifo(fifo)
        for path in (
            link,
            parent / "input",
            fifo,
            Path("relative"),
            self.root / ".." / self.root.name / "input",
        ):
            with self.assertRaises((ValueError, OSError)):
                order.read(path, 1)
        for path in (link, parent / "new", self.root / ".." / "bad"):
            with self.assertRaises((ValueError, OSError)):
                order.publish(path, b"bad")
        self.assertFalse((self.root / "new").exists())
        p.chmod(0o500)
        with self.assertRaises(ValueError):
            order.read(p, 1)
        unsafe = self.root / "unsafe"
        unsafe.mkdir()
        unsafe.chmod(0o777)
        with self.assertRaises(ValueError):
            order.publish(unsafe / "new", b"bad")

    def test_cli(self) -> None:
        tool = HERE / "host_order.py"
        poison = self.root / "hashlib.py"
        poison.write_text("raise RuntimeError('unexpected import')\n")

        def invoke(*args: str) -> subprocess.CompletedProcess[bytes]:
            return subprocess.run(
                [sys.executable, "-IBS", str(tool), *args],
                env={"PYTHONPATH": str(self.root)},
                cwd=self.root,
                stdin=subprocess.DEVNULL,
                check=False,
                capture_output=True,
                timeout=10,
            )

        self.assertEqual(invoke("--help").returncode, 0)
        p = self.root / "input"
        p.write_bytes(b"x" * order.SIZE)
        lock = self.root / "ranks"
        dest = self.root / "dest"
        self.assertNotEqual(invoke("derive", str(p), str(lock)).returncode, 0)
        self.assertFalse(lock.exists())
        lock.write_bytes(b"000\n" * 620)
        for args in (
            ("verify", str(p), str(lock)),
            ("order", str(p), str(lock), str(dest)),
            ("order", str(p), str(lock), str(p)),
            ("order", "--pin", "untrusted"),
        ):
            result = invoke(*args)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"unexpected import", result.stderr)
        self.assertFalse(dest.exists())
        self.assertEqual(p.read_bytes(), b"x" * order.SIZE)


if __name__ == "__main__":
    unittest.main()
