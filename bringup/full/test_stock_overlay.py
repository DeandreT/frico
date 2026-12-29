# SPDX-License-Identifier: MIT
"""Exercise the physical packer with generated stock inputs only."""

from pathlib import Path
import stat
from unittest.mock import patch

from frico_vm.initramfs import encode_cpio_newc
from pack import entries
import stock_join as join
import stock_overlay
import stock_support as public
from test_stock_join import JoinFixture


class Overlay(JoinFixture):
    def setUp(self) -> None:
        super().setUp()
        self.inputs = self.work / "inputs"
        self.inputs.mkdir()
        self.output = self.work / "overlay"
        self.names = ["cdsp.mdt", *(f"cdsp.b{i:02}" for i in range(8))]
        self.modes = {public.LIB: 0o644}
        for package in public.PACKAGES:
            self.modes.update(package.files)

    def prepare(self, output: Path) -> None:
        files = {name: name.encode() for name in self.modes}
        with (
            patch.object(public, "projection", return_value=(files, self.modes.copy())),
            patch.object(join, "needed", return_value=[]),
        ):
            stock_overlay.prepare(
                self.inputs, self.root, self.base, output, self.pin, self.names
            )

    def test_merge(self) -> None:
        self.prepare(self.output)
        expected = {name: (mode, name.encode()) for name, mode in self.modes.items()}
        expected[join.ROOT + join.ANDROID] = expected[public.HOST + "libandroid.so"]
        for path in self.root.rglob("*"):
            if path.is_file():
                expected[path.relative_to(self.root).as_posix()] = (
                    stat.S_IMODE(path.stat().st_mode),
                    path.read_bytes(),
                )
        shared = {join.FW + name for name in self.names}
        actual = {
            p.relative_to(self.output).as_posix()
            for p in self.output.rglob("*")
            if p.is_file()
        }
        self.assertEqual(actual, expected.keys() - shared)
        self.assertEqual(len(actual), 104)
        for mount in public.MOUNTS:
            self.assertTrue((self.output / mount).is_dir())
        other = self.work / "other"
        mask = other / "etc/systemd/system/generated.service"
        mask.parent.mkdir(parents=True)
        mask.symlink_to("/dev/null")
        merged = entries(self.base, [other, self.output])
        archive = encode_cpio_newc(merged)
        offset = 0
        links = {}
        for entry in merged:
            self.assertEqual(archive[offset : offset + 6], b"070701")
            fields = [
                int(archive[i : i + 8], 16) for i in range(offset + 6, offset + 110, 8)
            ]
            self.assertEqual(fields[2:6], [0, 0, 1, 0])
            start = offset + 110
            end = start + fields[11]
            self.assertEqual(archive[start:end], entry.path.encode() + b"\0")
            start = (end + 3) & ~3
            data = archive[start : start + fields[6]]
            offset = (start + fields[6] + 3) & ~3
            if stat.S_ISREG(fields[1]):
                mode, content = expected.pop(entry.path.removeprefix("private/"))
                self.assertEqual((fields[1], data), (stat.S_IFREG | mode, content))
            elif stat.S_ISLNK(fields[1]):
                links[entry.path] = data
            elif stat.S_ISDIR(fields[1]):
                self.assertEqual(fields[1], stat.S_IFDIR | 0o755)
        self.assertFalse(expected)
        self.assertEqual(
            links,
            {
                "lib": b"private/usr/lib",
                "private/etc/systemd/system/generated.service": b"/dev/null",
            },
        )
        self.assertFalse((self.root / join.ROOT / join.ANDROID).exists())
        join.overlaps(self.base, join.inventory(self.root, self.pin), self.names)
        with self.assertRaisesRegex(ValueError, "fresh"):
            self.prepare(self.output)
        conflict = other / public.LIB
        conflict.parent.mkdir(parents=True)
        conflict.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "overlay conflict"):
            entries(self.base, [other, self.output])

    def test_refusals(self) -> None:
        exposed = self.work / "exposed"
        exposed.mkdir()
        exposed.chmod(0o755)
        with self.assertRaisesRegex(ValueError, "private output"):
            self.prepare(exposed / "new")
        for directory in (self.root, self.root.parent, self.inputs, self.base):
            with self.assertRaisesRegex(ValueError, "fresh"):
                self.prepare(directory / "new")
        conflict = self.base / join.FW / "cdsp.mdt"
        original = conflict.read_bytes()
        conflict.write_bytes(b"different")
        with self.assertRaisesRegex(ValueError, "conflict"):
            self.prepare(self.output)
        conflict.write_bytes(original)
        with (
            patch.object(join, "dependencies", return_value={"tracker_unresolved": 1}),
            self.assertRaisesRegex(ValueError, "unresolved"),
        ):
            self.prepare(self.output)
        (self.root / "manifest.json").touch()
        with self.assertRaisesRegex(ValueError, "unexpected"):
            self.prepare(self.output)
        self.assertFalse(self.output.exists())
