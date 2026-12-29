# SPDX-License-Identifier: MIT
"""Generated packages only. Neither unit files nor their payloads run."""

from dataclasses import replace
import hashlib
import io
from pathlib import Path
import stat
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import stock_support as support


def archive(package: support.Package, *, bad: str = "") -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as tar:

        def add(
            name: str, mode: int, content: bytes, kind: bytes = tarfile.REGTYPE
        ) -> None:
            member = tarfile.TarInfo(name)
            member.mode = mode
            member.type = kind
            member.size = len(content)
            tar.addfile(member, io.BytesIO(content))

        meta = (
            f"pkgname = {package.name}\npkgver = {package.version}\n"
            f"arch = {package.arch}\nlicense = Unlicense\n"
        ).encode()
        add(
            ".PKGINFO",
            0o644,
            meta + (b"license = proprietary\n" if bad == "license" else b""),
        )
        add(".INSTALL", 0o755, b"unused")
        add(support.UNITS + "pico4-slpi.service", 0o644, b"unrelated")
        for directory in package.directories:
            if bad != "mount":
                add(directory, 0o755, b"", tarfile.DIRTYPE)
        for name, mode in package.files.items():
            content = b"generated"
            if name.startswith(support.HOST) and bad != "architecture":
                content = (
                    b"\x7fELF\x02\x01".ljust(16, b"\0") + b"\x03\0\xb7\0" + bytes(44)
                )
            if bad == "link":
                add(name, mode, b"", tarfile.SYMTYPE)
            elif bad != "missing":
                add(name, mode if bad != "mode" else 0o4755, content)
                if bad == "duplicate":
                    add(name, mode, content)
    return data.getvalue()


class PublicSupport(unittest.TestCase):
    def test_bad_selections(self) -> None:
        host = support.PACKAGES[0]
        for error in (
            "architecture",
            "license",
            "mount",
            "link",
            "mode",
            "duplicate",
            "missing",
        ):
            with self.subTest(error=error), self.assertRaises(ValueError):
                support.select(host, archive(host, bad=error))
        for other in (
            replace(host, name="other"),
            replace(host, version="0"),
            replace(host, arch="any"),
        ):
            with self.assertRaisesRegex(ValueError, "metadata"):
                support.select(other, archive(host))

    def test_layer_conflicts(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "usr").symlink_to("missing")
            with self.assertRaisesRegex(ValueError, "conflict"):
                support.check_overlap(root, {support.LIB})
            (root / "usr").unlink()
            directory = root / support.ROOT / "vendor"
            directory.mkdir(parents=True)
            support.check_overlap(root, set(support.MOUNTS))
            (directory / "occupied").touch()
            with self.assertRaisesRegex(ValueError, "conflict"):
                support.check_overlap(root, set(support.MOUNTS))

    def test_stage(self) -> None:
        with TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            inputs, output = root / "inputs", root / "output"
            inputs.mkdir()
            library = bytes(5351)
            (inputs / "lib.sh").write_bytes(library)
            packages = []
            expected = {support.LIB: 0o644}
            for package in support.PACKAGES:
                payload = subprocess.check_output(
                    ["/usr/bin/zstd", "-cq"], input=archive(package)
                )
                (inputs / package.filename).write_bytes(payload)
                packages.append(
                    replace(
                        package,
                        size=len(payload),
                        sha256=hashlib.sha256(payload).hexdigest(),
                    )
                )
                expected.update(package.files)
            with (
                patch.object(support, "PACKAGES", tuple(packages)),
                patch.object(support, "LIB_SHA", hashlib.sha256(library).hexdigest()),
            ):
                support.stage(inputs, output)
                self.assertEqual(
                    {
                        str(p.relative_to(output)): stat.S_IMODE(p.stat().st_mode)
                        for p in output.rglob("*")
                        if p.is_file()
                    },
                    expected,
                )
                for name in support.MOUNTS:
                    self.assertEqual(list((output / name).iterdir()), [])
                self.assertEqual(len(expected), 10)
                self.assertFalse(any(p.is_symlink() for p in output.rglob("*")))
                with self.assertRaisesRegex(ValueError, "fresh"):
                    support.stage(inputs, output)
                with self.assertRaisesRegex(ValueError, "fresh"):
                    support.stage(inputs, inputs / "nested")
                other = root / "other"
                with self.assertRaisesRegex(ValueError, "conflict"):
                    support.stage(inputs, other, (output,))
                last = inputs / packages[-1].filename
                last.write_bytes(bytes(packages[-1].size))
                with self.assertRaisesRegex(ValueError, "unrecognized"):
                    support.stage(inputs, other)
                self.assertFalse(other.exists())

    def test_public_library_pin(self) -> None:
        with TemporaryDirectory() as tmp:
            source = Path(tmp) / "lib.sh"
            source.write_bytes(bytes(5351))
            with self.assertRaisesRegex(ValueError, "unrecognized"):
                support.pinned(source, 5351, support.LIB_SHA)
            alias = Path(tmp) / "alias"
            alias.symlink_to(source)
            with self.assertRaisesRegex(ValueError, "regular"):
                support.pinned(alias, 5351, hashlib.sha256(bytes(5351)).hexdigest())
