# SPDX-License-Identifier: MIT
"""In-memory controls for the offline Frame launch input reader."""

import io
from pathlib import Path
import tarfile
import unittest
from unittest.mock import patch

import linux_launch as launch


def header(machine: int = 183, elf_class: int = 2) -> bytes:
    return (
        b"\x7fELF"
        + bytes([elf_class, 1, 1])
        + bytes(9)
        + bytes([3, 0, machine, 0])
        + bytes(44)
    )


def check_archive(
    *, missing: bool = False, link: bool = False, mode: int = 0o755, machine: int = 183
) -> None:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        for name in ("linuxarm64", "steamrtarm64"):
            directory = tarfile.TarInfo(name)
            directory.type = tarfile.DIRTYPE
            directory.mode = 0o755
            archive.addfile(directory)
        for name in (
            "linuxarm64/steam-launch-wrapper",
            "steamrtarm64/reaper",
            "steamrt64/reaper",
        ):
            target = name == "steamrtarm64/reaper"
            if target and missing:
                continue
            entry = tarfile.TarInfo("./" + name)
            entry.mode = mode if target else 0o755
            if target and link:
                entry.type = tarfile.SYMTYPE
                entry.linkname = "missing"
                archive.addfile(entry)
            else:
                payload = header(machine if target else 183)
                entry.size = len(payload)
                archive.addfile(entry, io.BytesIO(payload))
    data.seek(0)
    with tarfile.open(fileobj=data, mode="r|*") as archive:
        launch.bootstrap(archive)


class LinuxLaunch(unittest.TestCase):
    def test_managed_downloads_optional_but_arm_targets_required(self) -> None:
        check_archive()
        with self.assertRaisesRegex(ValueError, "missing bootstrap"):
            check_archive(missing=True)
        with self.assertRaisesRegex(ValueError, "invalid bootstrap"):
            check_archive(link=True)
        with self.assertRaisesRegex(ValueError, "permissions"):
            check_archive(mode=0o644)
        with self.assertRaisesRegex(ValueError, "architecture"):
            check_archive(machine=62)

    def test_provider_class_and_machine(self) -> None:
        launch.check_elf(header(62), 64, 62, "x86_64")
        launch.check_elf(header(3, 1), 32, 3, "i386")
        for data in (header(3), header(62, 1), b""):
            with self.assertRaises(ValueError):
                launch.check_elf(data, 32, 3, "i386")

    def test_denied_read_is_unknown(self) -> None:
        with (
            patch("sys.argv", ["reader", "--base-root", "/offline"]),
            patch.object(Path, "resolve", side_effect=PermissionError),
            patch("sys.stderr", new_callable=io.StringIO) as err,
            self.assertRaises(SystemExit) as result,
        ):
            launch.main()
        self.assertEqual(result.exception.code, 2)
        self.assertIn("unknown", err.getvalue())
