# SPDX-License-Identifier: MIT
"""Generated controls for the offline Frame launch input reader."""

import hashlib
import io
import json
from pathlib import Path
import tarfile
import tempfile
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
    *,
    missing: bool = False,
    link: bool = False,
    mode: int = 0o755,
    machine: int = 183,
    managed: str | None = None,
) -> bytes:
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        if managed:
            archive.addfile(tarfile.TarInfo("./" + managed))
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
    return data.getvalue()


class LinuxLaunch(unittest.TestCase):
    def test_offline_profiles(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        root = Path(scratch.name).resolve()

        def write(name: str, data: bytes, mode: int = 0o644) -> str:
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(mode)
            return hashlib.sha256(data).hexdigest()

        provider = launch.PROVIDER
        descriptor = write(f"{provider}/graphics_provider.json", b"fixed descriptor")
        graphics: dict[str, str] = {}
        for arch, lib, data in (
            ("x86_64", "lib", header(62)),
            ("x86", "lib32", header(3, 1)),
        ):
            target = f"/usr/{lib}/libvulkan_freedreno.so"
            graphics[provider + target] = write(provider + target, data)
            icd = f"{provider}/usr/share/vulkan/icd.d/freedreno_icd.{arch}.json"
            graphics[icd] = write(
                icd, json.dumps({"ICD": {"library_path": target}}).encode()
            )
            for subdir in ("gconv", "dri"):
                (root / provider / "usr" / lib / subdir).mkdir()
        archive = check_archive()

        def supply(version: str, name: str) -> str:
            if name == launch.ARCHIVE:
                return write(name, archive + version.encode())
            return write(name, (name + version).encode(), 0o755)

        names = (*launch.LAUNCHERS, launch.ARCHIVE)
        old = {name: supply("0.3.0", name) for name in names}
        new: dict[str, str] = {name: supply("0.5.11", name) for name in names}
        new.update(graphics)
        for path in root.rglob("*"):
            if path.is_dir():
                path.chmod(0o755)
        with (
            patch.dict(launch.PROFILES, {"0.3.0": old, "0.5.11": new}),
            patch.object(launch, "DESCRIPTOR_SHA", descriptor),
        ):
            report = launch.inspect(root, profile="0.5.11")
            self.assertEqual(report["installed_access"], "unknown")
            self.assertEqual(report["managed_launch"], "unverified")
            with self.assertRaisesRegex(ValueError, "unrecognized"):
                launch.inspect(root)
            with self.assertRaisesRegex(ValueError, "profile"):
                launch.inspect(root, profile="latest")
            for name in names:
                supply("0.3.0", name)
                with self.assertRaisesRegex(ValueError, "unrecognized"):
                    launch.inspect(root, profile="0.5.11")
                supply("0.5.11", name)
            for name in graphics:
                original = (root / name).read_bytes()
                write(name, original + b" ")
                with self.assertRaisesRegex(ValueError, "unrecognized"):
                    launch.inspect(root, profile="0.5.11")
                write(name, original)
            for name in names:
                supply("0.3.0", name)
            self.assertEqual(
                launch.inspect(root), launch.inspect(root, profile="0.3.0")
            )
            write(
                f"{provider}/usr/share/vulkan/icd.d/freedreno_icd.x86.json",
                b'{"ICD":{"library_path":"/usr/lib/libvulkan_freedreno.so"}}',
            )
            with self.assertRaisesRegex(ValueError, "ICD"):
                launch.inspect(root)

    def test_managed_downloads_optional_but_arm_targets_required(self) -> None:
        check_archive()
        for name in launch.DOWNLOADS:
            with self.assertRaisesRegex(ValueError, "managed tool"):
                check_archive(managed=name)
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
