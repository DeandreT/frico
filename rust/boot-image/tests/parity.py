# SPDX-License-Identifier: MIT
"""Offline subprocess tests against the unchanged Python image test fixtures."""

from __future__ import annotations

import argparse
from collections.abc import Callable
from dataclasses import replace
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class Fixture:
    """Synthetic input bytes and an explicit test double for the independent audit."""

    def __init__(self, root: Path) -> None:
        import test_bootimg as reference

        self.ref = reference
        self.root = root
        self.bundle = root / "bundle"
        self.bundle.mkdir()
        self.receipt = root / "audit.json"
        self.init = root / "init"
        self.init.write_bytes(reference.synthetic_elf())
        self.image = root / "boot.img"
        self.case = reference.ImageTests()
        self.case.setUp()
        self.parts: dict[str, bytes] = self.case.parts.copy()
        (self.bundle / "artifacts.json").write_text("{}", encoding="ascii")
        self.install()

    def audit_double(self, bundle: Path) -> dict[str, object]:
        assert bundle == self.bundle
        return {"verified": True, "sha256": {name: digest(data) for name, data in self.parts.items()}}

    def install(self) -> None:
        for name, data in self.parts.items():
            (self.bundle / name).write_bytes(data)
        self.receipt.write_text(json.dumps(self.audit_double(self.bundle)), encoding="ascii")

    def args(self, mode: str, kernel: str = "raw") -> list[str]:
        return [
            mode, "--kernel-bundle", str(self.bundle), "--init", str(self.init),
            "--init-sha256", digest(self.init.read_bytes()), "--kernel-format", kernel,
        ]

    def command(self, binary: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [binary, *args, "--kernel-audit", self.receipt], capture_output=True, timeout=30, check=False,
        )

    def pack(self, binary: Path, *args: str) -> subprocess.CompletedProcess[bytes]:
        return self.command(binary, [*self.args("pack"), "--output", str(self.image), *args])


def success(process: subprocess.CompletedProcess[bytes]) -> dict[str, object]:
    assert process.returncode == 0, process.stderr.decode()
    assert process.stderr == b""
    report: dict[str, object] = json.loads(process.stdout)
    return report


def refuses(process: subprocess.CompletedProcess[bytes], message: bytes = b"boot-image:") -> None:
    assert process.returncode != 0 and not process.stdout, process
    assert message in process.stderr, process.stderr
    assert b"do-not-echo" not in process.stderr, process.stderr


def same_report(actual: dict[str, object], expected: dict[str, object]) -> None:
    # The reference uses Python tuples internally; the public report uses JSON arrays.
    assert json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)


def aosp_roundtrip(fixture: Fixture, image: Path, output: Path) -> None:
    mkbootimg, unpack = shutil.which("mkbootimg"), shutil.which("unpack_bootimg")
    if mkbootimg is None or unpack is None:
        print("AOSP comparison skipped: local tools not both available")
        return
    unpacked = fixture.root / "aosp-extracted"
    rebuilt = fixture.root / "aosp-rebuilt.img"
    subprocess.run([unpack, "--boot_img", image, "--out", unpacked], check=True, capture_output=True, timeout=20)
    assert {path.name for path in unpacked.iterdir()} == {"kernel", "ramdisk", "dtb"}
    raw_name = "Image.gz" if (output / "Image.gz").exists() else "Image"
    for aosp, frico in (("kernel", raw_name), ("ramdisk", "initramfs.cpio.gz"),
                        ("dtb", "sm8250-pico4-phoenix.dtb")):
        assert (unpacked / aosp).read_bytes() == (output / frico).read_bytes()
    layout = fixture.case.layout
    subprocess.run(
        [
            mkbootimg, "--kernel", unpacked / "kernel", "--ramdisk", unpacked / "ramdisk",
            "--dtb", unpacked / "dtb", "--header_version", "2", "--pagesize", "4096",
            "--base", "0", "--kernel_offset", hex(layout.kernel_addr),
            "--ramdisk_offset", hex(layout.ramdisk_addr), "--dtb_offset", hex(layout.dtb_addr),
            "--tags_offset", hex(layout.tags_addr), "--board", "frico-offline",
            "--cmdline", fixture.ref.DEFAULT_ARGS, "-o", rebuilt,
        ],
        check=True, capture_output=True, timeout=20,
    )
    assert rebuilt.read_bytes() == image.read_bytes()
    print(f"AOSP unpack and exact rebuild passed ({raw_name})")


def golden(binary: Path) -> None:
    import bootimg as python_image

    for encoding in ("raw", "gzip"):
        with tempfile.TemporaryDirectory() as folder:
            f = Fixture(Path(folder))
            if encoding == "gzip":
                f.parts["Image"] = f.ref.synthetic_kernel(efi=True)
                f.parts["Image.gz"] = gzip.compress(f.parts["Image"], mtime=0)
                f.install()
            py_image, repeat = f.root / "reference.img", f.root / "repeat.img"
            extract = f.root / "rust-extracted"
            args = f.args("pack", encoding)
            reference = python_image.run(
                python_image.cli().parse_args([*args, "--output", str(py_image)]), f.audit_double,
            )
            report = success(f.command(binary, [*args, "--output", str(f.image)]))
            assert f.image.read_bytes() == py_image.read_bytes()
            same_report(report, reference)
            same_report(success(f.command(binary, [*args, "--output", str(repeat)])), reference)
            assert repeat.read_bytes() == f.image.read_bytes()
            verify = f.args("verify", encoding)
            # Cross-read both implementations' files and compare the complete JSON report.
            same_report(success(f.command(binary, [*verify, "--boot-image", str(py_image),
                                                   "--extract-to", str(extract)])), reference)
            assert python_image.run(
                python_image.cli().parse_args([*verify, "--boot-image", str(f.image)]), f.audit_double,
            ) == reference
            aosp_roundtrip(f, f.image, extract)


def negative(binary: Path) -> None:
    import test_bootimg as r

    with tempfile.TemporaryDirectory() as folder:
        f = Fixture(Path(folder))
        original = f.parts.copy()
        for name in original:
            path = f.bundle / name
            path.write_bytes(original[name] + b"drift")
            refuses(f.pack(binary), b"component digest mismatch")
            path.write_bytes(original[name])
        raw = f.receipt.read_text(encoding="ascii")
        for report in (raw.replace("true", "false", 1), raw.replace("true", "1", 1),
                       raw.replace('"verified": true', '"verified": true, "verified": true', 1),
                       raw.replace('"Image.gz"', '"not-Image.gz"', 1)):
            f.receipt.write_text(report, encoding="ascii")
            refuses(f.pack(binary), b"kernel audit")

        dt_name = "sm8250-pico4-phoenix.dtb"
        variants = (
            ("Image.gz", original["Image.gz"][:-1]),
            ("Image.gz", original["Image.gz"] + gzip.compress(b"", mtime=0)),
            ("Image.gz", original["Image.gz"] + b"\0"),
            ("Image.gz", gzip.compress(b"a" * 2048, mtime=0)),
            ("config", original["config"].replace(b"# CONFIG_BLOCK is not set", b"CONFIG_BLOCK=y")),
            ("config", original["config"] + b"CONFIG_DEBUG_FS_ALLOW_ALL=y\n"),
            ("config", original["config"].replace(b'CONFIG_CMDLINE=""', b'CONFIG_CMDLINE="debugfs=off"')),
            (dt_name, r.synthetic_dtb(board=b"qemu,virt")),
            (dt_name, r.synthetic_dtb(status=b"okay")),
            (dt_name, r.synthetic_dtb(args=b"root=/dev/mmcblk0")),
            (dt_name, r.synthetic_dtb(duplicate=True)),
            (dt_name, original[dt_name] * 2),
        )
        for name, data in variants:
            f.parts = {**original, name: data}
            f.install()
            refuses(f.pack(binary))
            assert not f.image.exists()
        f.parts = original
        f.install()

        for offset, kind, value in ((144, "<I", 0xFFFFFFFF), (16, "<Q", 64), (60, "<I", 0xFFFFFFF0)):
            bad_kernel = bytearray(r.synthetic_kernel(efi=True))
            struct.pack_into(kind, bad_kernel, offset, value)
            f.parts = {**original, "Image": bytes(bad_kernel), "Image.gz": gzip.compress(bad_kernel, mtime=0)}
            f.install()
            refuses(f.pack(binary), b"Image:")
        f.parts = original
        f.install()

        for elf in (
            r.synthetic_elf(machine=62), r.synthetic_elf(extra_segment=3), r.synthetic_elf(extra_segment=2),
            r.synthetic_elf(marker=r.FIXTURE_MARKER), b"#!/bin/sh",
        ):
            f.init.write_bytes(elf)
            refuses(f.pack(binary))
        bad_elf = bytearray(r.synthetic_elf())
        struct.pack_into("<Q", bad_elf, 24, 0x4000C1)
        f.init.write_bytes(bad_elf)
        refuses(f.pack(binary), b"four-byte aligned")
        struct.pack_into("<Q", bad_elf, 24, 0x4000FC)
        struct.pack_into("<Q", bad_elf, 96, len(bad_elf) - 1)
        f.init.write_bytes(bad_elf)
        refuses(f.pack(binary), b"file-backed")
        f.init.write_bytes(r.synthetic_elf())
        wrong_pin = f.args("pack")
        wrong_pin[wrong_pin.index("--init-sha256") + 1] = "0" * 64
        refuses(f.command(binary, [*wrong_pin, "--output", str(f.image)]), b"init: SHA-256")
        for args in ("rdinit=/init", "debugfs=on", "rdinit=/init debugfs=off root=/dev/x",
                     "rdinit=/init debugfs=off debugfs=off", "rdinit=/init debugfs=off do-not-echo"):
            refuses(f.pack(binary, "--cmdline", args), b"boot args" if args != "rdinit=/init debugfs=off debugfs=off" else b"duplicate")

        reference = success(f.pack(binary))
        good = f.image.read_bytes()
        verify = [*f.args("verify"), "--boot-image", str(f.image)]
        for data in (good[:-1], good + b"\0", good[:1660] + b"x" + good[1661:],
                     good[:64] + b"x" + good[65:], good[:24] + b"x" + good[25:]):
            f.image.write_bytes(data)
            refuses(f.command(binary, verify))
        f.image.write_bytes(good)
        payload = f.case.payload()
        extra = r.ramdisk_bytes(f.case.init)[:-124] + r.encode_cpio_newc([r.CpioEntry("bin/sh", 0o100755)])
        from bootimg import pack

        f.image.write_bytes(pack(replace(payload, ramdisk=r.compress_ramdisk(extra)), f.case.layout, r.DEFAULT_ARGS))
        refuses(f.command(binary, verify), b"exact six-entry")
        f.image.write_bytes(good)
        assert success(f.command(binary, verify)) == reference


def handoff(binary: Path) -> None:
    with tempfile.TemporaryDirectory() as folder:
        f = Fixture(Path(folder))
        from bootimg import cli, run

        real_output = f.image
        f.image = f.root / "link"
        f.image.symlink_to(real_output)
        refuses(f.pack(binary))
        assert not real_output.exists()
        f.image = real_output
        assert success(f.pack(binary))
        good = f.image.read_bytes()
        refuses(f.pack(binary))
        assert f.image.read_bytes() == good
        f.root.chmod(0o755)
        refuses(f.command(binary, [*f.args("pack"), "--output", str(f.root / "refused.img")]))
        f.root.chmod(0o700)
        fifo = f.root / "do-not-echo.fifo"
        os.mkfifo(fifo)
        refused = f.args("verify")
        refused[refused.index("--init") + 1] = str(fifo)
        # Pass the already known pin, so this specifically exercises opening the special file.
        refuses(f.command(binary, [*refused, "--boot-image", str(f.image)]))

        data = f.root / "do-not-echo.json"
        h = f.case.handoff_values()
        data.write_text(json.dumps(h), encoding="ascii")
        args = [*f.args("verify"), "--boot-image", str(f.image), "--handoff-evidence", str(data)]
        py = run(cli().parse_args(args), f.audit_double)
        same_report(success(f.command(binary, args)), py)
        for wrong in (
            {"ram_banks": []}, {"kernel_addr": True}, {"kernel_addr": 0x100080001},
            {"ram_banks": [[0x100000000, 0x102100000]]},
            {"ram_banks": [[0x100000000, 0x100100000], [0x100101000, 0x102400000]]},
            {"reserved_ranges": [[0x102100000, 0x102101000]]}, {"do-not-echo": "private"},
            {"ramdisk_span": [0x101000010, 0x101000011]},
        ):
            data.write_text(json.dumps({**h, **wrong}), encoding="ascii")
            refuses(f.command(binary, args))
        data.unlink()
        refuses(f.command(binary, args), b"handoff evidence")
        refuses(f.command(binary, [*args, "--extract-to", str(f.root / "do-not-echo")]))

        layout = f.root / "layout.json"
        for invalid in ('{"page_size":4096,"page_size":4096}', '{"page_size": true}',
                        json.dumps({**vars(f.case.layout), "kernel_addr": 0x8000})):
            layout.write_text(invalid, encoding="ascii")
            refuses(f.command(binary, [*f.args("verify"), "--boot-image", str(f.image), "--layout", str(layout)]))
        assert f.image.read_bytes() == good
        assert not (f.root / "refused.img").exists()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("binary", type=Path)
    parser.add_argument("checkout", type=Path)
    parser.add_argument("group")
    args = parser.parse_args()
    sys.path.insert(0, str(args.checkout / "bringup/image"))
    choices: dict[str, Callable[[Path], None]] = {"golden": golden, "negative": negative, "handoff": handoff}
    choices[args.group](args.binary)


if __name__ == "__main__":
    main()
