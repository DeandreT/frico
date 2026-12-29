# SPDX-License-Identifier: MIT
"""Generated stock peer for the private measure_source socket test."""

from argparse import Namespace
from collections.abc import Iterator
from contextlib import redirect_stderr, redirect_stdout
import gzip
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
from unittest.mock import patch
import uuid

from frico_vm.initramfs import CpioEntry, encode_cpio_newc  # ty: ignore[import-not-found]
import installer  # ty: ignore[import-not-found]
import measure as m
import measure_peer as p
import preserve
import receive
from state_spec import GUARD
import stock_measure as stock

STAGE = p.ROOT / "stage"
DISK = p.MEDIA / "state.ext4"


@m.quiet_tools()
def setup() -> None:
    p.setup(zero_chunk=False)
    identity = uuid.UUID(hex="12" * 16)
    subprocess.run(
        [
            "mkfs.ext4",
            "-q",
            "-b",
            "4096",
            "-O",
            "verity,^has_journal",
            "-U",
            str(identity),
            "-d",
            p.FRAME.parent,
            DISK,
            str(p.END // 4096),
        ],
        check=True,
    )
    with DISK.open("ab") as disk:
        disk.write(GUARD)
    spec = (p.MEDIA / "state.spec").read_bytes()
    raw = installer.plan(DISK, False, p.GEOMETRY, identity.bytes, spec=spec)
    at = installer.HEADER.size + 32
    assert raw[at : at + 32] == bytes(32)
    STAGE.mkdir()
    entries = []
    for name, value in (("install.plan", raw), ("install.key", os.urandom(32))):
        (STAGE / name).write_bytes(value)
        entries.append(CpioEntry(name, stat.S_IFREG | 0o400, value))
    archive = gzip.compress(encode_cpio_newc(entries), mtime=0)
    (STAGE / "initramfs.gz").write_bytes(archive)
    m.pack.wrap_boot(STAGE, b"generated", b"dt", archive)
    (p.IMAGES / "other.img").write_bytes(bytes(receive.CHUNK))
    (p.ROOT / "changed-recovery").write_bytes(b"?" * receive.CHUNK)


def capture(source_path: Path, directory: Path) -> tuple[Path, str]:
    def records() -> Iterator[bytes]:
        yield p.GEOMETRY
        yield b"userdata"
        with source_path.open("rb") as source:
            while data := source.read(receive.CHUNK):
                yield data
        yield bytes.fromhex(p.pin(source_path))
        yield b"complete"

    directory.mkdir()
    pin = preserve.preserve(directory, p.GEOMETRY, records().__next__)
    return directory / "preserved", pin


def identical_backup() -> Path:
    return capture(p.CURRENT, p.ROOT / "identical")[0]


def peer(case: str) -> None:
    if case == "original":
        setup()
    shutil.copyfile(p.SAVED / "userdata.img", p.CURRENT)
    lengths = {
        "original": 0,
        "torn": 257,
        "partial": m.BLOCK,
        "zero": p.CUT,
        "before-guard": p.END,
    }
    with p.CURRENT.open("r+b") as dest, DISK.open("rb") as source:
        remaining = lengths.get(case, p.PREFIX)
        while remaining:
            data = source.read(min(m.BLOCK, remaining))
            assert data
            dest.write(data)
            remaining -= len(data)
        if case == "tail":
            dest.seek(p.TOTAL - 1)
            dest.write(b"?")
    saved = identical_backup() if case == "ambiguous" else p.SAVED
    boot = (p.IMAGES / "boot.img").read_bytes()
    (p.ROOT / "paired").write_bytes(boot if case != "padding" else boot[:-1] + b"?")
    args = Namespace(
        root=p.FRAME,
        installer=STAGE,
        images=p.IMAGES,
        preserved=saved,
        media=p.MEDIA,
        root_sha256=p.pin(p.FRAME),
        installed_sha256=p.pin(p.IMAGES / "installed.json"),
        geometry_sha256=sha256(p.GEOMETRY).hexdigest(),
        state_spec_sha256=p.pin(p.MEDIA / "state.spec"),
        manifest_sha256=p.pin(saved / "manifest.json"),
    )
    geometry, expected, prefix, unchanged = stock.reference(args)
    assert expected[:40] == struct.pack("<Q32s", len(boot), sha256(boot).digest())
    init = Path(os.environ["MEASURE_INIT"])
    attempt = Namespace(
        root=p.ROOT / case,
        board=p.ROOT,
        init=init,
        init_sha256=p.pin(init),
        port="fixture",
    )

    def cli(action: str) -> None:
        options = Namespace(
            **vars(args), kit=attempt.root, init=init, init_sha256=attempt.init_sha256
        )
        if action == "prepare":
            options.board = attempt.board
        else:
            options.boot_sha256 = attempt.boot_sha256
            options.port = attempt.port
        with patch.object(sys, "argv", ["stock_measure.py", action, *flags(options)]):
            assert stock.main() == 0

    if not p.transport(
        case, attempt, geometry, expected, cli if case == "complete" else None
    ):
        return
    unchanged()
    args.report, args.report_sha256 = attempt.report, attempt.report_sha256
    label = {
        "original": "original bytes",
        "complete": "fresh stage and original tail",
        "ambiguous": "ambiguous",
    }.get(case, "unknown")
    assert stock.compare(args, geometry, expected, prefix) == label
    if case == "original":
        check_cli(args)


def flags(args: Namespace) -> list[str]:
    return [
        s
        for key, value in vars(args).items()
        for s in ("--" + key.replace("_", "-"), str(value))
    ]


def check_cli(args: Namespace) -> None:
    options = flags(args)
    for field in (
        "",
        "--geometry-sha256",
        "--manifest-sha256",
        "--installed-sha256",
        "--report-sha256",
        "--state-spec-sha256",
        "--root-sha256",
        "--report",
    ):
        argv = options.copy()
        if field:
            argv[argv.index(field) + 1] = (
                "generated-private-marker" if field == "--report" else "0" * 64
            )
        out, err = StringIO(), StringIO()
        with (
            patch.object(sys, "argv", ["stock_measure.py", "compare", *argv]),
            redirect_stdout(out),
            redirect_stderr(err),
        ):
            assert stock.main() == int(bool(field))
        assert out.getvalue() == ("" if field else "original bytes\n")
        assert err.getvalue() == ("Measurement unavailable\n" if field else "")
    raw = args.report.read_bytes()
    for index in (0, 223, 224 + 36):
        changed = bytearray(raw)
        changed[index] ^= 1
        path = p.ROOT / f"changed-{index}"
        path.write_bytes(changed)
        try:
            m.retained(path, p.pin(path), p.GEOMETRY, raw[16:224])
        except ValueError:
            continue
        raise AssertionError("accepted changed request or geometry")


if __name__ == "__main__":
    assert __debug__ and (p.ROOT / ".generated-measurement").is_file()
    os.umask(0o077)
    assert divmod(preserve.CAPACITY, m.BLOCK) == (27152, p.TOTAL - p.PREFIX)
    with patch.object(preserve, "CAPACITY", p.TOTAL):
        peer(sys.argv[1])
