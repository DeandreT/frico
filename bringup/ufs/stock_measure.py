# SPDX-License-Identifier: MIT
"""Observe userdata with original boot and companions. No write command."""

from argparse import Namespace
from collections.abc import Callable
from hashlib import sha256
import os
from pathlib import Path
import struct
import subprocess
import sys
import termios
import zlib

import backup_pack
from continuity import _regular
import installer
import measure as m
import preserve
import verify_backup

PURPOSE = b"FRICO_STOCK_STAGE_V1\n"


@m.quiet_tools()
def reference(args: Namespace) -> tuple[bytes, bytes, int, Callable[[], None]]:
    plan, _, unchanged = installer.checked_stage(args)
    magic, role, prefix, _, _ = installer.HEADER.unpack_from(plan)
    assert isinstance(prefix, int)  # HEADER's unsigned 64-bit field.
    m.check(magic == b"FRICOI02" and role == 0)
    # MSR1 needs one aligned interior split. It conveys no sender progress.
    m.check(m.BLOCK < prefix < preserve.CAPACITY and prefix % m.BLOCK == 0)
    geometry, stock = backup_pack.references(
        args.images, args.geometry_sha256, args.installed_sha256
    )
    binding = sha256(PURPOSE)
    for pin in (
        args.geometry_sha256,
        args.installed_sha256,
        args.manifest_sha256,
        args.state_spec_sha256,
        args.root_sha256,
    ):
        binding.update(bytes.fromhex(pin))
    binding.update(sha256(plan).digest())
    unchanged()
    return (
        geometry,
        stock + struct.pack("<QQ", prefix, m.BLOCK) + binding.digest(),
        prefix,
        unchanged,
    )


def matches(
    report: dict[str, bytes], image: Path, size: int, saved: Path, prefix: int
) -> bool:
    """Compare all eight MSR1 fields for image[:prefix] + saved[prefix:]."""
    whole, body, survivor, tail = (sha256() for _ in range(4))
    with _regular(image, size) as source:
        first = source.read(m.BLOCK)
        m.check(len(first) == m.BLOCK)
        sb = first[1024:2048]
        layout = sb[56:58] + sb[104:120] + sb[24:28] + sb[4:8] + sb[336:340]
        whole.update(first)
        body.update(first)
        end = prefix - m.PAGE
        for at in range(m.BLOCK, end, m.BLOCK):
            length = min(m.BLOCK, end - at)
            chunk = source.read(length)
            m.check(len(chunk) == length)
            whole.update(chunk)
            body.update(chunk)
            survivor.update(chunk)
        page = source.read(m.PAGE)
        m.check(len(page) == m.PAGE)
        whole.update(page)
        body.update(page)
    with _regular(saved, preserve.CAPACITY) as original:
        original.seek(prefix)
        for at in range(prefix, preserve.CAPACITY, m.BLOCK):
            length = min(m.BLOCK, preserve.CAPACITY - at)
            chunk = original.read(length)
            m.check(len(chunk) == length)
            whole.update(chunk)
            tail.update(chunk)
        m.check(not original.read(1))
    return all(
        report[name] == digest
        for name, digest in (
            ("whole", whole.digest()),
            ("layout", sha256(layout).digest()),
            ("header", sha256(sb).digest()),
            ("prefix", body.digest()),
            ("restored", sha256(first).digest()),
            ("survivor", survivor.digest()),
            ("page", sha256(page).digest()),
            ("tail", tail.digest()),
        )
    )


def compare(args: Namespace, geometry: bytes, expected: bytes, prefix: int) -> str:
    report = m.retained(args.report, args.report_sha256, geometry, expected)
    saved = args.preserved / "userdata.img"
    original = matches(report, saved, preserve.CAPACITY, saved, prefix)
    fresh = matches(report, args.media / "state.ext4", prefix, saved, prefix)
    if original and fresh:
        return "ambiguous"
    if original:
        return "original bytes"
    if fresh:
        return "fresh stage and original tail"
    return "unknown"


def compare_capture(
    args: Namespace, geometry: bytes, expected: bytes, prefix: int
) -> str:
    """Check byte agreement only. Neither input selects a trusted trial."""
    report = m.retained(args.report, args.report_sha256, geometry, expected)
    verify_backup.verify(
        args.images,
        args.capture,
        installed_sha256=args.installed_sha256,
        geometry_sha256=args.geometry_sha256,
        manifest_sha256=args.capture_manifest_sha256,
    )
    # Check the captured tail itself, even if both later records agree.
    image = args.capture / "userdata.img"
    tail = sha256()
    with _regular(args.preserved / "userdata.img", preserve.CAPACITY) as original:
        original.seek(prefix)
        while chunk := original.read(m.BLOCK):
            tail.update(chunk)
    m.check(tail.digest() == report["tail"])
    m.check(matches(report, image, preserve.CAPACITY, image, prefix))
    return "capture and measurement agree; original tail intact; bytes only"


def main() -> int:
    os.umask(0o077)
    cli = m.Parser(prog="stock_measure.py", description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="action", required=True)
    for name in ("prepare", "observe", "compare", "compare-capture"):
        cmd = commands.add_parser(name, allow_abbrev=False)
        installer.stage_inputs(cmd)
        if name in ("compare", "compare-capture"):
            cmd.add_argument("--report", type=Path, required=True)
            cmd.add_argument("--report-sha256", required=True)
            if name == "compare-capture":
                cmd.add_argument("--capture", type=Path, required=True)
                cmd.add_argument("--capture-manifest-sha256", required=True)
        else:
            cmd.add_argument("--kit", type=Path, required=True)
            cmd.add_argument("--init", type=Path, required=True)
            cmd.add_argument("--init-sha256", required=True)
            if name == "prepare":
                cmd.add_argument("--board", type=Path, required=True)
            else:
                cmd.add_argument("--port", required=True)
                cmd.add_argument("--boot-sha256", required=True)
    args = cli.parse_args()
    try:
        geometry, expected, prefix, unchanged = reference(args)
        if args.action in ("compare", "compare-capture"):
            action = compare if args.action == "compare" else compare_capture
            result = action(args, geometry, expected, prefix)
            unchanged()
            print(result)
            return int(result in ("unknown", "ambiguous"))
        kit = args.kit
        m.check(kit.resolve() == kit)
        for path in (
            Path(__file__).resolve().parents[2],
            args.images,
            args.preserved,
            args.media,
            args.root,
            args.installer,
            args.init,
        ):
            m.check(
                not kit.is_relative_to(path.resolve())
                and not path.resolve().is_relative_to(kit)
            )
        # The measurement library calls its private one-use directory "root".
        attempt = Namespace(**{**vars(args), "root": kit})
        if args.action == "prepare":
            m.prepare(attempt, geometry, expected)
        else:
            m.check(bool(args.port and args.boot_sha256))
            m.observe(attempt, geometry, expected)
        return 0
    except (
        OSError,
        EOFError,
        ValueError,
        RuntimeError,
        m.InvalidTag,
        m.UnsupportedAlgorithm,
        termios.error,
        struct.error,
        subprocess.SubprocessError,
        zlib.error,
    ):
        print("Measurement unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
