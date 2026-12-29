# SPDX-License-Identifier: MIT
"""One intentional guarded userdata return with original boot. Never boots a device."""

from argparse import Namespace
import gzip
import json
import os
from pathlib import Path
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import zlib

import backup
from backup_pack import _verify_image, bounded
from continuity import _regular
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import installer
from installer import sha
import measure
from measure import check
import pack
import preserve
import receive
from state_spec import GUARD, parse
import stock_measure
import stock_return
import verify_backup

MARKER = b"FRICO_PHOENIX_STOCK_RECOVERY_V1\n"


def manifest(folder: Path, pin: str) -> bytes:
    raw = bounded(folder / "manifest.json", 4096)
    check(sha(raw).hex() == pin)
    return bytes.fromhex(json.loads(raw)["sha256"])


def operation(args: Namespace) -> tuple[stock_return.Prepared, bytes, bytes]:
    """The owner selects the closed backup independently of this observation."""
    geometry, context, prefix, stable = stock_measure.reference(args)
    spec = bounded(args.media / "state.spec", 256)
    state = parse(spec)
    check(state.prefix == prefix and sha(spec).hex() == args.state_spec_sha256)
    links = bytes.fromhex(args.links)
    check(sorted(links) == list(range(6)))
    evidence = bounded(args.report, 562)
    fields = measure.retained(args.report, args.report_sha256, geometry, context)
    check(sha(evidence).hex() == args.report_sha256 and fields["links"] == links)
    saved = args.preserved / "userdata.img"
    original = manifest(args.preserved, args.manifest_sha256)
    # Keep the independently selected files fixed through every contact.
    paths = [
        args.report,
        *(args.capture / n for n in ("manifest.json", "geometry.txt", "userdata.img")),
    ]

    def snapshot() -> list[tuple[int, int, int, int]]:
        return [
            (s.st_dev, s.st_ino, s.st_size, s.st_ctime_ns)
            for s in map(Path.lstat, paths)
        ]

    before = snapshot()

    def unchanged() -> None:
        stable()
        check(snapshot() == before)

    checkpoint = manifest(args.capture, args.capture_manifest_sha256)
    check(checkpoint != original)
    if fields["whole"] == original:
        verify_backup.verify(
            args.images,
            args.capture,
            installed_sha256=args.installed_sha256,
            geometry_sha256=args.geometry_sha256,
            manifest_sha256=args.capture_manifest_sha256,
        )
        check(
            stock_measure.compare(args, geometry, context, prefix) == "original bytes"
        )
        end = 0
    else:
        layout = (
            b"\x53\xef"
            + bytes.fromhex(state.identity)
            + struct.pack("<III", 2, prefix // 4096 - 1, 0)
        )
        check(
            fields["whole"] == checkpoint
            and fields["layout"] == sha(layout)
            and fields["page"] == sha(GUARD)
        )
        stock_measure.compare_capture(args, geometry, context, prefix)
        # A fresh stage has its own policy. Never promote an observed mixture.
        check(
            not stock_measure.matches(
                fields, args.media / "state.ext4", prefix, saved, prefix
            )
        )
        end = prefix
    table = installer.HEADER.pack(
        stock_return.PURPOSE, 0, end, sha(geometry), bytes(16)
    )
    with _regular(saved, preserve.CAPACITY) as source:
        table += b"".join(digest for digest, _ in stock_return.chunks(source, end))
    unchanged()
    prepared = stock_return.Prepared(table, evidence, original, end, saved, unchanged)
    plan = (
        stock_return.PURPOSE
        + original
        + checkpoint
        + links
        + struct.pack("<H", len(spec))
        + evidence
        + spec
        + table
    )
    return prepared, geometry, plan


def archive(args: Namespace, geometry: bytes, plan: bytes, key: bytes) -> bytes:
    binary = bounded(args.init, 4 << 20)
    check(len(key) == 32 and MARKER in binary and sha(binary).hex() == args.init_sha256)
    pack.verify_static_aarch64_elf("exec_4m", binary)
    entries = [CpioEntry(n, stat.S_IFDIR | 0o755) for n in ("dev", "proc", "sys")]
    entries.extend(
        [
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
            CpioEntry("init", stat.S_IFREG | 0o755, binary),
            CpioEntry("geometry.txt", stat.S_IFREG | 0o400, geometry),
            CpioEntry("stock.plan", stat.S_IFREG | 0o400, plan),
            CpioEntry("stock.key", stat.S_IFREG | 0o400, key),
        ]
    )
    return bytes(encode_cpio_newc(entries))


def run(args: Namespace) -> None:
    kit = args.kit
    check(kit.resolve() == kit)
    for path in (
        Path(__file__).resolve().parents[2],
        args.images,
        args.preserved,
        args.capture,
        args.media,
        args.installer,
        args.root,
        args.report,
        args.init,
    ):
        check(
            not kit.is_relative_to(path.resolve())
            and not path.resolve().is_relative_to(kit)
        )
    prepared, geometry, plan = operation(args)
    if args.action == "prepare":
        check(not os.path.lexists(kit))
        key = os.urandom(32)
        with tempfile.TemporaryDirectory(dir=kit.parent) as tmp:
            stage = Path(tmp)
            raw = archive(args, geometry, plan, key)
            ramdisk = gzip.compress(raw, compresslevel=6, mtime=0)
            (stage / "stock.key").write_bytes(key)
            (stage / "initramfs.gz").write_bytes(ramdisk)
            with measure.quiet_tools():
                pack.wrap_boot(stage, *pack.kernel_inputs(args.board, False), ramdisk)
            pin = sha(bounded(stage / "boot.img", 64 << 20)).hex()
            _verify_image(stage, pin, raw)
            prepared.unchanged()
            preserve._publish(stage, kit)
        print(
            "Prepared stock recovery image:",
            pin,
            "userdata bytes to replace:",
            prepared.end,
        )
        return

    receive._private(kit)
    key = bounded(kit / "stock.key", 32)
    _verify_image(kit, args.boot_sha256, archive(args, geometry, plan, key))
    prepared.unchanged()
    with (kit / "attempted").open("xb") as marker:
        os.fsync(marker.fileno())
    preserve._sync(kit)
    with backup.transition(args.port, recovery=True) as fd:
        os.set_blocking(fd, False)
        receipt = prepared.transfer(fd, key)
        if receipt is None:
            print(
                "Verified original equality; no write or delivery receipt", flush=True
            )
        else:
            print("Verified userdata return and host ACK:", receipt.hex(), flush=True)


def main() -> int:
    os.umask(0o077)
    cli = measure.Parser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="action", required=True)
    for action in ("prepare", "feed"):
        cmd = commands.add_parser(action, allow_abbrev=False)
        installer.stage_inputs(cmd)
        for name in ("capture", "report", "kit", "init"):
            cmd.add_argument("--" + name, type=Path, required=True)
        for name in (
            "capture-manifest-sha256",
            "report-sha256",
            "init-sha256",
            "links",
        ):
            cmd.add_argument("--" + name, required=True)
        if action == "prepare":
            cmd.add_argument("--board", type=Path, required=True)
        else:
            cmd.add_argument("--boot-sha256", required=True)
            cmd.add_argument("--port", required=True)
            cmd.add_argument(
                "--restore-original-userdata", action="store_true", required=True
            )
    args = cli.parse_args()
    try:
        run(args)
    except (
        OSError,
        EOFError,
        ValueError,
        RuntimeError,
        termios.error,
        struct.error,
        subprocess.SubprocessError,
        zlib.error,
    ):
        print(
            "Stock recovery stopped. Preserve evidence; do not retry automatically.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
