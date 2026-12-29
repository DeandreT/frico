# SPDX-License-Identifier: MIT
"""Prepare or contact one paired recovery RAM image. Never launch it."""

from argparse import Namespace
import gzip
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
from backup_pack import _verify_image, bounded, references
import final_boot
from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import installer
from installer import sha
import measure
from measure import check
import pack
import preserve
import receive
import whole_return

MARKER = b"FRICO_PHOENIX_PAIRED_RECOVERY_V1\n"
TAG = b"FRICO_PAIRED_V1\n"


@measure.quiet_tools()
def operation(
    args: Namespace,
) -> tuple[whole_return.Prepared | final_boot.Prepared, bytes, bytes]:
    links = bytes.fromhex(args.links)
    check(sorted(links) == list(range(6)))
    geometry, refs = references(
        args.images, args.geometry_sha256, args.installed_sha256
    )
    pins = final_boot.Evidence(
        geometry=args.geometry_sha256,
        installed=args.installed_sha256,
        manifest=args.manifest_sha256,
        spec=args.spec_sha256,
        final=args.final_sha256,
        links=links,
        stock_suffix=args.stock_suffix,
    )
    if args.operation == "userdata":
        op = whole_return.Operation(
            geometry=pins.geometry,
            installed=pins.installed,
            manifest=pins.manifest,
            spec=pins.spec,
            final=pins.final,
            measurement=args.report_sha256,
            links=links,
            cut=args.cut,
            stock_suffix=args.stock_suffix,
        )
        data = whole_return.prepare(
            args.images, args.preserved, args.media, args.frame, args.report, op
        )
        # prepare checked the protected request against the reconstructed
        # installation, including every byte beyond the canonical image.
        plan = (
            TAG
            + data.measurement[16:176]
            + b"U"
            + data.original
            + links
            + struct.pack("<H", len(data.context))
            + data.measurement
            + data.context
            + data.wire
        )
        return data, geometry, plan
    boot = final_boot.prepare(args.images, args.preserved, args.media, args.frame, pins)
    mode = b"C" if args.operation == "classify" else b"B"
    return boot, geometry, TAG + refs + mode + boot.operation


def archive(args: Namespace, geometry: bytes, plan: bytes, key: bytes) -> bytes:
    binary = bounded(args.init, 4 << 20)
    check(len(key) == 32 and len(plan) <= 1 << 20)
    check(MARKER in binary and sha(binary).hex() == args.init_sha256)
    pack.verify_static_aarch64_elf("exec_4m", binary)
    entries = [CpioEntry(n, stat.S_IFDIR | 0o755) for n in ("dev", "proc", "sys")]
    entries.extend(
        [
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, b"", 5, 1),
            CpioEntry("init", stat.S_IFREG | 0o755, binary),
            CpioEntry("geometry.txt", stat.S_IFREG | 0o400, geometry),
            CpioEntry("paired.plan", stat.S_IFREG | 0o400, plan),
            CpioEntry("paired.key", stat.S_IFREG | 0o400, key),
        ]
    )
    return bytes(encode_cpio_newc(entries))


def run(args: Namespace) -> None:
    kit: Path = args.kit
    check(kit.resolve() == kit)
    paths = [args.images, args.preserved, args.media, args.frame, args.init]
    if args.operation == "userdata":
        paths.append(args.report)
    for path in [Path(__file__).resolve().parents[2], *paths]:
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
            (stage / "paired.key").write_bytes(key)
            (stage / "initramfs.gz").write_bytes(ramdisk)
            with measure.quiet_tools():
                pack.wrap_boot(stage, *pack.kernel_inputs(args.board, False), ramdisk)
            pin = sha(bounded(stage / "boot.img", 64 << 20)).hex()
            _verify_image(stage, pin, raw)
            prepared.unchanged()
            preserve._publish(stage, kit)
        print("Prepared paired", args.operation, "image:", pin)
        return

    receive._private(kit)
    key = bounded(kit / "paired.key", 32)
    _verify_image(kit, args.boot_sha256, archive(args, geometry, plan, key))
    prepared.unchanged()
    with (kit / "attempted").open("xb") as marker:
        os.fsync(marker.fileno())
    preserve._sync(kit)
    with backup.transition(args.port, paired=True) as fd:
        os.set_blocking(fd, False)
        if isinstance(prepared, whole_return.Prepared):
            prepared.transfer_fd(fd, key)
            print(
                "Verified whole userdata and host ACK; RAM plan:",
                sha(plan).hex(),
                flush=True,
            )
        elif args.operation == "classify":
            nonce, _ = installer.authenticate(fd, key, plan, prepared.unchanged)
            state = installer.read(fd, 1, 7200)
            check(state in (b"P", b"O", b"?"))
            _, receipt = installer.authenticate(
                fd, key, plan + nonce + state, prepared.unchanged
            )
            installer.finish(fd, receipt)
            label = {b"P": "Paired", b"O": "Original", b"?": "Unknown"}[state]
            print(
                "Read-only classification:",
                label,
                "operation:",
                sha(prepared.operation).hex(),
                flush=True,
            )
            check(state != b"?")
        else:
            identity = prepared.transfer_fd(fd, key)
            print("Verified final boot and host ACK:", identity.hex(), flush=True)


def main() -> int:
    os.umask(0o077)
    cli = measure.Parser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="operation", required=True)
    for operation_name in ("userdata", "classify", "boot"):
        group = commands.add_parser(operation_name, allow_abbrev=False)
        actions = group.add_subparsers(dest="action", required=True)
        for action in ("prepare", "feed"):
            cmd = actions.add_parser(action, allow_abbrev=False)
            for name in ("images", "preserved", "media", "frame", "kit", "init"):
                cmd.add_argument("--" + name, type=Path, required=True)
            for name in ("geometry", "installed", "manifest", "spec", "final", "init"):
                cmd.add_argument("--" + name + "-sha256", required=True)
            cmd.add_argument("--links", required=True)
            cmd.add_argument("--stock-suffix", action="store_true")
            if operation_name == "userdata":
                cmd.add_argument("--report", type=Path, required=True)
                cmd.add_argument("--report-sha256", required=True)
                cmd.add_argument("--cut", type=int, required=True)
            if action == "prepare":
                cmd.add_argument("--board", type=Path, required=True)
            else:
                cmd.add_argument("--boot-sha256", required=True)
                cmd.add_argument("--port", required=True)
                if operation_name != "classify":
                    cmd.add_argument(
                        "--restore-original-" + operation_name,
                        action="store_true",
                        required=True,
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
            "Paired recovery stopped. Preserve evidence; do not retry or select normal boot.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
