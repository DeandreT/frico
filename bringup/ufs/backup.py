# SPDX-License-Identifier: MIT
"""Prepare or receive a single dedicated Phoenix RAM backup. No boot command."""

import argparse
from collections.abc import Generator, Sequence
from contextlib import contextmanager
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import termios
import tty

import backup_pack
from backup_receive import Result, capture
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm  # ty: ignore[import-not-found]
import preserve
import root_acm
import wait_root


@contextmanager
def transition(
    port: str,
    *,
    measurement: bool = False,
    recovery: bool = False,
    paired: bool = False,
) -> Generator[int, None, None]:
    try:
        device = root_acm.direct_device(port)
    except FileNotFoundError:
        pass
    else:
        if not wait_root._fastboot(device):
            raise ValueError("start before the RAM boot")
    profile = (
        "paired recovery"
        if paired
        else "stock recovery"
        if recovery
        else "measurement"
        if measurement
        else "backup"
    )
    print(f"Waiting for dedicated {profile} transition", flush=True)
    with wait_root.wait_root(port, 300) as fd:
        tty.setraw(fd, termios.TCSANOW)
        attrs = termios.tcgetattr(fd)
        attrs[0] &= ~(termios.IXOFF | termios.IXANY)
        attrs[2] &= ~termios.CRTSCTS
        termios.tcsetattr(fd, termios.TCSANOW, attrs)
        actual = termios.tcgetattr(fd)
        if (
            actual[:4] != attrs[:4]
            or actual[2] & termios.CSIZE != termios.CS8
            or actual[2] & (termios.PARENB | termios.CRTSCTS)
            or actual[0]
            & (termios.IXON | termios.IXOFF | termios.ICRNL | termios.ISTRIP)
            or actual[1] & termios.OPOST
            or actual[3]
            & (termios.ECHO | termios.ICANON | termios.ISIG | termios.IEXTEN)
            or actual[6][termios.VMIN] != 1
            or actual[6][termios.VTIME] != 0
        ):
            raise ValueError("raw ACM settings refused")
        yield fd


def publish(root: Path, result: Result) -> None:
    """Keep this source observation outside the immutable verified backup."""
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp)
        for name, data in (
            ("capture.bin", result.observation),
            ("manifest.sha256", result.manifest_pin.encode() + b"\n"),
            (
                "receipt",
                b"queued_only\n" if result.receipt_queued else b"send_failed\n",
            ),
        ):
            with (stage / name).open("xb") as f:
                f.write(data)
                f.flush()
                os.fchmod(f.fileno(), 0o400)
                os.fsync(f.fileno())
        preserve._publish(stage, root / "observation")


def main(argv: Sequence[str] | None = None) -> int:
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="action", required=True)
    prepare = commands.add_parser("prepare", allow_abbrev=False)
    receive = commands.add_parser("receive", allow_abbrev=False)
    for cmd in (prepare, receive):
        for name in ("root", "images", "init"):
            cmd.add_argument("--" + name, type=Path, required=True)
        for name in ("init", "installed", "geometry"):
            cmd.add_argument("--" + name + "-sha256", required=True)
    prepare.add_argument("--board", type=Path, required=True)
    receive.add_argument("--port", required=True)
    receive.add_argument("--boot-sha256", required=True)
    receive.add_argument(
        "--output",
        type=Path,
        help="separate existing private directory for received files",
    )
    receive.add_argument("--publish-observation", action="store_true")
    args = cli.parse_args(argv)
    root: Path = args.root
    try:
        if (
            root.resolve() != root
            or root.is_relative_to(Path(__file__).resolve().parents[2])
            or root.is_relative_to(args.images.resolve())
            or args.images.resolve().is_relative_to(root)
        ):
            raise ValueError("use separate private directories outside the checkout")
        geometry, pins = backup_pack.references(
            args.images, args.geometry_sha256, args.installed_sha256
        )
        if args.action == "prepare":
            backup_pack.prepare(
                root, args.board, args.init, args.init_sha256, geometry, pins
            )
            return 0
        plan = backup_pack.verify(
            root, args.boot_sha256, args.init, args.init_sha256, geometry, pins
        )
        output: Path | None = args.output
        if output is not None:
            images = args.images.resolve()
            if output.is_relative_to(images) or images.is_relative_to(output):
                raise ValueError("output overlaps reference images")
        result = capture(
            root, geometry, plan, lambda: transition(args.port), output=output
        )
    except (
        OSError,
        EOFError,
        termios.error,
        ValueError,
        RuntimeError,
        InvalidTag,
        UnsupportedAlgorithm,
        struct.error,
        subprocess.SubprocessError,
    ) as exc:
        print(
            f"Backup {args.action} unverified ({type(exc).__name__})", file=sys.stderr
        )
        return 1
    print(
        "Verified local backup; retain manifest SHA-256 privately:", result.manifest_pin
    )
    print("Receipt:", "queued only" if result.receipt_queued else "send failed")
    if args.publish_observation:
        try:
            publish(output if output is not None else root, result)
        except OSError:
            print(
                "Observation publication unconfirmed; keep verified backup",
                file=sys.stderr,
            )
            return 2
        print("Source observation published; continuity unverified")
    return 0 if result.receipt_queued else 2


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
