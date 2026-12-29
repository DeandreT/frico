# SPDX-License-Identifier: MIT
"""Private, one-use RAM measurements. No device selection by the guest."""

import argparse
from collections.abc import Generator
from contextlib import ExitStack, contextmanager, redirect_stderr, redirect_stdout
import gzip
from hashlib import sha256
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import termios
import time
from typing import NoReturn

import backup
import backup_pack
from backup_receive import validate
from continuity import _exact, _regular
from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm  # ty: ignore[import-not-found]
import pack
from preservation_transport import send
import preserve
import receive
from restore import restore_plan
from state_spec import GUARD, StateSpec, parse

START = b"FRICO_MEASURE_V1\n"
MARKER = b"FRICO_PHOENIX_MEASURE_INIT_V1\n"
PLAN = "measure.plan"
BLOCK = 4 << 20
PAGE = 4096
HEADER = struct.Struct("<4s32s32s6sQ")
FIELDS = ("whole", "layout", "header", "prefix", "restored", "survivor", "page", "tail")
SIZE = HEADER.size + 32 * len(FIELDS)


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.exit(2, "Invalid measurement arguments\n")


@contextmanager
def quiet_tools() -> Generator[None, None, None]:
    """Scope Python output and inherited child descriptors to this CLI call."""
    with open(os.devnull, "w") as sink, ExitStack() as stack:
        for fd in (1, 2):
            saved = os.dup(fd)
            stack.callback(os.close, saved)
            stack.callback(os.dup2, saved, fd)
            os.dup2(sink.fileno(), fd)
        with redirect_stdout(sink), redirect_stderr(sink):
            yield


def check(ok: bool) -> None:
    if not ok:
        raise ValueError("measurement refused")


@quiet_tools()
def paired_references(args: argparse.Namespace) -> tuple[bytes, bytes, StateSpec]:
    """Reconstruct the full installed boot and original companion pins."""
    geometry, pins = backup_pack.references(
        args.images, args.geometry_sha256, args.installed_sha256
    )
    spec = backup_pack.bounded(args.media / "state.spec", 256)
    state = parse(spec)
    prefix = state.prefix
    if prefix is None or sha256(spec).hexdigest() != args.spec_sha256:
        raise ValueError("expected pinned guarded state")
    check(0 < prefix < preserve.CAPACITY and prefix % BLOCK == 0)
    # Reconstruct the exact final installation plan and check its receipt.
    # Both modes require the same full boot context. Only the install plan differs.
    stock_suffix = getattr(args, "stock_suffix", False)
    check(isinstance(stock_suffix, bool))
    stock = restore_plan(
        args.images,
        args.installed_sha256,
        args.media,
        args.final_sha256,
        root=args.frame,
        state_spec_sha256=args.spec_sha256,
        stock_suffix=stock_suffix,
    )
    context = stock[-len(spec) - 128 : -len(spec)]
    check(
        stock.startswith(b"FRICOR02") and stock.endswith(spec) and len(context) == 128
    )
    check(context[32:] == b"".join(pins[i + 8 : i + 40] for i in (40, 80, 120)))
    return geometry, pins[:8] + context[:32] + pins[40:], state


def reference(args: argparse.Namespace) -> tuple[bytes, bytes, bytes]:
    geometry, expected, state = paired_references(args)
    prefix = state.prefix
    if prefix is None or not 0 < args.cut < prefix or args.cut % BLOCK:
        raise ValueError("measurement refused")
    binding = sha256()
    for pin in (
        args.geometry_sha256,
        args.installed_sha256,
        args.manifest_sha256,
        args.spec_sha256,
        args.final_sha256,
    ):
        raw = bytes.fromhex(pin)
        check(len(raw) == 32 and raw.hex() == pin)
        binding.update(raw)
    layout = (
        b"\x53\xef"
        + bytes.fromhex(state.identity)
        + struct.pack("<III", 2, prefix // PAGE - 1, 0)
    )
    return (
        geometry,
        expected + struct.pack("<QQ", prefix, args.cut) + binding.digest(),
        sha256(layout).digest(),
    )


def archive(
    args: argparse.Namespace, root: Path, geometry: bytes, plan: bytes
) -> bytes:
    check(len(plan) == 224)
    validate(geometry, plan[:176])
    return backup_pack._ram_archive(
        root, args.init, args.init_sha256, geometry, PLAN, plan, MARKER, START
    )


@quiet_tools()
def prepare(args: argparse.Namespace, geometry: bytes, expected: bytes) -> None:
    check(not os.path.lexists(args.root))
    kernel, dtb = pack.kernel_inputs(args.board, False)
    plan = os.urandom(16) + expected
    with tempfile.TemporaryDirectory(dir=args.root.parent) as tmp:
        root = Path(tmp)
        receive.prepare(root)
        raw = archive(args, root, geometry, plan)
        ramdisk = gzip.compress(raw, compresslevel=6, mtime=0)
        (root / PLAN).write_bytes(plan)
        (root / "initramfs.gz").write_bytes(ramdisk)
        pack.wrap_boot(root, kernel, dtb, ramdisk)
        preserve._publish(root, args.root)


def decode(report: bytes, plan: bytes, geometry: bytes) -> dict[str, bytes]:
    check(len(report) == SIZE and len(plan) == 224)
    magic, request, layout, links, total = HEADER.unpack_from(report)
    check(magic == b"MSR1" and request == sha256(plan).digest())
    check(layout == sha256(geometry).digest() and total == preserve.CAPACITY)
    check(sorted(links) == list(range(6)))
    data = report[HEADER.size :]
    result = {name: data[i * 32 : i * 32 + 32] for i, name in enumerate(FIELDS)}
    return {**result, "links": links}


def exchange(fd: int, root: Path, plan: bytes, geometry: bytes) -> bytes:
    key = receive.load_recipient(root)
    os.set_blocking(fd, False)
    start = time.monotonic()
    send(fd, START, start + 60)
    read = receive._records(fd, key, start + 7200, paced=False, idle=7200)
    report = read()
    decode(report, plan, geometry)
    check(read() == b"complete")
    # A delivery acknowledgment has no bearing on storage or authorization.
    try:
        send(fd, b".", min(start + 7200, time.monotonic() + 15))
    except OSError:
        pass
    return report


def observe(args: argparse.Namespace, geometry: bytes, expected: bytes) -> None:
    root = args.root
    receive._private(root)
    plan = backup_pack.bounded(root / PLAN, 224)
    check(plan[16:] == expected and not os.path.lexists(root / "observation"))
    with quiet_tools():
        raw = archive(args, root, geometry, plan)
        backup_pack._verify_image(root, args.boot_sha256, raw)
    with (root / "attempted").open("xb") as f:
        os.fsync(f.fileno())
    preserve._sync(root)
    with backup.transition(args.port, measurement=True) as fd:
        report = exchange(fd, root, plan, geometry)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp)
        with (stage / "measurement.bin").open("xb") as out:
            out.write(plan + report)
            out.flush()
            os.fchmod(out.fileno(), 0o400)
            os.fsync(out.fileno())
        preserve._publish(stage, root / "observation")


def retained(
    path: Path, pin: str, geometry: bytes, expected: bytes
) -> dict[str, bytes]:
    receive._private(path)
    raw = backup_pack.bounded(path, 224 + SIZE)
    check(sha256(raw).hexdigest() == pin and raw[16:224] == expected)
    validate(geometry, raw[:176])
    return decode(raw[224:], raw[:224], geometry)


def original(path: Path, prefix: int, cut: int) -> dict[str, bytes]:
    # One bounded pass. A range can start or finish inside a record.
    spans = {
        "whole": (0, preserve.CAPACITY),
        "header": (1024, 2048),
        "restored": (0, cut),
        "page": (prefix - PAGE, prefix),
        "tail": (prefix, preserve.CAPACITY),
    }
    hashes = {name: sha256() for name in spans}
    with _regular(path, preserve.CAPACITY) as stream:
        at = 0
        while at < preserve.CAPACITY:
            size = min(receive.CHUNK, preserve.CAPACITY - at)
            data = stream.read(size)
            check(len(data) == size)
            for name, (lo, hi) in spans.items():
                if lo < at + size and hi > at:
                    hashes[name].update(data[max(0, lo - at) : hi - at])
            at += size
        check(not stream.read(1))
    return {name: h.digest() for name, h in hashes.items()}


def classify(
    now: dict[str, bytes],
    saved: dict[str, bytes],
    layout: bytes,
    prior: dict[str, bytes] | None,
) -> str:
    def guarded(row: dict[str, bytes]) -> bool:
        return (
            row["layout"] == layout
            and row["page"] == sha256(GUARD).digest()
            and row["tail"] == saved["tail"]
        )

    if prior is not None:
        check(guarded(prior) and prior["links"] == now["links"])
    if now["whole"] == saved["whole"]:
        check(all(now[k] == v for k, v in saved.items()))
        return "original bytes"
    if guarded(now):
        return "guarded layout and original tail"
    if (
        prior is not None
        and prior["header"] != saved["header"]
        and now["header"] == saved["header"]
        and now["layout"] != layout
        and now["restored"] == saved["restored"]
        and now["page"] == sha256(b"X" * PAGE).digest()
        and now["tail"] == saved["tail"]
        and now["survivor"] == prior["survivor"]
    ):
        return "candidate boundary bytes"
    return "unknown"


def compare(
    args: argparse.Namespace, geometry: bytes, expected: bytes, layout: bytes
) -> str:
    now = retained(args.report, args.report_sha256, geometry, expected)
    check((args.prior is None) == (args.prior_sha256 is None))
    prior = (
        None
        if args.prior is None
        else retained(args.prior, args.prior_sha256, geometry, expected)
    )
    # Bind the range digests to the very same pass as the saved manifest.
    # reference() already checked the installed images and exact geometry.
    receive._private(args.preserved)
    _exact(args.preserved / "geometry.txt", geometry, args.geometry_sha256)
    prefix, cut = struct.unpack_from("<QQ", expected, 160)
    saved = original(args.preserved / "userdata.img", prefix, cut)
    manifest = json.dumps(
        {
            "role": "userdata",
            "bytes": preserve.CAPACITY,
            "sha256": saved["whole"].hex(),
            "geometry_sha256": args.geometry_sha256,
        },
        sort_keys=True,
    ).encode()
    _exact(args.preserved / "manifest.json", manifest, args.manifest_sha256)
    return classify(now, saved, layout, prior)


def main() -> int:
    os.umask(0o077)
    cli = Parser(prog="measure.py", description=__doc__, allow_abbrev=False)
    common = Parser(add_help=False, allow_abbrev=False)
    for name in ("images", "media", "frame"):
        common.add_argument("--" + name, type=Path, required=True)
    for name in ("geometry", "installed", "manifest", "spec", "final"):
        common.add_argument("--" + name + "-sha256", required=True)
    common.add_argument("--cut", type=int, required=True)
    common.add_argument(
        "--stock-suffix",
        action="store_true",
        help="use the retained full-partition installation record from boot_update.py",
    )
    commands = cli.add_subparsers(dest="action", required=True)
    for name in ("prepare", "observe", "compare"):
        cmd = commands.add_parser(name, parents=[common], allow_abbrev=False)
        if name == "compare":
            cmd.add_argument("--report", type=Path, required=True)
            cmd.add_argument("--report-sha256", required=True)
            cmd.add_argument("--preserved", type=Path, required=True)
            cmd.add_argument("--prior", type=Path)
            cmd.add_argument("--prior-sha256")
        else:
            cmd.add_argument("--root", type=Path, required=True)
            cmd.add_argument("--init", type=Path, required=True)
            cmd.add_argument("--init-sha256", required=True)
            if name == "prepare":
                cmd.add_argument("--board", type=Path, required=True)
            else:
                cmd.add_argument("--port", required=True)
                cmd.add_argument("--boot-sha256", required=True)
    args = cli.parse_args()
    try:
        geometry, expected, layout = reference(args)
        if args.action == "compare":
            result = compare(args, geometry, expected, layout)
            print(result)
            return int(result == "unknown")
        root = args.root
        check(root.resolve() == root)
        for path in (
            Path(__file__).resolve().parents[2],
            args.images,
            args.media,
            args.frame,
            args.init,
        ):
            check(
                not root.is_relative_to(path.resolve())
                and not path.resolve().is_relative_to(root)
            )
        if args.action == "prepare":
            prepare(args, geometry, expected)
        else:
            check(bool(args.port and args.boot_sha256))
            observe(args, geometry, expected)
        return 0
    except (
        OSError,
        EOFError,
        ValueError,
        RuntimeError,
        InvalidTag,
        UnsupportedAlgorithm,
        termios.error,
        struct.error,
        subprocess.SubprocessError,
    ):
        print("Measurement unavailable", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
