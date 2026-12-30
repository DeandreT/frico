# SPDX-License-Identifier: MIT
"""Compare a native seatcheck with the Python verifier on synthetic files only."""

import gzip
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from seat_archive import inventory, verify

MODE = 0o100755
INIT = CpioEntry("init", MODE, b"base")
START = CpioEntry("guest-start", MODE, b"guest")
BOX = CpioEntry("busybox", MODE, b"guest")
BASE = encode_cpio_newc([INIT])
GUEST = encode_cpio_newc([START, BOX])


def joined(base: bytes, guest: bytes) -> bytes:
    return base + bytes(-len(base) % 512) + guest


def ordinary_guest(root: Path) -> bytes:
    for name in ("guest-start", "busybox"):
        path = root / name
        path.write_bytes(b"guest")
        path.chmod(0o755)
    return subprocess.run(
        ["cpio", "-0", "-o", "-H", "newc", "--owner=0:0"],
        input=b"guest-start\0busybox\0",
        cwd=root,
        check=True,
        capture_output=True,
        timeout=15,
    ).stdout


def main(binary: Path, root: Path) -> None:
    source, extra, final = (root / n for n in ("base.gz", "guest.cpio", "ram"))
    checked = 0

    def case(
        label: str,
        base: bytes = BASE,
        guest: bytes = GUEST,
        *,
        image: bytes | None = None,
        compressed: bytes | None = None,
        accept: bool = False,
        stricter: str | None = None,
    ) -> None:
        nonlocal checked
        source.write_bytes(
            gzip.compress(base, mtime=0) if compressed is None else compressed
        )
        extra.write_bytes(guest)
        final.write_bytes(joined(base, guest) if image is None else image)
        expected = {}
        try:
            files = verify(source, extra, final)
        except (ValueError, gzip.BadGzipFile, EOFError):
            if accept or stricter:
                raise AssertionError(f"{label}: unexpected Python refusal") from None
        else:
            if not (accept or stricter):
                raise AssertionError(f"{label}: unexpected Python acceptance")
            for side, raw, modes in zip(
                ("base", "guest"), (base, guest), files, strict=True
            ):
                stream = BytesIO(raw)
                inventory(stream)
                expected[side] = {
                    "end": stream.tell(),
                    "members": [{"name": n, "mode": m} for n, m in modes.items()],
                }
        result = subprocess.run(
            [binary, source, extra, final], capture_output=True, timeout=30, check=False
        )
        if accept:
            if (
                result.returncode
                or result.stderr
                or json.loads(result.stdout) != expected
            ):
                raise AssertionError(f"{label}: inventory mismatch: {result.stderr!r}")
        elif result.returncode != 1 or result.stdout or not result.stderr:
            raise AssertionError(
                f"{label}: expected clean refusal, got {result.returncode}"
            )
        if stricter and stricter.encode() not in result.stderr:
            raise AssertionError(f"{label}: wrong refusal: {result.stderr!r}")
        checked += 1

    case("ordinary GNU guest", guest=ordinary_guest(root), accept=True)
    case("unblocked guest", accept=True)
    case(
        "aligned base",
        encode_cpio_newc([CpioEntry("init", MODE, bytes(272))]),
        accept=True,
    )
    case(
        "multi-member",
        compressed=gzip.compress(BASE[:50]) + gzip.compress(BASE[50:]),
        accept=True,
    )
    case("zero tail", guest=GUEST + bytes(129), accept=True)
    names = [
        "",
        ".",
        "./init",
        "a//b",
        "a/./b",
        "x..",
        "é",
        "e\u0301",
        'x\n"',
        "x" * 4095,
    ]
    case(
        "exact names, modes and order",
        encode_cpio_newc(
            [
                INIT,
                CpioEntry("busybox", 0o120777, b"/bin/sh"),
                CpioEntry("dev/console", 0o20600, b"", 5, 1),
                CpioEntry("board.ext4", 0o100400, bytes(262145)),
            ]
        ),
        encode_cpio_newc([BOX, *[CpioEntry(n, 0o40755) for n in names], START]),
        accept=True,
    )
    image = joined(BASE, GUEST)
    for at in (0, len(BASE), 511, 512, len(image) - 1):
        case(
            f"changed byte {at}",
            image=image[:at] + bytes([image[at] ^ 1]) + image[at + 1 :],
        )
    case("displaced", image=image[:64] + GUEST + image[64:512])
    case("extra", image=image + b"\0")
    case("short", image=image[:-1])
    case("gzip CRC", compressed=gzip.compress(BASE)[:-8] + bytes(8))
    case("base trailer offset", BASE + bytes(4))
    case("guest tail", guest=GUEST + b"x")
    for end in (0, 5, 109, 111, 115, 117, 119, 120, len(BASE) - 1):
        case(f"short base {end}", BASE[:end])
    for end in (0, 6, 110, 122, 127, 130, 260, len(GUEST) - 1):
        case(f"short guest {end}", guest=GUEST[:end])
    for name in ("/root", "..", "a/../b", "x\0", "x\0y", "x" * 4096, "init", "busybox"):
        case(
            f"name {name[:10]!r}",
            guest=encode_cpio_newc([START, BOX, CpioEntry(name, MODE)]),
        )
    case("base duplicate", encode_cpio_newc([INIT, INIT]))
    case("missing init", encode_cpio_newc([]))
    for required in (START, BOX):
        case(f"only {required.path}", guest=encode_cpio_newc([required]))
    for mode in (0o755, 0o104755, 0o100754, 0o120755):
        case(f"init {mode}", encode_cpio_newc([CpioEntry("init", mode)]))
        case(
            f"guest {mode}", guest=encode_cpio_newc([START, CpioEntry("busybox", mode)])
        )
    for at, value in (
        (0, b"070702"),
        (14, b"z"),
        (54, b"ffffffff"),
        (94, b"00000000"),
        (110, b"\xff"),
        (114, b"x"),
        (120 + 54, b"00000001"),
    ):
        case(f"field {at}", BASE[:at] + value + BASE[at + len(value) :])
    # Python ignores unused header fields and seeks over internal alignment.
    for at in (6, 109, 115, len(BASE) - 1):
        case(
            f"strict base {at}",
            BASE[:at] + b"x" + BASE[at + 1 :],
            stricter="Base invalid or over-limit newc",
        )
    case(
        "nonzero checksum",
        BASE[:109] + b"1" + BASE[110:],
        stricter="Base invalid or over-limit newc",
    )
    case(
        "data alignment",
        guest=GUEST[:129] + b"x" + GUEST[130:],
        stricter="Guest invalid or over-limit newc",
    )
    print(f"Checked {checked} generated seat archive cases")


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        main(Path(sys.argv[1]).resolve(strict=True), Path(folder))
