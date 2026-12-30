# SPDX-License-Identifier: MIT
"""Compare permanentcheck with Frico's producer and inventory on generated data."""

from dataclasses import replace
import gzip
from io import BytesIO
import json
from pathlib import Path
import subprocess
import sys

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
import pack
from seat_archive import inventory
from state_spec import StateSpec

GUARD = b"FRICO_STATE_V2 guard verified"
INIT = b"\xff" + pack.PERMANENT_MARKER + b"\x00" + GUARD
SERVICE = "private/usr/lib/systemd/user/frico-steam-update.service"
HELPER = "private/usr/local/bin/frico-steam-update"
DISPLAY = b"FRICO_DISPLAY_RAM_V1\n"
DISPLAY_HELPER = "private/usr/lib/frico/display-test"
ROOT = bytes(4096)
# Linux FS_IOC_MEASURE_VERITY for a single zero block.
MEASUREMENT = "babc284ee4ffe7f449377fbf6692715b43aec7bc39c094a95878904d34bac97e"


def profile(binary: bytes, additions: list[CpioEntry]) -> list[CpioEntry]:
    entries = pack.entries(None, []) + additions
    pack.require_guarded_init(binary)
    pack.permanent_profile(entries, binary, True)
    pack.display_profile(entries, None, binary, volatile_frame=False)
    state = StateSpec("a" * 32, MEASUREMENT, 8192).encode()
    return [
        *entries,
        CpioEntry("state.spec", 0o100400, state),
        CpioEntry("init", 0o100755, binary),
        CpioEntry("board.ext4", 0o100400, bytes(4096)),
        CpioEntry(
            "root.spec",
            0o100400,
            f"btrfs\n{len(ROOT)}\n{pack.digest(ROOT)}\n5\n".encode(),
        ),
    ]


def main(exe: Path) -> None:
    count = 0

    def run(
        data: bytes, expected: list[CpioEntry] | None = None, reason: bytes = b""
    ) -> None:
        nonlocal count
        count += 1
        result = subprocess.run(
            [exe], input=data, capture_output=True, check=False, timeout=30
        )
        if expected is None:
            if (
                result.returncode != 1
                or result.stdout
                or not result.stderr
                or reason not in result.stderr
            ):
                raise AssertionError(
                    f"case {count}: expected refusal {reason!r}, got {result.returncode} {result.stderr!r}"
                )
            return
        archive = BytesIO(gzip.decompress(data))
        modes = inventory(archive)
        members = [
            {"name": e.path, "mode": e.mode, "length": len(e.data)} for e in expected
        ]
        if (
            list(modes.items()) != [(e.path, e.mode) for e in expected]
            or archive.read()
        ):
            raise AssertionError("generated fixture disagrees with Python inventory")
        if (
            result.returncode
            or result.stderr
            or json.loads(result.stdout) != {"members": members, "end": archive.tell()}
        ):
            raise AssertionError(f"case {count}: inventory mismatch {result.stderr!r}")

    def reject(raw: bytes, reason: bytes = b"") -> None:
        run(gzip.compress(raw, mtime=0), reason=reason)

    def malformed(data: bytes, *, skipped_by_python: bool = False) -> None:
        stream = BytesIO(data)
        try:
            inventory(stream)
        except ValueError:
            accepted = False
        else:
            accepted = stream.tell() == len(data)
        if accepted != skipped_by_python:
            raise AssertionError(
                f"unexpected Python inventory verdict at case {count + 1}"
            )
        reject(data)

    entries = profile(INIT, [])
    raw = encode_cpio_newc(entries)
    encoded = gzip.compress(raw, compresslevel=6, mtime=0)
    run(encoded, entries)
    pin = pack.digest(ROOT).encode()
    for record in (
        b"ext4\n4096\n" + pin + b"\n5\n",
        b"btrfs\n4096\n" + pin + b"\n6\n",
        b"btrfs\n4096\n" + pin + b"\n05\n",
        b"btrfs\n4096\n" + pin + b"\n5",
        b"btrfs\n4096\n" + pin + b"\n5\nextra\n",
        b"btrfs\r\n4096\r\n" + pin + b"\r\n5\r\n",
        *(
            b"btrfs\n4096\n" + bad + b"\n5\n"
            for bad in (pin.upper(), pin[:-1], b"g" * 64, b"\xff" * 64)
        ),
        *(
            b"btrfs\n" + size + b"\n" + pin + b"\n5\n"
            for size in (
                b"0",
                b"4097",
                b"+4096",
                b"04096",
                b"6442455040",
                b"18446744073709551616",
            )
        ),
    ):
        invalid = [
            replace(e, data=record) if e.path == "root.spec" else e for e in entries
        ]
        reject(encode_cpio_newc(invalid), b"invalid root specification")
    run(gzip.compress(raw[:127]) + gzip.compress(raw[127:]), entries)
    run(gzip.compress(raw, compresslevel=0) + bytes(8), entries)
    extra = [
        CpioEntry(SERVICE, 0o100644, b"unit"),
        CpioEntry(HELPER, 0o100755, b"helper"),
        CpioEntry("lib", 0o120777, b"private/usr/lib"),
        CpioEntry("private/é", 0o100644, b""),
        CpioEntry("private/e\u0301", 0o100644, b"\xff"),
        CpioEntry("x" * 4095, 0o100644, pack.TRIAL_MARKER),
    ]
    extended = profile(INIT, extra)
    run(gzip.compress(encode_cpio_newc(extended)), extended)
    near = profile(
        INIT + DISPLAY[:-1],
        [
            CpioEntry(DISPLAY_HELPER + ".bak", 0o100755, DISPLAY),
            CpioEntry("private/other/display-test", 0o100755),
            CpioEntry("private/frico-display-test-extra.service", 0o100644),
            CpioEntry("private/xfrico-display-test.service", 0o100644),
        ],
    )
    run(gzip.compress(encode_cpio_newc(near)), near)
    # Same lengths and metadata, different ordinary bytes: no integrity claim.
    changed = [
        replace(e, data=b"x" * len(e.data)) if e.path == "board.ext4" else e
        for e in entries
    ]
    run(gzip.compress(encode_cpio_newc(changed)), entries)

    for binary, additions in (
        (GUARD, []),
        (pack.PERMANENT_MARKER, []),
        (INIT + pack.TRIAL_MARKER, []),
        (INIT + DISPLAY + b"\0", []),
        (INIT, [CpioEntry(DISPLAY_HELPER, 0o100755)]),
        (INIT, [CpioEntry("private/etc/frico-display-test.timer.d/a", 0o100644)]),
        (INIT, [extra[0]]),
        (INIT, [CpioEntry("private/bin/root-status", 0o100755)]),
        (INIT, [CpioEntry("private/frico-root-status.service.d/a", 0o100644)]),
    ):
        try:
            profile(binary, additions)
        except ValueError:
            bad = [replace(e, data=binary) if e.path == "init" else e for e in entries]
            reject(encode_cpio_newc(bad + additions))
        else:
            raise AssertionError("expected the Python profile to refuse")

    for name in (
        "init",
        "permanent-return.spec",
        "state.spec",
        "root.spec",
        "board.ext4",
    ):
        item = next(e for e in entries if e.path == name)
        rest = [e for e in entries if e != item]
        reject(encode_cpio_newc(rest), b"missing")
        reject(encode_cpio_newc(entries + [item]), b"duplicate")
        reject(
            encode_cpio_newc(rest + [replace(item, mode=item.mode | 0o4000)]),
            b"wrong mode",
        )
        reject(encode_cpio_newc(rest + [replace(item, data=b"")]), b"wrong length")
    for name, data in (
        ("permanent-return.spec", pack.PERMANENT_MARKER + b"\0"),
        ("permanent-return.spec", pack.PERMANENT_MARKER[:-1] + b"!"),
        ("init", INIT.ljust(4 * 1024 * 1024 + 1, b"x")),
        ("state.spec", bytes(257)),
    ):
        reject(
            encode_cpio_newc(
                [replace(e, data=data) if e.path == name else e for e in entries]
            )
        )
    for name in (
        "",
        "/x",
        "x/..",
        "x//y",
        "./init",
        "init/",
        "x\0y",
        "x" * 4096,
        "installed-trial.spec",
        "display-test.spec",
    ):
        reject(encode_cpio_newc(entries + [CpioEntry(name, 0o100644)]))
    for cut in (0, 5, 109, 110, 112, 114, len(raw) - 124, len(raw) - 1):
        malformed(raw[:cut])
    for suffix in (b"\0", b"x", raw):
        malformed(raw + suffix)
    # The first entry is "dev"; its four name bytes precede two alignment bytes.
    for offset, value in (
        (0, b"070702"),
        (6, b"z"),
        (54, b"ffffffff"),
        (94, b"00000000"),
        (109, b"1"),
        (110, b"\xff"),
        (113, b"x"),
        (114, b"x"),
        (len(raw) - 124 + 54, b"00000001"),
        (len(raw) - 1, b"x"),
    ):
        malformed(
            raw[:offset] + value + raw[offset + len(value) :],
            skipped_by_python=offset in (6, 109, 114, len(raw) - 1),
        )
    run(encoded[:-1])
    run(encoded[:-8] + bytes(8))
    print(f"Checked {count} synthetic permanent inventory cases")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
