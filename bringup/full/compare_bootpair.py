# SPDX-License-Identifier: MIT
"""Exercise bootpair on disposable Phoenix v2 containers with synthetic payloads."""

from dataclasses import replace
import gzip
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

from compare_permanent import INIT, ROOT, profile
from frico_vm.initramfs import encode_cpio_newc
import pack
from provision import embedded, file_hash
from state_spec import StateSpec
from storage import reuse, verity_digest

PAGE = 4096


def main(exe: Path, root: Path) -> None:
    boot, companion = root / "boot.img", root / "initramfs.gz"
    entries = profile(INIT, [])
    state = next(e for e in entries if e.path == "state.spec")
    raw = encode_cpio_newc(entries)
    zipped = gzip.compress(raw, mtime=0)
    count = 0

    def check(reason: bytes | None = None, *, frame: Path | None = None) -> None:
        nonlocal count
        count += 1
        args = [exe, boot, companion]
        if frame is not None:
            args.append(frame)
        result = subprocess.run(args, capture_output=True, timeout=15, check=False)
        if reason is None:
            expected = f"permanent archive: {len(entries)} entries\n".encode()
            if result.returncode or result.stderr or result.stdout != expected:
                raise AssertionError(
                    f"case {count}: expected count only, got {result.stderr!r}"
                )
        elif result.returncode != 1 or result.stdout or reason not in result.stderr:
            raise AssertionError(
                f"case {count}: expected {reason!r}, got {result.stderr!r}"
            )

    def wrap(data: bytes, kernel: int = 17, dtb: int = 9) -> bytes:
        companion.write_bytes(data)
        pack.wrap_boot(root, b"K" * kernel, b"D" * dtb, data)
        return boot.read_bytes()

    def provision_refuses() -> None:
        try:
            embedded(root, "state.spec")
        except ValueError:
            return
        raise AssertionError("expected provision to reject the generated pair")

    # Gzip permits zero padding. Include exact and just-over-page boundaries
    # for all three sections without requiring a bootable kernel or DTB.
    for n in (PAGE - 1, PAGE, PAGE + 1):
        wrap(zipped.ljust(n, b"\0"), n, n)
        if embedded(root, "state.spec") != state.data or embedded(root, "init") != INIT:
            raise AssertionError("producer and provision disagree")
        check()

    image = wrap(zipped)
    check()
    frame = root / "frame.btrfs"
    frame.write_bytes(ROOT)
    check(frame=frame)
    start = 2 * PAGE
    # A changed gzip timestamp still expands to an identical archive.
    other = gzip.compress(raw, mtime=1)
    if len(other) != len(zipped) or other == zipped or gzip.decompress(other) != raw:
        raise AssertionError("expected distinct, equal-size gzip representations")
    for replacement in (other, zipped[:-1], zipped + b"\0"):
        companion.write_bytes(replacement)
        provision_refuses()
        check(b"compressed ramdisk differs")
    companion.write_bytes(zipped)
    boot.write_bytes(image[:start] + other + image[start + len(other) :])
    provision_refuses()
    check(b"compressed ramdisk differs")

    for end in (
        0,
        43,
        1659,
        PAGE - 1,
        PAGE,
        start - 1,
        start + len(zipped) - 1,
        3 * PAGE,
        len(image) - 1,
    ):
        boot.write_bytes(image[:end])
        check(b"header" if end < PAGE else b"extent")
    for extra in (b"\0", bytes(PAGE)):
        boot.write_bytes(image + extra)
        provision_refuses()
        check(b"extent")
    for field in (8, 16, 1648):
        for size in (0, 0xFFFFFFFE, 0xFFFFFFFF):
            changed = bytearray(image)
            struct.pack_into("<I", changed, field, size)
            boot.write_bytes(changed)
            provision_refuses()
            check(b"extent")
    # Includes the high halves of both 64-bit fields. Provision checks only
    # a subset of the producer's fixed header and ignores page fill.
    for at in (
        0,
        12,
        20,
        24,
        28,
        32,
        36,
        40,
        44,
        48,
        64,
        575,
        596,
        608,
        1632,
        1636,
        1640,
        1644,
        1652,
        1656,
    ):
        changed = bytearray(image)
        changed[at] ^= 1
        boot.write_bytes(changed)
        check(b"header")
    for at in (
        1660,
        PAGE - 1,
        PAGE + 17,
        start + len(zipped),
        3 * PAGE + 9,
        len(image) - 1,
    ):
        changed = bytearray(image)
        changed[at] = 1
        boot.write_bytes(changed)
        check(b"padding")

    # Matching bytes alone cannot establish that this is a permanent archive.
    wrap(zipped[:-8] + bytes(8))
    check(b"gzip")
    wrap(gzip.compress(raw[:-1], mtime=0))
    check(b"permanent archive")
    legacy = b"a" * 32 + b"\n" + b"b" * 64 + b"\n"
    bad = [replace(e, data=legacy) if e == state else e for e in entries]
    wrap(gzip.compress(encode_cpio_newc(bad), mtime=0))
    if embedded(root, "state.spec") != legacy:
        raise AssertionError("expected embedded legacy fixture")
    check(b"permanent archive")

    def bind(pin: str, measurement: str) -> None:
        fields = {
            "root.spec": f"btrfs\n{frame.stat().st_size}\n{pin}\n5\n".encode(),
            "state.spec": StateSpec("a" * 32, measurement, 8192).encode(),
        }
        bound = [replace(e, data=fields.get(e.path, e.data)) for e in entries]
        wrap(gzip.compress(encode_cpio_newc(bound), mtime=0))
        for name, expected in fields.items():
            if embedded(root, name) != expected:
                raise AssertionError("provision recovered a different specification")

    # Exercise multiple reads, including a partial last chunk.
    data = bytes(range(256)) * 8192 + bytes(PAGE)
    frame.write_bytes(data)
    bind(file_hash(frame), verity_digest(frame))
    spec = embedded(root, "root.spec")
    check()
    check(frame=frame)
    for other in (data[:-1] + b"x", data[:-PAGE], data + bytes(PAGE)):
        frame.write_bytes(other)
        if f"btrfs\n{frame.stat().st_size}\n{file_hash(frame)}\n5\n".encode() == spec:
            raise AssertionError("expected a different root binding")
        check(b"supplied root does not match", frame=frame)

    # One more leaf after a full level needs a padded singleton sibling.
    # Use the same generated block pattern as the Linux kernel vectors.
    for blocks in (1, 2, 127, 128, 129, 16383, 16384, 16385):
        with frame.open("wb") as out:
            for index in range(blocks):
                out.write(struct.pack("<I", index) * (PAGE // 4))
        pin = file_hash(frame)
        measurement = verity_digest(frame)
        bind(pin, measurement)
        check(frame=frame)

    # Each field individually remains canonical. Without the file neither
    # disagreement is observable. With it both comparisons must run.
    bind(pin, pin)
    check()
    check(b"supplied root does not match", frame=frame)
    record = root / "state.spec"
    record.write_bytes(embedded(root, "state.spec"))
    try:
        reuse(frame, record, file_hash(record))
    except ValueError as error:
        if "does not match Frame root" not in str(error):
            raise
    else:
        raise AssertionError("reuse accepted the whole-file hash as fs-verity")
    bind(measurement, measurement)
    check()
    check(b"supplied root does not match", frame=frame)
    print(f"Checked {count} synthetic Phoenix pairs")


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        main(Path(sys.argv[1]).resolve(strict=True), Path(folder))
