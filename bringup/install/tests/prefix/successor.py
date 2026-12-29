# SPDX-License-Identifier: MIT
"""Build two guarded repacks for the generated regular-file session only."""

import gzip
from pathlib import Path
import random
import stat
import subprocess
import sys

from frico_vm.initramfs import CpioEntry, encode_cpio_newc
from installer import sha
from pack import wrap_boot
from provision import embedded
from test_prefix import PREFIX_LAYOUT, pair, wrap_fixture
import versioned as v


def generate() -> None:
    v.MANIFEST.write_bytes(v.manifest())
    pair(v.MEDIA, True)
    spec = v.MARKER + v.SPEC.read_bytes().removesuffix(PREFIX_LAYOUT) + v.LAYOUT
    v.SPEC.write_bytes(spec)
    wrap_fixture(v.MEDIA, spec)
    Path("short.plan").write_bytes(v.install(sha(spec)))
    for name in ("boot.img", "initramfs.gz"):
        Path("short." + name).write_bytes(Path(name).read_bytes())

    # Change the ramdisk contents and cross a boot-image page boundary.
    entries = [
        CpioEntry(name, stat.S_IFREG | mode, embedded(v.MEDIA, name))
        for name, mode in (("init", 0o755), ("root.spec", 0o400), ("state.spec", 0o400))
    ]
    entries.append(
        CpioEntry("overlay", stat.S_IFREG | 0o400, random.Random(1328).randbytes(16384))
    )
    archive = gzip.compress(encode_cpio_newc(entries), mtime=0)
    Path("initramfs.gz").write_bytes(archive)
    wrap_boot(v.MEDIA, b"generated kernel", b"generated dt", archive)
    Path("long.plan").write_bytes(v.install(sha(spec)))
    for name in ("boot.img", "initramfs.gz"):
        Path("long." + name).write_bytes(Path(name).read_bytes())

    # Keep the inspected host prefix pristine. Mutate only the simulated target.
    with Path("userdata").open("r+b") as disk:
        disk.write(Path("state.ext4").read_bytes())
    subprocess.run(
        ["debugfs", "-w", "-R", "write state.spec /used", "userdata"], check=True
    )
    assert subprocess.check_output(["debugfs", "-R", "cat /used", "userdata"]) == spec
    subprocess.run(["e2fsck", "-fn", "userdata"], check=True, stdout=subprocess.DEVNULL)


def authorize(capture: bytes, pin: bytes, previous: bytes) -> None:
    receipt = Path("completed").read_bytes()
    assert receipt == sha(Path("final.plan").read_bytes()) and previous != receipt
    for invalid in (b"", previous):
        with v.check.assertRaisesRegex(
            ValueError, "wrong final boot installation receipt"
        ):
            v.returning(capture, pin, invalid)
    Path("guarded.plan").write_bytes(v.returning(capture, pin, receipt))


if __name__ == "__main__":
    assert __debug__ and Path("fixture-only").is_file()
    if sys.argv[1:] == ["generate"]:
        generate()
    else:
        authorize(*(bytes.fromhex(value) for value in sys.argv[1:]))
