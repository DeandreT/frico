# SPDX-License-Identifier: MIT
"""Compare bootpair with provision.inspect on generated, unmounted regular files."""

from dataclasses import replace
import gzip
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import UUID

from compare_permanent import INIT, profile
from frico_vm.initramfs import encode_cpio_newc
import pack
import provision
from state_spec import GUARD, StateSpec
from storage import verity_digest

EXTENT = 32 << 20
IDENTITY = UUID("12345678-1234-4321-8123-123456789abc")
OTHER = UUID("12345678-1234-4321-8123-123456789abd")


def main(exe: Path, media: Path) -> None:
    content = media / "content"
    content.mkdir()
    frame = content / "frame.btrfs"
    # Two complete 1 MiB reads and a final 4 KiB leaf.
    frame.write_bytes(bytes(range(256)) * 8208)
    disk, sidecar = media / "state.ext4", media / "state.spec"
    state = StateSpec(IDENTITY.hex, verity_digest(frame), EXTENT + len(GUARD))
    sidecar.write_bytes(state.encode())
    fields = {
        "state.spec": state.encode(),
        "root.spec": f"btrfs\n{frame.stat().st_size}\n{provision.file_hash(frame)}\n5\n".encode(),
    }
    entries = [replace(e, data=fields.get(e.path, e.data)) for e in profile(INIT, [])]
    data = gzip.compress(encode_cpio_newc(entries), mtime=0)
    companion = media / "initramfs.gz"
    companion.write_bytes(data)
    pack.wrap_boot(media, b"dummy", b"dummy", data)
    paths = [media / "boot.img", companion, frame, disk, sidecar]
    target = provision.Layout(1 << 20, 64 << 20, "generated")
    count = 0

    def check(
        files: list[Path],
        code: int = 0,
        *,
        stored: bool = False,
        extractor: Path | None = None,
    ) -> None:
        nonlocal count
        count += 1
        args = [str(exe)]
        if stored:
            args.append("--stored")
        env = os.environ.copy()
        if extractor is not None:
            env["PATH"] = str(extractor)
        # Even correct bytes on caller stdin must not mask a bad extractor.
        with frame.open("rb") as source:
            result = subprocess.run(
                [*args, *files],
                capture_output=True,
                timeout=15,
                check=False,
                env=env,
                stdin=source if extractor is not None else subprocess.DEVNULL,
            )
            if source.tell():
                raise AssertionError("bootpair consumed caller stdin")
        expected = (
            b"" if code else f"permanent archive: {len(entries)} entries\n".encode()
        )
        if (
            result.returncode != code
            or result.stdout != expected
            or bool(result.stderr) != bool(code)
            or os.fsencode(media) in result.stderr
        ):
            raise AssertionError(f"unexpected bootpair result at case {count}")

    def compare(reason: str = "") -> None:
        try:
            provision.inspect(media, frame, target, 0)
        except ValueError as error:
            if not reason or reason not in str(error):
                raise
        else:
            if reason:
                raise AssertionError(f"expected provision refusal: {reason}")
        check(paths, 1 if reason else 0)

    def make(
        features: str, identity: UUID = IDENTITY, block: int = 4096, size: int = EXTENT
    ) -> None:
        disk.unlink(missing_ok=True)
        with disk.open("xb") as out:
            out.truncate(size)
        subprocess.run(
            [
                "mkfs.ext4",
                "-q",
                "-E",
                "nodiscard",
                "-b",
                str(block),
                "-O",
                features,
                "-U",
                str(identity),
                "-d",
                content,
                disk,
            ],
            check=True,
        )
        with disk.open("r+b") as out:
            out.seek(EXTENT)
            out.write(GUARD)

    check(paths[:2])
    check(paths[:3])
    check(paths[:4], 2)
    check(paths[:4], 2, stored=True)
    for features in ("verity,^64bit", "verity,64bit"):
        make(features)
        compare()
        check(paths, stored=True)
    # Keep a matching image at the name libext2fs sees before '?'.
    (media / "prefix").hardlink_to(disk)
    # Replace only the child in a private PATH. Even exact stdout followed
    # by a nonzero exit must never publish a count.
    tools = media / "tools"
    tools.mkdir()
    child = tools / "debugfs"
    size = frame.stat().st_size
    for length, suffix, status, code in (
        (size, b"", 0, 0),
        (0, b"", 0, 1),
        (size - 1, b"", 0, 1),
        (size - 4096, b"", 0, 1),
        (size, b"x", 0, 1),
        (size - 1, b"x", 0, 1),
        (size, b"", 7, 1),
        (97, b"", 7, 1),
    ):
        child.write_text(
            f"#!{sys.executable}\n"
            "import sys\n"
            "from pathlib import Path\n"
            "assert sys.argv[1:4] == ['-R', 'cat /frame.btrfs', '--']\n"
            "with (Path(sys.argv[4]).parent / 'content/frame.btrfs').open('rb') as source:\n"
            f"    left = {length}\n"
            "    while left:\n"
            "        chunk = source.read(min(left, 8191))\n"
            "        assert chunk\n"
            "        sys.stdout.buffer.write(chunk)\n"
            "        sys.stdout.buffer.flush()\n"
            "        left -= len(chunk)\n"
            f"sys.stdout.buffer.write({suffix!r})\n"
            "sys.stdout.buffer.flush()\n"
            f"sys.exit({status})\n"
        )
        child.chmod(0o700)
        check(paths, code, stored=True, extractor=tools)
    child.unlink()
    check(paths, 1, stored=True, extractor=tools)
    for path in paths:
        link = media / "link"
        link.symlink_to(path)
        check([link if p == path else p for p in paths], 1)
        link.unlink()
    fifo = media / "fifo"
    os.mkfifo(fifo)
    for bad in (fifo, content):
        check([*paths[:3], bad, sidecar], 1)
        check([*paths[:4], bad], 1)

    for record in (
        replace(state, identity=OTHER.hex).encode(),
        replace(state, measurement="0" * 64).encode(),
        state.encode()[:-1],
        bytes(257),
    ):
        sidecar.write_bytes(record)
        compare("specification differ")
    sidecar.write_bytes(state.encode())
    original = frame.read_bytes()
    frame.write_bytes(original[:-1] + b"x")
    compare("boot does not match supplied root")
    check(paths, 1, stored=True)
    frame.write_bytes(original)
    with disk.open("r+b") as out:
        out.seek(EXTENT + 2031)
        out.write(b"X")
    compare("unexpected state guard")
    check(paths, 1, stored=True)
    with disk.open("r+b") as out:
        out.seek(EXTENT)
        out.write(GUARD + b"x")
    compare("prefix length mismatch")
    for length in (EXTENT + len(GUARD) - 1, 2047, 0):
        with disk.open("r+b") as out:
            out.truncate(length)
        if length:
            compare("prefix length mismatch")
        else:
            compare("exceeds measured partition")

    # Independently formatted, valid files of equal total length. The final
    # case leaves a gap before the guard instead of changing the file size.
    for features, identity, block, size in (
        ("verity", OTHER, 4096, EXTENT),
        ("^verity", IDENTITY, 4096, EXTENT),
        ("verity", IDENTITY, 2048, EXTENT),
        ("verity", IDENTITY, 4096, EXTENT - 4096),
    ):
        make(features, identity, block, size)
        compare("ext4 UUID, extent or verity feature mismatch")

    # Only the explicit stored check and provision read the stored Frame.
    frame.write_bytes(original[:-1] + b"x")
    make("verity")
    frame.write_bytes(original)
    try:
        provision.inspect(media, frame, target, 0)
    except ValueError as error:
        if "stored Frame bytes differ" not in str(error):
            raise
    else:
        raise AssertionError("expected stored root mismatch")
    check(paths)
    check(paths, 1, stored=True)
    # The literal image contains the changed Frame. A path identity check
    # alone cannot tell that debugfs might open the matching prefix instead.
    literal = media / "prefix?"
    literal.hardlink_to(disk)
    ambiguous = [*paths[:3], literal, sidecar]
    check(ambiguous)
    check(ambiguous, 1, stored=True)
    marker = tools / "started"
    child.write_text(
        f"#!{sys.executable}\nfrom pathlib import Path\nPath(__file__).with_name('started').touch()\n"
    )
    child.chmod(0o700)
    check(ambiguous, 1, stored=True, extractor=tools)
    if marker.exists():
        raise AssertionError("ambiguous image path reached debugfs")
    print(f"Checked {count} generated state image cases")


if __name__ == "__main__":
    with TemporaryDirectory() as folder:
        main(Path(sys.argv[1]).resolve(strict=True), Path(folder))
