# SPDX-License-Identifier: MIT
"""One generated NVMe inventory, three authenticated ARM64 installer boots."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import time

from full_wire_guest import MIB, SIZE, START, USERDATA, archive, exchange, placement
from installed_guest import prefill, require
from installer import BLOCK, HEADER, inspected_plan, sha
from restore import LIMITS, restore_plan
from state_spec import GUARD

BOOT = START - MIB
COMPANION = 2 * MIB
CAPACITY = {64 * MIB: 65 * MIB, **USERDATA}


def capture(work: Path, size: int) -> str:
    images = work / "images"
    images.mkdir()
    disk = work / "disk.raw"
    lengths = {
        "boot": BOOT,
        "userdata": CAPACITY[size],
        "recovery": COMPANION,
        "dtbo": COMPANION,
        "vbmeta": COMPANION,
    }
    gpt = ["label: gpt"]
    rows = []
    offset = MIB
    for index, (role, length) in enumerate(lengths.items(), 1):
        gpt.append(f"start={offset // 512},size={length // 512},name={role}")
        rows.append(f"sda {index} {offset // 512} {length // 512} {role}")
        offset += length
    with disk.open("xb") as f:
        f.truncate(offset + MIB)
    subprocess.run(
        ["sfdisk", "--no-reread", "--no-tell-kernel", disk],
        input="\n".join(gpt) + "\n",
        text=True,
        check=True,
        stdout=subprocess.DEVNULL,
    )
    (images / "geometry.txt").write_text("\n".join(rows) + "\n")
    prefill(disk, offset - MIB)
    records = {}
    with disk.open("r+b") as f:
        f.seek(MIB)
        f.write(b"ANDROID!")
        f.seek(START + CAPACITY[size])
        for tag in (b"R", b"D", b"V"):
            f.write(tag * COMPANION)
        f.seek(MIB)
        for role in LIMITS:
            if role == "recovery":
                f.seek(START + CAPACITY[size])
            data = f.read(lengths[role])
            require(len(data) == lengths[role] and 0 not in data, "incomplete original")
            if role != "boot":
                require(
                    data == role[0].upper().encode() * COMPANION, "misplaced companion"
                )
            (images / f"{role}.img").write_bytes(data)
            records[role] = {"bytes": len(data), "sha256": sha(data).hex()}
    manifest = json.dumps(records, indent=2).encode()
    (images / "installed.json").write_bytes(manifest)
    return sha(manifest).hex()


def surroundings(disk: Path, size: int) -> bytes:
    with disk.open("rb") as f:
        digest = hashlib.sha256(f.read(MIB))
        f.seek(START + size)
        remaining = CAPACITY[size] - size
        while remaining:
            length = min(BLOCK, remaining)
            tail = f.read(length)
            require(len(tail) == length and 0 not in tail, "invalid userdata tail")
            digest.update(tail)
            remaining -= length
        rest = f.read(3 * COMPANION + MIB + 1)
        require(len(rest) == 3 * COMPANION + MIB, "wrong disk extent")
        digest.update(rest)
        return digest.digest()


def final_chunk(image: Path, raw: bytes) -> int:
    """Verify the last planned state block independently of the spec suffix."""
    size = image.stat().st_size
    last = size // BLOCK - 1
    pos = HEADER.size + last * 32
    with image.open("rb") as f:
        f.seek(size - BLOCK)
        block = f.read(BLOCK)
    digest = sha(block)
    require(len(block) == BLOCK and block.endswith(GUARD), "missing final guard")
    require(raw[pos : pos + 32] == digest and digest != bytes(32), "wrong final chunk")
    if size == SIZE:
        require(
            digest == sha(bytes(BLOCK - len(GUARD)) + GUARD),
            "unexpected 106 GiB final chunk",
        )
    previous = last - 1
    while previous >= 0 and raw[pos - 32 : pos] == bytes(32):
        previous -= 1
        pos -= 32
    require(previous >= 0, "missing preceding state data")
    return last - previous - 1


def compare(work: Path, media: Path, baseline: bytes, installed: bool) -> None:
    disk = work / "disk.raw"
    state = media / "state.ext4"
    size = state.stat().st_size
    require(surroundings(disk, size) == baseline, "changed GPT, tail or companions")
    stock = (work / "images/boot.img").read_bytes()
    paired = (media / "boot.img").read_bytes() if installed else b""
    with disk.open("rb") as f, state.open("rb") as source:
        f.seek(MIB)
        require(
            f.read(BOOT) == paired + stock[len(paired) :], "boot or padding changed"
        )
        for offset in range(0, size, BLOCK):
            block = source.read(BLOCK)
            require(
                len(block) == BLOCK and f.read(BLOCK) == block,
                f"state mismatch at {offset}",
            )
        f.seek(START + size - len(GUARD))
        require(f.read(len(GUARD)) == GUARD, "guard changed")


def operation(
    work: Path,
    kernel: Path,
    init: Path,
    image: Path,
    pin: str,
    raw: bytes,
    *,
    boot: bool,
    returning: bool = False,
) -> str:
    magic, role, length, _, _ = HEADER.unpack_from(raw)
    require(
        magic == (b"FRICOR02" if returning else b"FRICOI02")
        and role == int(boot)
        and length == image.stat().st_size,
        "unexpected operation",
    )
    chunks = (length + BLOCK - 1) // BLOCK
    end = HEADER.size + 32 * chunks
    require(sha(raw[end + (128 if returning else 0) :]).hex() == pin, "wrong suffix")
    sent = sum(
        min(BLOCK, length - i * BLOCK)
        for i in range(chunks)
        if raw[HEADER.size + 32 * i : HEADER.size + 32 * (i + 1)] != bytes(32)
    )
    data, gap, count, trailing = placement(raw)
    if not boot:
        require(trailing == 0, "omitted final state chunk")
        print(
            f"Final data index={chunks - 1} preceding zero chunks={final_chunk(image, raw)}",
            flush=True,
        )
    print(
        f"{magic.decode()} role={role} length={length} data={data}/{chunks} payload={sent} "
        f"longest gap={gap} occurrences={count if gap else 0} trailing={trailing}",
        flush=True,
    )
    key = os.urandom(32)
    (work / "install.key").write_bytes(key)
    (work / "install.plan").write_bytes(raw)
    (work / "init.gz").write_bytes(archive(kernel, init, raw, key))
    receipt = exchange(
        work, kernel, image, pin, boot=boot, restore_plan=raw if returning else None
    )
    require(receipt == sha(raw).hex(), "unexpected completion")
    print("Authenticated readback, ACK and poweroff passed", flush=True)
    return receipt


def exercise(
    work: Path, kernel: Path, init: Path, media: Path, root: Path, pin: str
) -> None:
    started = time.monotonic()
    state, boot = media / "state.ext4", media / "boot.img"
    size = state.stat().st_size
    require(
        size in CAPACITY and 0 < boot.stat().st_size < BOOT,
        "wrong fixture size",
    )
    require(b"FRICO_GUARDED_INSTALL_V2" in init.read_bytes(), "wrong receiver")
    images = work / "images"
    original = capture(work, size)
    baseline = surroundings(work / "disk.raw", size)
    geometry = images / "geometry.txt"
    stage = inspected_plan(media, root, geometry, False, state_spec_sha256=pin)
    final = inspected_plan(media, root, geometry, True, state_spec_sha256=pin)
    stage_receipt = operation(work, kernel, init, state, pin, stage, boot=False)
    compare(work, media, baseline, False)
    receipt = operation(work, kernel, init, boot, pin, final, boot=True)
    compare(work, media, baseline, True)
    for capture_pin, spec_pin, evidence in (
        ("", pin, receipt),
        (original, "", receipt),
        (original, pin, ""),
        (original, pin, stage_receipt),
    ):
        try:
            restore_plan(
                images,
                capture_pin,
                media,
                evidence,
                root=root,
                state_spec_sha256=spec_pin,
            )
        except ValueError:
            continue
        raise RuntimeError("accepted incomplete return evidence")
    print(
        "Missing capture, spec or completion and state-only receipt refused", flush=True
    )
    raw = restore_plan(
        images, original, media, receipt, root=root, state_spec_sha256=pin
    )
    operation(
        work, kernel, init, images / "boot.img", pin, raw, boot=True, returning=True
    )
    compare(work, media, baseline, False)
    print(
        f"Whole boot restored; prefix, guard, tail, GPT and companions intact in {time.monotonic() - started:.1f}s"
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "kernel", "init", "media", "root"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--state-spec-sha256", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    with tempfile.TemporaryDirectory(dir=args.work.resolve()) as tmp:
        exercise(
            Path(tmp),
            args.kernel.resolve(),
            args.init,
            args.media,
            args.root,
            args.state_spec_sha256,
        )


if __name__ == "__main__":
    main()
