# SPDX-License-Identifier: MIT
"""Compare the host loader preflight to trusted PID 1 on a synthetic Btrfs volume."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import tempfile

from frico_vm.guest_compose_btrfs import private_work_dir

from frico._engine import run_engine
from tests.guest_compose_btrfs_fixture import FIXTURE_BYTES, make_fixture
from tests.guest_compose_btrfs_wired import (
    OFFSET,
    PARTITION_NAME,
    check_mixed_fixture,
    file_digest,
    invoke,
    make_gpt,
    make_verified_stage,
)


def elf(path: Path, *, interpreter: bool = False, dependency: str = "") -> None:
    """Write header/segment fixtures, with no application code in the load segment."""
    image = bytearray(1024)
    image[:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        image,
        16,
        3,
        183,
        1,
        0x100A0,
        64,
        0,
        0,
        64,
        56,
        2 + interpreter,
        0,
        0,
        0,
    )
    segment = struct.Struct("<IIQQQQQQ")
    segment.pack_into(image, 64, 1, 5, 0, 0x10000, 0, len(image), len(image), 1)
    if interpreter:
        name = b"/lib/ld-linux-aarch64.so.1\0"
        image[0x160 : 0x160 + len(name)] = name
        segment.pack_into(image, 120, 3, 4, 0x160, 0x10160, 0, len(name), len(name), 1)
    strings = b"\0" + dependency.encode("ascii") + b"\0" if dependency else b"\0"
    image[0x300 : 0x300 + len(strings)] = strings
    entries = [(5, 0x10300), (10, len(strings))]
    if dependency:
        entries.append((1, 1))
    entries.append((0, 0))
    length = 16 * len(entries)
    segment.pack_into(
        image, 120 + 56 * interpreter, 2, 4, 0x200, 0x10200, 0, length, length, 1
    )
    for index, (tag, value) in enumerate(entries):
        struct.pack_into("<qQ", image, 0x200 + 16 * index, tag, value)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(image)
    path.chmod(0o755 if interpreter or not dependency else 0o644)


def build_system(tree: Path, *, missing_second_hop: bool) -> None:
    for program in (
        "usr/bin/gamescope",
        "opt/steamvr/bin/linuxarm64/vrstartup",
        "opt/steamvr/bin/linuxarm64/vrserver",
        "opt/steamvr/bin/linuxarm64/vrcompositor",
        "usr/lib/steam/steamrtarm64/steam",
    ):
        elf(tree / program, interpreter=True, dependency="libfixture_first.so")
    elf(tree / "usr/lib/ld-linux-aarch64.so.1")
    elf(tree / "usr/lib/libfixture_first.so", dependency="libfixture_second.so")
    if not missing_second_hop:
        elf(tree / "usr/lib/libfixture_second.so")
    (tree / "lib").symlink_to("usr/lib")


def host_digest(tree: Path, *, missing_second_hop: bool) -> str:
    result = run_engine(
        (
            "steam-loader-preflight",
            "--policy",
            "synthetic-arm64-v1",
            "--root",
            str(tree),
            "--format",
            "json",
        ),
        timeout=10,
        output_limit=4096,
    )
    report = json.loads(result.stdout)
    expected_status = "missing_library" if missing_second_hop else "satisfied"
    if (
        result.returncode != (2 if missing_second_hop else 0)
        or report["passed"] is not (not missing_second_hop)
        or report["inputs_executed"] is not False
        or report["runtime_verified"] is not False
        or len(report["programs"]) != 5
        or any(item["closure"] != expected_status for item in report["programs"])
    ):
        raise RuntimeError("Unexpected host loader prerequisite result")
    compact = json.dumps(report, separators=(",", ":"), ensure_ascii=True).encode(
        "ascii"
    )
    return hashlib.sha256(compact).hexdigest()


def qualify(work: Path, options: dict[str, str], *, missing_second_hop: bool) -> None:
    tree = work / "system-tree"
    build_system(tree, missing_second_hop=missing_second_hop)
    volume = make_fixture(work, "mixed")
    check_mixed_fixture(volume)
    expected = host_digest(tree, missing_second_hop=missing_second_hop)
    disk = work / "synthetic.img"
    make_gpt(disk, volume)
    target = make_verified_stage(work / "stage", "usr/bin/inert")
    image_sha, volume_sha = file_digest(disk), file_digest(volume)
    result = invoke(
        {
            **options,
            "image": str(disk),
            "image-sha256": image_sha,
            "partition-name": PARTITION_NAME,
            "partition-offset-bytes": str(OFFSET),
            "volume-bytes": str(FIXTURE_BYTES),
            "volume-sha256": volume_sha,
            "subvolid": "5",
            "target-stage": str(target),
            "target-manifest-sha256": file_digest(target / "manifest.json"),
            "selector-timeout": "25",
            "guest-timeout": "55",
        },
        expected_rc=0,
        metadata_fixture=True,
    )
    if not (
        result["passed"]
        and result["clean_shutdown"]
        and result["system_byte_identical"]
        and result["subvolid"] == 5
        and result["volume_sha256"] == volume_sha
        and result["lower_and_merge_writes_refused"]
        and result["synthetic_metadata_checked"]
        and not result["system_layer_executed"]
        and not result["target_layer_executed"]
        and result.get("loader_fixture_sha256") == expected
        and file_digest(disk) == image_sha
        and file_digest(volume) == volume_sha
    ):
        raise RuntimeError("Incomplete or inconsistent selected-volume loader fixture")
    status = (
        "missing second hop refused"
        if missing_second_hop
        else "native closure satisfied"
    )
    print(
        f"{status}: host and trusted ARM64 PID 1 matched; selected synthetic Btrfs unchanged."
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for field in ("selector", "kernel", "init", "work-dir"):
        parser.add_argument(f"--{field}", type=Path, required=True)
    parser.add_argument("--selector-sha256", required=True)
    parser.add_argument("--init-sha256", required=True)
    args = parser.parse_args()
    work = private_work_dir(args.work_dir)
    options = {
        "selector": str(args.selector.absolute()),
        "selector-sha256": args.selector_sha256,
        "kernel": str(args.kernel.absolute()),
        "init": str(args.init.absolute()),
        "init-sha256": args.init_sha256,
        "work-dir": str(work),
    }
    for missing_second_hop in (False, True):
        with tempfile.TemporaryDirectory(
            prefix="loader-wired-fixture-", dir=work
        ) as temporary:
            qualify(Path(temporary), options, missing_second_hop=missing_second_hop)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
