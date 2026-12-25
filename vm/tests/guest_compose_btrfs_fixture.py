# SPDX-License-Identifier: MIT
"""Synthetic-only Btrfs qualification; no host mounts or retained disk images."""

from __future__ import annotations

import argparse
from collections.abc import Generator
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from frico_vm import guest_compose
from frico_vm.guest_compose_btrfs import (
    MAX_INIT_BYTES,
    MIB,
    REQUIRED_SEALS,
    Bootstrap,
    TargetSnapshot,
    VerifiedVolume,
    compose_verified_volume,
)

FIXTURE_BYTES = 128 * MIB
F_ADD_SEALS = 1033  # Linux fcntl UAPI.
DATA = b"Frico guest compose synthetic fixture\n"


def _acl(group: int, other: int) -> bytes:
    entries = (
        (1, 7, -1),
        (2, 5, 0),
        (4, 4, -1),
        (8, group, 0),
        (16, 5, -1),
        (32, other, -1),
    )
    return struct.pack("<I", 2) + b"".join(
        struct.pack("<HHi", *entry) for entry in entries
    )


def _mkfs(variant: str) -> None:
    """Run inside a private user namespace; create only files in the fixture cwd."""
    if os.geteuid() != 0 or os.getegid() != 0:
        raise ValueError("synthetic mkfs requires the test user namespace mapping")
    tree = Path("system-tree")
    inner = tree / "usr/frico-fixture"
    inner.mkdir(parents=True)
    usr = tree / "usr"
    usr.chmod(0o751)
    data = inner / "data"
    data.write_bytes(DATA)
    data.chmod(0o640)
    (inner / "hard").hardlink_to(data)
    (inner / "link").symlink_to("data")
    os.setxattr(usr, "system.posix_acl_access", _acl(1, 1))
    os.setxattr(usr, "system.posix_acl_default", _acl(4, 0))
    os.setxattr(usr, "user.frico", b"frico-fixture:usr\x00\x01")
    os.setxattr(data, "user.frico", b"frico-fixture:data\x00\x02")
    os.setxattr(
        data, "security.capability", struct.pack("<IIIII", 0x02000000, 0, 0, 0, 0)
    )
    subvol = []
    if variant == "nested":
        (tree / "nest/child").mkdir(parents=True)
        subvol = ["--subvol", "rw:nest/child"]
    layout = ["--mixed", "-n", "4096", "--csum", "crc32c"] if variant == "mixed" else []
    raw = Path("system.raw")
    with raw.open("xb") as output:
        output.truncate(FIXTURE_BYTES)
    subprocess.run(
        [
            "/usr/bin/mkfs.btrfs",
            "-q",
            "-K",
            "-s",
            "4096",
            "-d",
            "single",
            "-m",
            "single",
            *layout,
            "--rootdir",
            str(tree),
            *subvol,
            str(raw),
        ],
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=20,
    )


def make_fixture(root: Path, variant: str = "positive") -> Path:
    subprocess.run(
        [
            "/usr/bin/unshare",
            "--user",
            "--map-root-user",
            "--",
            sys.executable,
            "-B",
            str(Path(__file__).resolve()),
            "--mkfs",
            variant,
        ],
        cwd=root,
        stdin=subprocess.DEVNULL,
        check=True,
        timeout=25,
    )
    return root / "system.raw"


@contextmanager
def sealed_fixture(
    raw: Path, subvolid: int = 5
) -> Generator[VerifiedVolume, None, None]:
    writer = os.memfd_create(
        "frico-synthetic-btrfs", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC
    )
    try:
        digest = hashlib.sha256()
        with raw.open("rb") as source:
            os.ftruncate(writer, FIXTURE_BYTES)
            for offset in range(0, FIXTURE_BYTES, MIB):
                data = source.read(MIB)
                if len(data) != MIB:
                    raise ValueError("synthetic fixture length")
                digest.update(data)
                if data.count(0) != MIB and os.pwrite(writer, data, offset) != len(
                    data
                ):
                    raise OSError("short synthetic memfd write")
            if source.read(1) or os.fstat(writer).st_blocks * 512 > 16 * MIB:
                raise ValueError("synthetic fixture allocation limit")
        fcntl.fcntl(writer, F_ADD_SEALS, REQUIRED_SEALS)
        readonly = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
    finally:
        os.close(writer)
    try:
        yield VerifiedVolume(readonly, FIXTURE_BYTES, digest.hexdigest(), subvolid)
    finally:
        os.close(readonly)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--kernel", type=Path)
    parser.add_argument("--init", type=Path)
    parser.add_argument("--work-dir", type=Path)
    parser.add_argument(
        "--mkfs", choices=("positive", "nested", "mixed"), help=argparse.SUPPRESS
    )
    parser.add_argument(
        "--negative", action="store_true", help="Also boot the bounded refusal cases."
    )
    args = parser.parse_args()
    if args.mkfs is not None:
        _mkfs(args.mkfs)
        return 0
    if args.kernel is None or args.init is None or args.work_dir is None:
        parser.error("--kernel, --init, and --work-dir are required")
    with args.init.open("rb") as source:
        init = source.read(MAX_INIT_BYTES + 1)
    if not 0 < len(init) <= MAX_INIT_BYTES:
        parser.error("expected a bounded static compose-init")
    init_sha256 = hashlib.sha256(init).hexdigest()
    bootstrap = Bootstrap(args.kernel, args.init, init_sha256)
    with tempfile.TemporaryDirectory(prefix="mkfs-btrfs-", dir=args.work_dir) as temp:
        root = Path(temp)
        target = make_target(root / "target")
        raw = make_fixture(root)
        with sealed_fixture(raw) as volume:
            report = compose_verified_volume(
                volume, bootstrap, target, args.work_dir, metadata_fixture=True
            )
            print("subvolid 5:", json.dumps(report, sort_keys=True), flush=True)
            if not report["passed"]:
                return 1
            if args.negative:
                wrong = VerifiedVolume(volume.fd, volume.length, volume.sha256, 999_999)
                _expect_refusal(wrong, bootstrap, target, args.work_dir, "lower_mount")
                overlap = make_target(root / "overlap", "usr/frico-fixture/data")
                _expect_refusal(
                    volume, bootstrap, overlap, args.work_dir, "leaf_overlap"
                )
        if args.negative:
            nested = root / "nested"
            nested.mkdir()
            nested_raw = make_fixture(nested, "nested")
            with sealed_fixture(nested_raw, subvolid=256) as volume:
                _expect_refusal(
                    volume, bootstrap, target, args.work_dir, "btrfs_subvolume"
                )
                top = VerifiedVolume(volume.fd, volume.length, volume.sha256, 5)
                _expect_refusal(
                    top, bootstrap, target, args.work_dir, "btrfs_nested_subvolume"
                )
    return 0


def make_target(path: Path, relative: str = "usr/bin/inert") -> TargetSnapshot:
    leaf = path / relative
    leaf.parent.mkdir(parents=True)
    contents = b"target-only\n"
    leaf.write_bytes(contents)
    leaf.chmod(0o644)
    link = leaf.with_name("inert-link")
    link.symlink_to(leaf.name)
    records: list[guest_compose._TargetRecord] = [
        {
            "relative_path": relative,
            "kind": "file",
            "size_bytes": len(contents),
            "sha256": hashlib.sha256(contents).hexdigest(),
            "mode": "0644",
        },
        {
            "relative_path": link.relative_to(path).as_posix(),
            "kind": "symlink",
            "linkname": leaf.name,
            "mode": "0777",
        },
    ]
    entries, index, directories = guest_compose.target_payload(path, records)
    return TargetSnapshot(tuple(entries), index, len(records), directories)


def _expect_refusal(
    volume: VerifiedVolume,
    bootstrap: Bootstrap,
    target: TargetSnapshot,
    work_dir: Path,
    expected: str,
) -> None:
    report = compose_verified_volume(volume, bootstrap, target, work_dir)
    if (
        report["passed"]
        or not report["qemu_started"]
        or not report["clean_shutdown"]
        or not report["system_byte_identical"]
        or report.get("guest_result") != expected
    ):
        raise RuntimeError(f"Expected {expected} with an unchanged volume: {report}")
    print(f"Refused {expected}: clean shutdown, unchanged sealed bytes", flush=True)


if __name__ == "__main__":
    raise SystemExit(main())
