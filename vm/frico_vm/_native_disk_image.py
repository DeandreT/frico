# SPDX-License-Identifier: MIT
"""Rootless construction and read-only verification of the native QEMU GPT disk."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tarfile
from typing import BinaryIO
from uuid import NAMESPACE_URL, uuid5

from ._board_layer import F_ADD_SEALS, REQUIRED_SEALS
from ._native_boot_contract import MAX_NATIVE_EXT4_BYTES, NativeBootError
from .guest_compose import MIB, directory, regular_at, stamp

SECTOR = 512
BOOT_OFFSET = MIB
BOOT_SIZE = 256 * MIB
ROOT_OFFSET = BOOT_OFFSET + BOOT_SIZE
TAIL_SIZE = MIB
MAX_DISK_SIZE = ROOT_OFFSET + MAX_NATIVE_EXT4_BYTES + TAIL_SIZE
LINUX_FS_TYPE = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
SOURCE_DATE_EPOCH = 1796973319
_TOOLS_ENV = {"LC_ALL": "C", "PATH": "/usr/bin"}


def _tool(
    *argv: str,
    data: bytes | None = None,
    fds: tuple[int, ...] = (),
    env: dict[str, str] = _TOOLS_ENV,
) -> bytes:
    try:
        result = subprocess.run(
            argv,
            check=False,
            input=data,
            capture_output=True,
            env=env,
            pass_fds=fds,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise NativeBootError(f"{Path(argv[0]).name} unavailable or timed out") from exc
    if result.returncode:
        detail = result.stderr[:400].decode("utf-8", "replace").strip()
        raise NativeBootError(f"{Path(argv[0]).name} failed: {detail}")
    if argv[0] == "/usr/bin/sfdisk" and result.stderr:
        raise NativeBootError("sfdisk reported a GPT warning")
    if argv[0] == "/usr/bin/debugfs":
        # debugfs can report a failed command without a nonzero exit status.
        banner, _, detail = result.stderr.partition(b"\n")
        if not banner.startswith(b"debugfs ") or detail:
            raise NativeBootError("debugfs could not allocate the kernel's ext2 blocks")
    return result.stdout


def _guid(role: str, identity: str) -> str:
    return str(uuid5(NAMESPACE_URL, f"frico.native-qemu-disk.v1/{role}/{identity}"))


def _copy_span(
    source: BinaryIO, byte_count: int, destination: BinaryIO | None = None
) -> str:
    """Hash an exact span and optionally copy it into prezeroed storage."""
    digest = hashlib.sha256()
    zero = bytes(MIB)
    while byte_count:
        data = source.read(min(MIB, byte_count))
        if not data:
            raise NativeBootError("Input ended before its verified length")
        digest.update(data)
        if destination is not None:
            if data == zero[: len(data)]:
                destination.seek(len(data), os.SEEK_CUR)
            else:
                destination.write(data)
        byte_count -= len(data)
    return digest.hexdigest()


def digest_span(stream: BinaryIO, offset: int, size: int) -> str:
    stream.seek(offset)
    return _copy_span(stream, size)


def _check_copy(
    source: BinaryIO, size: int, digest: str, destination: BinaryIO | None = None
) -> None:
    before = stamp(source)
    source.seek(0)
    if (
        before[2] != size
        or _copy_span(source, size, destination) != digest
        or source.read(1)
        or stamp(source) != before
    ):
        raise NativeBootError("Input SHA-256 or length does not match its pin")


@contextmanager
def sealed_snapshot(
    source: BinaryIO, *, size: int, sha256: str
) -> Generator[BinaryIO, None, None]:
    """Hand off the exact verified bytes as an immutable read-only regular FD."""
    before = stamp(source)
    fd = os.memfd_create("frico-native-gpt", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    with os.fdopen(fd, "wb") as output:
        output.truncate(size)
        _check_copy(source, size, sha256, output)
        output.flush()
        fcntl.fcntl(fd, F_ADD_SEALS, REQUIRED_SEALS)
        readonly = os.open(f"/proc/self/fd/{fd}", os.O_RDONLY | os.O_CLOEXEC)
    with os.fdopen(readonly, "rb") as snapshot:
        yield snapshot
        if stamp(source) != before:
            raise NativeBootError(
                "Original input changed while its snapshot was in use"
            )


def build_boot_partition(
    kernel: Path, boot_files: tuple[Path, ...], partition: Path, identity: str
) -> str:
    """Use a normalized tar and stock mke2fs to create a small journal-free boot FS."""
    block_size = 4096
    env = {**_TOOLS_ENV, "E2FSPROGS_FAKE_TIME": str(SOURCE_DATE_EPOCH)}
    stage = partition.with_suffix(".tar")
    with tarfile.open(stage, "x", format=tarfile.USTAR_FORMAT) as archive:
        for path in (*boot_files, kernel):
            member = tarfile.TarInfo(path.name)
            member.mode = 0o644
            member.size = path.stat().st_size
            member.mtime = SOURCE_DATE_EPOCH
            with path.open("rb") as stream:
                archive.addfile(member, stream)
    with partition.open("xb") as stream:
        stream.truncate(BOOT_SIZE)
    _tool(
        "/usr/bin/mke2fs",
        "-q",
        "-t",
        "ext2",
        "-b",
        str(block_size),
        "-I",
        "256",
        "-N",
        "1024",
        "-m",
        "0",
        "-O",
        "none",
        "-L",
        "frico-boot",
        "-U",
        _guid("boot-fs", identity),
        "-E",
        f"root_owner=0:0,lazy_itable_init=0,hash_seed={_guid('boot-seed', identity)}",
        "-d",
        str(stage),
        str(partition),
        env=env,
    )
    # mke2fs omits zero blocks. Stock U-Boot fails to read the missing indirect
    # ranges in this Image, so allocate its holes on the newly zeroed ext2 image.
    final_block = (kernel.stat().st_size - 1) // block_size
    _tool(
        "/usr/bin/debugfs",
        "-w",
        "-R",
        f"fallocate /Image 0 {final_block}",
        str(partition),
        env=env,
    )
    _tool("/usr/bin/e2fsck", "-fn", str(partition))
    with partition.open("rb") as stream:
        return digest_span(stream, 0, BOOT_SIZE)


def _gpt_identity(boot_sha: str, root_sha: str) -> str:
    return f"{boot_sha}/{root_sha}"


def build_gpt_disk(
    output: Path,
    boot_partition: Path,
    root_image: Path,
    *,
    boot_sha: str,
    root_sha: str,
    root_size: int,
) -> str:
    if not 4096 <= root_size <= MAX_NATIVE_EXT4_BYTES or root_size % 4096:
        raise NativeBootError("Native root size is outside the GPT disk bounds")
    disk_size = ROOT_OFFSET + root_size + TAIL_SIZE
    identity = _gpt_identity(boot_sha, root_sha)
    with output.open("xb") as disk:
        disk.truncate(disk_size)
    _tool(
        "/usr/bin/sfdisk",
        "--quiet",
        "--no-reread",
        "--no-tell-kernel",
        "--sector-size",
        str(SECTOR),
        str(output),
        data=(
            "label: gpt\n"
            f"label-id: {_guid('disk', identity)}\nunit: sectors\n"
            f"start={BOOT_OFFSET // SECTOR}, size={BOOT_SIZE // SECTOR}, "
            f"type={LINUX_FS_TYPE}, uuid={_guid('p1', identity)}, "
            'name="frico-boot", attrs=LegacyBIOSBootable\n'
            f"start={ROOT_OFFSET // SECTOR}, size={root_size // SECTOR}, "
            f'type={LINUX_FS_TYPE}, uuid={_guid("p2", identity)}, name="frico-root"\n'
        ).encode("ascii"),
    )
    with output.open("r+b") as disk, boot_partition.open("rb") as boot:
        disk.seek(BOOT_OFFSET)
        _check_copy(boot, BOOT_SIZE, boot_sha, disk)
        with (
            directory(root_image.parent) as parent,
            regular_at(
                parent, root_image.name, failure="not_native_root_regular_file"
            ) as root,
        ):
            disk.seek(ROOT_OFFSET)
            _check_copy(root, root_size, root_sha, disk)
        disk.flush()
        verify_gpt_disk(disk, boot_sha=boot_sha, root_sha=root_sha, root_size=root_size)
        return digest_span(disk, 0, disk_size)


def verify_gpt_disk(
    disk: BinaryIO, *, boot_sha: str, root_sha: str, root_size: int
) -> None:
    """Have sfdisk validate GPT and inspect its fixed two-partition layout."""
    fd = disk.fileno()
    disk_path = f"/proc/self/fd/{fd}"
    _tool("/usr/bin/sfdisk", "--verify", disk_path, fds=(fd,))
    raw = _tool("/usr/bin/sfdisk", "--json", disk_path, fds=(fd,))
    identity = _gpt_identity(boot_sha, root_sha)
    try:
        table = json.loads(raw)["partitiontable"]
        p1, p2 = table["partitions"]
        if (
            table["label"] != "gpt"
            or table["unit"] != "sectors"
            or table["sectorsize"] != SECTOR
            or table["id"].lower() != _guid("disk", identity)
            or p1.get("attrs") != "LegacyBIOSBootable"
            or p2.get("attrs") not in (None, "")
        ):
            raise ValueError
        for index, (record, name, offset, size) in enumerate(
            (
                (p1, "frico-boot", BOOT_OFFSET, BOOT_SIZE),
                (p2, "frico-root", ROOT_OFFSET, root_size),
            ),
            1,
        ):
            if (
                record["name"] != name
                or record["start"] != offset // SECTOR
                or record["size"] != size // SECTOR
                or record["type"].upper() != LINUX_FS_TYPE
                or record["uuid"].lower() != _guid(f"p{index}", identity)
            ):
                raise ValueError
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise NativeBootError("Unexpected native QEMU GPT layout") from exc
    if (
        stamp(disk)[2] != ROOT_OFFSET + root_size + TAIL_SIZE
        or digest_span(disk, BOOT_OFFSET, BOOT_SIZE) != boot_sha
        or digest_span(disk, ROOT_OFFSET, root_size) != root_sha
    ):
        raise NativeBootError("GPT partition bytes do not match their pins")
