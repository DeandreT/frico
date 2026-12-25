# SPDX-License-Identifier: MIT
"""Generate offline guest-compose fixtures with a local e2fsprogs.

Run ``python3 -B vm/tests/guest_compose_fixtures.py /absolute/new/private-dir``.
The directory must not exist and its parents must already exist. With
``mke2fs``, ``debugfs`` and ``e2fsck`` in ``/usr/bin``, this writes five 16 MiB
images: clean.ext4, existing-leaf.ext4, symlink-ancestor.ext4,
non-directory-ancestor.ext4 and needs-replay.ext4. OWNER_MARKER.json describes
retention; readback.json records the exact metadata and image SHA-256s. Use the
same e2fsprogs version for reproducible bytes. This tests only the listed
synthetic entries. Bad digests, non-ext4 inputs and changed target identity
are separate host-side checks.
"""

import argparse
from collections.abc import Generator, Sequence
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
from typing import BinaryIO, TypedDict


class ImageReadback(TypedDict):
    bytes: int
    sha256: str
    needs_replay: bool
    e2fsck_read_only_exit: int


IMAGE_BYTES = 16 * 1024 * 1024
UUID = "e7391000-a790-4000-8000-000000000069"
REPO = Path(__file__).resolve().parents[2]
DATA_PATH = "/usr/frico-fixture/data"
HARD_PATH = "/usr/frico-fixture/hard"
LINK_PATH = "/usr/frico-fixture/link"
DATA = b"Frico guest compose synthetic fixture\n"
ACCESS = ((1, 7, -1), (2, 5, 2345), (4, 4, -1), (8, 1, 2346), (16, 5, -1), (32, 1, -1))
DEFAULT = ((1, 7, -1), (2, 5, 2345), (4, 4, -1), (8, 4, 2346), (16, 5, -1), (32, 0, -1))


def acl(entries: Sequence[tuple[int, int, int]]) -> bytes:
    # Linux POSIX ACL xattr wire format. libext2fs translates this to ext4's
    # on-disk ACL encoding and reverses that translation on readback.
    return struct.pack("<I", 2) + b"".join(
        struct.pack("<HHi", *entry) for entry in entries
    )


def ext4_acl(entries: Sequence[tuple[int, int, int]]) -> bytes:
    return struct.pack("<I", 1) + b"".join(
        struct.pack("<HHi", tag, permissions, ident)
        if tag in (2, 8)
        else struct.pack("<HH", tag, permissions)
        for tag, permissions, ident in entries
    )


ACLS = {"system.posix_acl_access": ACCESS, "system.posix_acl_default": DEFAULT}
XATTRS = {
    "/usr": {
        "system.posix_acl_access": acl(ACCESS),
        "system.posix_acl_default": acl(DEFAULT),
        "user.frico": b"frico-fixture:usr\x00\x01",
    },
    DATA_PATH: {
        # VFS revision 2, no effective flag, zero permitted and inheritable sets.
        "security.capability": struct.pack("<IIIII", 0x02000000, 0, 0, 0, 0),
        "user.frico": b"frico-fixture:data\x00\x02",
    },
}
VARIANTS = {
    "clean.ext4": (),
    "existing-leaf.ext4": (
        "mkdir /usr/bin",
        "write stage.data /usr/bin/monado-cli",
        "sif /usr/bin/monado-cli mode 0100640",
    ),
    "symlink-ancestor.ext4": ("symlink /usr/bin ../usr/frico-fixture",),
    "non-directory-ancestor.ext4": (
        "write stage.data /usr/bin",
        "sif /usr/bin mode 0100640",
    ),
    "needs-replay.ext4": ("feature needs_recovery",),
}


@contextmanager
def private_output(path: Path) -> Generator[int, None, None]:
    if path.anchor != "/" or path == Path("/") or ".." in path.parts:
        raise ValueError(
            "destination must be an absolute new directory with no '..' components"
        )
    if path.is_relative_to(REPO):
        raise ValueError("destination must be outside the checkout")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    parent = os.open("/", flags)
    try:
        for component in path.parts[1:-1]:
            child = os.open(component, flags, dir_fd=parent)
            os.close(parent)
            parent = child
        os.mkdir(path.name, 0o700, dir_fd=parent)
        fd = os.open(path.name, flags, dir_fd=parent)
        try:
            yield fd
        except BaseException:
            listing = os.open(".", flags, dir_fd=fd)
            try:
                for name in os.listdir(listing):
                    os.unlink(name, dir_fd=fd)
            finally:
                os.close(listing)
            os.rmdir(path.name, dir_fd=parent)
            raise
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def read_file(fd: int, name: str) -> BinaryIO:
    return os.fdopen(os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb")


def new_file(fd: int, name: str) -> BinaryIO:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    return os.fdopen(os.open(name, flags, 0o600, dir_fd=fd), "wb")


def write_file(fd: int, name: str, data: bytes) -> None:
    with new_file(fd, name) as out:
        out.write(data)


def tool(
    fd: int, command: Sequence[str], *, check: bool = True
) -> subprocess.CompletedProcess[bytes]:
    # All arguments are fixed or derived from constants. -R/-f strings never
    # contain a user path; tool files are relative to the pinned output fd.
    binary, *args = command
    return subprocess.run(
        [f"/usr/bin/{binary}", *args],
        cwd=f"/proc/self/fd/{fd}",
        pass_fds=(fd,),
        env={
            "PATH": "/usr/bin",
            "LC_ALL": "C",
            "E2FSPROGS_FAKE_TIME": "1700000000",
            "MKE2FS_CONFIG": "stage.config",
        },
        stdin=subprocess.DEVNULL,
        capture_output=True,
        timeout=30,
        check=check,
    )


def debug(fd: int, image: str, command: str) -> subprocess.CompletedProcess[bytes]:
    return tool(fd, ["debugfs", "-R", command, image])


def inode(
    fd: int,
    image: str,
    path: str,
    file_type: str,
    mode: int,
    *,
    owner: tuple[int, int] | None = None,
    links: int | None = None,
    target: str | None = None,
) -> int:
    record = debug(fd, image, f"stat {path}").stdout.decode()
    match = re.search(r"Inode:\s+(\d+)\s+Type:\s+(\S+)\s+Mode:\s+([0-7]+)", record)
    if not match or (match[2], int(match[3], 8)) != (file_type, mode):
        raise ValueError(f"{image}:{path} has unexpected type or mode: {record}")
    if owner is not None and not re.search(
        rf"User:\s+{owner[0]}\s+Group:\s+{owner[1]}\b", record
    ):
        raise ValueError(f"{image}:{path} has unexpected UID/GID")
    if links is not None and not re.search(rf"Links:\s+{links}\b", record):
        raise ValueError(f"{image}:{path} has unexpected link count")
    if target is not None and f'Fast link dest: "{target}"' not in record:
        raise ValueError(f"{image}:{path} has unexpected symlink target")
    return int(match[1])


def read_xattr(fd: int, image: str, path: str, key: str, *, raw: bool = False) -> bytes:
    flag = "-r " if raw else ""
    debug(fd, image, f"ea_get {flag}-f stage.readback {path} {key}")
    with read_file(fd, "stage.readback") as result:
        value = result.read()
    os.unlink("stage.readback", dir_fd=fd)
    return value


def verify(fd: int, image: str) -> ImageReadback:
    replay = image == "needs-replay.ext4"
    with read_file(fd, image) as stream:
        size = os.fstat(stream.fileno()).st_size
        stream.seek(1024)
        superblock = stream.read(1024)
        stream.seek(0)
        digest = hashlib.sha256()
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    magic, state = struct.unpack_from("<HH", superblock, 0x38)
    incompatible, read_only = struct.unpack_from("<II", superblock, 0x60)
    if (size, magic, state) != (IMAGE_BYTES, 0xEF53, 1) or not (read_only & 0x400):
        raise ValueError(
            f"{image}: wrong size, ext4 magic, state or metadata checksum feature"
        )
    if bool(incompatible & 4) != replay:
        raise ValueError(f"{image}: wrong journal recovery flag")
    checked = tool(fd, ["e2fsck", "-fn", image], check=False)
    skipped_replay = b"skipping journal recovery" in checked.stdout + checked.stderr
    if checked.returncode != 0 or skipped_replay != replay:
        raise ValueError(
            f"{image}: unexpected read-only e2fsck result: "
            f"{checked.returncode} {checked.stdout!r} {checked.stderr!r}"
        )

    inode(fd, image, "/usr", "directory", 0o751, owner=(123, 456))
    data_inode = inode(
        fd, image, DATA_PATH, "regular", 0o640, owner=(123, 456), links=2
    )
    hard_inode = inode(
        fd, image, HARD_PATH, "regular", 0o640, owner=(123, 456), links=2
    )
    if data_inode != hard_inode or debug(fd, image, f"cat {DATA_PATH}").stdout != DATA:
        raise ValueError(f"{image}: hardlink identity or data bytes differ")
    inode(fd, image, LINK_PATH, "symlink", 0o777, target="data")
    for path, attrs in XATTRS.items():
        for key, expected in attrs.items():
            if key in ACLS:
                actual = read_xattr(fd, image, path, key, raw=True)
                expected = ext4_acl(ACLS[key])
            else:
                actual = read_xattr(fd, image, path, key)
            if actual != expected:
                raise ValueError(f"{image}:{path} xattr {key} differs: {actual.hex()}")

    if image == "existing-leaf.ext4":
        inode(fd, image, "/usr/bin/monado-cli", "regular", 0o640)
    elif image == "symlink-ancestor.ext4":
        inode(fd, image, "/usr/bin", "symlink", 0o777, target="../usr/frico-fixture")
    elif image == "non-directory-ancestor.ext4":
        inode(fd, image, "/usr/bin", "regular", 0o640)
    elif b"File not found" not in debug(fd, image, "stat /usr/bin").stderr:
        raise ValueError(f"{image}: expected /usr/bin to be absent")
    return {
        "bytes": size,
        "sha256": digest.hexdigest(),
        "needs_replay": replay,
        "e2fsck_read_only_exit": checked.returncode,
    }


def build(fd: int) -> dict[str, ImageReadback]:
    write_file(fd, "stage.config", b"")
    write_file(fd, "stage.data", DATA)
    clean = "clean.ext4"
    with new_file(fd, clean) as output:
        output.truncate(IMAGE_BYTES)
    tool(
        fd,
        [
            "mke2fs",
            "-q",
            "-F",
            "-t",
            "ext4",
            "-b",
            "4096",
            "-I",
            "256",
            "-N",
            "1024",
            "-m",
            "0",
            "-L",
            "frico-compose",
            "-U",
            UUID,
            "-O",
            "none,has_journal,ext_attr,extent,filetype,metadata_csum",
            "-E",
            f"lazy_itable_init=0,lazy_journal_init=0,hash_seed={UUID},root_owner=0:0,root_perms=0755",
            clean,
        ],
    )
    commands = [
        "mkdir /usr",
        "mkdir /usr/frico-fixture",
        f"write stage.data {DATA_PATH}",
        f"ln {DATA_PATH} {HARD_PATH}",
        f"sif {DATA_PATH} links_count 2",
        f"symlink {LINK_PATH} data",
        "sif /usr uid 123",
        "sif /usr gid 456",
        "sif /usr mode 040751",
        f"sif {DATA_PATH} uid 123",
        f"sif {DATA_PATH} gid 456",
        f"sif {DATA_PATH} mode 0100640",
    ]
    scratch = ["stage.config", "stage.data"]
    for path, attrs in XATTRS.items():
        for name, payload in attrs.items():
            staging = f"stage.attr{len(scratch)}"
            write_file(fd, staging, payload)
            scratch.append(staging)
            commands.append(f"ea_set -f {staging} {path} {name}")
    for image, changes in VARIANTS.items():
        if image != clean:
            with read_file(fd, clean) as source, new_file(fd, image) as target:
                shutil.copyfileobj(source, target, length=1024 * 1024)
        script = f"stage.{image}.commands"
        write_file(
            fd,
            script,
            ("\n".join(commands if image == clean else changes) + "\n").encode(),
        )
        scratch.append(script)
        written = tool(fd, ["debugfs", "-w", "-f", script, image])
        if len(written.stderr.splitlines()) != 1 or not written.stderr.startswith(
            b"debugfs "
        ):
            raise ValueError(
                f"{image}: debugfs write reported an error: {written.stderr!r}"
            )
    return finalize(fd, scratch)


def finalize(fd: int, scratch: Sequence[str]) -> dict[str, ImageReadback]:
    images = {image: verify(fd, image) for image in VARIANTS}
    for name in scratch:
        os.unlink(name, dir_fd=fd)

    readback = {
        "schema_version": 1,
        "e2fsprogs": tool(fd, ["debugfs", "-V"]).stderr.decode().splitlines()[0],
        "volume_uuid": UUID,
        "images": images,
        "metadata": {
            "/usr": {"uid": 123, "gid": 456, "mode": "0751"},
            DATA_PATH: {
                "uid": 123,
                "gid": 456,
                "mode": "0640",
                "bytes_hex": DATA.hex(),
                "links": 2,
            },
            HARD_PATH: {"hardlink_to": DATA_PATH},
            LINK_PATH: {"symlink_to": "data"},
        },
        "xattr_hex": {
            path: {name: value.hex() for name, value in attrs.items()}
            for path, attrs in XATTRS.items()
        },
        "ext4_acl_hex": {
            name: ext4_acl(entries).hex() for name, entries in ACLS.items()
        },
    }
    write_file(fd, "readback.json", (json.dumps(readback, indent=2) + "\n").encode())
    write_file(
        fd,
        "OWNER_MARKER.json",
        (
            json.dumps(
                {
                    "schema_version": 1,
                    "generator": "vm/tests/guest_compose_fixtures.py",
                    "purpose": "Disposable synthetic guest-compose fixtures; consume read-only.",
                    "retention": "Retain until the composed test releases these fixtures.",
                    "images": list(VARIANTS),
                    "readback": "readback.json",
                },
                indent=2,
            )
            + "\n"
        ).encode(),
    )
    return images


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        with private_output(args.destination) as fd:
            images = build(fd)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        detail = (
            f": {error.stderr!r}"
            if isinstance(error, subprocess.CalledProcessError)
            else ""
        )
        print(f"fixture preparation failed: {error}{detail}", file=sys.stderr)
        return 1
    for name, result in images.items():
        print(f"{name} {result['bytes']} {result['sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
