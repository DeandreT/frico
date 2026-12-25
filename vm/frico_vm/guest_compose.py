# SPDX-License-Identifier: MIT
"""Verify an additive native target over a pinned raw system ext4 in QEMU."""

from __future__ import annotations

import argparse
from collections.abc import Generator, Sequence
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import select
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import BinaryIO, TypedDict
import zlib

from ._package_snapshot import PackageSnapshotError, verified_package_path
from ._static_elf import (
    StaticElfRefusal,
    StaticElfUnavailable,
    verify_static_aarch64_elf,
)
from .initramfs import CpioEntry, encode_cpio_newc
from .manifest import load_manifest, sha256_file
from .native_boot import _import_frico_native, build_native_boot_qemu_command
from .runner import _decompress_gzip_kernel, _terminate_process_group

MIB = 1024 * 1024
MAX_DISK = 1024 * MIB
MAX_TARGET = 128 * MIB
MAX_MEMBER = 64 * MIB
MAX_RECORD = 2 * MIB
MAX_INIT_BYTES = 4 * MIB
MAX_ENTRIES = 4096
MAX_OUTPUT = 256 * 1024
INIT_BUILD_TIMEOUT = 120
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
NONCE_RE = re.compile(r"[0-9a-f]{32}")
SHA256 = re.compile(r"[0-9a-f]{64}")
REPO = Path(__file__).resolve().parents[2]
COMPOSE_INIT_CRATE = REPO / "vm/compose-init"
COMPOSE_INIT_TRIPLE = "aarch64-unknown-linux-musl"
GUEST_FAILURES = frozenset(
    (
        "setup",
        "disk",
        "guest_block_read_only",
        "lower_mount",
        "leaf_overlap",
        "symlink_ancestor",
        "structure",
        "unsupported_lower",
        "overlay_mount",
        "mount_contract",
        "system_metadata",
        "target_mismatch",
        "write_probe",
        "fixture_metadata",
        "unmount",
    )
)


class ComposeError(Exception):
    """A fixed, public failure classification."""


_FileStamp = tuple[int, int, int, int, int]


class _TargetIdentity(TypedDict):
    relative_path: str
    kind: str
    mode: str


class _TargetRecord(_TargetIdentity, total=False):
    size_bytes: int
    sha256: str
    linkname: str


class _GuestOutcome(TypedDict):
    guest_result: str
    clean_shutdown: bool


class _GuestEvidence(_GuestOutcome, total=False):
    target_leaves_checked: int
    system_directories_checked: int
    lower_and_merge_writes_refused: bool
    synthetic_metadata_checked: bool


@contextmanager
def directory(path: Path) -> Generator[int, None, None]:
    """Open a directory component by component without following symlinks."""
    path = path.absolute()
    if path.anchor != "/" or ".." in path.parts:
        raise ComposeError("invalid_path")
    fd = os.open("/", DIR_FLAGS)
    try:
        for part in path.parts[1:]:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def regular_at(
    parent: int, name: str, *, failure: str
) -> Generator[BinaryIO, None, None]:
    # O_PATH never opens a device or FIFO for I/O.
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ComposeError(failure)
        with open(f"/proc/self/fd/{fd}", "rb") as stream:
            yield stream
    finally:
        os.close(fd)


def stamp(stream: BinaryIO) -> _FileStamp:
    st = os.fstat(stream.fileno())
    return (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)


def read_at(parent: int, name: str, limit: int) -> tuple[bytes, int]:
    with regular_at(parent, name, failure="invalid_member") as stream:
        before = stamp(stream)
        if before[2] > limit:
            raise ComposeError("input_limit")
        data = stream.read(limit + 1)
        if len(data) != before[2] or stamp(stream) != before:
            raise ComposeError("input_changed")
        return data, stat.S_IMODE(os.fstat(stream.fileno()).st_mode)


def fingerprint(stream: BinaryIO) -> tuple[int, str, _FileStamp]:
    before = stamp(stream)
    if not 4096 <= before[2] <= MAX_DISK:
        raise ComposeError("disk_size")
    sha = hashlib.sha256()
    remaining = before[2]
    stream.seek(0)
    while remaining:
        data = stream.read(min(remaining, MIB))
        if not data:
            raise ComposeError("disk_changed")
        sha.update(data)
        remaining -= len(data)
    if stream.read(1) or stamp(stream) != before:
        raise ComposeError("disk_changed")
    return before[2], sha.hexdigest(), before


def validate_raw_ext4(stream: BinaryIO, size: int) -> None:
    """Reject ambiguous or replay-dependent inputs before invoking any parser."""
    leading = os.pread(stream.fileno(), 4104, 0)
    if leading[510:512] == b"\x55\xaa" or any(
        leading[start : start + 8] == b"EFI PART" for start in (512, 4096)
    ):
        raise ComposeError("partitioned_disk")
    sb = leading[1024:2048]
    if len(sb) != 1024 or sb[56:58] != b"\x53\xef":
        raise ComposeError("not_raw_ext4")
    blocks = struct.unpack_from("<I", sb, 4)[0]
    log_block_size = struct.unpack_from("<I", sb, 24)[0]
    state = struct.unpack_from("<H", sb, 58)[0]
    compat, incompat, ro_compat = struct.unpack_from("<III", sb, 92)
    journal_inode, journal_device, last_orphan = struct.unpack_from("<III", sb, 224)
    if incompat & 0x80:  # 64-bit block count
        blocks |= struct.unpack_from("<I", sb, 336)[0] << 32
    # Require the ext4 extents feature and the exact span of the filesystem.
    if not incompat & 0x40 or log_block_size != 2 or blocks * 4096 != size:
        raise ComposeError("unsupported_ext4")
    if state != 1 or incompat & 0x4 or ro_compat & 0x10000 or last_orphan:
        raise ComposeError("dirty_ext4")
    if (
        incompat & (0x8 | 0x100)
        or journal_device
        or (compat & 0x4 and not journal_inode)
    ):
        raise ComposeError("unsupported_journal")


def run_bounded(
    command: Sequence[str], *, fd: int, cwd: Path, timeout: float
) -> tuple[int | None, str | None, bytes]:
    output = bytearray()
    deadline = time.monotonic() + timeout
    with subprocess.Popen(
        command,
        cwd=cwd,
        pass_fds=(fd,),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        env={**os.environ, "LC_ALL": "C"},
    ) as proc:
        assert proc.stdout is not None
        pipe = proc.stdout.fileno()
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([pipe], [], [], remaining)[0]:
                    return None, "timeout", bytes(output)
                chunk = os.read(pipe, min(8192, MAX_OUTPUT + 1 - len(output)))
                if not chunk:
                    return (
                        proc.wait(timeout=max(0, deadline - time.monotonic())),
                        None,
                        bytes(output),
                    )
                output.extend(chunk)
                if len(output) > MAX_OUTPUT:
                    return None, "output_limit", bytes(output[:MAX_OUTPUT])
        except subprocess.TimeoutExpired:
            return None, "timeout", bytes(output)
        finally:
            if proc.poll() is None:
                _terminate_process_group(proc)


def checked_text(value: str) -> bool:
    return (
        isinstance(value, str)
        and bool(value)
        and not any(ord(ch) < 32 or ord(ch) == 127 for ch in value)
    )


def target_payload(
    overlay: Path, records: Sequence[_TargetRecord]
) -> tuple[list[CpioEntry], bytes, int]:
    if not 0 < len(records) <= MAX_ENTRIES:
        raise ComposeError("target_limit")
    leaves: dict[str, CpioEntry] = {}
    dirs: set[str] = set()
    rows: list[str] = []
    size = 0
    for record in records:
        relative = record["relative_path"]
        path = PurePosixPath(relative)
        if (
            not checked_text(relative)
            or path.is_absolute()
            or path.as_posix() != relative
            or not path.parts
            or ".." in path.parts
            or "\\" in relative
            or relative.startswith("-")
        ):
            raise ComposeError("unsupported_target_path")
        if relative in leaves:
            raise ComposeError("target_structure")
        dirs.update(str(parent) for parent in path.parents if parent.parts)
        kind = record["kind"]
        with directory(overlay.joinpath(*path.parts[:-1])) as parent:
            if kind == "file":
                expected_size = record["size_bytes"]
                if (
                    not 0 <= expected_size <= MAX_MEMBER
                    or size + expected_size > MAX_TARGET
                ):
                    raise ComposeError("target_limit")
                data, mode = read_at(parent, path.name, expected_size)
                evidence = hashlib.sha256(data).hexdigest()
                if len(data) != expected_size or evidence != record["sha256"]:
                    raise ComposeError("target_changed")
                file_type = stat.S_IFREG
            elif kind == "symlink":
                evidence = os.readlink(path.name, dir_fd=parent)
                if not checked_text(evidence) or evidence != record["linkname"]:
                    raise ComposeError("target_changed")
                data, mode, file_type = evidence.encode(), 0o777, stat.S_IFLNK
            else:
                raise ComposeError("unsupported_target_kind")
        if f"{mode:04o}" != record["mode"]:
            raise ComposeError("target_changed")
        size += len(data)
        leaves[relative] = CpioEntry("target/" + relative, file_type | mode, data)
        rows.append(f"{kind}\t{mode:o}\t{evidence}\t{relative}\n")
    if dirs.intersection(leaves) or len(dirs) + len(leaves) > MAX_ENTRIES:
        raise ComposeError("target_structure")
    dirs_sorted = sorted(dirs)  # Every directory sorts before its descendants.
    entries = [
        CpioEntry("target/" + path, stat.S_IFDIR | 0o755) for path in dirs_sorted
    ]
    index = "".join(f"dir\t755\t-\t{path}\n" for path in dirs_sorted) + "".join(rows)
    return entries + list(leaves.values()), index.encode(), len(dirs)


def _require_manifest_pin(raw: bytes, expected_sha256: object, *, mismatch: str) -> str:
    if not isinstance(expected_sha256, str) or not SHA256.fullmatch(expected_sha256):
        raise ComposeError(mismatch)
    system_src = str(REPO / "system" / "src")
    if system_src not in sys.path:
        sys.path.insert(0, system_src)
    from frico_system.native_boundary import check_manifest_pin

    digest, matched = check_manifest_pin(raw, expected_sha256)
    if not matched:
        raise ComposeError(mismatch)
    return digest


def checked_bundle(
    bundle: Path, expected_manifest_sha256: str
) -> tuple[list[CpioEntry], bytes, int, int]:
    with directory(bundle) as parent:
        if set(os.listdir(parent)) != {"board", "target", "reports", "manifest.json"}:
            raise ComposeError("not_standard_bundle")
        raw, _ = read_at(parent, "manifest.json", MAX_RECORD)
        observed_sha256 = _require_manifest_pin(
            raw, expected_manifest_sha256, mismatch="bundle_pin"
        )
        verified = _import_frico_native().verify_native_bundle(bundle)
        if not all(
            verified.get(key) is True
            for key in ("verified", "board_verified", "target_verified")
        ):
            raise ComposeError("bundle_verification")
        if observed_sha256 != verified["manifest_sha256"]:
            raise ComposeError("bundle_changed")
        manifest = json.loads(raw)
    with directory(bundle / "target") as parent:
        raw, _ = read_at(parent, "manifest.json", MAX_RECORD)
    _require_manifest_pin(
        raw, manifest["target"]["manifest_sha256"], mismatch="target_changed"
    )
    target = json.loads(raw)
    if target.get("profile") != "default" or target.get("include_standalone_session"):
        raise ComposeError("not_standard_bundle")
    entries, index, dir_count = target_payload(
        bundle / "target/overlay", target["staged_files"]
    )
    return entries, index, len(target["staged_files"]), dir_count


@contextmanager
def verified_bootstrap_input(
    path: Path,
    size: int,
    digest: str,
    failure: str,
    *,
    scratch: Path,
) -> Generator[Path, None, None]:
    """Open a confined source and yield only the private Rust-verified bytes."""
    # The Rust snapshot API takes a path; never give it the caller's ancestors.
    with directory(path.parent) as parent:
        data, _ = read_at(parent, path.name, size)
    if len(data) != size or not isinstance(digest, str) or not SHA256.fullmatch(digest):
        raise ComposeError(failure)
    with tempfile.TemporaryDirectory(prefix="bootstrap-", dir=scratch) as temporary:
        candidate = Path(temporary) / path.name
        candidate.write_bytes(data)
        try:
            with verified_package_path(
                candidate,
                size,
                digest,
                follow_symlinks=False,
                directory=scratch,
            ) as admitted:
                yield admitted
        except PackageSnapshotError:
            raise ComposeError(failure) from None


def encode_ext4_compose_options(nonce: str, metadata: bool) -> bytes:
    """Encode the fixed, distinctly selected ext4 mode options for compose-init."""
    if (
        not isinstance(nonce, str)
        or NONCE_RE.fullmatch(nonce) is None
        or type(metadata) is not bool
    ):
        raise ComposeError("invalid_compose_options")
    return f"{nonce} ext4 {1 if metadata else 0}\n".encode("ascii")


def _validate_compose_init_elf(data: bytes) -> None:
    try:
        verify_static_aarch64_elf("exec_4m", data)
    except StaticElfRefusal:
        raise ComposeError("init_not_static_aarch64") from None
    except StaticElfUnavailable:
        raise ComposeError("artifact_engine_unavailable") from None


def _build_compose_init(scratch: Path) -> bytes:
    """Build the locked static ARM64 compose-init binary offline inside scratch."""
    cargo = shutil.which("cargo")
    if cargo is None:
        raise ComposeError("missing_cargo")
    manifest_path = COMPOSE_INIT_CRATE / "Cargo.toml"
    lock_path = COMPOSE_INIT_CRATE / "Cargo.lock"
    if not manifest_path.is_file() or not lock_path.is_file():
        raise ComposeError("init_build_failed")
    build_env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_BUILD_TARGET",
        "CARGO_TARGET_DIR",
    ):
        build_env.pop(name, None)
    try:
        resolved_scratch = scratch.resolve(strict=True)
        with tempfile.TemporaryDirectory(
            prefix="compose-init-", dir=resolved_scratch
        ) as temp:
            target = Path(temp) / "target"
            build_env.update(
                RUSTUP_AUTO_INSTALL="0",
                CARGO_NET_OFFLINE="true",
                LC_ALL="C",
                TMPDIR=temp,
                CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld",
                RUSTFLAGS=(
                    "-Zthreads=4 -Clinker-flavor=ld.lld "
                    "-Ctarget-feature=+crt-static -Crelocation-model=static "
                    f"--remap-path-prefix={COMPOSE_INIT_CRATE}=/src "
                    f"--remap-path-prefix={temp}=/tmp"
                ),
            )
            with subprocess.Popen(
                [
                    cargo,
                    "+nightly",
                    "build",
                    "--release",
                    "--locked",
                    "--offline",
                    "--no-default-features",
                    "--manifest-path",
                    str(manifest_path),
                    "--target-dir",
                    str(target),
                    "--target",
                    COMPOSE_INIT_TRIPLE,
                    "--bin",
                    "compose-init",
                    "-j",
                    "4",
                ],
                cwd=temp,
                env=build_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            ) as proc:
                try:
                    proc.communicate(timeout=INIT_BUILD_TIMEOUT)
                except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
                    _terminate_process_group(proc)
                    proc.communicate()
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    raise ComposeError("init_build_timeout") from None
                if proc.returncode:
                    raise ComposeError("init_build_failed")
            binary = target / COMPOSE_INIT_TRIPLE / "release/compose-init"
            fd = os.open(
                binary,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            )
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise ComposeError("init_build_failed")
                data = stream.read(MAX_INIT_BYTES + 1)
    except OSError:
        raise ComposeError("init_build_failed") from None
    _validate_compose_init_elf(data)
    return data


def prepare_bootstrap(
    bundle: Path,
    bundle_sha256: str,
    inputs: Path | None,
    scratch: Path,
    nonce: str,
    metadata: bool,
) -> tuple[Path, Path, int, int]:
    del inputs  # Preserved for signature compatibility; ext4 PID 1 is static Rust.
    target, index, leaf_count, dir_count = checked_bundle(bundle, bundle_sha256)
    manifest = load_manifest()
    kernel = manifest.select_kernel("phoenix-7.2-15")
    image = scratch / "Image"
    with verified_bootstrap_input(
        bundle / "board/Image.gz",
        kernel.size,
        kernel.sha256,
        "kernel_pin",
        scratch=scratch,
    ) as compressed:
        _decompress_gzip_kernel(compressed, image)
    if sha256_file(image) != (kernel.decompressed_size, kernel.decompressed_sha256):
        raise ComposeError("kernel_pin")
    options = encode_ext4_compose_options(nonce, metadata)
    init = _build_compose_init(scratch)
    entries = [
        CpioEntry(name, stat.S_IFDIR | 0o755)
        for name in (
            "dev",
            "proc",
            "sys",
            "work",
            "target",
        )
    ]
    entries.extend(
        (
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
            CpioEntry("init", stat.S_IFREG | 0o755, init),
            CpioEntry("target-index", stat.S_IFREG | 0o400, index),
            CpioEntry("compose-options", stat.S_IFREG | 0o400, options),
        )
    )
    initrd = scratch / "initramfs.cpio.gz"
    compressor = zlib.compressobj(level=3, wbits=31)
    with initrd.open("wb") as stream:
        stream.write(compressor.compress(encode_cpio_newc(entries + target)))
        stream.write(compressor.flush())
    return image, initrd, leaf_count, dir_count


def qemu_command(qemu: str, image: Path, initrd: Path, disk_fd: int) -> list[str]:
    command = build_native_boot_qemu_command(
        qemu_bin=qemu,
        kernel_path=image,
        initramfs_path=initrd,
        ext4_root_path=Path("/"),
        memory_mb=768,
    )
    file_index = command.index("-blockdev") + 1
    node = json.loads(command[file_index])
    node["filename"] = "/dev/fdset/1"
    command[file_index] = json.dumps(node, separators=(",", ":"))
    command[file_index - 1 : file_index - 1] = ["-add-fd", f"fd={disk_fd},set=1"]
    command[command.index("-append") + 1] = (
        "console=ttyAMA0,115200 rdinit=/init panic=-1 loglevel=4"
    )
    return command


def guest_evidence(
    console: bytes, nonce: str, leaf_count: int, dir_count: int, metadata: bool
) -> _GuestEvidence:
    prefix = f"FRICO_COMPOSE {nonce} ".encode()
    lines = console.replace(b"\r", b"").splitlines()
    events = [line.removeprefix(prefix) for line in lines if line.startswith(prefix)]
    shutdown = events[-1:] == [b"shutdown"] and any(
        re.fullmatch(rb"(?:\[\s*\d+\.\d+\] )?reboot: Power down", line.strip())
        for line in lines
    )
    if len(events) != 2 or events[1] != b"shutdown":
        return {"guest_result": "incomplete", "clean_shutdown": False}
    error = events[0].decode("ascii", "replace").removeprefix("fail ")
    if events[0].startswith(b"fail ") and error in GUEST_FAILURES:
        return {
            "guest_result": error,
            "clean_shutdown": shutdown and error != "unmount",
        }
    match = re.fullmatch(rb"pass (\d{1,4}) (\d{1,4}) ([01])", events[0])
    if (
        not match
        or int(match[1]) != leaf_count
        or not 1 <= int(match[2]) <= dir_count + 1
        or match[3] != (b"1" if metadata else b"0")
    ):
        return {"guest_result": "invalid_evidence", "clean_shutdown": shutdown}
    return {
        "guest_result": "pass",
        "clean_shutdown": shutdown,
        "target_leaves_checked": leaf_count,
        "system_directories_checked": int(match[2]),
        "lower_and_merge_writes_refused": True,
        "synthetic_metadata_checked": metadata,
    }


def run(args: argparse.Namespace) -> dict[str, object]:
    report: dict[str, object] = {
        "passed": False,
        "scope": "initramfs_only_guest_composition",
        "guest_system_payload_executed": False,
        "qemu_started": False,
        "clean_shutdown": False,
        "timed_out": False,
    }
    phase = "disk_open"
    try:
        with (
            directory(args.system.parent) as parent,
            regular_at(parent, args.system.name, failure="not_regular_disk") as disk,
        ):
            before = fingerprint(disk)
            report["system_sha256_before"] = before[1]
            report["system_size_bytes"] = before[0]
            try:
                if before[1] != args.system_sha256:
                    raise ComposeError("system_pin")
                validate_raw_ext4(disk, before[0])
                phase = "scratch"
                work_dir = args.work_dir.absolute()
                with directory(work_dir) as work:
                    st = os.fstat(work)
                    if (
                        st.st_uid != os.geteuid()
                        or stat.S_IMODE(st.st_mode) != 0o700
                        or work_dir.is_relative_to(REPO)
                    ):
                        raise ComposeError("not_private_work_dir")
                with tempfile.TemporaryDirectory(
                    prefix="frico-compose-", dir=work_dir
                ) as temporary:
                    scratch = Path(temporary)
                    fd = disk.fileno()
                    phase = "filesystem_check"
                    e2fsck = shutil.which("e2fsck")
                    if not e2fsck:
                        raise ComposeError("missing_e2fsck")
                    rc, stop, _ = run_bounded(
                        [e2fsck, "-fn", f"/proc/self/fd/{fd}"],
                        fd=fd,
                        cwd=scratch,
                        timeout=60,
                    )
                    if stop or rc != 0:
                        raise ComposeError(f"filesystem_{stop or 'check_failed'}")
                    phase = "bootstrap"
                    nonce = secrets.token_hex(16)
                    image, initrd, leaves, dirs = prepare_bootstrap(
                        args.bundle_dir,
                        args.bundle_manifest_sha256,
                        getattr(args, "inputs_dir", None),
                        scratch,
                        nonce,
                        args.metadata_fixture,
                    )
                    phase = "qemu"
                    qemu = shutil.which("qemu-system-aarch64")
                    if not qemu:
                        raise ComposeError("missing_qemu")
                    if stamp(disk) != before[2]:
                        raise ComposeError("disk_changed")
                    rc, stop, console = run_bounded(
                        qemu_command(qemu, image, initrd, fd),
                        fd=fd,
                        cwd=scratch,
                        timeout=args.timeout,
                    )
                    report.update(
                        qemu_started=True,
                        qemu_exit_code=rc,
                        timed_out=stop == "timeout",
                    )
                    evidence = guest_evidence(
                        console, nonce, leaves, dirs, args.metadata_fixture
                    )
                    report.update(evidence)
                    report["clean_shutdown"] = (
                        evidence["clean_shutdown"] and rc == 0 and stop is None
                    )
                    if (
                        stop
                        or rc != 0
                        or not report["clean_shutdown"]
                        or report["guest_result"] != "pass"
                    ):
                        report["error"] = f"qemu_{stop or 'guest_failed'}"
            finally:
                report["system_byte_identical"] = False
                after = fingerprint(disk)
                report["system_sha256_after"] = after[1]
                report["system_byte_identical"] = before == after
                if before != after:
                    raise ComposeError("disk_changed")
    except ComposeError as exc:
        report["error"] = str(exc)
    except (OSError, RuntimeError, ValueError, KeyError, ImportError):
        # Tool errors may carry private paths or arbitrary filesystem output.
        report["error"] = f"{phase}_failed"
    report["passed"] = "error" not in report and report.get(
        "system_byte_identical", False
    )
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--system", required=True, type=Path, help="raw system-only ext4 regular file"
    )
    parser.add_argument(
        "--system-sha256", required=True, help="independently known whole-file digest"
    )
    parser.add_argument(
        "--bundle-dir", required=True, type=Path, help="verified standard native bundle"
    )
    parser.add_argument(
        "--bundle-manifest-sha256",
        required=True,
        help="independently known bundle manifest digest",
    )
    parser.add_argument(
        "--inputs-dir",
        type=Path,
        default=None,
        help="optional unused compatibility option; ext4 PID 1 is static Rust",
    )
    parser.add_argument(
        "--work-dir", required=True, type=Path, help="caller-owned 0700 scratch parent"
    )
    parser.add_argument("--timeout", type=int, default=80, metavar="SECONDS")
    parser.add_argument(
        "--metadata-fixture",
        action="store_true",
        help="assert the inert fixture metadata contract",
    )
    args = parser.parse_args(argv)
    if not all(
        SHA256.fullmatch(pin)
        for pin in (args.system_sha256, args.bundle_manifest_sha256)
    ):
        parser.error("require lowercase SHA-256 digests")
    if not 1 <= args.timeout <= 120:
        parser.error("require a timeout of 1 to 120 seconds")
    report = run(args)
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
