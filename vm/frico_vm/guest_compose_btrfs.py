# SPDX-License-Identifier: MIT
"""Run the isolated Btrfs composition guest from a trusted verifier handoff."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import stat
import tempfile
from typing import TypedDict

from . import _system_observation as observation_wire
from ._board_layer import (
    BOARD_GUEST_FAILURES,
    MAX_BOARD_IMAGE_BYTES,
    VerifiedBoardLayer,
    board_qemu_command,
    encode_board_compose_options,
    encode_board_layer_context,
    fingerprint_board_fd,
    parse_board_evidence,
    parse_board_index_summary,
    run_bounded_fds,
    validate_board_ext4_fd,
)
from ._session_binding import MARKER, POLICY, BindingRequest, SessionBinding
from .ext4_root import _import_frico_target
from .guest_compose import (
    MAX_ENTRIES,
    MAX_MEMBER,
    MAX_RECORD,
    MAX_TARGET,
    REPO,
    SHA256,
    ComposeError,
    _require_manifest_pin,
    checked_bundle,
    directory,
    qemu_command,
    read_at,
    run_bounded,
    target_payload,
    verified_bootstrap_input,
)
from .initramfs import CpioEntry, encode_cpio_newc
from .manifest import load_manifest

MIB = 1024 * 1024
MAX_VOLUME_BYTES = 5 * 1024 * MIB
MAX_INIT_BYTES = 4 * MIB
# Linux UAPI values; the pinned CPython build does not expose these in fcntl.
F_GET_SEALS = 1034
REQUIRED_SEALS = 0x0008 | 0x0004 | 0x0002 | 0x0001  # WRITE | GROW | SHRINK | SEAL
GUEST_FAILURES = frozenset(
    {
        "setup",
        "disk",
        "guest_block_read_only",
        "lower_mount",
        "btrfs_identity",
        "btrfs_device_count",
        "btrfs_subvolume",
        "btrfs_nested_subvolume",
        "overlay_mount",
        "mount_contract",
        "system_metadata",
        "fixture_metadata",
        "loader_fixture",
        "session_binding",
        "system_observation",
        "write_probe",
        "unmount",
        "target_index",
        "target_mismatch",
        "leaf_overlap",
        "symlink_ancestor",
        "structure",
        "unsupported_lower",
        "lower_limit",
    }
)


@dataclass(frozen=True)
class VerifiedVolume:
    """Borrowed FD from the fixed Rust producer; the caller must keep it open."""

    fd: int
    length: int
    sha256: str
    subvolid: int


@dataclass(frozen=True)
class Bootstrap:
    """Pinned Phoenix input and the trusted static ARM64 compose-init build."""

    kernel_gzip: Path
    init: Path
    init_sha256: str


@dataclass(frozen=True)
class TargetSnapshot:
    """Trusted CPIO snapshot and index, with no path imports after boot."""

    entries: tuple[CpioEntry, ...]
    index: bytes
    leaves: int
    directories: int

    @classmethod
    def from_verified_bundle(cls, bundle: Path, manifest_sha256: str) -> TargetSnapshot:
        entries, index, leaves, directories = checked_bundle(bundle, manifest_sha256)
        return cls(tuple(entries), index, leaves, directories)

    @classmethod
    def from_verified_target(cls, stage: Path, manifest_sha256: str) -> TargetSnapshot:
        """Verify a staged target with the standard verifier before freezing its payload."""
        if not SHA256.fullmatch(manifest_sha256):
            raise ComposeError("target_manifest_pin")
        try:
            with directory(stage) as parent:
                raw, _ = read_at(parent, "manifest.json", MAX_RECORD)
            observed_sha256 = _require_manifest_pin(
                raw, manifest_sha256, mismatch="target_manifest_pin"
            )
            _, _, verifier = _import_frico_target()
            report = verifier.verify_staged_target(
                stage, expected_manifest_sha256=manifest_sha256
            )
            if (
                report.get("verified") is not True
                or report.get("manifest_sha256") != observed_sha256
            ):
                raise ComposeError("target_verification")
            data = json.loads(raw)
            if data.get("include_standalone_session"):
                raise ComposeError("target_standalone_session")
            records = data["staged_files"]
            entries, index, directories = target_payload(stage / "overlay", records)
            snapshot = cls(tuple(entries), index, len(records), directories)
            snapshot.check_cpio_boundary()
            return snapshot
        except ComposeError:
            raise
        except (
            OSError,
            ValueError,
            RuntimeError,
            ImportError,
            KeyError,
            TypeError,
        ) as exc:
            raise ComposeError("target_verification") from exc

    def check_cpio_boundary(self) -> None:
        if (
            not 0 < self.leaves <= MAX_ENTRIES
            or not 0 <= self.directories <= MAX_ENTRIES
            or len(self.entries) != self.leaves + self.directories
            or len(self.entries) > MAX_ENTRIES
            or not 0 < len(self.index) <= MAX_RECORD
            or sum(len(entry.data) for entry in self.entries) > MAX_TARGET
        ):
            raise ComposeError("target_limit")
        seen = {PurePosixPath("target")}
        dirs = seen.copy()
        for entry in self.entries:
            path = PurePosixPath(entry.path)
            kind = stat.S_IFMT(entry.mode)
            if (
                not entry.path.startswith("target/")
                or path.as_posix() != entry.path
                or ".." in path.parts
                or "\0" in entry.path
                or path in seen
                or path.parent not in dirs
                or kind not in (stat.S_IFDIR, stat.S_IFREG, stat.S_IFLNK)
                or len(entry.data) > MAX_MEMBER
            ):
                raise ComposeError("target_cpio_boundary")
            if kind == stat.S_IFDIR:
                dirs.add(path)
            seen.add(path)


class _ReportBase(TypedDict):
    passed: bool
    qemu_started: bool
    clean_shutdown: bool
    system_byte_identical: bool
    system_layer_executed: bool
    target_layer_executed: bool
    session_activated: bool
    physical_boot_observed: bool
    drm_observed: bool
    steam_observed: bool


class BtrfsReport(_ReportBase, total=False):
    error: str
    guest_result: str
    qemu_exit_code: int | None
    timed_out: bool
    subvolid: int
    volume_sha256: str
    volume_length: int
    target_leaves_checked: int
    system_directories_checked: int
    synthetic_metadata_checked: bool
    loader_fixture_sha256: str
    session_binding_policy: str
    session_binding_result: str
    session_binding_sha256: str
    session_target_manifest_sha256: str
    session_pins_sha256: str
    installed_system_verified: bool
    runtime_verified: bool
    system_observation: observation_wire.ObservationReport
    lower_and_merge_writes_refused: bool
    compose_mode: str
    board_manifest_sha256: str
    board_image_sha256: str
    board_image_bytes: int
    board_index_sha256: str
    board_features: list[str]
    board_audio_units: list[str]
    board_byte_identical: bool
    board_layer_executed: bool
    board_leaves_checked: int
    board_receipt_sha256: str


def _stamp(fd: int) -> tuple[int, int, int, int, int]:
    st = os.fstat(fd)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def valid_subvolid(value: object) -> bool:
    return type(value) is int and (value == 5 or 256 <= value <= 2**64 - 256)


def _fingerprint(fd: int, volume: VerifiedVolume) -> tuple[int, int, int, int, int]:
    st = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if (
        not stat.S_ISREG(st.st_mode)
        or flags & os.O_ACCMODE != os.O_RDONLY
        or flags & os.O_PATH
    ):
        raise ComposeError("not_read_only_regular_fd")
    try:
        seals = fcntl.fcntl(fd, F_GET_SEALS)
        name = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as exc:
        raise ComposeError("not_sealed_memfd") from exc
    if (
        seals & REQUIRED_SEALS != REQUIRED_SEALS
        or not name.startswith("/memfd:")
        or not name.endswith(" (deleted)")
        or st.st_nlink != 0
    ):
        raise ComposeError("not_sealed_memfd")
    before = _stamp(fd)
    if st.st_size != volume.length or before[2] != volume.length:
        raise ComposeError("volume_length")
    digest = hashlib.sha256()
    offset = 0
    while offset < volume.length:
        chunk = os.pread(fd, min(MIB, volume.length - offset), offset)
        if not chunk:
            raise ComposeError("volume_length")
        digest.update(chunk)
        offset += len(chunk)
    if os.pread(fd, 1, offset) or _stamp(fd) != before:
        raise ComposeError("volume_changed")
    if digest.hexdigest() != volume.sha256:
        raise ComposeError("volume_digest")
    return before


@contextmanager
def _borrow(volume: VerifiedVolume) -> Generator[int, None, None]:
    fd = os.dup(volume.fd)
    try:
        yield fd
    finally:
        os.close(fd)


def _kernel_image(path: Path, output: Path) -> None:
    kernel = load_manifest().select_kernel("phoenix-7.2-15")
    with verified_bootstrap_input(
        path,
        kernel.size,
        kernel.sha256,
        "kernel_pin",
        scratch=output.parent,
    ) as compressed:
        size = kernel.decompressed_size
        if size is None or kernel.decompressed_sha256 is None:
            raise ComposeError("kernel_pin")
        with gzip.open(compressed, "rb") as stream:
            raw = stream.read(size + 1)
    if (
        len(raw) != size
        or hashlib.sha256(raw).hexdigest() != kernel.decompressed_sha256
    ):
        raise ComposeError("kernel_pin")
    output.write_bytes(raw)


def _load_trusted_init(bootstrap: Bootstrap) -> bytes:
    """Read and validate only the existing pinned static ARM64 compose-init ELF."""
    with directory(bootstrap.init.parent) as parent:
        init, _ = read_at(parent, bootstrap.init.name, MAX_INIT_BYTES)
    if hashlib.sha256(init).hexdigest() != bootstrap.init_sha256:
        raise ComposeError("init_pin")
    _, _, verifier = _import_frico_target()
    if not verifier.is_static_aarch64_dsp_elf(init):
        raise ComposeError("init_not_static_aarch64")
    return init


def _initramfs(
    bootstrap: Bootstrap,
    target: TargetSnapshot,
    nonce: str,
    subvolid: int,
    metadata_fixture: bool,
    output: Path,
    *,
    binding: BindingRequest | None = None,
    observation: observation_wire.ObservationRequest | None = None,
) -> None:
    init = _load_trusted_init(bootstrap)
    entries = [
        CpioEntry(name, stat.S_IFDIR | 0o755)
        for name in ("dev", "proc", "sys", "work", "target")
    ]
    entries.extend(
        (
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
            CpioEntry("init", stat.S_IFREG | 0o755, init),
            CpioEntry(
                "compose-options",
                stat.S_IFREG | 0o400,
                f"{nonce} {subvolid} {int(metadata_fixture)}\n".encode(),
            ),
            CpioEntry("target-index", stat.S_IFREG | 0o400, target.index),
        )
    )
    if binding is not None:
        entries.append(
            CpioEntry(
                "session-binding", stat.S_IFREG | 0o400, binding.context + binding.pins
            )
        )
    if observation is not None:
        entries.append(
            CpioEntry(
                "system-observation",
                stat.S_IFREG | 0o400,
                observation.context + observation.profile,
            )
        )
    entries.extend(target.entries)
    output.write_bytes(
        gzip.compress(encode_cpio_newc(entries), compresslevel=3, mtime=0)
    )


def _board_initramfs(
    bootstrap: Bootstrap,
    board_layer: VerifiedBoardLayer,
    nonce: str,
    subvolid: int,
    metadata_fixture: bool,
    context: bytes,
    output: Path,
) -> None:
    """Build the btrfs-board initramfs carrying only control files and trusted /init."""
    init = _load_trusted_init(bootstrap)
    options = encode_board_compose_options(nonce, subvolid, metadata_fixture)
    entries = [
        CpioEntry(name, stat.S_IFDIR | 0o755) for name in ("dev", "proc", "sys", "work")
    ]
    entries.extend(
        (
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
            CpioEntry("init", stat.S_IFREG | 0o755, init),
            CpioEntry("compose-options", stat.S_IFREG | 0o400, options),
            CpioEntry("board-layer-context", stat.S_IFREG | 0o400, context),
            CpioEntry("board-index", stat.S_IFREG | 0o400, board_layer.index_bytes),
        )
    )
    output.write_bytes(
        gzip.compress(encode_cpio_newc(entries), compresslevel=3, mtime=0)
    )


@dataclass(frozen=True)
class _Evidence:
    result: str
    shutdown: bool
    shared: int = 0
    loader_fixture_sha256: str | None = None
    session_binding: tuple[str, str] | None = None
    observation: observation_wire.ObservationReport | None = None


def _evidence(
    console: bytes,
    nonce: str,
    subvolid: int,
    target: TargetSnapshot,
    metadata_fixture: bool,
    binding: BindingRequest | None = None,
    observation: observation_wire.ObservationRequest | None = None,
) -> _Evidence:
    prefix = f"FRICO_COMPOSE_BTRFS {nonce} ".encode()
    lines = console.splitlines()
    events = [
        (i, line.removeprefix(prefix))
        for i, line in enumerate(lines)
        if line.startswith(prefix)
    ]
    if len(events) != 2 or events[1][1] != b"shutdown":
        return _Evidence("incomplete", False)
    clean_shutdown = any(
        re.fullmatch(rb"(?:\[\s*\d+\.\d+\] )?reboot: Power down", line.strip())
        for line in lines[events[1][0] + 1 :]
    )
    result = events[0][1]
    session_events = [
        (i, line) for i, line in enumerate(lines) if line.startswith(MARKER)
    ]
    if binding is None and session_events:
        return _Evidence("invalid_evidence", clean_shutdown)
    observations = [
        (i, line)
        for i, line in enumerate(lines)
        if line.startswith(observation_wire.MARKER)
    ]
    observed = None
    if observations:
        if observation is None:
            return _Evidence("invalid_evidence", clean_shutdown)
        observed = observation.evidence(observations, events[0][0])
        if observed is None:
            return _Evidence("invalid_evidence", clean_shutdown)
    loader_prefix = f"FRICO_LOADER_FIXTURE {nonce} ".encode()
    loader_events = [
        (i, line.removeprefix(loader_prefix))
        for i, line in enumerate(lines)
        if line.startswith(loader_prefix)
    ]
    loader_digest = None
    if loader_events:
        if (
            not metadata_fixture
            or len(loader_events) != 1
            or loader_events[0][0] >= events[0][0]
            or re.fullmatch(rb"[0-9a-f]{64}", loader_events[0][1]) is None
        ):
            return _Evidence("invalid_evidence", clean_shutdown)
        loader_digest = loader_events[0][1].decode("ascii")
    match = re.fullmatch(
        rb"pass ([0-9]{1,20}) ([0-9]{1,4}) ([0-9]{1,4}) ([01])", result
    )
    if (
        match is not None
        and int(match[1]) == subvolid
        and int(match[2]) == target.leaves
        and 1 <= int(match[3]) <= target.directories + 1
        and int(match[4]) == int(metadata_fixture)
    ):
        receipt = (
            binding.evidence(session_events, events[0][0])
            if binding is not None
            else None
        )
        if (binding is not None and receipt is None) or (
            observation is not None and observed is None
        ):
            return _Evidence("invalid_evidence", clean_shutdown)
        return _Evidence(
            "pass", clean_shutdown, int(match[3]), loader_digest, receipt, observed
        )
    reason = result.removeprefix(b"fail ").decode("ascii", "replace")
    if result.startswith(b"fail ") and reason in GUEST_FAILURES:
        return _Evidence(
            reason, clean_shutdown and reason != "unmount", observation=observed
        )
    return _Evidence("invalid_evidence", clean_shutdown)


def empty_report() -> BtrfsReport:
    return {
        "passed": False,
        "qemu_started": False,
        "clean_shutdown": False,
        "system_byte_identical": False,
        "system_layer_executed": False,
        "target_layer_executed": False,
        "session_activated": False,
        "physical_boot_observed": False,
        "drm_observed": False,
        "steam_observed": False,
    }


def private_work_dir(path: Path) -> Path:
    absolute = path.absolute()
    with directory(absolute) as work:
        st = os.fstat(work)
        if (
            st.st_uid != os.geteuid()
            or stat.S_IMODE(st.st_mode) != 0o700
            or absolute.is_relative_to(REPO)
        ):
            raise ComposeError("not_private_work_dir")
    return absolute


def compose_verified_volume(
    volume: VerifiedVolume,
    bootstrap: Bootstrap,
    target: TargetSnapshot,
    work_dir: Path,
    *,
    timeout: int = 35,
    metadata_fixture: bool = False,
    session_binding: SessionBinding | None = None,
    observation_profile: observation_wire.SystemObservation | None = None,
) -> BtrfsReport:
    """Use only the borrowed sealed FD, with no public FD or QEMU CLI option."""
    report = empty_report()
    phase = "handoff"
    try:
        if type(volume.length) is not int or not 0 < volume.length <= MAX_VOLUME_BYTES:
            raise ComposeError("volume_length")
        if not isinstance(volume.sha256, str) or not SHA256.fullmatch(volume.sha256):
            raise ComposeError("volume_digest")
        if not valid_subvolid(volume.subvolid):
            raise ComposeError("subvolid")
        if not SHA256.fullmatch(bootstrap.init_sha256) or not 1 <= timeout <= 80:
            raise ComposeError("bootstrap_options")
        with _borrow(volume) as fd:
            before = _fingerprint(fd, volume)
            report.update(
                volume_length=volume.length,
                volume_sha256=volume.sha256,
                subvolid=volume.subvolid,
            )
            try:
                phase = "scratch"
                target.check_cpio_boundary()
                work_dir = private_work_dir(work_dir)
                with tempfile.TemporaryDirectory(
                    prefix="compose-btrfs-", dir=work_dir
                ) as temporary:
                    phase = "bootstrap"
                    scratch = Path(temporary)
                    image, initrd = scratch / "Image", scratch / "initramfs.cpio.gz"
                    nonce = secrets.token_hex(16)
                    binding = (
                        session_binding.request(
                            nonce, volume.sha256, volume.subvolid, target.index
                        )
                        if session_binding is not None
                        else None
                    )
                    observation = (
                        observation_profile.request(
                            nonce, volume.sha256, volume.subvolid, target.index
                        )
                        if observation_profile is not None
                        else None
                    )
                    _kernel_image(bootstrap.kernel_gzip, image)
                    _initramfs(
                        bootstrap,
                        target,
                        nonce,
                        volume.subvolid,
                        metadata_fixture,
                        initrd,
                        binding=binding,
                        observation=observation,
                    )
                    phase = "qemu"
                    command = qemu_command(
                        "/usr/bin/qemu-system-aarch64", image, initrd, fd
                    )
                    command[1:1] = ["-accel", "tcg,thread=single"]
                    rc, stop, console = run_bounded(
                        command, fd=fd, cwd=scratch, timeout=timeout
                    )
                    evidence = _evidence(
                        console,
                        nonce,
                        volume.subvolid,
                        target,
                        metadata_fixture,
                        binding,
                        observation,
                    )
                    clean = evidence.shutdown and stop is None and rc == 0
                    report.update(
                        qemu_started=True,
                        qemu_exit_code=rc,
                        timed_out=stop == "timeout",
                        guest_result=evidence.result,
                        clean_shutdown=clean,
                    )
                    if clean and evidence.result == "pass":
                        report.update(
                            target_leaves_checked=target.leaves,
                            system_directories_checked=evidence.shared,
                            synthetic_metadata_checked=metadata_fixture,
                            lower_and_merge_writes_refused=True,
                        )
                        if evidence.loader_fixture_sha256 is not None:
                            report["loader_fixture_sha256"] = (
                                evidence.loader_fixture_sha256
                            )
                        if evidence.session_binding is not None:
                            assert session_binding is not None
                            status, digest = evidence.session_binding
                            report.update(
                                session_binding_policy=POLICY,
                                session_binding_result=status,
                                session_binding_sha256=digest,
                                session_target_manifest_sha256=session_binding.target_sha256,
                                session_pins_sha256=session_binding.sha256,
                                installed_system_verified=False,
                                runtime_verified=False,
                            )
                            if status != "pass":
                                report["error"] = "session_binding_refused"
                    else:
                        report["error"] = f"qemu_{stop or 'guest_failed'}"
            finally:
                if _fingerprint(fd, volume) != before:
                    raise ComposeError("volume_changed")
                report["system_byte_identical"] = True
            if clean and evidence.observation is not None:
                report["system_observation"] = evidence.observation
    except ComposeError as exc:
        report["error"] = str(exc)
    except (OSError, ValueError, RuntimeError, ImportError, EOFError):
        report["error"] = f"{phase}_failed"
    report["passed"] = (
        "error" not in report
        and report["clean_shutdown"]
        and report["system_byte_identical"]
    )
    return report


@contextmanager
def _borrow_fd(fd: int) -> Generator[int, None, None]:
    dup_fd = os.dup(fd)
    try:
        yield dup_fd
    finally:
        os.close(dup_fd)


def compose_verified_volume_with_board_layer(
    volume: VerifiedVolume,
    bootstrap: Bootstrap,
    board_layer: VerifiedBoardLayer,
    work_dir: Path,
    *,
    timeout: int = 35,
    metadata_fixture: bool = False,
) -> BtrfsReport:
    """Compose a sealed Btrfs volume with a sealed read-only board-layer ext4."""
    report = empty_report()
    report["compose_mode"] = "btrfs-board"
    report["board_byte_identical"] = False
    report["board_layer_executed"] = False
    phase = "handoff"
    try:
        if type(volume.length) is not int or not 0 < volume.length <= MAX_VOLUME_BYTES:
            raise ComposeError("volume_length")
        if not isinstance(volume.sha256, str) or not SHA256.fullmatch(volume.sha256):
            raise ComposeError("volume_digest")
        if not valid_subvolid(volume.subvolid):
            raise ComposeError("subvolid")
        if (
            not SHA256.fullmatch(bootstrap.init_sha256)
            or type(timeout) is not int
            or not 1 <= timeout <= 80
            or type(metadata_fixture) is not bool
        ):
            raise ComposeError("bootstrap_options")
        if (
            type(board_layer.image_bytes) is not int
            or not 4096 <= board_layer.image_bytes <= MAX_BOARD_IMAGE_BYTES
            or board_layer.image_bytes % 4096 != 0
        ):
            raise ComposeError("board_image_size")
        if (
            not isinstance(board_layer.image_sha256, str)
            or not SHA256.fullmatch(board_layer.image_sha256)
            or not isinstance(board_layer.index_sha256, str)
            or not SHA256.fullmatch(board_layer.index_sha256)
            or not isinstance(board_layer.manifest_sha256, str)
            or not SHA256.fullmatch(board_layer.manifest_sha256)
        ):
            raise ComposeError("board_manifest_pin")
        if (
            not isinstance(board_layer.index_bytes, bytes)
            or hashlib.sha256(board_layer.index_bytes).hexdigest()
            != board_layer.index_sha256
            or parse_board_index_summary(board_layer.index_bytes)
            != board_layer.index_summary
        ):
            raise ComposeError("board_index_mismatch")

        with _borrow(volume) as vol_fd, _borrow_fd(board_layer.image_fd) as board_fd:
            before_vol = _fingerprint(vol_fd, volume)
            before_board = fingerprint_board_fd(
                board_fd,
                expected_size=board_layer.image_bytes,
                expected_sha256=board_layer.image_sha256,
            )
            report.update(
                volume_length=volume.length,
                volume_sha256=volume.sha256,
                subvolid=volume.subvolid,
                board_manifest_sha256=board_layer.manifest_sha256,
                board_image_bytes=board_layer.image_bytes,
                board_image_sha256=board_layer.image_sha256,
                board_index_sha256=board_layer.index_sha256,
                board_features=list(board_layer.index_summary.features),
                board_audio_units=list(board_layer.index_summary.audio_units),
            )
            try:
                phase = "board_ext4"
                validate_board_ext4_fd(
                    board_fd,
                    board_layer.image_bytes,
                    expected_uuid=board_layer.filesystem_uuid,
                    expected_label=board_layer.volume_label,
                )
                phase = "scratch"
                work_dir = private_work_dir(work_dir)
                with tempfile.TemporaryDirectory(
                    prefix="compose-btrfs-board-", dir=work_dir
                ) as temporary:
                    phase = "bootstrap"
                    scratch = Path(temporary)
                    image, initrd = scratch / "Image", scratch / "initramfs.cpio.gz"
                    nonce = secrets.token_hex(16)
                    context = encode_board_layer_context(
                        nonce=nonce,
                        subvolid=volume.subvolid,
                        volume_sha256=volume.sha256,
                        board_image_bytes=board_layer.image_bytes,
                        board_image_sha256=board_layer.image_sha256,
                        board_index_sha256=board_layer.index_sha256,
                    )
                    _kernel_image(bootstrap.kernel_gzip, image)
                    _board_initramfs(
                        bootstrap,
                        board_layer,
                        nonce,
                        volume.subvolid,
                        metadata_fixture,
                        context,
                        initrd,
                    )
                    phase = "qemu"
                    command = board_qemu_command(
                        "/usr/bin/qemu-system-aarch64",
                        image,
                        initrd,
                        vol_fd,
                        board_fd,
                    )
                    rc, stop, console = run_bounded_fds(
                        command,
                        fds=(vol_fd, board_fd),
                        cwd=scratch,
                        timeout=timeout,
                    )
                    evidence = parse_board_evidence(
                        console,
                        nonce=nonce,
                        subvolid=volume.subvolid,
                        volume_sha256=volume.sha256,
                        board_layer=board_layer,
                        metadata_fixture=metadata_fixture,
                        allowed_failures=GUEST_FAILURES | BOARD_GUEST_FAILURES,
                    )
                    clean = evidence.shutdown and stop is None and rc == 0
                    report.update(
                        qemu_started=True,
                        qemu_exit_code=rc,
                        timed_out=stop == "timeout",
                        guest_result=evidence.result,
                        clean_shutdown=clean,
                    )
                    if clean and evidence.result == "pass":
                        assert evidence.receipt_sha256 is not None
                        report.update(
                            board_leaves_checked=board_layer.index_summary.leaves,
                            system_directories_checked=evidence.shared,
                            synthetic_metadata_checked=metadata_fixture,
                            lower_and_merge_writes_refused=True,
                            board_receipt_sha256=evidence.receipt_sha256,
                        )
                    else:
                        report["error"] = f"qemu_{stop or 'guest_failed'}"
            finally:
                vol_err: ComposeError | None = None
                board_err: ComposeError | None = None
                try:
                    if _fingerprint(vol_fd, volume) != before_vol:
                        vol_err = ComposeError("volume_changed")
                    else:
                        report["system_byte_identical"] = True
                except ComposeError:
                    vol_err = ComposeError("volume_changed")
                try:
                    if (
                        fingerprint_board_fd(
                            board_fd,
                            expected_size=board_layer.image_bytes,
                            expected_sha256=board_layer.image_sha256,
                        )
                        != before_board
                    ):
                        board_err = ComposeError("board_changed")
                    else:
                        report["board_byte_identical"] = True
                except ComposeError:
                    board_err = ComposeError("board_changed")
                if vol_err is not None:
                    raise vol_err
                if board_err is not None:
                    raise board_err
    except ComposeError as exc:
        report["error"] = str(exc)
    except (OSError, ValueError, RuntimeError, ImportError, EOFError):
        report["error"] = f"{phase}_failed"
    report["passed"] = (
        "error" not in report
        and report["clean_shutdown"]
        and report["system_byte_identical"]
        and report.get("board_byte_identical", False)
    )
    return report
