# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Verify, seal, and wire the PICO 4 board-layer ext4 for noexec Btrfs compose."""

from __future__ import annotations

from collections.abc import Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
import fcntl
import hashlib
import importlib
import json
import os
from pathlib import Path
import re
import select
import shutil
import stat
import struct
import subprocess
import sys
import time
from types import ModuleType
from typing import BinaryIO, NoReturn
import uuid

from .guest_compose import (
    MAX_OUTPUT,
    MAX_RECORD,
    MIB,
    NONCE_RE,
    REPO,
    SHA256,
    ComposeError,
    _require_manifest_pin,
    directory,
    qemu_command,
    regular_at,
    stamp,
    validate_raw_ext4,
)
from .runner import _terminate_process_group

BOARD_LAYER_SCHEMA = "frico.board_layer.v1"
BOARD_LAYER_SCHEMA_VERSION = 1
BOARD_LAYER_GENERATOR = "frico_native"
BOARD_LAYER_LICENSE = "MIT"
BOARD_LAYER_ARTIFACT_KIND = "standalone_read_only_board_layer_ext4"
BOARD_LAYER_IMAGE = "board-layer.ext4"
BOARD_LAYER_INDEX = "board-layer.index"
BOARD_LAYER_MANIFEST = "board-layer.manifest.json"
BOARD_LAYER_OVERLAY_ROOT = "/overlay"
BOARD_LAYER_LAYOUT = "preserve"
BOARD_VOLUME_LABEL = "frico-pico4-lyr"
BOARD_LAYER_CONTEXT_HEADER = "frico-board-layer-compose-v1"
BOARD_MARKER = b"FRICO_COMPOSE_BTRFS_BOARD"

MAX_BOARD_IMAGE_BYTES = 128 * MIB
MAX_BOARD_INDEX_BYTES = MAX_RECORD
MAX_BOARD_CONTEXT_BYTES = 512
MAX_BOARD_ENTRIES = 4096

# Linux UAPI values; the pinned CPython build does not expose these in fcntl.
F_ADD_SEALS = 1033
F_GET_SEALS = 1034
REQUIRED_SEALS = 0x0008 | 0x0004 | 0x0002 | 0x0001  # WRITE | GROW | SHRINK | SEAL

ALLOWED_BOARD_FEATURES: tuple[str, ...] = ("audio", "manager", "standalone", "wifi")
ALLOWED_AUDIO_UNIT_SETS: tuple[tuple[str, ...], ...] = (
    ("pipewire.service", "wireplumber.service"),
    ("pipewire.service", "wireplumber.service", "wireplumber@.service"),
)
BOARD_EXPORT_FILES: frozenset[str] = frozenset(
    {BOARD_LAYER_IMAGE, BOARD_LAYER_INDEX, BOARD_LAYER_MANIFEST}
)
MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "schema_version",
        "generator",
        "license",
        "artifact_kind",
        "image_filename",
        "index_filename",
        "overlay_root",
        "layout",
        "source_date_epoch",
        "features",
        "audio_units",
        "image_sha256",
        "image_size_bytes",
        "filesystem_uuid",
        "volume_label",
        "hash_seed",
        "tree_sha256",
        "index_sha256",
        "index_size_bytes",
        "target_overlay_tree_sha256",
        "entry_counts",
        "boot_ready",
        "flashable_image",
        "services_activated",
        "metadata_is_not_authentication",
    }
)
VERIFIED_RETURN_KEYS: frozenset[str] = MANIFEST_KEYS | {"manifest_sha256"}
ENTRY_COUNT_KEYS: frozenset[str] = frozenset(
    {"directories", "files", "symlinks", "total"}
)
BOARD_GUEST_FAILURES: frozenset[str] = frozenset(
    {
        "board_disk",
        "board_block_read_only",
        "board_size",
        "board_mount",
        "board_root",
        "board_extra_entry",
        "board_xattr",
        "board_metadata",
        "board_index",
        "board_audio_prereq",
        "board_manager_shadow",
        "board_standalone_policy",
    }
)

_UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_PASS_RE = re.compile(
    rb"pass ([1-9][0-9]{0,19}) ([1-9][0-9]{0,3}) ([1-9][0-9]{0,3}) ([01]) ([0-9a-f]{64})"
)
_POWEROFF_RE = re.compile(rb"(?:\[\s*\d+\.\d+\] )?reboot: Power down")
_FOREIGN_MARKERS: tuple[bytes, ...] = (
    b"FRICO_COMPOSE_BTRFS ",
    b"FRICO_COMPOSE ",
    b"FRICO_SESSION_BINDING",
    b"FRICO_SYSTEM_OBSERVATION",
    b"FRICO_LOADER_FIXTURE",
)
_FileStamp = tuple[int, int, int, int, int]


@dataclass(frozen=True)
class BoardIndexSummary:
    """Host summary derived from frico_native.board_layer.parse_board_layer_index."""

    features: tuple[str, ...]
    audio_units: tuple[str, ...]
    directories: int
    files: int
    symlinks: int

    @property
    def leaves(self) -> int:
        return self.files + self.symlinks

    @property
    def total(self) -> int:
        return self.directories + self.leaves

    @property
    def features_csv(self) -> str:
        return ",".join(self.features) if self.features else "none"

    @property
    def audio_units_csv(self) -> str:
        return ",".join(self.audio_units) if self.audio_units else "none"


@dataclass(frozen=True)
class VerifiedBoardLayer:
    """Verified board-layer metadata bound to a sealed read-only ext4 memfd."""

    image_fd: int
    image_bytes: int
    image_sha256: str
    index_bytes: bytes
    index_sha256: str
    manifest_sha256: str
    filesystem_uuid: str
    volume_label: str
    index_summary: BoardIndexSummary


@dataclass(frozen=True)
class BoardEvidence:
    """Strict console outcome parsed from FRICO_COMPOSE_BTRFS_BOARD."""

    result: str
    shutdown: bool
    shared: int = 0
    receipt_sha256: str | None = None


def _no_constant(_name: str) -> NoReturn:
    raise ComposeError("board_manifest_schema")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ComposeError("board_manifest_schema")
        result[key] = value
    return result


def _is_valid_subvolid(value: object) -> bool:
    return type(value) is int and (value == 5 or 256 <= value <= 2**64 - 256)


def _import_frico_board_layer() -> ModuleType:
    native_src = REPO / "native" / "src"
    src_str = str(native_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_native.board_layer")
    except ImportError as exc:
        raise ComposeError("board_verifier_unavailable") from exc


def parse_board_index_summary(raw: bytes) -> BoardIndexSummary:
    """Parse board-layer.index via the canonical producer parser and summarize counts."""
    if not 0 < len(raw) <= MAX_BOARD_INDEX_BYTES:
        raise ComposeError("board_index")
    board_mod = _import_frico_board_layer()
    parser_fn = getattr(board_mod, "parse_board_layer_index", None)
    if not callable(parser_fn):
        raise ComposeError("board_verifier_unavailable")
    try:
        parsed = parser_fn(raw)
    except ComposeError:
        raise
    except (ValueError, RuntimeError, TypeError, OSError) as exc:
        raise ComposeError("board_index") from exc

    features_raw = getattr(parsed, "features", None)
    units_raw = getattr(parsed, "audio_units", None)
    entries_raw = getattr(parsed, "entries", None)
    if (
        not isinstance(features_raw, tuple)
        or not all(
            isinstance(item, str) and item in ALLOWED_BOARD_FEATURES
            for item in features_raw
        )
        or list(features_raw) != sorted(set(features_raw))
        or not isinstance(units_raw, tuple)
        or not all(isinstance(item, str) for item in units_raw)
        or not isinstance(entries_raw, tuple)
    ):
        raise ComposeError("board_index")
    if "audio" in features_raw:
        if units_raw not in ALLOWED_AUDIO_UNIT_SETS:
            raise ComposeError("board_index")
    elif units_raw:
        raise ComposeError("board_index")

    directories = 0
    files = 0
    symlinks = 0
    for entry in entries_raw:
        kind = getattr(entry, "kind", None)
        if kind == "dir":
            directories += 1
        elif kind == "file":
            files += 1
        elif kind == "symlink":
            symlinks += 1
        else:
            raise ComposeError("board_index")
    if files + symlinks == 0 or directories + files + symlinks > MAX_BOARD_ENTRIES:
        raise ComposeError("board_index")
    return BoardIndexSummary(
        features=features_raw,
        audio_units=units_raw,
        directories=directories,
        files=files,
        symlinks=symlinks,
    )


def _reject_host_path_strings(value: object, *, key: str | None = None) -> None:
    if isinstance(value, str):
        if key == "overlay_root":
            if value != BOARD_LAYER_OVERLAY_ROOT:
                raise ComposeError("board_manifest_schema")
            return
        if (
            value.startswith("/")
            or "\x00" in value
            or "\n" in value
            or "\r" in value
            or ".." in value.split("/")
        ):
            raise ComposeError("board_manifest_schema")
    elif isinstance(value, list):
        for item in value:
            _reject_host_path_strings(item)
    elif isinstance(value, dict):
        for child_key, child_val in value.items():
            if not isinstance(child_key, str):
                raise ComposeError("board_manifest_schema")
            _reject_host_path_strings(child_val, key=child_key)


def validate_verified_manifest(
    verified: object,
    *,
    disk_manifest: dict[str, object],
    observed_manifest_sha256: str,
    summary: BoardIndexSummary,
    image_size: int,
    index_size: int,
    index_sha256: str,
) -> tuple[str, str, str]:
    """Validate the exact deterministic producer manifest and return image identity."""
    if not isinstance(verified, dict):
        raise ComposeError("board_manifest_schema")
    if (
        set(disk_manifest.keys()) != MANIFEST_KEYS
        or set(verified.keys()) != VERIFIED_RETURN_KEYS
    ):
        raise ComposeError("board_manifest_schema")
    _reject_host_path_strings(disk_manifest)
    _reject_host_path_strings(verified)

    if verified["manifest_sha256"] != observed_manifest_sha256:
        raise ComposeError("board_manifest_pin")
    for key in MANIFEST_KEYS:
        if (
            type(verified[key]) is not type(disk_manifest[key])
            or verified[key] != disk_manifest[key]
        ):
            raise ComposeError("board_manifest_pin")

    epoch = verified["source_date_epoch"]
    if (
        verified["schema"] != BOARD_LAYER_SCHEMA
        or type(verified["schema_version"]) is not int
        or verified["schema_version"] != BOARD_LAYER_SCHEMA_VERSION
        or verified["generator"] != BOARD_LAYER_GENERATOR
        or verified["license"] != BOARD_LAYER_LICENSE
        or verified["artifact_kind"] != BOARD_LAYER_ARTIFACT_KIND
        or verified["image_filename"] != BOARD_LAYER_IMAGE
        or verified["index_filename"] != BOARD_LAYER_INDEX
        or verified["overlay_root"] != BOARD_LAYER_OVERLAY_ROOT
        or verified["layout"] != BOARD_LAYER_LAYOUT
        or verified["volume_label"] != BOARD_VOLUME_LABEL
        or type(epoch) is not int
        or epoch < 0
        or verified["boot_ready"] is not False
        or verified["flashable_image"] is not False
        or verified["services_activated"] is not False
        or verified["metadata_is_not_authentication"] is not True
    ):
        raise ComposeError("board_manifest_schema")

    image_sha = verified["image_sha256"]
    manifest_index_sha = verified["index_sha256"]
    tree_sha = verified["tree_sha256"]
    target_tree_sha = verified["target_overlay_tree_sha256"]
    fs_uuid = verified["filesystem_uuid"]
    hash_seed = verified["hash_seed"]
    if not (
        isinstance(image_sha, str)
        and SHA256.fullmatch(image_sha) is not None
        and isinstance(manifest_index_sha, str)
        and SHA256.fullmatch(manifest_index_sha) is not None
        and isinstance(tree_sha, str)
        and SHA256.fullmatch(tree_sha) is not None
        and isinstance(target_tree_sha, str)
        and SHA256.fullmatch(target_tree_sha) is not None
        and isinstance(fs_uuid, str)
        and _UUID_RE.fullmatch(fs_uuid) is not None
        and isinstance(hash_seed, str)
        and _UUID_RE.fullmatch(hash_seed) is not None
    ):
        raise ComposeError("board_manifest_schema")

    manifest_image_size = verified["image_size_bytes"]
    manifest_index_size = verified["index_size_bytes"]
    if (
        type(manifest_image_size) is not int
        or not 4096 <= manifest_image_size <= MAX_BOARD_IMAGE_BYTES
        or manifest_image_size % 4096 != 0
        or manifest_image_size != image_size
    ):
        raise ComposeError("board_image_size")
    if (
        type(manifest_index_size) is not int
        or not 0 < manifest_index_size <= MAX_BOARD_INDEX_BYTES
        or manifest_index_size != index_size
        or manifest_index_sha != index_sha256
    ):
        raise ComposeError("board_index_mismatch")

    features_val = verified["features"]
    units_val = verified["audio_units"]
    counts = verified["entry_counts"]
    if (
        not isinstance(features_val, list)
        or features_val != list(summary.features)
        or not isinstance(units_val, list)
        or units_val != list(summary.audio_units)
    ):
        raise ComposeError("board_index_mismatch")
    if (
        not isinstance(counts, dict)
        or set(counts.keys()) != ENTRY_COUNT_KEYS
        or any(type(counts[k]) is not int for k in ENTRY_COUNT_KEYS)
    ):
        raise ComposeError("board_manifest_schema")
    if counts != {
        "directories": summary.directories,
        "files": summary.files,
        "symlinks": summary.symlinks,
        "total": summary.total,
    }:
        raise ComposeError("board_index_mismatch")
    return image_sha, fs_uuid, BOARD_VOLUME_LABEL


def _stamp_fd(fd: int) -> _FileStamp:
    st = os.fstat(fd)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _check_private_regular(stream: BinaryIO, *, failure: str) -> _FileStamp:
    st = os.fstat(stream.fileno())
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid != os.geteuid()
        or stat.S_IMODE(st.st_mode) not in (0o600, 0o400)
        or st.st_nlink != 1
    ):
        raise ComposeError(failure)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _read_private_export_file(
    parent_fd: int, name: str, limit: int, *, failure: str
) -> tuple[bytes, _FileStamp]:
    with regular_at(parent_fd, name, failure=failure) as stream:
        before = _check_private_regular(stream, failure=failure)
        if before[2] > limit:
            raise ComposeError(failure)
        data = stream.read(limit + 1)
        if len(data) != before[2] or stamp(stream) != before:
            raise ComposeError("board_export_changed")
        return data, before


def seal_board_ext4(
    stream: BinaryIO, *, expected_size: int, expected_sha256: str
) -> int:
    """Copy a verified regular ext4 file into a sealed read-only memfd."""
    if (
        type(expected_size) is not int
        or not 4096 <= expected_size <= MAX_BOARD_IMAGE_BYTES
        or expected_size % 4096 != 0
        or SHA256.fullmatch(expected_sha256) is None
    ):
        raise ComposeError("board_image_size")
    before = _check_private_regular(stream, failure="board_image")
    if before[2] != expected_size:
        raise ComposeError("board_image_size")
    writer = os.memfd_create("frico-board-layer", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
    readonly: int | None = None
    try:
        stream.seek(0)
        digest = hashlib.sha256()
        written = 0
        while written < expected_size:
            chunk = stream.read(min(MIB, expected_size - written))
            if not chunk:
                raise ComposeError("board_image_changed")
            digest.update(chunk)
            view = memoryview(chunk)
            pos = 0
            while pos < len(view):
                wrote = os.write(writer, view[pos:])
                if wrote <= 0:
                    raise ComposeError("board_image_seal")
                pos += wrote
            written += len(chunk)
        if stream.read(1) or stamp(stream) != before:
            raise ComposeError("board_image_changed")
        if digest.hexdigest() != expected_sha256:
            raise ComposeError("board_image_digest")
        fcntl.fcntl(writer, F_ADD_SEALS, REQUIRED_SEALS)
        readonly = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)
    except BaseException:
        if readonly is not None:
            os.close(readonly)
        raise
    finally:
        os.close(writer)
    return readonly


def fingerprint_board_fd(
    fd: int, *, expected_size: int, expected_sha256: str
) -> _FileStamp:
    """Verify immutable read-only memfd identity, length, and SHA-256."""
    st = os.fstat(fd)
    flags = fcntl.fcntl(fd, fcntl.F_GETFL)
    if (
        not stat.S_ISREG(st.st_mode)
        or flags & os.O_ACCMODE != os.O_RDONLY
        or flags & os.O_PATH
    ):
        raise ComposeError("board_not_read_only_regular_fd")
    try:
        seals = fcntl.fcntl(fd, F_GET_SEALS)
        name = os.readlink(f"/proc/self/fd/{fd}")
    except OSError as exc:
        raise ComposeError("board_not_sealed_memfd") from exc
    if (
        seals & REQUIRED_SEALS != REQUIRED_SEALS
        or not name.startswith("/memfd:")
        or not name.endswith(" (deleted)")
        or st.st_nlink != 0
    ):
        raise ComposeError("board_not_sealed_memfd")
    before = _stamp_fd(fd)
    if st.st_size != expected_size or before[2] != expected_size:
        raise ComposeError("board_image_size")
    digest = hashlib.sha256()
    offset = 0
    while offset < expected_size:
        chunk = os.pread(fd, min(MIB, expected_size - offset), offset)
        if not chunk:
            raise ComposeError("board_image_size")
        digest.update(chunk)
        offset += len(chunk)
    if os.pread(fd, 1, offset) or _stamp_fd(fd) != before:
        raise ComposeError("board_changed")
    if digest.hexdigest() != expected_sha256:
        raise ComposeError("board_image_digest")
    return before


def validate_board_ext4_fd(
    fd: int,
    size: int,
    *,
    expected_uuid: str,
    expected_label: str = BOARD_VOLUME_LABEL,
) -> None:
    """Validate clean journal-free 4 KiB-block ext4 superblock, label, and UUID."""
    if not 4096 <= size <= MAX_BOARD_IMAGE_BYTES or size % 4096 != 0:
        raise ComposeError("board_image_size")
    with os.fdopen(fd, "rb", closefd=False) as stream:
        try:
            validate_raw_ext4(stream, size)
        except ComposeError as exc:
            raise ComposeError(f"board_{exc}") from None
    sb = os.pread(fd, 1024, 1024)
    if len(sb) != 1024:
        raise ComposeError("board_ext4_format")
    compat = struct.unpack_from("<I", sb, 92)[0]
    if compat & 0x4:  # EXT4_FEATURE_COMPAT_HAS_JOURNAL
        raise ComposeError("board_unsupported_journal")
    observed_uuid = str(uuid.UUID(bytes=sb[104:120]))
    raw_label = sb[120:136].split(b"\x00", 1)[0]
    if observed_uuid != expected_uuid or raw_label != expected_label.encode("ascii"):
        raise ComposeError("board_ext4_identity")


def run_bounded_fds(
    command: Sequence[str],
    *,
    fds: tuple[int, ...],
    cwd: Path,
    timeout: float,
    clean_env: bool = False,
) -> tuple[int | None, str | None, bytes]:
    """Run a child process passing exact explicit FDs with bounded output/timeout."""
    output = bytearray()
    deadline = time.monotonic() + timeout
    env = {"LC_ALL": "C"} if clean_env else {**os.environ, "LC_ALL": "C"}
    with subprocess.Popen(
        command,
        cwd=cwd,
        pass_fds=fds,
        close_fds=True,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
        env=env,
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
                        proc.wait(timeout=max(0.0, deadline - time.monotonic())),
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


def check_board_ext4_e2fsck(fd: int, *, scratch: Path, timeout: float = 60.0) -> None:
    """Run read-only e2fsck -fn directly against an open sealed board ext4 FD."""
    e2fsck = shutil.which("e2fsck")
    if not e2fsck:
        raise ComposeError("missing_e2fsck")
    rc, stop, _ = run_bounded_fds(
        [e2fsck, "-fn", f"/proc/self/fd/{fd}"],
        fds=(fd,),
        cwd=scratch,
        timeout=timeout,
        clean_env=True,
    )
    if stop or rc != 0:
        raise ComposeError(f"board_e2fsck_{stop or 'failed'}")


@contextmanager
def open_verified_board_layer(
    export_dir: Path,
    *,
    bundle: Path,
    expected_manifest_sha256: str,
    scratch: Path,
) -> Generator[VerifiedBoardLayer, None, None]:
    """Independently verify a board-layer export and yield its sealed read-only FD."""
    if SHA256.fullmatch(expected_manifest_sha256) is None:
        raise ComposeError("board_manifest_pin")
    try:
        with directory(export_dir) as export_fd, directory(bundle):
            st = os.fstat(export_fd)
            if (
                st.st_uid != os.geteuid()
                or stat.S_IMODE(st.st_mode) not in (0o700, 0o500)
                or frozenset(os.listdir(export_fd)) != BOARD_EXPORT_FILES
            ):
                raise ComposeError("board_export_dir")
            manifest_raw, manifest_before = _read_private_export_file(
                export_fd,
                BOARD_LAYER_MANIFEST,
                MAX_RECORD,
                failure="board_manifest",
            )
            observed_manifest_sha = _require_manifest_pin(
                manifest_raw, expected_manifest_sha256, mismatch="board_manifest_pin"
            )
            try:
                disk_manifest: object = json.loads(
                    manifest_raw.decode("utf-8"),
                    object_pairs_hook=_unique_object,
                    parse_constant=_no_constant,
                )
            except (UnicodeError, ValueError, RecursionError) as exc:
                raise ComposeError("board_manifest_schema") from exc
            if not isinstance(disk_manifest, dict):
                raise ComposeError("board_manifest_schema")

            verifier_mod = _import_frico_board_layer()
            verify_fn = getattr(verifier_mod, "verify_board_layer", None)
            if not callable(verify_fn):
                raise ComposeError("board_verifier_unavailable")
            try:
                verified = verify_fn(
                    export_dir,
                    bundle=bundle,
                    expected_manifest_sha256=expected_manifest_sha256,
                )
            except ComposeError:
                raise
            except (ValueError, RuntimeError, OSError, KeyError, TypeError) as exc:
                raise ComposeError("board_layer_verification") from exc

            manifest_after_raw, manifest_after = _read_private_export_file(
                export_fd,
                BOARD_LAYER_MANIFEST,
                MAX_RECORD,
                failure="board_manifest",
            )
            if manifest_after != manifest_before or manifest_after_raw != manifest_raw:
                raise ComposeError("board_export_changed")

            index_raw, _ = _read_private_export_file(
                export_fd,
                BOARD_LAYER_INDEX,
                MAX_BOARD_INDEX_BYTES,
                failure="board_index",
            )
            index_sha = hashlib.sha256(index_raw).hexdigest()
            summary = parse_board_index_summary(index_raw)

            with regular_at(
                export_fd, BOARD_LAYER_IMAGE, failure="board_image"
            ) as ext4_stream:
                ext4_before = _check_private_regular(ext4_stream, failure="board_image")
                image_sha, fs_uuid, volume_label = validate_verified_manifest(
                    verified,
                    disk_manifest=disk_manifest,
                    observed_manifest_sha256=observed_manifest_sha,
                    summary=summary,
                    image_size=ext4_before[2],
                    index_size=len(index_raw),
                    index_sha256=index_sha,
                )
                sealed_fd = seal_board_ext4(
                    ext4_stream,
                    expected_size=ext4_before[2],
                    expected_sha256=image_sha,
                )
    except ComposeError:
        raise
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        raise ComposeError("board_layer_verification") from exc

    try:
        fingerprint_board_fd(
            sealed_fd, expected_size=ext4_before[2], expected_sha256=image_sha
        )
        validate_board_ext4_fd(
            sealed_fd,
            ext4_before[2],
            expected_uuid=fs_uuid,
            expected_label=volume_label,
        )
        check_board_ext4_e2fsck(sealed_fd, scratch=scratch)
        yield VerifiedBoardLayer(
            image_fd=sealed_fd,
            image_bytes=ext4_before[2],
            image_sha256=image_sha,
            index_bytes=index_raw,
            index_sha256=index_sha,
            manifest_sha256=observed_manifest_sha,
            filesystem_uuid=fs_uuid,
            volume_label=volume_label,
            index_summary=summary,
        )
    finally:
        os.close(sealed_fd)


def encode_board_compose_options(
    nonce: str, subvolid: int, metadata_fixture: bool
) -> bytes:
    """Encode /compose-options for btrfs-board mode."""
    if (
        NONCE_RE.fullmatch(nonce) is None
        or not _is_valid_subvolid(subvolid)
        or type(metadata_fixture) is not bool
    ):
        raise ComposeError("invalid_compose_options")
    return f"{nonce} btrfs-board {subvolid} {int(metadata_fixture)}\n".encode("ascii")


def encode_board_layer_context(
    *,
    nonce: str,
    subvolid: int,
    volume_sha256: str,
    board_image_bytes: int,
    board_image_sha256: str,
    board_index_sha256: str,
) -> bytes:
    """Encode the exact 7-line ASCII /board-layer-context control file."""
    if (
        NONCE_RE.fullmatch(nonce) is None
        or not _is_valid_subvolid(subvolid)
        or SHA256.fullmatch(volume_sha256) is None
        or type(board_image_bytes) is not int
        or not 4096 <= board_image_bytes <= MAX_BOARD_IMAGE_BYTES
        or board_image_bytes % 4096 != 0
        or SHA256.fullmatch(board_image_sha256) is None
        or SHA256.fullmatch(board_index_sha256) is None
    ):
        raise ComposeError("board_context_invalid")
    payload = (
        f"{BOARD_LAYER_CONTEXT_HEADER}\n"
        f"nonce={nonce}\n"
        f"subvolid={subvolid}\n"
        f"volume_sha256={volume_sha256}\n"
        f"board_image_bytes={board_image_bytes}\n"
        f"board_image_sha256={board_image_sha256}\n"
        f"board_index_sha256={board_index_sha256}\n"
    ).encode("ascii")
    if len(payload) > MAX_BOARD_CONTEXT_BYTES:
        raise ComposeError("board_context_limit")
    return payload


def compute_board_receipt_sha256(
    *,
    nonce: str,
    subvolid: int,
    volume_sha256: str,
    board_image_bytes: int,
    board_image_sha256: str,
    board_index_sha256: str,
    features_csv: str,
    leaves: int,
    shared: int,
    metadata_fixture: bool,
) -> str:
    """Compute the canonical SHA-256 guest console receipt digest (with final LF)."""
    payload = (
        f"{BOARD_LAYER_CONTEXT_HEADER}\n"
        f"{nonce}\n"
        f"{subvolid}\n"
        f"{volume_sha256}\n"
        f"{board_image_bytes}\n"
        f"{board_image_sha256}\n"
        f"{board_index_sha256}\n"
        f"{features_csv}\n"
        f"{leaves}\n"
        f"{shared}\n"
        f"{int(metadata_fixture)}\n"
    ).encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def board_qemu_command(
    qemu: str,
    image: Path,
    initrd: Path,
    volume_fd: int,
    board_fd: int,
) -> list[str]:
    """Attach both sealed read-only NVMe namespaces on nvme0 (nsid 1 and 2)."""
    command = qemu_command(qemu, image, initrd, volume_fd)
    command[1:1] = ["-accel", "tcg,thread=single"]
    board_file_node = json.dumps(
        {
            "driver": "file",
            "node-name": "frico-board-file",
            "filename": "/dev/fdset/2",
            "read-only": True,
        },
        separators=(",", ":"),
    )
    board_raw_node = json.dumps(
        {
            "driver": "raw",
            "node-name": "frico-board-raw",
            "file": "frico-board-file",
            "read-only": True,
        },
        separators=(",", ":"),
    )
    append_index = command.index("-append")
    command[append_index:append_index] = [
        "-add-fd",
        f"fd={board_fd},set=2",
        "-blockdev",
        board_file_node,
        "-blockdev",
        board_raw_node,
        "-device",
        "nvme-ns,drive=frico-board-raw,bus=nvme0,nsid=2",
    ]
    return command


def parse_board_evidence(
    console: bytes,
    *,
    nonce: str,
    subvolid: int,
    volume_sha256: str,
    board_layer: VerifiedBoardLayer,
    metadata_fixture: bool,
    allowed_failures: frozenset[str],
) -> BoardEvidence:
    """Parse nonce-bound FRICO_COMPOSE_BTRFS_BOARD console lines strictly."""
    prefix = f"{BOARD_MARKER.decode('ascii')} {nonce} ".encode("ascii")
    generic_prefix = BOARD_MARKER + b" "
    lines = console.splitlines()

    if any(
        line.startswith(_FOREIGN_MARKERS)
        or (line.startswith(generic_prefix) and not line.startswith(prefix))
        for line in lines
    ):
        return BoardEvidence("invalid_evidence", False)

    events = [
        (i, line.removeprefix(prefix))
        for i, line in enumerate(lines)
        if line.startswith(prefix)
    ]
    if len(events) != 2 or events[1][1] != b"shutdown":
        return BoardEvidence("incomplete", False)
    clean_shutdown = any(
        _POWEROFF_RE.fullmatch(line.strip()) is not None
        for line in lines[events[1][0] + 1 :]
    )

    result = events[0][1]
    match = _PASS_RE.fullmatch(result)
    if match is not None:
        got_subvolid = int(match[1])
        got_leaves = int(match[2])
        got_shared = int(match[3])
        got_fixture = int(match[4])
        got_receipt = match[5].decode("ascii")
        expected_receipt = compute_board_receipt_sha256(
            nonce=nonce,
            subvolid=subvolid,
            volume_sha256=volume_sha256,
            board_image_bytes=board_layer.image_bytes,
            board_image_sha256=board_layer.image_sha256,
            board_index_sha256=board_layer.index_sha256,
            features_csv=board_layer.index_summary.features_csv,
            leaves=board_layer.index_summary.leaves,
            shared=got_shared,
            metadata_fixture=metadata_fixture,
        )
        if (
            got_subvolid == subvolid
            and got_leaves == board_layer.index_summary.leaves
            and 1 <= got_shared <= board_layer.index_summary.directories + 1
            and got_fixture == int(metadata_fixture)
            and got_receipt == expected_receipt
        ):
            return BoardEvidence("pass", clean_shutdown, got_shared, got_receipt)
        return BoardEvidence("invalid_evidence", clean_shutdown)

    if result.startswith(b"fail "):
        reason = result.removeprefix(b"fail ").decode("ascii", "replace")
        if reason in allowed_failures:
            return BoardEvidence(reason, clean_shutdown and reason != "unmount")
    return BoardEvidence("invalid_evidence", clean_shutdown)
