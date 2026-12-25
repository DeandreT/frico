# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline production host builder for the fixed FOSS PICO 4 Btrfs boot fixture.

Builds only the fixed `pico4-runtime` clean base and separate `default` PICO 4 target
from offline pinned FOSS archives, verifies complete inventories, path-independent
target tree digest, and zero collisions in Rust, writes a fresh 1 GiB subvolume-5 Btrfs
image in an unprivileged user namespace, validates metadata/data checksums, on-disk 0:0
owners, and root-5 readback, and seals the GPT partition through the paired installed
`system-volume` selector.

No caller-selected base, target, disk, manifest, image checksum, selector flags, init
paths, command lines, or systemd units are accepted. Opening or verifying a fixture
lease never mounts host filesystems and never starts a guest.
"""

from __future__ import annotations

from collections.abc import Generator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
from time import monotonic
from typing import BinaryIO, Literal

from ._stream_digest import sha256_stream
from .guest_compose import MAX_RECORD, ComposeError, directory, read_at, regular_at
from .guest_compose_btrfs import (
    TargetSnapshot,
    VerifiedVolume,
    _fingerprint,
    private_work_dir,
)
from .guest_compose_btrfs_launcher import (
    MAX_SELECTOR_BYTES,
    Selector,
    _copy_pinned_selector,
    _select_volume,
)
from .guest_compose_btrfs_receiver import SelectionPins
from .initramfs import encode_cpio_newc

__all__ = [
    "CURATED_BOOT_WITNESS",
    "CuratedBootWitness",
    "CuratedFixtureLease",
    "CuratedFixtureReceipt",
    "CuratedFixtureSelection",
    "FixtureCode",
    "FixtureError",
    "prepare_curated_fixture",
    "require_curated_fixture_lease",
    "verify_curated_fixture",
]

_MIB = 1024**2
_VOLUME_BYTES = 1024 * _MIB
_DISK_BYTES = _VOLUME_BYTES + 2 * _MIB
_SUBVOLID = 5
_PARTITION = "curated-foss-system"
_LEASE_SECONDS = 480
_ENV = {"LC_ALL": "C", "PATH": "/usr/bin"}
_MINT_TOKEN = object()

FixtureCode = Literal[
    "fixture_invalid",
    "fixture_substituted",
    "fixture_mismatched",
    "fixture_collision",
    "fixture_expired",
    "fixture_inputs",
    "fixture_tool_failed",
    "fixture_user_service_inputs",
]

_MESSAGES: dict[FixtureCode, str] = {
    "fixture_invalid": "The curated fixture has an invalid shape, capability or unminted hold.",
    "fixture_substituted": "A curated fixture input or selected descriptor was replaced or changed.",
    "fixture_mismatched": "The curated fixture does not match the fixed root, target or volume identity.",
    "fixture_collision": "The curated target overlaps a base leaf or has a non-directory base ancestor.",
    "fixture_expired": "The curated fixture hold expired or was already consumed. Stage a fresh fixture.",
    "fixture_inputs": "The fixed PICO 4 FOSS archives, checksums or pinned DSP helper failed staging.",
    "fixture_tool_failed": "An installed offline fixture tool was unavailable, timed out or failed.",
    "fixture_user_service_inputs": "The fixed user-service FOSS archives are missing, changed or failed verification.",
}

_RUST_ERRORS: dict[bytes, FixtureCode] = {
    b"fixture_invalid\n": "fixture_invalid",
    b"fixture_substituted\n": "fixture_substituted",
    b"fixture_mismatched\n": "fixture_mismatched",
    b"fixture_collision\n": "fixture_collision",
}


def _ensure_repo_packages() -> None:
    """Expose fixed repository-local packages so `PYTHONPATH=vm` alone is reachable."""
    repo = Path(__file__).resolve().parents[2]
    for rel in ("src", "system/src", "system/base/src", "target/src", "steamframe/src"):
        candidate = str(repo / rel)
        if candidate not in sys.path and Path(candidate).is_dir():
            sys.path.insert(0, candidate)


class FixtureError(ComposeError):
    """Typed failure with a distinct machine code and safe user-facing message."""

    def __init__(self, code: FixtureCode) -> None:
        self.code: FixtureCode = code
        self.user_message: str = _MESSAGES[code]
        super().__init__(self.user_message)


@dataclass(frozen=True, slots=True)
class CuratedBootWitness:
    """Fixed, non-overridable identities and isolation bounds for `foss-compose-boot-v1`."""

    protocol: Literal["foss-compose-boot-v1"] = "foss-compose-boot-v1"
    base_profile: Literal["pico4-runtime"] = "pico4-runtime"
    target_profile: Literal["default"] = "default"
    partition_name: Literal["curated-foss-system"] = "curated-foss-system"
    partition_offset_bytes: int = _MIB
    volume_bytes: int = _VOLUME_BYTES
    disk_bytes: int = _DISK_BYTES
    subvolid: int = _SUBVOLID
    base_inventory_sha256: str = (
        "8809208fdd7935e228d32a4881f25acaf020dcf5cf2014e2509f3d00e61f3f98"
    )
    base_entry_count: int = 2884
    foss_root_index_sha256: str = (
        "8599d5a04e591ff532419e63bbeffc0a1909c4199a5145fd35a62aa38589b0e0"
    )
    foss_root_index_bytes: int = 308791
    target_inventory_sha256: str = (
        "bf6c8979852a9f64ce568d08087dfe06ab5ecaf8c27e2a99ed21aca380b65b2e"
    )
    target_entry_count: int = 191
    target_leaves: int = 137
    target_directories_below_root: int = 53
    target_tree_sha256: str = (
        "12dd48d354f98bdedd6e21c71992a7bbaf93528a5db2017a7f0fd14d04f7ffe4"
    )
    target_index_sha256: str = (
        "2e0820ce7f16cbd6e6b1dca4e0d377385675d7e8a7f3ba78a8fa2945f02e1387"
    )
    target_cpio_sha256: str = (
        "7a3e5c07a8145825dda69645baec1ea405067a5904b8198b3e2dba95c87463fc"
    )
    init_path: Literal["/usr/lib/systemd/systemd"] = "/usr/lib/systemd/systemd"
    init_sha256: str = (
        "e1c5a7e5631b928d8910164f98bde1b26c7fe1b93e99a3952ed26d189c8e3fa1"
    )
    init_size_bytes: int = 128456
    init_mode: int = 0o755
    systemd_executor_sha256: str = (
        "de19c0a9d52625a19d054a647b8d0aa3266ba0664f99d4beecfd246e61ffba2e"
    )
    systemd_shutdown_sha256: str = (
        "fc338bce163ce072871aefaa43df78c79de1db7693e4da873c28e51cc7073b42"
    )
    interpreter_path: Literal["/usr/lib/ld-linux-aarch64.so.1"] = (
        "/usr/lib/ld-linux-aarch64.so.1"
    )
    interpreter_sha256: str = (
        "a814ebde7a77b799144a08d790de3d9e7defdaf6df3396131d06e89214d0c3e1"
    )
    interpreter_size_bytes: int = 201824
    dsp_helper_path: Literal["/usr/libexec/frico/pico4-dsp-runtime"] = (
        "/usr/libexec/frico/pico4-dsp-runtime"
    )
    dsp_helper_sha256: str = (
        "2cb201d2435ff24d6e0c471cb266d27b08c867cdbf5c58ab5fa21a881f926532"
    )
    dsp_helper_size_bytes: int = 586072
    target_manifest_path: Literal["/usr/share/frico/pico4-target-manifest.json"] = (
        "/usr/share/frico/pico4-target-manifest.json"
    )
    target_manifest_sha256: str = (
        "d0e89e02f8de10c6c09e4f05a2b16c28d850d2e10ce1ce94c15e23004aedfe9c"
    )
    witness_target_path: Literal["usr/share/pico4/frame-controller-remapping.json"] = (
        "usr/share/pico4/frame-controller-remapping.json"
    )
    witness_target_sha256: str = (
        "5a154fdb20619c372a353ab650aa7a55048a31860590c823a33f55ea01f7242b"
    )
    guest_source_bundle_sha256: str = (
        "c4eb9c650a3436f1247ea8a51b35a11a8619c6f931638a25b9eb4d9256731f04"
    )
    lower_read_only: Literal[True] = True
    writable_layer: Literal["ram_tmpfs"] = "ram_tmpfs"
    network_enabled: Literal[False] = False
    target_activation_allowed: Literal[False] = False
    max_lease_seconds: int = _LEASE_SECONDS


CURATED_BOOT_WITNESS = CuratedBootWitness()


@dataclass(frozen=True, slots=True)
class CuratedFixtureSelection:
    """Verified, sealed volume and separate target/root-index payloads inside a lease borrow."""

    volume: VerifiedVolume
    target_snapshot: TargetSnapshot
    target_cpio: bytes
    target_index: bytes
    foss_root_index: bytes
    witness: CuratedBootWitness
    deadline: float


@dataclass(frozen=True, slots=True)
class CuratedFixtureReceipt:
    """Non-boot verification receipt proving a freshly built curated fixture."""

    volume_sha256: str
    volume_bytes: int
    subvolid: int
    witness: CuratedBootWitness
    before_and_after_verified: Literal[True]
    guest_booted: Literal[False]
    host_mounted: Literal[False]
    lower_read_only: Literal[True]
    writable_layer: Literal["ram_tmpfs"]


class CuratedFixtureLease:
    """Unforgeable, single-use, bounded-TTL process-local hold minted only by this producer."""

    __slots__ = ("_deadline", "_selection", "_stamp", "_token", "_volume_sha256")

    def __init__(
        self,
        *,
        _token: object,
        selection: CuratedFixtureSelection,
        stamp: tuple[int, int, int, int, int],
    ) -> None:
        if _token is not _MINT_TOKEN:
            raise FixtureError("fixture_invalid")
        self._token = _token
        self._selection: CuratedFixtureSelection | None = selection
        self._stamp = stamp
        self._volume_sha256 = selection.volume.sha256
        self._deadline = selection.deadline

    @property
    def witness(self) -> CuratedBootWitness:
        return CURATED_BOOT_WITNESS

    @property
    def volume_sha256(self) -> str:
        return self._volume_sha256

    @property
    def deadline(self) -> float:
        return self._deadline

    @property
    def is_active(self) -> bool:
        return self._selection is not None and monotonic() < self._deadline

    def _release(self) -> None:
        self._selection = None

    @contextmanager
    def borrow(self) -> Generator[CuratedFixtureSelection, None, None]:
        """Borrow the sealed selection once, hashing the volume before and after use."""
        if self._token is not _MINT_TOKEN:
            raise FixtureError("fixture_invalid")
        selection = self._selection
        self._release()
        if selection is None or monotonic() >= selection.deadline:
            raise FixtureError("fixture_expired")
        if _selected_stamp(selection.volume) != self._stamp:
            raise FixtureError("fixture_substituted")
        _verify_selection_payloads(selection)
        body_failed = False
        try:
            yield selection
        except BaseException:
            body_failed = True
            raise
        finally:
            if _selected_stamp(selection.volume) != self._stamp:
                raise FixtureError("fixture_substituted")
            if not body_failed and monotonic() >= selection.deadline:
                raise FixtureError("fixture_expired")


def require_curated_fixture_lease(lease: object) -> CuratedFixtureLease:
    """Reject any forged object, raw volume, manifest, or expired/consumed hold."""
    if not isinstance(lease, CuratedFixtureLease) or lease._token is not _MINT_TOKEN:
        raise FixtureError("fixture_invalid")
    if not lease.is_active:
        raise FixtureError("fixture_expired")
    return lease


def _verify_selection_payloads(selection: CuratedFixtureSelection) -> None:
    w = CURATED_BOOT_WITNESS
    if (
        selection.witness != w
        or len(selection.foss_root_index) != w.foss_root_index_bytes
        or hashlib.sha256(selection.foss_root_index).hexdigest()
        != w.foss_root_index_sha256
        or hashlib.sha256(selection.target_index).hexdigest() != w.target_index_sha256
        or hashlib.sha256(selection.target_cpio).hexdigest() != w.target_cpio_sha256
    ):
        raise FixtureError("fixture_mismatched")
    try:
        selection.target_snapshot.check_cpio_boundary()
    except ComposeError:
        raise FixtureError("fixture_invalid") from None


def _selected_stamp(volume: VerifiedVolume) -> tuple[int, int, int, int, int]:
    if (volume.length, volume.subvolid) != (_VOLUME_BYTES, _SUBVOLID):
        raise FixtureError("fixture_mismatched")
    try:
        return _fingerprint(volume.fd, volume)
    except ComposeError as exc:
        code: FixtureCode = (
            "fixture_mismatched"
            if str(exc) in {"volume_digest", "volume_length"}
            else "fixture_substituted"
        )
        raise FixtureError(code) from None
    except OSError:
        raise FixtureError("fixture_substituted") from None


def _verify_rust(
    operation: Literal["staged", "readback", "disk-owners"],
    scratch: Path,
    listing: BinaryIO | None = None,
) -> None:
    _ensure_repo_packages()
    from frico._engine import (
        EngineSpec,
        EngineUnavailable,
        _pinned_engine,
        installed_engines,
    )

    try:
        with installed_engines(), _pinned_engine(EngineSpec.FRICO_RS) as fd:
            result = subprocess.run(
                ["frico-rs", "curated-boot-v1", operation],
                executable=f"/proc/self/fd/{fd}",
                cwd=scratch,
                pass_fds=(fd,),
                stdin=listing if listing is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=_ENV,
                timeout=45,
                check=False,
            )
    except (EngineUnavailable, OSError, subprocess.TimeoutExpired):
        raise FixtureError("fixture_tool_failed") from None
    if result.returncode == 0 and result.stdout == b"curated_fixture_verified_v1\n":
        return
    if result.returncode == 2 and result.stdout in _RUST_ERRORS:
        raise FixtureError(_RUST_ERRORS[result.stdout])
    raise FixtureError("fixture_tool_failed")


def _stage(packages: Path, scratch: Path) -> tuple[TargetSnapshot, bytes, bytes, bytes]:
    _ensure_repo_packages()
    from frico_system_base import build_clean_base, verify_clean_base
    from frico_target.stager import stage_pico4_target
    from frico_target.verifier import verify_staged_target

    base, target = scratch / "base-stage", scratch / "target-stage"
    try:
        built = build_clean_base(packages, base, profile="pico4-runtime")
        verified = verify_clean_base(base)
        if (
            verified.get("verified") is not True
            or verified.get("shipped_provenance_checked") is not True
            or verified.get("manifest_sha256") != built.get("manifest_sha256")
            or verified.get("base_tree_sha256") != built.get("base_tree_sha256")
        ):
            raise FixtureError("fixture_mismatched")
        staged = stage_pico4_target(
            packages,
            target,
            profile="default",
            sha256sums_path=packages / "SHA256SUMS",
            work_dir=scratch,
            include_standalone_session=False,
            dsp_runtime_path=packages / "dsp-runtime",
        )
    except FixtureError:
        raise
    except (OSError, RuntimeError, ValueError, ImportError):
        raise FixtureError("fixture_inputs") from None

    # Rust independently scans base + target on disk, recomputes the canonical
    # leaf-derived target tree hash (not trusting manifest assertions), enforces
    # zero collisions and witnesses, and emits canonical `/foss-root-index`.
    _verify_rust("staged", scratch)

    try:
        with directory(scratch) as ws_fd:
            foss_root_index, _ = read_at(
                ws_fd, "foss-root-index", CURATED_BOOT_WITNESS.foss_root_index_bytes
            )
        (scratch / "foss-root-index").unlink()
        with directory(target) as fd:
            manifest, _ = read_at(fd, "manifest.json", MAX_RECORD)
        target_pin = hashlib.sha256(manifest).hexdigest()
        if staged.get("overlay_tree_sha256") != CURATED_BOOT_WITNESS.target_tree_sha256:
            raise FixtureError("fixture_mismatched")
        checked = verify_staged_target(
            target,
            expected_manifest_sha256=target_pin,
            expected_tree_sha256=CURATED_BOOT_WITNESS.target_tree_sha256,
        )
        if (
            checked.get("verified") is not True
            or checked.get("profile") != "default"
            or checked.get("include_standalone_session") is not False
            or checked.get("include_dsp_runtime_helper") is not True
            or not isinstance(checked.get("xr_contract_validation"), dict)
            or checked["xr_contract_validation"].get("passed") is not True
        ):
            raise FixtureError("fixture_mismatched")
        snapshot = TargetSnapshot.from_verified_target(target, target_pin)
    except FixtureError:
        raise
    except (OSError, ComposeError, KeyError, ValueError, TypeError):
        raise FixtureError("fixture_substituted") from None
    finally:
        shutil.rmtree(target, ignore_errors=True)

    cpio = encode_cpio_newc(list(snapshot.entries))
    w = CURATED_BOOT_WITNESS
    if (
        len(foss_root_index) != w.foss_root_index_bytes
        or hashlib.sha256(foss_root_index).hexdigest() != w.foss_root_index_sha256
        or hashlib.sha256(cpio).hexdigest() != w.target_cpio_sha256
        or hashlib.sha256(snapshot.index).hexdigest() != w.target_index_sha256
        or snapshot.leaves != w.target_leaves
        or snapshot.directories != w.target_directories_below_root
    ):
        raise FixtureError("fixture_mismatched")
    return snapshot, cpio, snapshot.index, foss_root_index


def _tool(
    command: list[str],
    *,
    input_bytes: bytes | None = None,
    output: BinaryIO | None = None,
) -> None:
    try:
        subprocess.run(
            command,
            input=input_bytes,
            stdin=subprocess.DEVNULL if input_bytes is None else None,
            stdout=output if output is not None else subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=_ENV,
            timeout=50,
            check=True,
        )
    except (OSError, subprocess.SubprocessError):
        raise FixtureError("fixture_tool_failed") from None


def _sandbox() -> list[str]:
    bwrap = Path("/usr/bin/bwrap")
    try:
        st = bwrap.lstat()
    except OSError:
        raise FixtureError("fixture_tool_failed") from None
    if (
        os.geteuid() == 0
        or not stat.S_ISREG(st.st_mode)
        or st.st_uid != 0
        or st.st_mode & 0o6022
        or not st.st_mode & 0o111
    ):
        raise FixtureError("fixture_invalid")
    return [
        str(bwrap),
        "--die-with-parent",
        "--unshare-all",
        "--uid",
        "0",
        "--gid",
        "0",
        "--clearenv",
        "--setenv",
        "LC_ALL",
        "C",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/bin",
        "/bin",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
    ]


def _file_pin(path: Path, size: int) -> str:
    with (
        directory(path.parent) as parent,
        regular_at(parent, path.name, failure="fixture_invalid") as stream,
    ):
        before = os.fstat(stream.fileno())
        if (
            before.st_size != size
            or before.st_nlink != 1
            or stat.S_IMODE(before.st_mode) != 0o400
        ):
            raise FixtureError("fixture_invalid")
        digest = sha256_stream(stream)
        after = os.fstat(stream.fileno())
        if (before.st_ctime_ns, before.st_size) != (after.st_ctime_ns, after.st_size):
            raise FixtureError("fixture_substituted")
        return digest


def _write_sparse_partition(image: Path, raw: Path) -> None:
    zero = b"\0" * _MIB
    with image.open("r+b") as disk, raw.open("rb") as reader:
        disk.seek(_MIB)
        copied = 0
        while copied < _VOLUME_BYTES:
            block = reader.read(_MIB)
            if not block:
                raise FixtureError("fixture_substituted")
            if block == zero:
                disk.seek(len(block), os.SEEK_CUR)
            else:
                if disk.write(block) != len(block):
                    raise FixtureError("fixture_tool_failed")
            copied += len(block)
        if reader.read(1) or disk.tell() != _MIB + _VOLUME_BYTES:
            raise FixtureError("fixture_substituted")
        disk.flush()
        os.fsync(disk.fileno())


def _make_disk(scratch: Path) -> tuple[Path, SelectionPins]:
    raw = scratch / "base.raw"
    with raw.open("xb") as stream:
        stream.truncate(_VOLUME_BYTES)
    sandbox = _sandbox()
    try:
        _tool(
            [
                *sandbox,
                "--ro-bind",
                str(scratch / "base-stage/base"),
                "/rootfs",
                "--bind",
                str(raw),
                "/volume",
                "/usr/bin/mkfs.btrfs",
                "-q",
                "-K",
                "-s",
                "4096",
                "-n",
                "4096",
                "-d",
                "single",
                "-m",
                "single",
                "--csum",
                "crc32c",
                "-O",
                "^block-group-tree,^free-space-tree",
                "-L",
                _PARTITION,
                "--rootdir",
                "/rootfs",
                "/volume",
            ]
        )
    finally:
        shutil.rmtree(scratch / "base-stage", ignore_errors=True)
    raw.chmod(0o400)
    raw_pin = _file_pin(raw, _VOLUME_BYTES)
    reader = [*sandbox, "--ro-bind", str(raw), "/volume"]
    _tool(
        [
            *reader,
            "/usr/bin/btrfs",
            "check",
            "--readonly",
            "--check-data-csum",
            "/volume",
        ]
    )
    with tempfile.TemporaryFile(dir=scratch) as listing:
        _tool(
            [
                *reader,
                "/usr/bin/btrfs",
                "inspect-internal",
                "dump-tree",
                "--noscan",
                "-t",
                str(_SUBVOLID),
                "/volume",
            ],
            output=listing,
        )
        listing.seek(0)
        _verify_rust("disk-owners", scratch, listing)
    restored = scratch / "root5-readback"
    restored.mkdir(mode=0o755)
    restored.chmod(0o755)
    try:
        _tool(
            [
                *reader,
                "--bind",
                str(restored),
                "/restore",
                "/usr/bin/btrfs",
                "restore",
                "-r",
                str(_SUBVOLID),
                "-m",
                "-S",
                "-x",
                "/volume",
                "/restore",
            ]
        )
        _verify_rust("readback", scratch)
    finally:
        shutil.rmtree(restored, ignore_errors=True)
    image = scratch / "base.img"
    with image.open("xb") as stream:
        stream.truncate(_DISK_BYTES)
    _tool(
        [
            "/usr/bin/sfdisk",
            "--quiet",
            "--no-reread",
            "--no-tell-kernel",
            "--sector-size",
            "512",
            str(image),
        ],
        input_bytes=(
            f"label: gpt\nunit: sectors\nstart={_MIB // 512}, size={_VOLUME_BYTES // 512}, "
            f'type=linux, name="{_PARTITION}"\n'
        ).encode("ascii"),
    )
    _write_sparse_partition(image, raw)
    image.chmod(0o400)
    raw.unlink()
    return image, SelectionPins(
        _file_pin(image, _DISK_BYTES), _MIB, _VOLUME_BYTES, raw_pin, _SUBVOLID
    )


def _read_fd_bounded(fd: int, limit: int) -> bytes:
    chunks: list[bytes] = []
    offset = 0
    while offset <= limit:
        chunk = os.pread(fd, min(_MIB, limit - offset + 1), offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    if not 0 < offset <= limit:
        raise FixtureError("fixture_invalid")
    return b"".join(chunks)


def _selector(image: Path, pins: SelectionPins, scratch: Path) -> tuple[Path, Selector]:
    _ensure_repo_packages()
    from frico._engine import _pinned_installed_system_volume

    with _pinned_installed_system_volume() as fd:
        payload = _read_fd_bounded(fd, MAX_SELECTOR_BYTES)
    selection = Selector(
        Path(sys.prefix) / "bin/system-volume",
        hashlib.sha256(payload).hexdigest(),
        image,
        _PARTITION,
        pins,
    )
    try:
        copied = _copy_pinned_selector(selection, scratch)
    except ComposeError as exc:
        reason = str(exc)
        if reason == "selector_input":
            raise FixtureError("fixture_tool_failed") from None
        if reason == "selector_format":
            raise FixtureError("fixture_invalid") from None
        raise FixtureError("fixture_substituted") from None
    return copied, selection


def _map_selector_error(exc: ComposeError) -> FixtureError:
    reason = str(exc)
    if reason == "handoff_pin":
        return FixtureError("fixture_mismatched")
    if reason == "handoff_schema":
        return FixtureError("fixture_invalid")
    if reason in {"selector_failed", "selector_timeout", "handoff_timeout"}:
        return FixtureError("fixture_tool_failed")
    return FixtureError("fixture_substituted")


@contextmanager
def _hold_selection(
    executable: Path,
    selector: Selector,
    target_snapshot: TargetSnapshot,
    cpio: bytes,
    index: bytes,
    foss_root_index: bytes,
) -> Generator[CuratedFixtureLease, None, None]:
    with ExitStack() as stack:
        try:
            volume = stack.enter_context(
                _select_volume(executable, selector, timeout=45)
            )
        except ComposeError as exc:
            raise _map_selector_error(exc) from None
        except OSError:
            raise FixtureError("fixture_tool_failed") from None
        selector.image.unlink()
        stamp = _selected_stamp(volume)
        selection = CuratedFixtureSelection(
            volume=volume,
            target_snapshot=target_snapshot,
            target_cpio=cpio,
            target_index=index,
            foss_root_index=foss_root_index,
            witness=CURATED_BOOT_WITNESS,
            deadline=monotonic() + _LEASE_SECONDS,
        )
        _verify_selection_payloads(selection)
        lease = CuratedFixtureLease(
            _token=_MINT_TOKEN, selection=selection, stamp=stamp
        )
        try:
            yield lease
        finally:
            lease._release()


@contextmanager
def prepare_curated_fixture(
    *, packages: Path, work_dir: Path
) -> Generator[CuratedFixtureLease, None, None]:
    """Build only the fixed FOSS profiles and yield a bounded, sealed fixture hold.

    ``packages`` holds the verified offline archives, ``SHA256SUMS``, and pinned
    ``dsp-runtime`` helper. Only this in-process producer can mint a valid lease.
    """
    _ensure_repo_packages()
    from frico._engine import EngineUnavailable, installed_engines

    try:
        work_dir = private_work_dir(work_dir)
        with directory(packages):
            pass
    except (OSError, ComposeError):
        raise FixtureError("fixture_invalid") from None
    with tempfile.TemporaryDirectory(
        prefix="curated-btrfs-", dir=work_dir
    ) as temporary:
        scratch = Path(temporary)
        try:
            with installed_engines():
                target_snapshot, cpio, index, foss_root_index = _stage(
                    packages.absolute(), scratch
                )
                image, pins = _make_disk(scratch)
                executable, selector = _selector(image, pins, scratch)
        except FixtureError:
            raise
        except (OSError, EngineUnavailable):
            raise FixtureError("fixture_tool_failed") from None
        except ComposeError:
            raise FixtureError("fixture_substituted") from None
        with _hold_selection(
            executable, selector, target_snapshot, cpio, index, foss_root_index
        ) as lease:
            yield lease


def verify_curated_fixture(*, packages: Path, work_dir: Path) -> CuratedFixtureReceipt:
    """Non-boot verification path: build, seal, and verify before/after without QEMU."""
    with prepare_curated_fixture(packages=packages, work_dir=work_dir) as lease:
        checked_lease = require_curated_fixture_lease(lease)
        with checked_lease.borrow() as selection:
            volume_sha256 = selection.volume.sha256
            volume_bytes = selection.volume.length
            subvolid = selection.volume.subvolid
            witness = selection.witness
    return CuratedFixtureReceipt(
        volume_sha256=volume_sha256,
        volume_bytes=volume_bytes,
        subvolid=subvolid,
        witness=witness,
        before_and_after_verified=True,
        guest_booted=False,
        host_mounted=False,
        lower_read_only=True,
        writable_layer="ram_tmpfs",
    )
