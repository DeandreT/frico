# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared offline stub helpers for curated Btrfs boot tests.

Never executes QEMU, host mounts, or staged guest payloads.
"""

from __future__ import annotations

from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from dataclasses import replace
import fcntl
import gzip
import hashlib
import os
from pathlib import Path
import stat
import struct
import sys
import tempfile
from time import monotonic
from types import ModuleType
import unittest
from unittest.mock import patch

from frico_vm import curated_boot_driver as driver
from frico_vm import curated_boot_fixture as fixture
from frico_vm.guest_compose_btrfs import REQUIRED_SEALS, TargetSnapshot, VerifiedVolume
from frico_vm.initramfs import CpioEntry, encode_cpio_newc

from tests.guest_compose_btrfs_fixture import F_ADD_SEALS

_MAX_ENGINE_BYTES = 128 * 1024 * 1024


@contextmanager
def _repo_src_on_path() -> Generator[Path, None, None]:
    """Expose only this checkout's ``src/`` ahead of ambient search paths."""
    repo_src = (Path(__file__).resolve().parents[2] / "src").resolve(strict=True)
    engine_file = (repo_src / "frico" / "_engine.py").resolve(strict=True)
    if not engine_file.is_file():
        raise AssertionError(f"missing repository engine module: {engine_file}")
    src_str = str(repo_src)
    saved = list(sys.path)
    sys.path[:] = [src_str, *(entry for entry in saved if entry != src_str)]
    try:
        yield repo_src
    finally:
        sys.path[:] = saved


def _assert_local_engine_module(engine_mod: ModuleType, repo_src: Path) -> None:
    expected = (repo_src / "frico" / "_engine.py").resolve(strict=True)
    loaded = getattr(engine_mod, "__file__", None)
    if not isinstance(loaded, str) or Path(loaded).resolve(strict=True) != expected:
        raise AssertionError(
            f"loaded unexpected frico._engine {loaded!r} instead of {expected}"
        )


def _read_pinned_fd(fd: int, limit: int) -> bytes:
    size = os.fstat(fd).st_size
    if not 4 <= size <= limit:
        raise ValueError("pinned engine size out of bounds")
    chunks: list[bytes] = []
    offset = 0
    while offset < size:
        chunk = os.pread(fd, min(1024 * 1024, size - offset), offset)
        if not chunk:
            break
        chunks.append(chunk)
        offset += len(chunk)
    data = b"".join(chunks)
    if len(data) != size or not data.startswith(b"\x7fELF"):
        raise ValueError("pinned engine readback mismatch")
    return data


@contextmanager
def _fixture_installed_frico_rs() -> Generator[None, None, None]:
    """Stage the already-trusted host ``frico-rs`` into a fixture-only prefix.

    Used only by offline tests that exercise real ``frico-rs`` through
    ``installed_engines()`` in an uninstalled checkout (for example system
    Python or a portable runtime with ``FRICO_RS_BIN`` set). When the active
    ``sys.prefix`` already holds a trusted installed ``frico-rs``, leaves
    ``sys.prefix`` untouched. Never relaxes ``installed_engines()``, never
    accepts untrusted executables, and never stages fake binaries.
    """
    with _repo_src_on_path() as repo_src:
        from frico import _engine

    _assert_local_engine_module(_engine, repo_src)
    with _engine.installed_engines():
        try:
            with _engine._pinned_engine(_engine.EngineSpec.FRICO_RS):
                already_installed = True
        except _engine.EngineUnavailable:
            already_installed = False
    if already_installed:
        yield
        return

    try:
        with _engine._pinned_engine(_engine.EngineSpec.FRICO_RS) as fd:
            raw = _read_pinned_fd(fd, _MAX_ENGINE_BYTES)
    except (_engine.EngineUnavailable, OSError, ValueError):
        yield
        return

    with tempfile.TemporaryDirectory(prefix="frico-installed-engine-") as tmp:
        prefix = Path(tmp)
        prefix.chmod(0o700)
        bindir = prefix / "bin"
        bindir.mkdir(mode=0o700)
        bindir.chmod(0o700)
        dest = bindir / "frico-rs"
        out_fd = os.open(
            dest,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
            0o700,
        )
        try:
            view = memoryview(raw)
            written = 0
            while written < len(view):
                written += os.write(out_fd, view[written:])
            os.fchmod(out_fd, 0o500)
        finally:
            os.close(out_fd)
        with patch.object(sys, "prefix", str(prefix)):
            yield


def _minimal_static_aarch64_elf(
    tag: bytes = b"stub", *, kind: int = 2, machine: int = 183, dynamic: bool = False
) -> bytes:
    """Construct minimal static ELF64 AArch64 data bytes (never executed)."""
    buf = bytearray(0x400)
    phnum = 2 if dynamic else 1
    buf[0:7] = b"\x7fELF\x02\x01\x01"
    struct.pack_into(
        "<HHIQQQIHHH", buf, 16, kind, machine, 1, 0x40_0100, 64, 0, 0, 64, 56, phnum
    )
    struct.pack_into("<IIQQQQQQ", buf, 64, 1, 5, 0, 0x40_0000, 0, 0x200, 0x200, 0x1000)
    if dynamic:
        struct.pack_into(
            "<IIQQQQQQ", buf, 64 + 56, 3, 4, 0, 0x40_0000, 0, 0x20, 0x20, 1
        )
    buf[0x300 : 0x300 + len(tag)] = tag
    return bytes(buf)


def _decode_cpio_newc(archive: bytes) -> dict[str, tuple[int, bytes]]:
    entries: dict[str, tuple[int, bytes]] = {}
    offset = 0
    while offset < len(archive):
        header = archive[offset : offset + 110]
        assert header[:6] == b"070701"
        fields = [int(header[i : i + 8], 16) for i in range(6, 110, 8)]
        _, mode, uid, gid, _, _, size, _, _, _, _, namesize, _ = fields
        assert (uid, gid) == (0, 0)
        name = archive[offset + 110 : offset + 110 + namesize - 1].decode("utf-8")
        data_offset = (offset + 110 + namesize + 3) & ~3
        data = archive[data_offset : data_offset + size]
        offset = (data_offset + size + 3) & ~3
        if name == "TRAILER!!!":
            break
        entries[name] = (mode, data)
    return entries


class _StubSealedVolumeMixin(unittest.TestCase):
    """Create a small sealed read-only memfd for offline lease and driver tests."""

    def _make_sealed_memfd(
        self, data: bytes = b"sealed-curated-volume-stub"
    ) -> tuple[int, VerifiedVolume]:
        writer = os.memfd_create("curated-test", os.MFD_ALLOW_SEALING | os.MFD_CLOEXEC)
        self.addCleanup(os.close, writer)
        self.assertEqual(os.write(writer, data), len(data))
        readonly = os.open(f"/proc/self/fd/{writer}", os.O_RDONLY | os.O_CLOEXEC)

        def _close_quiet(fd: int) -> None:
            try:
                os.close(fd)
            except OSError:
                pass

        self.addCleanup(_close_quiet, readonly)
        fcntl.fcntl(writer, F_ADD_SEALS, REQUIRED_SEALS)
        vol = VerifiedVolume(readonly, len(data), hashlib.sha256(data).hexdigest(), 5)
        return writer, vol

    def _mint_test_lease(
        self,
        *,
        volume: VerifiedVolume,
        ttl: float = 60.0,
    ) -> fixture.CuratedFixtureLease:
        target_entries = (
            CpioEntry("target/usr", stat.S_IFDIR | 0o755),
            CpioEntry("target/usr/share", stat.S_IFDIR | 0o755),
            CpioEntry("target/usr/share/pico4", stat.S_IFDIR | 0o755),
            CpioEntry(
                "target/usr/share/pico4/frame-controller-remapping.json",
                stat.S_IFREG | 0o644,
                b"{}",
            ),
        )
        target_index = (
            b"dir\t755\t-\tusr\n"
            b"dir\t755\t-\tusr/share\n"
            b"dir\t755\t-\tusr/share/pico4\n"
            b"file\t644\t44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a\t"
            b"usr/share/pico4/frame-controller-remapping.json\n"
        )
        target_cpio = encode_cpio_newc(list(target_entries))
        foss_root_index = b"frico-system-base-v1\nprofile=pico4-runtime\n"
        snapshot = TargetSnapshot(target_entries, target_index, 1, 3)
        stub_witness = replace(
            fixture.CURATED_BOOT_WITNESS,
            volume_bytes=volume.length,
            foss_root_index_bytes=len(foss_root_index),
            foss_root_index_sha256=hashlib.sha256(foss_root_index).hexdigest(),
            target_index_sha256=hashlib.sha256(target_index).hexdigest(),
            target_cpio_sha256=hashlib.sha256(target_cpio).hexdigest(),
            target_leaves=1,
            target_directories_below_root=3,
        )
        selection = fixture.CuratedFixtureSelection(
            volume=volume,
            target_snapshot=snapshot,
            target_cpio=target_cpio,
            target_index=target_index,
            foss_root_index=foss_root_index,
            witness=stub_witness,
            deadline=monotonic() + ttl,
        )
        with (
            patch.object(fixture, "_VOLUME_BYTES", volume.length),
            patch.object(fixture, "CURATED_BOOT_WITNESS", stub_witness),
        ):
            stamp = fixture._selected_stamp(volume)
        return fixture.CuratedFixtureLease(
            _token=fixture._MINT_TOKEN, selection=selection, stamp=stamp
        )


class _StubCuratedBootDriver(_StubSealedVolumeMixin):
    @classmethod
    def setUpClass(cls) -> None:
        super().setUpClass()
        stack = ExitStack()
        cls.addClassCleanup(stack.close)
        stack.enter_context(_fixture_installed_frico_rs())

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.work = self.root / "work"
        self.work.mkdir(mode=0o700)
        self.work.chmod(0o700)

        self.init_bytes = _minimal_static_aarch64_elf(b"compose-boot-init")
        self.witness_bytes = _minimal_static_aarch64_elf(b"compose-boot-witness")
        self.init_path = self.root / "compose-boot-init"
        self.witness_path = self.root / "compose-boot-witness"
        self.init_path.write_bytes(self.init_bytes)
        self.witness_path.write_bytes(self.witness_bytes)
        self.init_sha = hashlib.sha256(self.init_bytes).hexdigest()
        self.witness_sha = hashlib.sha256(self.witness_bytes).hexdigest()
        self.artifacts = driver._TrustedBootArtifacts(
            init_elf=self.init_path,
            init_sha256=self.init_sha,
            witness_elf=self.witness_path,
            witness_sha256=self.witness_sha,
            pins_sha256="b" * 64,
        )
        self.kernel_gz = self.root / "phoenix-7.2-15-Image.gz"
        self.kernel_gz.write_bytes(b"stub-kernel-gz")

    @staticmethod
    def _stub_kernel_unpack(_src: Path, dest: Path) -> None:
        dest.write_bytes(b"stub-decompressed-kernel")

    def _run_stub_boot(
        self,
        *,
        console_builder: object,
        rc: int | None = 0,
        stop: str | None = None,
        artifacts: driver._TrustedBootArtifacts | None = None,
        kernel_unpacker: Callable[[Path, Path], None] | None = None,
        mutate_volume_during_run: bool = False,
        ttl: float = 60.0,
        include_boot_services: bool = False,
    ) -> tuple[driver.CuratedBootReport, list[str], dict[str, tuple[int, bytes]]]:
        _, volume = self._make_sealed_memfd()
        lease = self._mint_test_lease(volume=volume, ttl=ttl)
        assert lease._selection is not None
        stub_witness = lease._selection.witness
        captured_cmd: list[str] = []
        captured_cpio: dict[str, tuple[int, bytes]] = {}
        selected_artifacts = artifacts or self.artifacts

        def fake_runner(
            command: list[str], fd: int, _cwd: Path, _timeout: int
        ) -> tuple[int | None, str | None, bytes]:
            captured_cmd.extend(command)
            initrd_path = Path(command[command.index("-initrd") + 1])
            captured_cpio.update(
                _decode_cpio_newc(gzip.decompress(initrd_path.read_bytes()))
            )
            nonce = captured_cpio["boot-nonce"][1].decode("ascii").strip()
            ctx = driver._expected_boot_context(
                nonce=nonce,
                volume_sha256=volume.sha256,
                witness_sha256=selected_artifacts.witness_sha256,
            )
            if mutate_volume_during_run:
                os.close(volume.fd)
            assert callable(console_builder)
            console = console_builder(nonce, ctx)
            assert isinstance(console, bytes)
            return rc, stop, console

        with (
            patch(
                "frico_vm.curated_boot_qemu._check_qemu_binary",
                return_value="/usr/bin/qemu-system-aarch64",
            ),
            patch.object(fixture, "_VOLUME_BYTES", volume.length),
            patch.object(fixture, "CURATED_BOOT_WITNESS", stub_witness),
            patch.object(driver, "CURATED_BOOT_WITNESS", stub_witness),
        ):
            report = driver._run_curated_boot(
                lease=lease,
                kernel_gzip=self.kernel_gz,
                work_dir=self.work,
                artifacts_builder=lambda _sel, _scratch: selected_artifacts,
                runner=fake_runner,
                kernel_unpacker=kernel_unpacker or self._stub_kernel_unpack,
                include_boot_services=include_boot_services,
            )
        return report, captured_cmd, captured_cpio
