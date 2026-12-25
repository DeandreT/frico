# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build and validate the locked static ARM64 Steam Frame guest smoke helper."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from contextlib import AbstractContextManager
from importlib import import_module
import os
from pathlib import Path
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
from typing import Protocol, cast

from ._systemd_manifest import SystemdVmError

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CRATE = Path(__file__).resolve().parents[2] / "guest-smoke"
_SIBLING_VM_DIR = _REPO_ROOT / "vm"
_TRIPLE = "aarch64-unknown-linux-musl"
_BIN_NAME = "frico-steamframe-smoke"
_MAX_HELPER_BYTES = 2 * 1024 * 1024
_BUILD_TIMEOUT = 120


class _KernelHeaderInfoLike(Protocol):
    @property
    def path(self) -> str: ...
    @property
    def size(self) -> int: ...
    @property
    def little_endian(self) -> bool: ...
    @property
    def page_size_hint(self) -> str: ...
    @property
    def image_size(self) -> int: ...
    @property
    def sha256(self) -> str: ...


class _KernelSnapshotLike(Protocol):
    @property
    def path(self) -> Path: ...


class _VmManifestAPI(Protocol):
    ManifestError: type[Exception]

    def resolve_input_file(
        self, inputs_dir: Path, filename: str, subdirs: tuple[str, ...]
    ) -> Path | None: ...
    def archive_file_digests(
        self, paths: Iterable[Path], *, follow_symlinks: bool
    ) -> Iterator[tuple[int, str] | Exception]: ...
    def inspect_arm64_kernel_image(
        self,
        path: Path,
        *,
        allow_gzip: bool = ...,
        _snapshot: _KernelSnapshotLike | None = ...,
    ) -> _KernelHeaderInfoLike: ...
    def validate_aarch64_elf_bytes(self, data: bytes, label: str) -> None: ...
    def sha256_file(self, path: Path) -> tuple[int, str]: ...
    def _kernel_snapshot(
        self,
        path: Path,
        pins: tuple[tuple[int, str], ...] | None,
        *,
        directory: Path | None = ...,
    ) -> AbstractContextManager[_KernelSnapshotLike]: ...
    def verified_package_path(
        self, *args: object, **kwargs: object
    ) -> AbstractContextManager[Path]: ...


def _import_vm_manifest() -> _VmManifestAPI:
    try:
        return cast("_VmManifestAPI", import_module("frico_vm.manifest"))
    except ImportError:
        vm_str = str(_SIBLING_VM_DIR)
        if _SIBLING_VM_DIR.is_dir() and vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        try:
            return cast("_VmManifestAPI", import_module("frico_vm.manifest"))
        except ImportError as exc:
            raise SystemdVmError(
                f"Unable to import sibling vm/ manifest validator ({_SIBLING_VM_DIR}): {exc}"
            ) from exc


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            return
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            return
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def _validate_smoke_elf(data: bytes) -> None:
    vm_manifest = _import_vm_manifest()
    try:
        vm_manifest.validate_aarch64_elf_bytes(data, "Steam Frame guest smoke helper")
    except vm_manifest.ManifestError as exc:
        raise SystemdVmError(str(exc)) from exc
    if len(data) < 64 or len(data) > _MAX_HELPER_BYTES:
        raise SystemdVmError(
            "Invalid size for the static ARM64 Steam Frame guest smoke helper"
        )
    (kind,) = struct.unpack_from("<H", data, 16)
    entry, table = struct.unpack_from("<QQ", data, 24)
    stride, count = struct.unpack_from("<HH", data, 54)
    if (
        kind != 2
        or entry == 0
        or entry % 4
        or stride != 56
        or not 0 < count <= 32
        or table < 64
        or table + stride * count > len(data)
    ):
        raise SystemdVmError(
            "Expected a static ARM64 Steam Frame guest smoke executable"
        )
    executable_entry = False
    for index in range(count):
        segment, flags, offset, address, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, table + index * stride
        )
        if segment in (2, 3):  # PT_DYNAMIC, PT_INTERP
            raise SystemdVmError(
                "Steam Frame guest smoke helper must not require a dynamic loader"
            )
        if segment == 1:  # PT_LOAD
            if offset + filesz > len(data) or filesz > memsz:
                raise SystemdVmError(
                    "Invalid Steam Frame guest smoke helper load segment"
                )
            executable_entry |= bool(
                flags & 1 and address <= entry and entry + 4 <= address + filesz
            )
    if not executable_entry:
        raise SystemdVmError(
            "Steam Frame guest smoke helper entry is not backed by executable bytes"
        )


def _is_inside_repo(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
        repo = _REPO_ROOT.resolve(strict=True)
    except OSError:
        return True
    return resolved == repo or resolved.is_relative_to(repo)


def _resolve_build_parent(scratch: Path | None) -> Path | None:
    if scratch is None:
        return None
    resolved = scratch.resolve(strict=True)
    if not resolved.is_dir():
        raise SystemdVmError(
            f"Steam Frame guest smoke build scratch is not a directory: {scratch}"
        )
    if _is_inside_repo(resolved):
        raise SystemdVmError(
            "Steam Frame guest smoke build scratch must lie outside the repository"
        )
    return resolved


def _build_steamframe_smoke_helper(scratch: Path | None = None) -> bytes:
    cargo = shutil.which("cargo")
    if cargo is None:
        raise SystemdVmError(
            "Cached nightly Cargo is required for the Steam Frame guest smoke helper"
        )
    manifest = _CRATE / "Cargo.toml"
    lockfile = _CRATE / "Cargo.lock"
    for required in (manifest, lockfile):
        if not required.is_file() or required.is_symlink():
            raise SystemdVmError(
                f"Missing locked Steam Frame guest smoke crate file: {required}"
            )
    crate_root = _CRATE.resolve(strict=True)
    parent_dir = _resolve_build_parent(scratch)

    build_env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUNNER",
    ):
        build_env.pop(name, None)

    cargo_home = Path(build_env.get("CARGO_HOME") or (Path.home() / ".cargo")).resolve(
        strict=False
    )

    try:
        with tempfile.TemporaryDirectory(
            prefix="steamframe-guest-smoke-",
            dir=str(parent_dir) if parent_dir is not None else None,
        ) as temp:
            temp_path = Path(temp).resolve(strict=True)
            if _is_inside_repo(temp_path):
                raise SystemdVmError(
                    "Steam Frame guest smoke temporary build directory must lie outside the repository"
                )
            target = temp_path / "target"
            remap = (
                f"--remap-path-prefix={crate_root}=/src "
                f"--remap-path-prefix={target}=/target "
                f"--remap-path-prefix={temp_path}=/work "
                f"--remap-path-prefix={cargo_home}=/cargo"
            )
            build_env.update(
                RUSTUP_AUTO_INSTALL="0",
                CARGO_NET_OFFLINE="true",
                LC_ALL="C",
                TMPDIR=str(temp_path),
                CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld",
                RUSTFLAGS=(
                    "-Zthreads=4 -Clinker-flavor=ld.lld "
                    f"-Ctarget-feature=+crt-static -Crelocation-model=static {remap}"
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
                    "--manifest-path",
                    str(manifest),
                    "--target-dir",
                    str(target),
                    "--target",
                    _TRIPLE,
                    "--bin",
                    _BIN_NAME,
                    "-j",
                    "4",
                ],
                cwd=str(temp_path),
                env=build_env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            ) as proc:
                try:
                    output, _ = proc.communicate(timeout=_BUILD_TIMEOUT)
                except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
                    _terminate_process_group(proc)
                    proc.communicate()
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    raise SystemdVmError(
                        "Steam Frame guest smoke helper compilation timed out"
                    ) from exc
                if proc.returncode:
                    detail = output.decode("utf-8", "replace").strip()[-1000:]
                    raise SystemdVmError(
                        f"Steam Frame guest smoke helper compilation failed: {detail}"
                    )
            binary_path = target / _TRIPLE / "release" / _BIN_NAME
            fd = os.open(binary_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise SystemdVmError(
                        "Steam Frame guest smoke helper build did not produce a regular file"
                    )
                data = stream.read(_MAX_HELPER_BYTES + 1)
    except OSError as exc:
        raise SystemdVmError(
            f"Steam Frame guest smoke helper build failed: {exc}"
        ) from exc
    _validate_smoke_elf(data)
    return data
