# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build and validate the locked static ARM64 PID 1 binary for Gamescope guests."""

from __future__ import annotations

import errno
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile

from .manifest import ManifestError, validate_aarch64_elf_bytes
from .runner import _terminate_process_group

_VM_DIR = Path(__file__).resolve().parents[1]
_CRATE = _VM_DIR / "guest-gamescope"
_BIN_NAME = "guest-gamescope-init"
_TRIPLE = "aarch64-unknown-linux-musl"
_MAX_INIT_BYTES = 2 * 1024 * 1024
_BUILD_TIMEOUT = 90


class GuestGamescopeInitError(RuntimeError):
    """Raised when building or validating the static ARM64 Gamescope PID 1 fails."""

    def __init__(self, code: str, detail: str | None = None) -> None:
        self.code = code
        self.detail = detail or code
        super().__init__(self.detail)


def validate_init_elf(data: bytes) -> None:
    """Require a bounded static little-endian ARM64 ET_EXEC binary with no dynamic loader."""
    try:
        validate_aarch64_elf_bytes(data, "Gamescope guest init")
    except ManifestError as exc:
        raise GuestGamescopeInitError(
            "guest_init_not_static_aarch64", str(exc)
        ) from exc
    if len(data) < 64 or len(data) > _MAX_INIT_BYTES:
        raise GuestGamescopeInitError(
            "guest_init_not_static_aarch64",
            "Invalid size for the static ARM64 Gamescope guest init",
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
        raise GuestGamescopeInitError(
            "guest_init_not_static_aarch64",
            "Expected a static ARM64 Gamescope guest init executable",
        )
    executable_entry = False
    for index in range(count):
        segment, flags, offset, address, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, table + index * stride
        )
        if segment in (2, 3):  # PT_DYNAMIC, PT_INTERP
            raise GuestGamescopeInitError(
                "guest_init_not_static_aarch64",
                "Gamescope guest init must not require a dynamic loader",
            )
        if segment == 1:  # PT_LOAD
            if offset + filesz > len(data) or filesz > memsz:
                raise GuestGamescopeInitError(
                    "guest_init_not_static_aarch64",
                    "Invalid Gamescope guest init load segment",
                )
            executable_entry |= bool(
                flags & 1 and address <= entry and entry + 4 <= address + filesz
            )
    if not executable_entry:
        raise GuestGamescopeInitError(
            "guest_init_not_static_aarch64",
            "Gamescope guest init entry is not backed by executable bytes",
        )


def build_guest_gamescope_init(scratch: Path) -> bytes:
    """Compile the locked static ARM64 guest-gamescope-init binary offline inside scratch."""
    cargo = shutil.which("cargo")
    if cargo is None:
        raise GuestGamescopeInitError(
            "missing_cargo",
            "Cached nightly Cargo is required for the Gamescope guest init",
        )
    build_env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
        "CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_RUSTFLAGS",
    ):
        build_env.pop(name, None)
    try:
        resolved_scratch = scratch.resolve(strict=True)
        with tempfile.TemporaryDirectory(
            prefix="guest-gamescope-init-", dir=resolved_scratch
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
                    f"--remap-path-prefix={_VM_DIR}=/src "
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
                    "--manifest-path",
                    str(_CRATE / "Cargo.toml"),
                    "--target-dir",
                    str(target),
                    "--target",
                    _TRIPLE,
                    "--bin",
                    _BIN_NAME,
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
                    output, _ = proc.communicate(timeout=_BUILD_TIMEOUT)
                except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
                    _terminate_process_group(proc)
                    proc.communicate()
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    raise GuestGamescopeInitError(
                        "guest_init_build_timeout",
                        "Gamescope guest init compilation timed out",
                    ) from exc
                if proc.returncode:
                    detail = output.decode("utf-8", "replace").strip()[-1000:]
                    raise GuestGamescopeInitError(
                        "guest_init_build_failed",
                        f"Gamescope guest init compilation failed: {detail}",
                    )
            path = target / _TRIPLE / "release" / _BIN_NAME
            try:
                fd = os.open(
                    path,
                    os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                )
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise GuestGamescopeInitError(
                        "guest_init_not_regular",
                        "Gamescope guest init build produced a symlink",
                    ) from exc
                raise
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise GuestGamescopeInitError(
                        "guest_init_not_regular",
                        "Gamescope guest init build did not produce a regular file",
                    )
                data = stream.read(_MAX_INIT_BYTES + 1)
    except OSError as exc:
        raise GuestGamescopeInitError(
            "guest_init_build_failed",
            f"Gamescope guest init build failed: {exc}",
        ) from exc
    validate_init_elf(data)
    return data
