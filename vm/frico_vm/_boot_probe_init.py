# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build and configure the locked static ARM64 init for ordinary frico_vm probes."""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import signal
import stat
import struct
import subprocess
import tempfile

from .manifest import ManifestError, validate_aarch64_elf_bytes

BOOT_PROBE_OPTIONS_NAME = "frico-boot-probe-options-v1"


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        proc.terminate()
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


_CRATE = Path(__file__).resolve().parents[1] / "boot-probe-init"
_TRIPLE = "aarch64-unknown-linux-musl"
_MAX_INIT_BYTES = 2 * 1024 * 1024
_BUILD_TIMEOUT = 90
_MAGIC = b"FRICOBP1"
_PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


class BootProbeInitError(RuntimeError):
    """Raised when building, validating, or configuring the ARM64 boot-probe init fails."""


def encode_boot_probe_options(
    *,
    expect_ext4_root: bool = False,
    enable_xr: bool = False,
    mock_profile: str | None = None,
) -> bytes:
    """Encode the fixed read-only options file read by /init at boot."""
    if type(expect_ext4_root) is not bool or type(enable_xr) is not bool:
        raise BootProbeInitError("Boot-probe mode flags must be booleans")
    flags = int(expect_ext4_root) | (int(enable_xr) << 1)
    if enable_xr:
        if (
            not isinstance(mock_profile, str)
            or _PROFILE_RE.fullmatch(mock_profile) is None
            or mock_profile in (".", "..")
            or ".." in mock_profile
        ):
            raise BootProbeInitError(
                f"Invalid XR mock profile for boot-probe init: {mock_profile!r}"
            )
        profile_bytes = mock_profile.encode("ascii")
    else:
        if mock_profile is not None:
            raise BootProbeInitError(
                "mock_profile must not be set when enable_xr is False"
            )
        profile_bytes = b""
    return _MAGIC + bytes((flags, len(profile_bytes))) + profile_bytes


def _validate_init_elf(data: bytes) -> None:
    try:
        validate_aarch64_elf_bytes(data, "boot-probe guest init")
    except ManifestError as exc:
        raise BootProbeInitError(str(exc)) from exc
    if len(data) < 64 or len(data) > _MAX_INIT_BYTES:
        raise BootProbeInitError(
            "Invalid size for the static ARM64 boot-probe guest init"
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
        raise BootProbeInitError(
            "Expected a static ARM64 boot-probe guest init executable"
        )
    executable_entry = False
    for index in range(count):
        segment, flags, offset, address, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, table + index * stride
        )
        if segment in (2, 3):  # PT_DYNAMIC, PT_INTERP
            raise BootProbeInitError(
                "Boot-probe guest init must not require a dynamic loader"
            )
        if segment == 1:  # PT_LOAD
            if offset + filesz > len(data) or filesz > memsz:
                raise BootProbeInitError("Invalid boot-probe guest init load segment")
            executable_entry |= bool(
                flags & 1 and address <= entry and entry + 4 <= address + filesz
            )
    if not executable_entry:
        raise BootProbeInitError(
            "Boot-probe guest init entry is not backed by executable bytes"
        )


def _build_boot_probe_init(scratch: Path) -> bytes:
    cargo = shutil.which("cargo")
    if cargo is None:
        raise BootProbeInitError(
            "Cached nightly Cargo is required for the boot-probe guest init"
        )
    build_env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
    ):
        build_env.pop(name, None)
    try:
        resolved_scratch = scratch.resolve(strict=True)
        with tempfile.TemporaryDirectory(
            prefix="boot-probe-init-", dir=resolved_scratch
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
                    f"--remap-path-prefix={_CRATE}=/src "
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
                    "boot-probe-init",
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
                    raise BootProbeInitError(
                        "Boot-probe guest init compilation timed out"
                    ) from exc
                if proc.returncode:
                    detail = output.decode("utf-8", "replace").strip()[-1000:]
                    raise BootProbeInitError(
                        f"Boot-probe guest init compilation failed: {detail}"
                    )
            path = target / _TRIPLE / "release/boot-probe-init"
            fd = os.open(
                path,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            )
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise BootProbeInitError(
                        "Boot-probe guest init build did not produce a regular file"
                    )
                data = stream.read(_MAX_INIT_BYTES + 1)
    except OSError as exc:
        raise BootProbeInitError(f"Boot-probe guest init build failed: {exc}") from exc
    _validate_init_elf(data)
    return data
