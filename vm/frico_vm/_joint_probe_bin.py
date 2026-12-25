# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build, configure, and validate the locked static ARM64 joint Steam Frame ext4 probe."""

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

from ._ext4_root_contract import Ext4RootError
from .manifest import ManifestError, validate_aarch64_elf_bytes

JOINT_PROBE_BIN_PATH = "usr/libexec/frico/frico-vm-joint-probe"
JOINT_PROBE_OPTIONS_PATH = "usr/libexec/frico/frico-vm-joint-probe-options-v1"

_REPO_ROOT = Path(__file__).resolve().parents[2]
_CRATE = Path(__file__).resolve().parents[1] / "joint-probe"
_TRIPLE = "aarch64-unknown-linux-musl"
_BIN_NAME = "frico-vm-joint-probe"
_MAX_HELPER_BYTES = 2 * 1024 * 1024
_BUILD_TIMEOUT = 120
_MAGIC = b"FRICOJP1"
_PROFILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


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


def encode_joint_probe_options(
    *,
    enable_xr: bool,
    mock_profile: str | None = None,
    enable_driver_smoke: bool = False,
) -> bytes:
    """Encode the fixed read-only options file read by frico-vm-joint-probe."""
    if type(enable_xr) is not bool or type(enable_driver_smoke) is not bool:
        raise Ext4RootError("Joint probe mode flags must be booleans")
    if enable_driver_smoke and not enable_xr:
        raise Ext4RootError("Joint probe driver smoke requires enable_xr=True")
    flags = int(enable_xr) | (int(enable_driver_smoke) << 1)
    if enable_xr:
        if (
            not isinstance(mock_profile, str)
            or _PROFILE_RE.fullmatch(mock_profile) is None
            or mock_profile in (".", "..")
            or ".." in mock_profile
        ):
            raise Ext4RootError(
                f"Invalid XR mock profile for joint probe: {mock_profile!r}"
            )
        profile_bytes = mock_profile.encode("ascii")
    else:
        if mock_profile is not None:
            raise Ext4RootError("mock_profile must not be set when enable_xr is False")
        profile_bytes = b""
    return _MAGIC + bytes((flags, len(profile_bytes))) + profile_bytes


def _validate_joint_probe_elf(data: bytes) -> None:
    try:
        validate_aarch64_elf_bytes(data, "joint Steam Frame ext4 guest probe")
    except ManifestError as exc:
        raise Ext4RootError(str(exc)) from exc
    if len(data) < 64 or len(data) > _MAX_HELPER_BYTES:
        raise Ext4RootError(
            "Invalid size for the static ARM64 joint Steam Frame guest probe"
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
        raise Ext4RootError(
            "Expected a static ARM64 joint Steam Frame guest probe executable"
        )
    executable_entry = False
    for index in range(count):
        segment, flags, offset, address, _, filesz, memsz, _ = struct.unpack_from(
            "<IIQQQQQQ", data, table + index * stride
        )
        if segment in (2, 3):  # PT_DYNAMIC, PT_INTERP
            raise Ext4RootError(
                "Joint Steam Frame guest probe must not require a dynamic loader"
            )
        if segment == 1:  # PT_LOAD
            if offset + filesz > len(data) or filesz > memsz:
                raise Ext4RootError(
                    "Invalid joint Steam Frame guest probe load segment"
                )
            executable_entry |= bool(
                flags & 1 and address <= entry and entry + 4 <= address + filesz
            )
    if not executable_entry:
        raise Ext4RootError(
            "Joint Steam Frame guest probe entry is not backed by executable bytes"
        )


def _is_inside_repo(path: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
        repo = _REPO_ROOT.resolve(strict=True)
    except OSError:
        return True
    return resolved == repo or resolved.is_relative_to(repo)


def _resolve_build_parent(scratch: Path | None) -> Path | None:
    candidate = scratch
    if candidate is None:
        env_tmp = os.environ.get("TMPDIR")
        if not env_tmp:
            return None
        candidate = Path(env_tmp)
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as exc:
        raise Ext4RootError(
            f"Joint Steam Frame guest probe build scratch is invalid: {candidate} ({exc})"
        ) from exc
    if not resolved.is_dir():
        raise Ext4RootError(
            f"Joint Steam Frame guest probe build scratch is not a directory: {candidate}"
        )
    if _is_inside_repo(resolved):
        raise Ext4RootError(
            "Joint Steam Frame guest probe build scratch must lie outside the repository"
        )
    return resolved


def _build_joint_probe_bin(scratch: Path | None = None) -> bytes:
    cargo = shutil.which("cargo")
    if cargo is None:
        raise Ext4RootError(
            "Cached nightly Cargo is required for the joint Steam Frame guest probe"
        )
    manifest = _CRATE / "Cargo.toml"
    lockfile = _CRATE / "Cargo.lock"
    for required in (manifest, lockfile):
        if not required.is_file() or required.is_symlink():
            raise Ext4RootError(
                f"Missing locked joint Steam Frame guest probe crate file: {required}"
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
            prefix="frico-joint-probe-",
            dir=str(parent_dir) if parent_dir is not None else None,
        ) as temp:
            temp_path = Path(temp).resolve(strict=True)
            if _is_inside_repo(temp_path):
                raise Ext4RootError(
                    "Joint Steam Frame guest probe temporary build directory must lie outside the repository"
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
                    raise Ext4RootError(
                        "Joint Steam Frame guest probe compilation timed out"
                    ) from exc
                if proc.returncode:
                    detail = output.decode("utf-8", "replace").strip()[-1000:]
                    raise Ext4RootError(
                        f"Joint Steam Frame guest probe compilation failed: {detail}"
                    )
            binary_path = target / _TRIPLE / "release" / _BIN_NAME
            fd = os.open(
                binary_path,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            )
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise Ext4RootError(
                        "Joint Steam Frame guest probe build did not produce a regular file"
                    )
                data = stream.read(_MAX_HELPER_BYTES + 1)
    except OSError as exc:
        raise Ext4RootError(
            f"Joint Steam Frame guest probe build failed: {exc}"
        ) from exc
    _validate_joint_probe_elf(data)
    return data
