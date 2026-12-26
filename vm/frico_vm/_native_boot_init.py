# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Build the trusted static init exclusively for the native-boot guest."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile

from ._native_boot_contract import NativeBootError
from ._static_elf import (
    StaticElfRefusal,
    StaticElfUnavailable,
    static_elf_refusal_message,
    verify_static_aarch64_elf,
)
from .runner import _terminate_process_group

_CRATE = Path(__file__).resolve().parents[1] / "native-boot-init"
_TRIPLE = "aarch64-unknown-linux-musl"
_MAX_INIT_BYTES = 2 * 1024 * 1024
_BUILD_TIMEOUT = 90


def _validate_init_elf(data: bytes) -> None:
    try:
        verify_static_aarch64_elf("exec_2m", data)
    except StaticElfRefusal as exc:
        raise NativeBootError(
            static_elf_refusal_message(exc.code, "native guest init")
        ) from None
    except StaticElfUnavailable as exc:
        raise NativeBootError(str(exc)) from None


def _build_native_guest_init(
    scratch: Path, *, stock_user: bool = False, stock_wifi: bool = False
) -> bytes:
    cargo = shutil.which("cargo")
    if cargo is None:
        raise NativeBootError(
            "Cached nightly Cargo is required for the native guest init"
        )
    build_env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
    ):
        build_env.pop(name, None)
    build_env.update(
        RUSTUP_AUTO_INSTALL="0",
        CARGO_NET_OFFLINE="true",
        LC_ALL="C",
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld",
        RUSTFLAGS="-Zthreads=4 -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static",
    )
    try:
        with tempfile.TemporaryDirectory(
            prefix="native-guest-init-", dir=scratch.resolve(strict=True)
        ) as temp:
            target = Path(temp) / "target"
            build_env["TMPDIR"] = temp
            with subprocess.Popen(
                [
                    cargo,
                    "+nightly",
                    "build",
                    "--release",
                    *(
                        ["--features", "stock-wifi" if stock_wifi else "stock-user"]
                        if stock_user
                        else []
                    ),
                    "--locked",
                    "--offline",
                    "--manifest-path",
                    str(_CRATE / "Cargo.toml"),
                    "--target-dir",
                    str(target),
                    "--target",
                    _TRIPLE,
                    "--bin",
                    "native-boot-init",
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
                    raise NativeBootError(
                        "Native guest init compilation timed out"
                    ) from exc
                if proc.returncode:
                    detail = output.decode("utf-8", "replace").strip()[-1000:]
                    raise NativeBootError(
                        f"Native guest init compilation failed: {detail}"
                    )
            path = target / _TRIPLE / "release/native-boot-init"
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise NativeBootError(
                        "Native guest init build did not produce a regular file"
                    )
                data = stream.read(_MAX_INIT_BYTES + 1)
    except OSError as exc:
        raise NativeBootError(f"Native guest init build failed: {exc}") from exc
    _validate_init_elf(data)
    return data
