# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline orchestration for the native Linux controller client."""

from __future__ import annotations

import os
from pathlib import Path
import platform
import shlex
import shutil
import subprocess

CONTROLLERS_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SRC_PATH = CONTROLLERS_DIR / "src" / "main.rs"
DEFAULT_OPENXR_INCLUDE_DIR = Path("/usr/include/openxr")
DEFAULT_GLIBC_TARGET = "aarch64-linux-gnu.2.31"
ARM64_TARGET = "aarch64-unknown-linux-gnu"
CARGO_BINARY = "xr-controller-actions"


class ControllerActionsError(RuntimeError):
    """Invalid inputs, missing tools, or a safety violation (path/log-free)."""


def _run_compiler(cmd: list[str], env: dict[str, str], label: str) -> str:
    try:
        proc = subprocess.run(
            cmd, env=env, capture_output=True, text=True, check=False, timeout=240
        )
    except subprocess.TimeoutExpired:
        raise ControllerActionsError(f"compilation timed out ({label})") from None
    except OSError:
        raise ControllerActionsError(f"failed invoking compiler ({label})") from None
    if proc.returncode != 0:
        raise ControllerActionsError(
            f"compilation failed ({label}, rc={proc.returncode})"
        )
    return proc.stdout


def _native_target() -> str:
    machine = platform.machine()
    if machine not in ("x86_64", "aarch64"):
        raise ControllerActionsError("unsupported Linux host architecture")
    return f"{machine}-unknown-linux-gnu"


def _stage_arm64_std(
    cargo: str, manifest: Path, work_dir: Path, env: dict[str, str]
) -> list[str]:
    rustc = shutil.which("rustc")
    if not rustc:
        raise ControllerActionsError("rustc is required to cross-compile ARM64 client")
    sysroot = Path(
        _run_compiler(
            [rustc, "+nightly", "--print", "sysroot"], env, "ARM64 sysroot"
        ).strip()
    )
    rustlib = sysroot / "lib/rustlib"
    if any((rustlib / ARM64_TARGET / "lib").glob("libstd-*.rlib")):
        return []
    std_vendor = rustlib / "src/rust/library/vendor"
    if not std_vendor.is_dir():
        raise ControllerActionsError(
            "ARM64 Rust standard library or cached vendored nightly rust-src is required"
        )

    vendor = work_dir / "arm64-vendor"
    config = _run_compiler(
        [
            cargo,
            "+nightly",
            "vendor",
            "--offline",
            "--locked",
            "--manifest-path",
            str(manifest),
            "--versioned-dirs",
            str(vendor),
        ],
        env,
        "ARM64 dependency staging",
    )
    try:
        for dependency in std_vendor.iterdir():
            if dependency.is_dir() and not (vendor / dependency.name).exists():
                (vendor / dependency.name).symlink_to(
                    dependency, target_is_directory=True
                )
        vendor_config = work_dir / "arm64-vendor.toml"
        vendor_config.write_text(config, encoding="utf-8")
    except OSError:
        raise ControllerActionsError(
            "failed staging offline ARM64 Rust dependencies"
        ) from None
    return ["-Z", "build-std=std,panic_abort", "--config", str(vendor_config)]


def _stage_zig_linker(work_dir: Path, env: dict[str, str]) -> None:
    zig = shutil.which("zig")
    if not zig:
        raise ControllerActionsError("zig is required to cross-compile ARM64 client")
    linker = work_dir / "controller-aarch64-link"
    try:
        # Rust's generic AArch64 target adds a GNU linker workaround for
        # Cortex-A53. Zig rejects that option; the PICO 4's A77/A55 and the
        # verifier's Cortex-A76 emulation are unaffected by that erratum.
        linker.write_text(
            "#!/bin/sh\n"
            "for arg do\n"
            "  shift\n"
            '  case "$arg" in\n'
            "    -Wl,--fix-cortex-a53-843419) ;;\n"
            '    *) set -- "$@" "$arg" ;;\n'
            "  esac\n"
            "done\n"
            f'exec {shlex.quote(zig)} cc -target {DEFAULT_GLIBC_TARGET} "$@"\n',
            encoding="utf-8",
        )
        linker.chmod(0o700)
    except OSError:
        raise ControllerActionsError("failed staging isolated ARM64 linker") from None
    env["ZIG_LOCAL_CACHE_DIR"] = str(work_dir / "zig-local")
    env["ZIG_GLOBAL_CACHE_DIR"] = str(work_dir / "zig-global")
    env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = str(linker)


def compile_controller_actions_client(
    output_bin: Path,
    *,
    src_path: Path = DEFAULT_SRC_PATH,
    openxr_include_dir: Path | None = None,
    work_dir: Path,
    arch: str = "aarch64",
) -> Path:
    """Build the locked Rust client for host or ARM64 Linux without network access."""
    if arch not in ("host", "aarch64"):
        raise ControllerActionsError(
            "unsupported target arch; expected 'host' or 'aarch64'"
        )
    manifest = src_path.parent.parent / "Cargo.toml"
    if src_path.name != "main.rs" or src_path.parent.name != "src":
        raise ControllerActionsError(
            "expected controller actions Rust crate entry point"
        )
    if (
        not src_path.is_file()
        or src_path.is_symlink()
        or not manifest.is_file()
        or manifest.is_symlink()
    ):
        raise ControllerActionsError(
            "controller actions Rust crate missing or symlinked"
        )
    if (
        openxr_include_dir is not None
        and not (openxr_include_dir / "openxr.h").is_file()
    ):
        raise ControllerActionsError("missing Khronos OpenXR headers")

    cargo = shutil.which("cargo")
    if not cargo:
        raise ControllerActionsError(
            "cargo is required to build controller actions client"
        )
    target = ARM64_TARGET if arch == "aarch64" else _native_target()
    work_dir = work_dir.resolve()
    try:
        work_dir.mkdir(parents=True, exist_ok=True)
    except OSError:
        raise ControllerActionsError(
            "failed preparing controller build workspace"
        ) from None
    manifest = manifest.resolve()
    target_dir = work_dir / f"controller-target-{arch}"
    cmd = [
        cargo,
        "+nightly",
        "build",
        "--offline",
        "--locked",
        "--release",
        "--manifest-path",
        str(manifest),
        "--bin",
        CARGO_BINARY,
        "--target",
        target,
        "--target-dir",
        str(target_dir),
        "-j",
        "4",
        "--config",
        f'target.{target}.rustflags=["-Zthreads=4", "-Dwarnings"]',
    ]
    env = dict(os.environ)
    if arch == "aarch64":
        _stage_zig_linker(work_dir, env)
        cmd.extend(_stage_arm64_std(cargo, manifest, work_dir, env))
    _run_compiler(cmd, env, arch)

    # Keep Cargo naming internal; the verifier chooses the deployed filename.
    artifact = target_dir / target / "release" / CARGO_BINARY
    try:
        if arch == "aarch64":
            with artifact.open("rb") as binary:
                raw = binary.read(20)
            if (
                len(raw) < 20
                or raw[:6] != b"\x7fELF\x02\x01"
                or int.from_bytes(raw[18:20], "little") != 183
            ):
                raise ControllerActionsError("compiled binary is not ELF64 AArch64")
        shutil.copy2(artifact, output_bin)
    except OSError:
        raise ControllerActionsError(
            "failed staging compiled controller actions binary"
        ) from None
    return output_bin
