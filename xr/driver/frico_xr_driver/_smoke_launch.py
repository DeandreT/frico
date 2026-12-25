# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Compile the offline XR probe and construct its isolated guest launch."""

from __future__ import annotations

from collections.abc import Callable, Mapping
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile

from frico_xr_driver._smoke_manifest import (
    DEFAULT_GLIBC_TARGET,
    DEFAULT_OPENVR_INCLUDE_DIR,
    DEFAULT_QEMU_CPU,
    DEFAULT_SMOKE_SRC_PATH,
    SMOKE_PROBE_MANIFEST,
    DriverSmokeError,
)
from frico_xr_driver._smoke_sysroot import VmArchiveApi, VmManifestApi


def compile_probe(
    output_bin: Path,
    *,
    smoke_src: Path = DEFAULT_SMOKE_SRC_PATH,
    openvr_include_dir: Path = DEFAULT_OPENVR_INCLUDE_DIR,
    work_dir: Path,
    arch: str = "aarch64",
    glibc_target: str = DEFAULT_GLIBC_TARGET,
    import_vm_helpers: Callable[[], tuple[VmManifestApi, VmArchiveApi]],
    lifecycle: bool = False,
) -> Path:
    """Build the locked Rust probe with the supplied OpenVR virtual-call boundary."""
    if not smoke_src.is_file():
        raise DriverSmokeError(f"Smoke probe source missing: {smoke_src}")
    if not (openvr_include_dir / "openvr_driver.h").is_file():
        raise DriverSmokeError(
            f"OpenVR BSD-3-Clause header not found: {openvr_include_dir / 'openvr_driver.h'}"
        )

    inc_stage = work_dir / "ovr_inc"
    inc_stage.mkdir(parents=True, exist_ok=True)
    ovr_link = inc_stage / "openvr"
    if ovr_link.is_symlink() or ovr_link.exists():
        ovr_link.unlink()
    os.symlink(openvr_include_dir.resolve(), ovr_link)

    output_bin.parent.mkdir(parents=True, exist_ok=True)

    if arch not in ("native", "aarch64"):
        raise DriverSmokeError(f"Unsupported compile arch: {arch!r}")
    cargo = shutil.which("cargo")
    if not cargo:
        raise DriverSmokeError(
            "Installed nightly Cargo is required for the driver smoke probe"
        )
    env = os.environ.copy()
    for inherited in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "OPENVR_SMOKE_GLIBC",
    ):
        env.pop(inherited, None)
    env.update(
        OPENVR_SMOKE_SRC=str(smoke_src.resolve()),
        OPENVR_SMOKE_INCLUDE=str(inc_stage.resolve()),
        RUSTUP_AUTO_INSTALL="0",
        CARGO_NET_OFFLINE="true",
        RUSTC_WRAPPER="",
        RUSTC_WORKSPACE_WRAPPER="",
        RUSTFLAGS="-Zthreads=2",
    )
    with tempfile.TemporaryDirectory(
        prefix="driver-smoke-", dir=work_dir.resolve()
    ) as temporary:
        build = Path(temporary)
        artifact = build / "target"
        env.update(CARGO_BUILD_BUILD_DIR=str(artifact), TMPDIR=str(build))
        binary = "frico-openvr-lifecycle" if lifecycle else "frico-driver-smoke"
        cmd = [
            cargo,
            "+nightly",
            "build",
            "--locked",
            "--offline",
            "--release",
            "--jobs",
            "2",
            "--manifest-path",
            str(SMOKE_PROBE_MANIFEST),
            "--target-dir",
            str(artifact),
            "--bin",
            binary,
        ]
        if lifecycle:
            cmd.extend(["--features", "openvr-lifecycle"])
        if arch == "aarch64":
            cmd.extend(_arm64_build_args(cargo, build, env, glibc_target))
            artifact /= _RUST_ARM64
        else:
            cxx = shutil.which("g++") or shutil.which("clang++")
            if not cxx:
                raise DriverSmokeError(
                    "Native C++ compiler (g++/clang++) not found on PATH"
                )
            env["OPENVR_SMOKE_CXX"] = cxx
            env["RUSTFLAGS"] += " -Clink-arg=-fuse-ld=mold"
        _compile_command(cmd, env, build)
        shutil.copyfile(artifact / "release" / binary, output_bin)
        output_bin.chmod(0o755)

    if arch == "aarch64":
        vm_manifest, _ = import_vm_helpers()
        vm_manifest.validate_aarch64_elf_bytes(output_bin.read_bytes(), str(output_bin))
    return output_bin


_RUST_ARM64 = "aarch64-unknown-linux-gnu"


def _compile_command(cmd: list[str], env: dict[str, str], build: Path) -> str:
    try:
        proc = subprocess.run(
            cmd,
            check=False,
            env=env,
            cwd=build,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except subprocess.TimeoutExpired as exc:
        raise DriverSmokeError("Driver smoke compilation timed out") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip().replace(str(build), "<build>")
        raise DriverSmokeError(
            f"Driver smoke compilation failed (rc={proc.returncode}):\n{detail}"
        )
    return proc.stdout


def _arm64_build_args(
    cargo: str, build: Path, env: dict[str, str], glibc_target: str
) -> list[str]:
    zig = shutil.which("zig")
    if not zig:
        raise DriverSmokeError(
            "zig executable not found on PATH for ARM64 cross-compilation"
        )
    env.update(
        OPENVR_SMOKE_CXX=zig,
        OPENVR_SMOKE_GLIBC=glibc_target,
        ZIG_LOCAL_CACHE_DIR=str(build / "zig-local"),
        ZIG_GLOBAL_CACHE_DIR=str(build / "zig-global"),
    )
    linker = build / "link-aarch64"
    linker.write_text(
        "#!/bin/sh\n"
        'for arg do\n  shift\n  [ "$arg" = "-Wl,--fix-cortex-a53-843419" ] || set -- "$@" "$arg"\ndone\n'
        "exec " + shlex.join([zig, "cc", "-target", glibc_target]) + ' "$@"\n',
        encoding="utf-8",
    )
    linker.chmod(0o700)
    env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = str(linker)
    rustc = shutil.which("rustc")
    if not rustc:
        raise DriverSmokeError(
            "Installed nightly rustc is required for ARM64 driver smoke"
        )
    sysroot = Path(
        _compile_command([rustc, "+nightly", "--print", "sysroot"], env, build).strip()
    )
    rustlib = sysroot / "lib/rustlib"
    args = ["--target", _RUST_ARM64]
    if any((rustlib / _RUST_ARM64 / "lib").glob("libstd-*.rlib")):
        return args
    std_vendor = rustlib / "src/rust/library/vendor"
    if not std_vendor.is_dir():
        raise DriverSmokeError(
            "ARM64 GNU Rust std or installed nightly rust-src vendor is required"
        )
    vendor = build / "vendor"
    config = _compile_command(
        [
            cargo,
            "+nightly",
            "vendor",
            "--offline",
            "--locked",
            "--versioned-dirs",
            "--manifest-path",
            str(SMOKE_PROBE_MANIFEST),
            str(vendor),
        ],
        env,
        build,
    )
    for dependency in std_vendor.iterdir():
        if dependency.is_dir() and not (vendor / dependency.name).exists():
            (vendor / dependency.name).symlink_to(dependency, target_is_directory=True)
    configuration = build / "vendor.toml"
    configuration.write_text(config, encoding="utf-8")
    return [
        *args,
        "-Z",
        "build-std=std,panic_abort",
        "-Z",
        "build-std-features=",
        "--config",
        str(configuration),
    ]


def _resolve_qemu_host_libs(qemu_bin: Path) -> tuple[Path, dict[str, Path]]:
    """Discover host x86_64 dynamic linker and shared libraries needed solely for qemu-aarch64."""
    ldd_bin = shutil.which("ldd")
    if not ldd_bin:
        raise DriverSmokeError("ldd not found on PATH")
    proc = subprocess.run(
        [ldd_bin, str(qemu_bin)],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    if proc.returncode != 0:
        raise DriverSmokeError(f"ldd {qemu_bin} failed: {proc.stderr.strip()}")

    interp: Path | None = None
    libs: dict[str, Path] = {}
    for raw_ln in proc.stdout.splitlines():
        ln = raw_ln.strip()
        m = re.match(r"^(\S+)\s+=>\s+(/\S+)\s+\(", ln)
        if m:
            soname, host_p = m.group(1), Path(m.group(2)).resolve()
            if "ld-linux-" in soname:
                interp = host_p
            else:
                libs[soname] = host_p
        else:
            m2 = re.match(r"^(/\S*ld-linux-\S+)\s+\(", ln)
            if m2:
                interp = Path(m2.group(1)).resolve()

    if interp is None:
        raise DriverSmokeError(f"Unable to resolve host ELF interpreter for {qemu_bin}")
    return interp, libs


def build_isolated_qemu_command(
    sysroot_dir: Path,
    target_argv: list[str],
    *,
    bwrap_bin: str = "bwrap",
    qemu_bin: str = "qemu-aarch64",
    qemu_cpu: str = DEFAULT_QEMU_CPU,
    resolve_qemu_host_libs: Callable[[Path], tuple[Path, dict[str, Path]]],
    guest_env: Mapping[str, str] | None = None,
) -> list[str]:
    """Construct an airtight ``bwrap --unshare-all --clearenv`` + ``qemu-aarch64`` command.

    The target ARM64 sysroot is bound read-only at ``/usr`` (with ``/lib`` -> ``usr/lib``,
    ``/lib64`` -> ``usr/lib``, ``/bin`` -> ``usr/bin``). Host ``qemu-aarch64`` and its
    exact x86_64 dynamic dependencies are bound read-only under ``/_emu/`` and invoked via
    ``/_emu/ld-linux-x86-64.so.2 --library-path /_emu/lib /_emu/qemu-aarch64 -cpu <qemu_cpu>``.
    No host ``/usr``, ``/home``, ``/etc``, ``/mnt``, hardware devices, or network exist
    inside the sandbox.
    """
    bwrap_path = shutil.which(bwrap_bin)
    if not bwrap_path:
        raise DriverSmokeError(f"bwrap executable not found on PATH: {bwrap_bin}")
    qemu_found = shutil.which(qemu_bin)
    if not qemu_found:
        raise DriverSmokeError(f"qemu-aarch64 executable not found on PATH: {qemu_bin}")
    qemu_path = Path(qemu_found).resolve()

    interp, emu_libs = resolve_qemu_host_libs(qemu_path)
    usr_dir = (sysroot_dir / "usr").resolve()
    if not usr_dir.is_dir():
        raise DriverSmokeError(f"Sysroot missing usr/ directory: {usr_dir}")

    cmd: list[str] = [
        bwrap_path,
        "--unshare-all",
        "--clearenv",
        "--die-with-parent",
        "--ro-bind",
        str(usr_dir),
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--tmpfs",
        "/home",
        "--tmpfs",
        "/etc",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--ro-bind",
        str(qemu_path),
        "/_emu/qemu-aarch64",
        "--ro-bind",
        str(interp),
        f"/_emu/{interp.name}",
    ]
    for soname, host_p in sorted(emu_libs.items()):
        cmd.extend(["--ro-bind", str(host_p), f"/_emu/lib/{soname}"])

    if guest_env is not None:
        cmd.append("--new-session")
        for name, value in guest_env.items():
            cmd.extend(["--setenv", name, value])

    cmd.extend(
        [
            "--setenv",
            "HOME",
            "/home",
            "--setenv",
            "XDG_CONFIG_HOME",
            "/home/.config",
            "--setenv",
            "XDG_DATA_HOME",
            "/home/.local/share",
            "--setenv",
            "LC_ALL",
            "C",
            "--setenv",
            "PATH",
            "/usr/bin",
            f"/_emu/{interp.name}",
            "--library-path",
            "/_emu/lib",
            "/_emu/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            *target_argv,
        ]
    )
    return cmd
