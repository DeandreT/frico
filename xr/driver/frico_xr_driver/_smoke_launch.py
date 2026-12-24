# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Compile the offline XR probe and construct its isolated guest launch."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import re
import shutil
import subprocess

from frico_xr_driver._smoke_manifest import (
    DEFAULT_GLIBC_TARGET,
    DEFAULT_OPENVR_INCLUDE_DIR,
    DEFAULT_QEMU_CPU,
    DEFAULT_SMOKE_SRC_PATH,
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
) -> Path:
    """Compile ``frico_driver_smoke.cpp`` for ARM64 (via zig c++) or native host (via c++)."""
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

    if arch == "aarch64":
        zig_bin = shutil.which("zig")
        if not zig_bin:
            raise DriverSmokeError(
                "zig executable not found on PATH for ARM64 cross-compilation"
            )
        env = dict(os.environ)
        env["ZIG_LOCAL_CACHE_DIR"] = str(work_dir / "zig-local")
        env["ZIG_GLOBAL_CACHE_DIR"] = str(work_dir / "zig-global")
        cmd = [
            zig_bin,
            "c++",
            "-target",
            glibc_target,
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-isystem",
            str(inc_stage),
            str(smoke_src),
            "-o",
            str(output_bin),
        ]
    elif arch == "native":
        cxx_bin = shutil.which("g++") or shutil.which("clang++")
        if not cxx_bin:
            raise DriverSmokeError(
                "Native C++ compiler (g++/clang++) not found on PATH"
            )
        env = dict(os.environ)
        cmd = [
            cxx_bin,
            "-std=c++17",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-O2",
            "-isystem",
            str(inc_stage),
            str(smoke_src),
            "-ldl",
            "-o",
            str(output_bin),
        ]
    else:
        raise DriverSmokeError(f"Unsupported compile arch: {arch!r}")

    proc = subprocess.run(
        cmd, check=False, env=env, capture_output=True, text=True, timeout=60
    )
    if proc.returncode != 0:
        raise DriverSmokeError(
            f"Failed compiling {smoke_src.name} ({arch}, rc={proc.returncode}):\n"
            f"{proc.stderr.strip() or proc.stdout.strip()}"
        )

    if arch == "aarch64":
        vm_manifest, _ = import_vm_helpers()
        vm_manifest.validate_aarch64_elf_bytes(output_bin.read_bytes(), str(output_bin))
    return output_bin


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
