# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Closed client ABI invocation and host emulator dependency assembly."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess

from _monado_input_files import DiagError

DEFAULT_QEMU_CPU = "cortex-a76"


def _collect_host_qemu_emu_binds() -> tuple[str, list[str]]:
    qemu_path = shutil.which("qemu-aarch64")
    if not qemu_path:
        raise DiagError("qemu-aarch64 not found on host PATH")
    bwrap_path = shutil.which("bwrap")
    if not bwrap_path:
        raise DiagError("bwrap (bubblewrap) not found on host PATH")

    proc = subprocess.run(
        ["ldd", qemu_path],
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise DiagError(f"ldd {qemu_path} failed: {proc.stderr.strip()}")

    binds: list[str] = [
        "--ro-bind",
        os.path.realpath(qemu_path),
        "/host-emu/qemu-aarch64",
    ]
    seen_names: set[str] = set()
    ldso_in_bwrap: str | None = None

    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or "linux-vdso" in line:
            continue
        src_path: str | None = None
        if "=>" in line:
            rhs = line.split("=>", 1)[1].strip()
            if rhs.startswith("/"):
                src_path = rhs.split()[0]
        elif line.startswith("/"):
            src_path = line.split()[0]
        if not src_path or not os.path.exists(src_path):
            continue
        base = os.path.basename(src_path)
        if base in seen_names:
            continue
        seen_names.add(base)
        binds.extend(["--ro-bind", os.path.realpath(src_path), f"/host-emu/lib/{base}"])
        if base == "ld-linux-x86-64.so.2":
            ldso_in_bwrap = f"/host-emu/lib/{base}"

    if ldso_in_bwrap is None:
        raise DiagError(
            "Unable to locate x86_64 dynamic loader for qemu-aarch64 in ldd output"
        )
    return ldso_in_bwrap, binds


def _make_filtered_libdir(
    src_libdir: Path, dst_libdir: Path, exclude_prefixes: tuple[str, ...]
) -> None:
    dst_libdir.mkdir(parents=True, exist_ok=True)
    for entry in src_libdir.iterdir():
        if any(entry.name.startswith(pref) for pref in exclude_prefixes):
            continue
        dst = dst_libdir / entry.name
        if entry.is_symlink():
            dst.symlink_to(os.readlink(entry))
        else:
            os.link(entry, dst)


def _run_in_isolated_bwrap(
    *,
    rootfs: Path,
    ldso_host: str,
    emu_binds: list[str],
    guest_argv: list[str],
    override_libdir: Path | None = None,
    extra_env: dict[str, str] | None = None,
    timeout_s: int = 30,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> subprocess.CompletedProcess[str]:
    cmd: list[str] = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--ro-bind",
        str(rootfs / "usr"),
        "/usr",
        "--ro-bind",
        str(rootfs / "etc"),
        "/etc",
    ]
    if override_libdir is not None:
        cmd.extend(["--ro-bind", str(override_libdir), "/usr/lib"])
    cmd.extend(
        [
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            *emu_binds,
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "XDG_RUNTIME_DIR",
            "/run",
            "--setenv",
            "XDG_CONFIG_HOME",
            "/tmp/empty_cfg",
            "--setenv",
            "XDG_CONFIG_DIRS",
            "/tmp/empty_cfg",
            "--setenv",
            "XDG_DATA_HOME",
            "/tmp/empty_data",
            "--setenv",
            "XDG_DATA_DIRS",
            "/tmp/empty_data",
            "--setenv",
            "XR_API_LAYER_PATH",
            "/tmp/empty_layers",
        ]
    )
    for k, v in (extra_env or {}).items():
        cmd.extend(["--setenv", k, v])

    cmd.extend(
        [
            ldso_host,
            "--library-path",
            "/host-emu/lib",
            "/host-emu/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            *guest_argv,
        ]
    )
    return subprocess.run(
        cmd, capture_output=True, text=True, check=False, timeout=timeout_s
    )


def _check_ldd_output(
    label: str, proc: subprocess.CompletedProcess[str], required_libs: tuple[str, ...]
) -> list[str]:
    errors: list[str] = []
    if proc.returncode != 0:
        errors.append(
            f"{label}: ld-linux-aarch64.so.1 --list failed (rc={proc.returncode}): {proc.stderr.strip()}"
        )
        return errors
    if "not found" in proc.stdout:
        errors.append(
            f"{label}: unresolved dynamic library in ldd output:\n{proc.stdout}"
        )
    for lib in required_libs:
        if lib not in proc.stdout:
            errors.append(
                f"{label}: expected linked library {lib!r} not seen in ldd output"
            )
    return errors


def stage_rootfs_tree(
    rootfs: Path,
    extracted: dict[str, tuple[str, bytes | str]],
    probe_bytes: bytes,
) -> None:
    """Materialize already-verified client files in the private sandbox root."""
    (rootfs / "usr/bin").mkdir(parents=True, exist_ok=True)
    (rootfs / "usr/lib").mkdir(parents=True, exist_ok=True)
    (rootfs / "etc/openxr/1").mkdir(parents=True, exist_ok=True)
    (rootfs / "usr/share/openxr/1").mkdir(parents=True, exist_ok=True)

    for rel, (kind, payload) in extracted.items():
        dst = rootfs / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        if kind == "symlink":
            assert isinstance(payload, str)
            dst.symlink_to(payload)
        else:
            assert isinstance(payload, bytes)
            dst.write_bytes(payload)
            os.chmod(dst, 0o755 if rel.endswith(".so") or ".so." in rel else 0o644)

    dst_probe = rootfs / "usr/bin/frico-xr-probe"
    dst_probe.write_bytes(probe_bytes)
    os.chmod(dst_probe, 0o755)
