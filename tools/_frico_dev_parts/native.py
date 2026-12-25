# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Native bundle build, verify, and VM boot handoffs."""

from __future__ import annotations

from collections.abc import Callable
import math
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from .fetch import _canonical_path_for_check, _validate_outside_repo_dest
from .policy import REPO_ROOT, DevToolError


def run_native_build(
    *,
    inputs_dir: Path,
    output_dir: Path,
    repo_root: Path = REPO_ROOT,
    work_dir: Path | None = None,
    base_dir: Path | None = None,
    include_manager_profile: bool = False,
    include_standalone_session: bool = False,
    include_wifi: bool = False,
    include_audio: bool = False,
    assemble_rootfs: bool = False,
    pico_only_driver: Path | None = None,
    output_format: str = "text",
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline pass-through to `frico_native build` (never activates services or auto-replaces stock files)."""
    if not inputs_dir.is_dir():
        raise DevToolError(
            f"Offline native inputs directory not found: {inputs_dir}\n"
            "Supply the pinned FOSS inputs manually, or explicitly run:\n"
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --native"
        )
    if assemble_rootfs and base_dir is None:
        raise DevToolError("--assemble-rootfs requires --base-dir")
    if include_audio and base_dir is None:
        raise DevToolError("--include-audio requires --base-dir")

    # Enforce fresh private destination strictly outside the repository before invoking frico_native.
    out_abs, _anc, _missing = _validate_outside_repo_dest(output_dir, repo_root)

    cmd: list[str] = [
        sys.executable,
        "-m",
        "frico_native",
        "build",
        "--inputs-dir",
        str(inputs_dir),
        "--output",
        str(out_abs),
        "--format",
        output_format,
    ]
    if work_dir is not None:
        wd_abs = Path(os.path.abspath(str(work_dir)))
        canonical_repo = repo_root.resolve(strict=True)
        canonical_wd, _wanc, _wmiss = _canonical_path_for_check(wd_abs)
        if canonical_wd == canonical_repo or canonical_wd.is_relative_to(
            canonical_repo
        ):
            raise DevToolError(
                f"--work-dir must be outside the repository tree: {wd_abs}"
            )
        cmd.extend(["--work-dir", str(wd_abs)])
    if base_dir is not None:
        cmd.extend(["--base-dir", str(base_dir)])
    if include_manager_profile:
        cmd.append("--include-manager-profile")
    if include_standalone_session:
        cmd.append("--include-standalone-session")
    if include_wifi:
        cmd.append("--include-wifi")
    if include_audio:
        cmd.append("--include-audio")
    if assemble_rootfs:
        cmd.append("--assemble-rootfs")
    if pico_only_driver is not None:
        if not assemble_rootfs:
            raise DevToolError("--pico-only-driver requires --assemble-rootfs")
        cmd.extend(["--pico-only-driver", str(pico_only_driver.absolute())])

    env = os.environ.copy()
    env["PYTHONPATH"] = str((repo_root / "native" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_native_verify(
    *,
    bundle_dir: Path,
    repo_root: Path = REPO_ROOT,
    output_format: str = "text",
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Strictly read-only offline pass-through to `frico_native verify`."""
    cmd = [
        sys.executable,
        "-m",
        "frico_native",
        "verify",
        str(bundle_dir),
        "--format",
        output_format,
    ]
    env = os.environ.copy()
    env["PYTHONPATH"] = str((repo_root / "native" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_native_boot(
    *,
    bundle_dir: Path,
    inputs_dir: Path,
    repo_root: Path = REPO_ROOT,
    ext4_image: Path | None = None,
    ext4_manifest: Path | None = None,
    xr_probe_bin: str | None = None,
    xr_driver_probe_bin: str | None = None,
    ephemeral_overlay: bool = False,
    verify_only: bool = False,
    workdir: Path | None = None,
    qemu_bin: str | None = None,
    cpu: str | None = None,
    memory_mb: int | None = None,
    smp: int | None = None,
    timeout: float | None = None,
    probe_mode: str = "normal",
    nonce: str | None = None,
    include_console: bool = False,
    output_format: str = "text",
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline pass-through to `frico_vm native-boot` (external ephemeral initramfs, zero disk mutation)."""
    if bundle_dir.is_symlink():
        raise DevToolError(f"Refusing symlink --bundle-dir: {bundle_dir}")
    if not bundle_dir.is_dir():
        raise DevToolError(f"Offline native bundle directory not found: {bundle_dir}")

    if inputs_dir.is_symlink():
        raise DevToolError(f"Refusing symlink --inputs-dir: {inputs_dir}")
    if not inputs_dir.is_dir():
        raise DevToolError(
            f"Offline bootstrap inputs directory not found: {inputs_dir}\n"
            "Supply pinned Holo Core busybox + glibc archives manually, or explicitly run:\n"
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --steamframe"
        )

    if (ext4_image is None) != (ext4_manifest is None):
        raise DevToolError("--ext4-image and --ext4-manifest must be provided together")
    ext4_img_abs: Path | None = None
    ext4_man_abs: Path | None = None
    if ext4_image is not None and ext4_manifest is not None:
        if ext4_image.is_symlink():
            raise DevToolError(f"Refusing symlink --ext4-image: {ext4_image}")
        if not ext4_image.is_file():
            raise DevToolError(f"--ext4-image file not found: {ext4_image}")
        if ext4_manifest.is_symlink():
            raise DevToolError(f"Refusing symlink --ext4-manifest: {ext4_manifest}")
        if not ext4_manifest.is_file():
            raise DevToolError(f"--ext4-manifest file not found: {ext4_manifest}")
        ext4_img_abs = Path(os.path.abspath(str(ext4_image)))
        ext4_man_abs = Path(os.path.abspath(str(ext4_manifest)))

    xr_probe_abs: Path | None = None
    if xr_probe_bin is not None:
        raw_p = Path(xr_probe_bin)
        if raw_p.is_symlink():
            raise DevToolError(f"Refusing symlink --xr-probe-bin: {raw_p}")
        if not raw_p.is_file():
            raise DevToolError(f"--xr-probe-bin file not found: {raw_p}")
        xr_probe_abs = Path(os.path.abspath(str(raw_p)))

    driver_probe_abs: Path | None = None
    if xr_driver_probe_bin is not None:
        raw_dp = Path(xr_driver_probe_bin)
        if raw_dp.is_symlink():
            raise DevToolError(f"Refusing symlink --xr-driver-probe-bin: {raw_dp}")
        if not raw_dp.is_file():
            raise DevToolError(f"--xr-driver-probe-bin file not found: {raw_dp}")
        driver_probe_abs = Path(os.path.abspath(str(raw_dp)))

    if probe_mode not in ("normal", "force-fail"):
        raise DevToolError(
            f"Invalid --probe-mode {probe_mode!r}; expected 'normal' or 'force-fail'"
        )
    if timeout is not None and (
        not math.isfinite(timeout) or timeout < 1.0 or timeout > 120.0
    ):
        raise DevToolError(
            "--timeout must be a finite number between 1 and 120 seconds"
        )
    if memory_mb is not None and (memory_mb < 128 or memory_mb > 1024):
        raise DevToolError("--memory-mb must be between 128 and 1024")
    if smp is not None and (smp < 1 or smp > 4):
        raise DevToolError("--smp must be between 1 and 4")
    if nonce is not None and (
        not nonce or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in nonce)
    ):
        raise DevToolError(
            "--nonce must be a non-empty token without whitespace or control characters"
        )

    wd_abs: Path | None = None
    if workdir is not None:
        if workdir.is_symlink():
            raise DevToolError(f"Refusing symlink --workdir: {workdir}")
        wd_abs = Path(os.path.abspath(str(workdir)))
        canonical_repo = repo_root.resolve(strict=True)
        canonical_wd, _wanc, _wmiss = _canonical_path_for_check(wd_abs)
        if canonical_wd == canonical_repo or canonical_wd.is_relative_to(
            canonical_repo
        ):
            raise DevToolError(
                f"--workdir must be outside the repository tree: {wd_abs}"
            )

    cmd: list[str] = [
        sys.executable,
        "-m",
        "frico_vm",
        "native-boot",
        "--bundle-dir",
        str(Path(os.path.abspath(str(bundle_dir)))),
        "--inputs-dir",
        str(Path(os.path.abspath(str(inputs_dir)))),
        "--format",
        output_format,
    ]
    if ext4_img_abs is not None and ext4_man_abs is not None:
        cmd.extend(
            ["--ext4-image", str(ext4_img_abs), "--ext4-manifest", str(ext4_man_abs)]
        )
    if xr_probe_abs is not None:
        cmd.extend(["--xr-probe-bin", str(xr_probe_abs)])
    if driver_probe_abs is not None:
        cmd.extend(["--xr-driver-probe-bin", str(driver_probe_abs)])
    if ephemeral_overlay:
        cmd.append("--ephemeral-overlay")
    if verify_only:
        cmd.append("--verify-only")
    else:
        if wd_abs is not None:
            cmd.extend(["--workdir", str(wd_abs)])
        if qemu_bin:
            cmd.extend(["--qemu-bin", qemu_bin])
        if cpu:
            cmd.extend(["--cpu", cpu])
        if memory_mb is not None:
            cmd.extend(["--memory-mb", str(memory_mb)])
        if smp is not None:
            cmd.extend(["--smp", str(smp)])
        if timeout is not None:
            cmd.extend(["--timeout", str(timeout)])
        if probe_mode != "normal":
            cmd.extend(["--probe-mode", probe_mode])
        if nonce is not None:
            cmd.extend(["--nonce", nonce])
        if include_console:
            cmd.append("--include-console")

    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "vm").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)
