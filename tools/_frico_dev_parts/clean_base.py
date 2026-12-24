# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline clean-base plan, build, and verify handoffs."""

from __future__ import annotations

from collections.abc import Callable
import os
from pathlib import Path
import subprocess
import sys
from typing import Any

from .fetch import _validate_outside_repo_dest
from .policy import CLEAN_BASE_PROFILES, REPO_ROOT, DevToolError


def _normalize_clean_base_inputs_dirs(
    inputs_dir: Path | list[Path] | tuple[Path, ...],
    *,
    profile: str,
) -> list[Path]:
    raw_dirs: list[Path] = (
        [inputs_dir] if isinstance(inputs_dir, Path) else list(inputs_dir)
    )
    if not raw_dirs:
        raise DevToolError("At least one --inputs-dir path is required")
    if profile == "minimal":
        hint = "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --steamframe"
    elif profile == "pico4-runtime":
        hint = (
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            "--steamframe --native --include pico4-runtime"
        )
    else:
        hint = (
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            "--steamframe --include xr-runtime"
        )
    deduped: list[Path] = []
    seen_resolved: set[Path] = set()
    for d in raw_dirs:
        if d.is_symlink():
            raise DevToolError(f"Refusing symlink --inputs-dir: {d}")
        if not d.is_dir():
            raise DevToolError(
                f"Offline clean-base inputs directory not found: {d}\n"
                "Supply the pinned FOSS inputs manually, or explicitly run:\n"
                f"{hint}"
            )
        resolved = d.resolve(strict=True)
        if resolved not in seen_resolved:
            seen_resolved.add(resolved)
            deduped.append(Path(os.path.abspath(str(d))))
    return deduped


def run_clean_base_plan(
    *,
    inputs_dir: Path | list[Path] | tuple[Path, ...],
    profile: str = "minimal",
    output_format: str = "text",
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Strictly read-only offline pass-through to `frico_system_base plan` (repeatable --inputs-dir)."""
    if profile not in CLEAN_BASE_PROFILES:
        raise DevToolError(
            f"Unknown clean-base profile {profile!r}; supported choices: {', '.join(CLEAN_BASE_PROFILES)}"
        )
    input_dirs = _normalize_clean_base_inputs_dirs(inputs_dir, profile=profile)
    cmd = [sys.executable, "-m", "frico_system_base", "plan"]
    for d in input_dirs:
        cmd.extend(["--inputs-dir", str(d)])
    cmd.extend(["--profile", profile, "--format", output_format])
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "system" / "base" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_clean_base_build(
    *,
    inputs_dir: Path | list[Path] | tuple[Path, ...],
    output_dir: Path,
    profile: str = "minimal",
    output_format: str = "text",
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline pass-through to `frico_system_base build` into a fresh private directory outside repo."""
    if profile not in CLEAN_BASE_PROFILES:
        raise DevToolError(
            f"Unknown clean-base profile {profile!r}; supported choices: {', '.join(CLEAN_BASE_PROFILES)}"
        )
    input_dirs = _normalize_clean_base_inputs_dirs(inputs_dir, profile=profile)
    out_abs, _anc, _missing = _validate_outside_repo_dest(output_dir, repo_root)
    cmd = [sys.executable, "-m", "frico_system_base", "build"]
    for d in input_dirs:
        cmd.extend(["--inputs-dir", str(d)])
    cmd.extend(
        ["--output", str(out_abs), "--profile", profile, "--format", output_format]
    )
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "system" / "base" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)


def run_clean_base_verify(
    *,
    output_dir: Path,
    output_format: str = "text",
    repo_root: Path = REPO_ROOT,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Strictly read-only offline pass-through to `frico_system_base verify`."""
    cmd = [
        sys.executable,
        "-m",
        "frico_system_base",
        "verify",
        str(output_dir),
        "--format",
        output_format,
    ]
    env = os.environ.copy()
    env.pop("PYTHONPATH", None)
    env["PYTHONPATH"] = str((repo_root / "system" / "base" / "src").resolve())
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    res = runner(cmd, cwd=str(repo_root), env=env, check=False)
    return int(res.returncode)
