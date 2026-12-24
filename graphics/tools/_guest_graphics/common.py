# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shared roots, process bounds, and path confinement."""

from __future__ import annotations

from contextlib import suppress
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
from typing import BinaryIO

GFX_DIR = Path(__file__).resolve().parents[2]
REPO_ROOT = GFX_DIR.parent
DEFAULT_FIXTURES = GFX_DIR / "tests" / "fixtures"
DEFAULT_BUILD_TIMEOUT = 180.0
DEFAULT_EXTRACT_TIMEOUT = 60.0
DEFAULT_PROBE_TIMEOUT = 60.0
DEFAULT_RENDER_TIMEOUT = 240.0
DEFAULT_FETCH_TIMEOUT = 60.0
DEFAULT_QEMU_CPU = "cortex-a76"
HOST_LDSO_CANDIDATES = (
    "/usr/lib/ld-linux-x86-64.so.2",
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
)


def require(cond: bool, msg: str) -> None:
    """Explicit invariant check immune to PYTHONOPTIMIZE / python -O."""
    if not cond:
        raise RuntimeError(f"CHECK FAILED: {msg}")


def reject_symlink_components(path: Path, label: str) -> Path:
    """Refuse symlinks on `path` itself or any existing path component."""
    raw = str(path)
    if not raw or "\x00" in raw:
        raise RuntimeError(f"{label} must be a non-empty path without NUL bytes")
    abs_path = Path(os.path.abspath(raw))
    cur = Path(abs_path.anchor) if abs_path.anchor else Path("/")
    for part in abs_path.parts[1:]:
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise RuntimeError(f"Refusing symlink in {label}: {cur}")
    return abs_path


def run_bounded(
    cmd: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
    stdin: BinaryIO | None = None,
    capture_output: bool = True,
    check: bool = False,
    label: str = "subprocess",
) -> subprocess.CompletedProcess[str]:
    """Bound the process group, including nested Cargo and Zig processes."""
    pipe = subprocess.PIPE if capture_output else None
    try:
        with subprocess.Popen(
            cmd,
            env=env,
            stdin=stdin,
            stdout=pipe,
            stderr=pipe,
            text=True,
            start_new_session=True,
        ) as child:
            try:
                stdout, stderr = child.communicate(timeout=timeout)
            except BaseException:
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGKILL)
                child.communicate()
                raise
            res = subprocess.CompletedProcess(cmd, child.wait(), stdout, stderr)
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(
            f"{label} timed out after {timeout:.1f}s: {' '.join(cmd[:6])}"
        ) from error
    if check and res.returncode != 0:
        detail = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
        if len(detail) > 800:
            detail = detail[:800] + "..."
        raise RuntimeError(f"{label} failed (rc={res.returncode}): {detail}")
    return res


def find_host_ldso() -> str:
    for cand in HOST_LDSO_CANDIDATES:
        if os.path.exists(cand):
            return os.path.realpath(cand)
    raise RuntimeError(
        "Could not locate host x86_64 dynamic linker for bwrap qemu-aarch64"
    )


def require_tool(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"Required tool not found in PATH: {name}")
    return found
