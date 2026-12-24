# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Lazy single-source asset loader and contract constants for /usr/libexec/frico/pico4-dsp-runtime.

Performs zero filesystem I/O or source introspection at import time so unrelated
commands, sourceless ``.pyc`` imports, and verification of legacy or non-DSP
stages never require the ``dsp_runtime.py`` source file on disk.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
import stat

DSP_RUNTIME_HELPER_REL = "usr/libexec/frico/pico4-dsp-runtime"
DSP_RUNTIME_HELPER_MODE = 0o755
DSP_RUNTIME_HELPER_MODE_STR = "0755"
DSP_RUNTIME_REQUIRED_PACKAGES: frozenset[str] = frozenset(
    {"sm8250-hexagonrpc", "pico4-audio"}
)
DSP_RUNTIME_REQUIRED_FILES: tuple[tuple[str, str, str], ...] = (
    ("usr/bin/hexagonrpcd", "0755", "sm8250-hexagonrpc"),
    ("usr/bin/pico4-audiocal", "0755", "pico4-audio"),
)
MAX_DSP_RUNTIME_HELPER_BYTES = 512 * 1024
_SOURCE_FILENAME = "dsp_runtime.py"


class DspHelperAssetError(RuntimeError):
    """Raised when the trusted single-source dsp_runtime.py payload cannot be safely loaded."""


def _default_source_path() -> Path:
    return Path(__file__).resolve().parent / _SOURCE_FILENAME


def build_dsp_runtime_helper_metadata(sha256: str) -> dict[str, object]:
    """Return canonical inert role metadata recorded in outer and embedded manifests."""
    return {
        "manual_only": True,
        "enabled_by_default": False,
        "services_activated": False,
        "helper": "/" + DSP_RUNTIME_HELPER_REL,
        "mode": DSP_RUNTIME_HELPER_MODE_STR,
        "sha256": sha256,
    }


def load_trusted_dsp_runtime_payload(source_path: Path | None = None) -> tuple[bytes, str]:
    """Lazily read and validate the trusted project copy of ``dsp_runtime.py``.

    Uses ``O_NOFOLLOW`` + regular-file verification so symlinks, missing
    sourceless installs, or malformed payloads fail with ``DspHelperAssetError``.
    """
    path = _default_source_path() if source_path is None else source_path
    try:
        lst = os.lstat(path)
    except OSError as exc:
        raise DspHelperAssetError(
            f"Trusted DSP runtime helper source unavailable ({path.name}): "
            f"{exc.strerror or type(exc).__name__}"
        ) from exc
    if not stat.S_ISREG(lst.st_mode):
        raise DspHelperAssetError(
            f"Trusted DSP runtime helper source ({path.name}) must be a regular file, not a symlink or special file"
        )

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise DspHelperAssetError(
            f"Cannot open trusted DSP runtime helper source ({path.name}): "
            f"{exc.strerror or type(exc).__name__}"
        ) from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DspHelperAssetError(
                f"Trusted DSP runtime helper source ({path.name}) is not a regular file"
            )
        chunks: list[bytes] = []
        total = 0
        want = MAX_DSP_RUNTIME_HELPER_BYTES + 1
        while total < want:
            chunk = os.read(fd, min(want - total, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError as exc:
        raise DspHelperAssetError(
            f"Failed reading trusted DSP runtime helper source ({path.name}): "
            f"{exc.strerror or type(exc).__name__}"
        ) from exc
    finally:
        try:
            os.close(fd)
        except OSError:
            pass

    raw = b"".join(chunks)
    if not raw:
        raise DspHelperAssetError(f"Trusted DSP runtime helper source ({path.name}) is empty")
    if len(raw) > MAX_DSP_RUNTIME_HELPER_BYTES:
        raise DspHelperAssetError(
            f"Trusted DSP runtime helper source ({path.name}) exceeds {MAX_DSP_RUNTIME_HELPER_BYTES} bytes"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise DspHelperAssetError(
            f"Trusted DSP runtime helper source ({path.name}) is not valid UTF-8"
        ) from exc
    if (
        "\r" in text
        or not text.startswith("#!/usr/bin/env python3\n")
        or "# SPDX-License-Identifier: MIT\n" not in text[:256]
    ):
        raise DspHelperAssetError(
            f"Trusted DSP runtime helper source ({path.name}) failed header/LF determinism check"
        )
    return raw, hashlib.sha256(raw).hexdigest()
