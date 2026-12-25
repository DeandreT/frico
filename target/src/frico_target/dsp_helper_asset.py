# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Independent identities for the inert PICO 4 DSP runtime asset."""

from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path
import stat
import struct

DSP_RUNTIME_HELPER_REL = "usr/libexec/frico/pico4-dsp-runtime"
DSP_RUNTIME_HELPER_MODE = 0o755
DSP_RUNTIME_HELPER_MODE_STR = "0755"
DSP_RUNTIME_INPUT_ENV = "FRICO_DSP_RUNTIME_BIN"
DSP_RUNTIME_REQUIRED_PACKAGES = frozenset({"sm8250-hexagonrpc", "pico4-audio"})
DSP_RUNTIME_REQUIRED_FILES = (
    ("usr/bin/hexagonrpcd", "0755", "sm8250-hexagonrpc"),
    ("usr/bin/pico4-audiocal", "0755", "pico4-audio"),
)


@dataclass(frozen=True, slots=True)
class DspHelperIdentity:
    sha256: str
    size: int
    elf_arch: str | None


# Offline build recipe: target/docs/pico4-dsp-runtime.md. Verification never
# trusts an identity supplied by the staged manifest or by the caller.
DSP_RUNTIME_ELF = DspHelperIdentity(
    "42919174eae5b08d0ad23792afa390ef5ba79395317f47d88d530f4485d77921",
    615512,
    "aarch64",
)
# Previously staged Rust DSP ELFs; verify existing stages, never select for new staging.
_PREVIOUS_RUST_HELPERS = (
    DspHelperIdentity(
        "2cb201d2435ff24d6e0c471cb266d27b08c867cdbf5c58ab5fa21a881f926532",
        586072,
        "aarch64",
    ),
    DspHelperIdentity(
        "ede77f3cc399ed53f00f6b3630e065b45698802e4aa70146807c45b8e90861d9",
        587864,
        "aarch64",
    ),
    DspHelperIdentity(
        "0718905731338c88bdd8f3313231f9eeb74098f59a53804012691eb204c7b6b3",
        586088,
        "aarch64",
    ),
)
DSP_RUNTIME_LEGACY = DspHelperIdentity(
    "00016eca8143cd92b9650ed6dc987948243462e7db429fbd17c2def1d3ae853a",
    38245,
    None,
)
MAX_DSP_RUNTIME_HELPER_BYTES = max(
    identity.size
    for identity in (DSP_RUNTIME_ELF, *_PREVIOUS_RUST_HELPERS, DSP_RUNTIME_LEGACY)
)


class DspHelperAssetError(RuntimeError):
    """The pinned static DSP runtime could not be safely loaded."""


def dsp_helper_identity(sha256: object) -> DspHelperIdentity | None:
    """Resolve an independently pinned identity, including read-only historical roles."""
    for identity in (DSP_RUNTIME_ELF, *_PREVIOUS_RUST_HELPERS, DSP_RUNTIME_LEGACY):
        if sha256 == identity.sha256:
            return identity
    return None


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


def is_static_aarch64_dsp_elf(raw: bytes) -> bool:
    """Require ELF64 LE AArch64 EXEC with an executable load and no dynamic loader."""
    if len(raw) < 64 or raw[:7] != b"\x7fELF\x02\x01\x01":
        return False
    kind, machine, version, entry, phoff, _, _, ehsize, phentsize, phnum = (
        struct.unpack_from("<HHIQQQIHHH", raw, 16)
    )
    if (kind, machine, version, ehsize, phentsize) != (2, 183, 1, 64, 56):
        return False
    if not (64 <= phoff and 0 < phnum <= 32 and phoff + phnum * phentsize <= len(raw)):
        return False
    executable_entry = False
    for offset in range(phoff, phoff + phnum * phentsize, phentsize):
        segment, flags, start, address, _, size, memsize, _ = struct.unpack_from(
            "<IIQQQQQQ", raw, offset
        )
        if segment in (2, 3):  # PT_DYNAMIC, PT_INTERP
            return False
        if segment == 1:  # PT_LOAD
            if start + size > len(raw) or size > memsize:
                return False
            executable_entry |= bool(flags & 1) and address <= entry < address + size
    return executable_entry


def load_trusted_dsp_runtime_payload(
    source_path: Path | None = None,
) -> tuple[bytes, str]:
    """Read the exact static Rust ELF for staging; the source path is not a trust pin."""
    if source_path is None:
        configured_path = os.environ.get(DSP_RUNTIME_INPUT_ENV)
        if not configured_path:
            raise DspHelperAssetError(
                f"Set {DSP_RUNTIME_INPUT_ENV} to the offline-built static AArch64 DSP helper."
            )
        source_path = Path(configured_path)
    try:
        fd = os.open(source_path, os.O_PATH | os.O_NOFOLLOW)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size != DSP_RUNTIME_ELF.size:
                raise DspHelperAssetError(
                    "DSP helper is not a regular file of the pinned size."
                )
        finally:
            os.close(fd)
    except OSError as exc:
        raise DspHelperAssetError(
            f"Cannot read DSP helper without following links: {exc.strerror or type(exc).__name__}."
        ) from exc
    try:
        from frico_target._imports import read_verified_helper

        raw = read_verified_helper(
            source_path, sha256=DSP_RUNTIME_ELF.sha256, size=DSP_RUNTIME_ELF.size
        )
    except (ImportError, OSError, ValueError):
        raise DspHelperAssetError(
            "DSP helper SHA-256 or size does not match the independent Rust pin."
        ) from None
    if not is_static_aarch64_dsp_elf(raw):
        raise DspHelperAssetError(
            "Pinned DSP helper is not a static AArch64 executable."
        )
    return raw, DSP_RUNTIME_ELF.sha256
