# SPDX-License-Identifier: MIT
"""Isolated ARM64 QEMU guest diagnostic for Phoenix PR_SET_COMPAT_INPUT / evdev ABI.

Boots the pinned unmodified ``phoenix-7.2-15`` kernel in a headless, network-free,
diskless QEMU ``virt`` VM with a static Rust PID 1 probe that creates a task-owned
virtual ``uinput`` gamepad and measures real ``prctl`` state, ``evdev`` event sizes
and payloads, short read/write controls, ``EVIOCSFF`` 44-vs-48-byte sizing, and
``EVIOCSMASK`` alignment across ``disabled_initial -> enabled -> disabled_restored``.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from typing import Any

from ._runner_console import ANSI_ESCAPE_RE, POWEROFF_PATTERN
from ._runner_qemu import build_qemu_command
from .initramfs import CpioEntry, encode_cpio_newc
from .manifest import (
    KernelSpec,
    ManifestError,
    load_manifest,
    validate_aarch64_elf_bytes,
)

KERNEL_PROFILE = "phoenix-7.2-15"
_CRATE = Path(__file__).resolve().parents[1] / "compat-input-init"
_TRIPLE = "aarch64-unknown-linux-musl"
_MAX_INIT_BYTES = 2 * 1024 * 1024
_MAX_DECOMPRESSED_KERNEL_BYTES = 160 * 1024 * 1024
_MAX_CONSOLE_BYTES = 256 * 1024
_BUILD_TIMEOUT_SECONDS = 90.0
_DEFAULT_GUEST_TIMEOUT_SECONDS = 60.0
_REQUIRED_PHASES = ("disabled_initial", "enabled", "disabled_restored")
_VALID_VERDICTS = ("accepted_noop", "effective", "unsupported", "unexpected")
_PHASE_REQUIRED_KEYS = frozenset(
    {
        "name",
        "set_ret",
        "set_errno",
        "get_ret",
        "get_errno",
        "expected",
        "short_read16_ret",
        "short_read16_errno",
        "bulk_read_bytes",
        "raw_bytes",
        "event_abi",
        "as24_count",
        "as24_rem",
        "as24",
        "as16_count",
        "as16_rem",
        "as16",
        "write16_ret",
        "write16_errno",
        "write24_ret",
        "write24_errno",
        "ff44_ret",
        "ff44_errno",
        "ff44_id",
        "ff48_ret",
        "ff48_errno",
        "ff48_id",
        "mask4_ret",
        "mask4_errno",
        "mask8_ret",
        "mask8_errno",
    }
)
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_SAFE_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


class CompatInputError(RuntimeError):
    """Raised when inputs, build, QEMU execution, or guest evidence validation fails."""


@dataclass(frozen=True)
class PhaseMeasurement:
    name: str
    set_ret: str
    set_errno: str
    get_ret: int
    get_errno: str
    expected: str
    short_read16_ret: int
    short_read16_errno: str
    bulk_read_bytes: int
    raw_bytes: int
    event_abi: str
    as24_count: int
    as24_rem: int
    as24: str
    as16_count: int
    as16_rem: int
    as16: str
    write16_ret: int
    write16_errno: str
    write24_ret: int
    write24_errno: str
    ff44_ret: int
    ff44_errno: str
    ff44_id: int
    ff48_ret: int
    ff48_errno: str
    ff48_id: int
    mask4_ret: int
    mask4_errno: str
    mask8_ret: int
    mask8_errno: str


@dataclass(frozen=True)
class CompatInputReport:
    kernel_profile: str
    kernel_gzip_sha256: str
    kernel_image_sha256: str
    kernel_sys: str
    kernel_release: str
    kernel_machine: str
    kernel_version: str
    device_sysname: str
    device_event: str
    device_name: str
    device_id: str
    device_clock_mono_ret: int
    device_clock_mono_errno: str
    device_eviocgbit0_ret: int
    device_eviocgbit0_errno: str
    producer_prctl_get: int
    producer_prctl_errno: str
    phases: tuple[PhaseMeasurement, ...]
    verdict: str
    uinput_ff_uploads: int
    uinput_ff_erases: int
    uinput_ff_playbacks: int
    qemu_exit_code: int
    kernel_poweroff_seen: bool
    guest_shutdown_seen: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "kernel_profile": self.kernel_profile,
            "kernel_gzip_sha256": self.kernel_gzip_sha256,
            "kernel_image_sha256": self.kernel_image_sha256,
            "kernel": {
                "sys": self.kernel_sys,
                "release": self.kernel_release,
                "machine": self.kernel_machine,
                "version": self.kernel_version,
            },
            "device": {
                "sysname": self.device_sysname,
                "event": self.device_event,
                "name": self.device_name,
                "id": self.device_id,
                "clock_mono_ret": self.device_clock_mono_ret,
                "clock_mono_errno": self.device_clock_mono_errno,
                "eviocgbit0_ret": self.device_eviocgbit0_ret,
                "eviocgbit0_errno": self.device_eviocgbit0_errno,
                "producer_prctl_get": self.producer_prctl_get,
                "producer_prctl_errno": self.producer_prctl_errno,
            },
            "phases": [asdict(phase) for phase in self.phases],
            "verdict": self.verdict,
            "uinput_stats": {
                "ff_uploads": self.uinput_ff_uploads,
                "ff_erases": self.uinput_ff_erases,
                "ff_playbacks": self.uinput_ff_playbacks,
            },
            "qemu_exit_code": self.qemu_exit_code,
            "kernel_poweroff_seen": self.kernel_poweroff_seen,
            "guest_shutdown_seen": self.guest_shutdown_seen,
        }


def _terminate_process_group(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError, OSError):
        proc.terminate()
    try:
        proc.wait(timeout=3.0)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        proc.kill()
    try:
        proc.wait(timeout=3.0)
    except subprocess.TimeoutExpired:
        pass


def _parse_kv(tokens: list[str], *, context: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for token in tokens:
        if "=" not in token:
            raise CompatInputError(f"Malformed token in {context}: {token!r}")
        key, value = token.split("=", 1)
        if not key or key in parsed:
            raise CompatInputError(f"Invalid or duplicate key in {context}: {key!r}")
        parsed[key] = value
    return parsed


def _parse_int(fields: dict[str, str], key: str, *, context: str) -> int:
    raw = fields.get(key)
    if raw is None:
        raise CompatInputError(f"Missing field {key!r} in {context}")
    try:
        return int(raw, 10)
    except ValueError as exc:
        raise CompatInputError(f"Non-integer field {key}={raw!r} in {context}") from exc


def _is_native24_phase(phase: PhaseMeasurement) -> bool:
    return (
        phase.short_read16_ret == -1
        and phase.short_read16_errno == "EINVAL"
        and phase.event_abi == "native24"
        and phase.as24_rem == 0
        and phase.as24 == phase.expected
        and phase.write16_ret == -1
        and phase.write16_errno == "EINVAL"
        and phase.write24_ret == 24
        and phase.ff44_ret == -1
        and phase.ff44_errno == "EFAULT"
        and phase.ff48_ret == 0
        and phase.mask4_ret == -1
        and phase.mask4_errno == "EINVAL"
        and phase.mask8_ret == 0
    )


def _is_compat16_phase(phase: PhaseMeasurement) -> bool:
    return (
        phase.short_read16_ret == 16
        and phase.event_abi == "compat16"
        and phase.as16_rem == 0
        and phase.as16 == phase.expected
        and phase.write16_ret == 16
        and phase.write24_ret == 16
        and phase.ff44_ret == 0
        and phase.ff48_ret == -1
        and phase.ff48_errno == "EFAULT"
        and phase.mask8_ret == 0
    )


def classify_phases(
    disabled_initial: PhaseMeasurement,
    enabled: PhaseMeasurement,
    disabled_restored: PhaseMeasurement,
) -> str:
    """Independently classify prctl behavior vs actual evdev ABI across all three phases."""
    if (
        disabled_initial.get_ret == -1
        and disabled_initial.get_errno == "EINVAL"
        and enabled.set_ret == "-1"
        and enabled.set_errno == "EINVAL"
        and _is_native24_phase(disabled_initial)
        and _is_native24_phase(enabled)
        and _is_native24_phase(disabled_restored)
    ):
        return "unsupported"

    prctl_roundtrip = (
        disabled_initial.set_ret == "skip"
        and disabled_initial.get_ret == 0
        and disabled_initial.get_errno == "NONE"
        and enabled.set_ret == "0"
        and enabled.set_errno == "NONE"
        and enabled.get_ret == 1
        and enabled.get_errno == "NONE"
        and disabled_restored.set_ret == "0"
        and disabled_restored.set_errno == "NONE"
        and disabled_restored.get_ret == 0
        and disabled_restored.get_errno == "NONE"
    )
    if (
        not prctl_roundtrip
        or not _is_native24_phase(disabled_initial)
        or not _is_native24_phase(disabled_restored)
    ):
        return "unexpected"

    if _is_native24_phase(enabled):
        return "accepted_noop"
    if _is_compat16_phase(enabled):
        return "effective"
    return "unexpected"


def _console_tail(
    console_text: str, *, max_lines: int = 12, max_chars: int = 1200
) -> str:
    cleaned = [
        ANSI_ESCAPE_RE.sub("", line).rstrip("\r")
        for line in console_text.splitlines()
        if line.strip()
    ]
    if not cleaned:
        return "<empty console>"
    tail = "\n".join(cleaned[-max_lines:])
    return tail[-max_chars:]


def parse_console_report(
    console_text: str,
    *,
    nonce: str,
    kernel_spec: KernelSpec,
    qemu_exit_code: int,
    timed_out: bool,
    truncated: bool,
) -> CompatInputReport:
    """Parse and strictly validate nonce-bound guest output against the kernel pin."""
    if _NONCE_RE.fullmatch(nonce) is None:
        raise CompatInputError(f"Invalid probe nonce: {nonce!r}")
    if timed_out:
        raise CompatInputError(
            f"QEMU guest timed out before clean poweroff; tail:\n{_console_tail(console_text)}"
        )
    if truncated:
        raise CompatInputError(
            f"QEMU guest console exceeded {_MAX_CONSOLE_BYTES} byte cap"
        )
    if qemu_exit_code != 0:
        raise CompatInputError(
            f"QEMU exited with status {qemu_exit_code}; tail:\n{_console_tail(console_text)}"
        )

    prefix = f"FRICO_COMPAT_INPUT {nonce} "
    kernel_fields: dict[str, str] | None = None
    device_fields: dict[str, str] | None = None
    summary_fields: dict[str, str] | None = None
    phases: list[PhaseMeasurement] = []
    guest_errors: list[str] = []
    guest_shutdown_seen = False
    kernel_poweroff_seen = False

    for raw_line in console_text.splitlines():
        line = ANSI_ESCAPE_RE.sub("", raw_line).rstrip("\r")
        if POWEROFF_PATTERN.search(line):
            kernel_poweroff_seen = True
        if not line.startswith(prefix):
            continue
        body = line[len(prefix) :].strip()
        if body == "shutdown":
            guest_shutdown_seen = True
            continue
        if body.startswith("error="):
            guest_errors.append(body.removeprefix("error="))
            continue
        parts = body.split()
        if not parts:
            continue
        kind, kv_tokens = parts[0], parts[1:]
        if kind == "kernel":
            if kernel_fields is not None:
                raise CompatInputError("Duplicate guest kernel identity line")
            kernel_fields = _parse_kv(kv_tokens, context="kernel")
        elif kind == "device":
            if device_fields is not None:
                raise CompatInputError("Duplicate guest device identity line")
            device_fields = _parse_kv(kv_tokens, context="device")
        elif kind == "phase":
            kv = _parse_kv(kv_tokens, context="phase")
            missing = _PHASE_REQUIRED_KEYS - kv.keys()
            if missing:
                raise CompatInputError(
                    f"Phase line missing required fields: {', '.join(sorted(missing))}"
                )
            phases.append(
                PhaseMeasurement(
                    name=kv["name"],
                    set_ret=kv["set_ret"],
                    set_errno=kv["set_errno"],
                    get_ret=_parse_int(kv, "get_ret", context="phase"),
                    get_errno=kv["get_errno"],
                    expected=kv["expected"],
                    short_read16_ret=_parse_int(
                        kv, "short_read16_ret", context="phase"
                    ),
                    short_read16_errno=kv["short_read16_errno"],
                    bulk_read_bytes=_parse_int(kv, "bulk_read_bytes", context="phase"),
                    raw_bytes=_parse_int(kv, "raw_bytes", context="phase"),
                    event_abi=kv["event_abi"],
                    as24_count=_parse_int(kv, "as24_count", context="phase"),
                    as24_rem=_parse_int(kv, "as24_rem", context="phase"),
                    as24=kv["as24"],
                    as16_count=_parse_int(kv, "as16_count", context="phase"),
                    as16_rem=_parse_int(kv, "as16_rem", context="phase"),
                    as16=kv["as16"],
                    write16_ret=_parse_int(kv, "write16_ret", context="phase"),
                    write16_errno=kv["write16_errno"],
                    write24_ret=_parse_int(kv, "write24_ret", context="phase"),
                    write24_errno=kv["write24_errno"],
                    ff44_ret=_parse_int(kv, "ff44_ret", context="phase"),
                    ff44_errno=kv["ff44_errno"],
                    ff44_id=_parse_int(kv, "ff44_id", context="phase"),
                    ff48_ret=_parse_int(kv, "ff48_ret", context="phase"),
                    ff48_errno=kv["ff48_errno"],
                    ff48_id=_parse_int(kv, "ff48_id", context="phase"),
                    mask4_ret=_parse_int(kv, "mask4_ret", context="phase"),
                    mask4_errno=kv["mask4_errno"],
                    mask8_ret=_parse_int(kv, "mask8_ret", context="phase"),
                    mask8_errno=kv["mask8_errno"],
                )
            )
        elif kind == "summary":
            if summary_fields is not None:
                raise CompatInputError("Duplicate guest summary line")
            summary_fields = _parse_kv(kv_tokens, context="summary")
        else:
            raise CompatInputError(f"Unknown guest record kind: {kind!r}")

    if guest_errors:
        raise CompatInputError(
            f"Guest probe reported error(s): {', '.join(guest_errors)}"
        )
    if not (guest_shutdown_seen and kernel_poweroff_seen):
        raise CompatInputError(
            "Guest did not complete clean shutdown and kernel poweroff"
        )
    if kernel_fields is None or device_fields is None or summary_fields is None:
        raise CompatInputError(
            "Guest output missing kernel, device, or summary evidence"
        )

    kernel_sys = kernel_fields.get("sys", "")
    kernel_release = kernel_fields.get("release", "")
    kernel_machine = kernel_fields.get("machine", "")
    kernel_version = kernel_fields.get("version", "")
    if kernel_sys != "Linux" or kernel_machine != "aarch64":
        raise CompatInputError(
            f"Unexpected guest kernel identity: sys={kernel_sys!r} machine={kernel_machine!r}"
        )
    if kernel_spec.expected_uname_r_prefix and not kernel_release.startswith(
        kernel_spec.expected_uname_r_prefix
    ):
        raise CompatInputError(
            f"Guest kernel release {kernel_release!r} does not match expected prefix "
            f"{kernel_spec.expected_uname_r_prefix!r}"
        )

    device_sysname = device_fields.get("sysname", "")
    device_event = device_fields.get("event", "")
    device_name = device_fields.get("name", "")
    device_id = device_fields.get("id", "")
    if (
        not device_sysname.startswith("input")
        or not device_event.startswith("event")
        or device_name != "frico-compat-input-probe"
        or device_id != "0006:1234:5678:0001"
        or _SAFE_NAME_RE.fullmatch(device_sysname) is None
        or _SAFE_NAME_RE.fullmatch(device_event) is None
    ):
        raise CompatInputError(
            f"Unexpected virtual uinput device identity: {device_fields!r}"
        )

    if tuple(phase.name for phase in phases) != _REQUIRED_PHASES:
        raise CompatInputError(
            f"Expected phases {_REQUIRED_PHASES}, got {tuple(p.name for p in phases)}"
        )

    guest_verdict = summary_fields.get("verdict", "")
    if guest_verdict not in _VALID_VERDICTS:
        raise CompatInputError(f"Unknown guest summary verdict: {guest_verdict!r}")
    computed_verdict = classify_phases(phases[0], phases[1], phases[2])
    if guest_verdict != computed_verdict:
        raise CompatInputError(
            f"Guest verdict {guest_verdict!r} disagrees with independent classification "
            f"{computed_verdict!r}"
        )

    assert kernel_spec.decompressed_sha256 is not None
    return CompatInputReport(
        kernel_profile=KERNEL_PROFILE,
        kernel_gzip_sha256=kernel_spec.sha256,
        kernel_image_sha256=kernel_spec.decompressed_sha256,
        kernel_sys=kernel_sys,
        kernel_release=kernel_release,
        kernel_machine=kernel_machine,
        kernel_version=kernel_version,
        device_sysname=device_sysname,
        device_event=device_event,
        device_name=device_name,
        device_id=device_id,
        device_clock_mono_ret=_parse_int(
            device_fields, "clock_mono_ret", context="device"
        ),
        device_clock_mono_errno=device_fields.get("clock_mono_errno", ""),
        device_eviocgbit0_ret=_parse_int(
            device_fields, "eviocgbit0_ret", context="device"
        ),
        device_eviocgbit0_errno=device_fields.get("eviocgbit0_errno", ""),
        producer_prctl_get=_parse_int(
            device_fields, "producer_prctl_get", context="device"
        ),
        producer_prctl_errno=device_fields.get("producer_prctl_errno", ""),
        phases=tuple(phases),
        verdict=computed_verdict,
        uinput_ff_uploads=_parse_int(
            summary_fields, "uinput_ff_uploads", context="summary"
        ),
        uinput_ff_erases=_parse_int(
            summary_fields, "uinput_ff_erases", context="summary"
        ),
        uinput_ff_playbacks=_parse_int(
            summary_fields, "uinput_ff_playbacks", context="summary"
        ),
        qemu_exit_code=qemu_exit_code,
        kernel_poweroff_seen=kernel_poweroff_seen,
        guest_shutdown_seen=guest_shutdown_seen,
    )


def _validate_init_elf(data: bytes) -> None:
    if len(data) < 64 or len(data) > _MAX_INIT_BYTES:
        raise CompatInputError(
            f"Invalid size for static ARM64 compat-input guest init: {len(data)} bytes"
        )
    try:
        validate_aarch64_elf_bytes(data, "compat-input guest init")
    except ManifestError as exc:
        raise CompatInputError(str(exc)) from exc
    e_type = struct.unpack_from("<H", data, 16)[0]
    if e_type != 2:  # ET_EXEC
        raise CompatInputError(
            f"Expected static ET_EXEC compat-input guest init, got e_type={e_type}"
        )
    e_entry, e_phoff = struct.unpack_from("<QQ", data, 24)
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 54)
    if (
        e_phentsize != 56
        or not (1 <= e_phnum <= 64)
        or e_phoff + e_phentsize * e_phnum > len(data)
    ):
        raise CompatInputError(
            "Invalid ELF64 program header table in compat-input init"
        )
    entry_backed = False
    for idx in range(e_phnum):
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, e_phoff + idx * 56)
        )
        if p_type in (2, 3):  # PT_DYNAMIC, PT_INTERP
            raise CompatInputError(
                "compat-input guest init must be static (no PT_INTERP/PT_DYNAMIC)"
            )
        if p_type == 1:  # PT_LOAD
            if p_offset + p_filesz > len(data) or p_filesz > p_memsz:
                raise CompatInputError("Invalid PT_LOAD segment in compat-input init")
            if (p_flags & 1) and p_vaddr <= e_entry < p_vaddr + p_filesz:
                entry_backed = True
    if not entry_backed:
        raise CompatInputError(
            "compat-input guest init entry point is not in an executable PT_LOAD segment"
        )


def build_compat_input_init(scratch: Path) -> bytes:
    """Build the locked static ARM64 musl PID 1 probe offline into scratch."""
    cargo = shutil.which("cargo")
    if cargo is None:
        raise CompatInputError("Nightly Cargo is required to build compat-input-init")
    build_env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
    ):
        build_env.pop(name, None)
    try:
        resolved_scratch = scratch.resolve(strict=True)
        with tempfile.TemporaryDirectory(
            prefix="compat-input-init-", dir=resolved_scratch
        ) as temp:
            target = Path(temp) / "target"
            build_env.update(
                RUSTUP_AUTO_INSTALL="0",
                CARGO_NET_OFFLINE="true",
                LC_ALL="C",
                TMPDIR=temp,
                CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld",
                RUSTFLAGS=(
                    "-Zthreads=4 -Clinker-flavor=ld.lld "
                    "-Ctarget-feature=+crt-static -Crelocation-model=static "
                    f"--remap-path-prefix={_CRATE}=/src "
                    f"--remap-path-prefix={temp}=/tmp"
                ),
            )
            with subprocess.Popen(
                [
                    cargo,
                    "+nightly",
                    "build",
                    "--release",
                    "--locked",
                    "--offline",
                    "--manifest-path",
                    str(_CRATE / "Cargo.toml"),
                    "--target-dir",
                    str(target),
                    "--target",
                    _TRIPLE,
                    "--bin",
                    "compat-input-init",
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
                    output, _ = proc.communicate(timeout=_BUILD_TIMEOUT_SECONDS)
                except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
                    _terminate_process_group(proc)
                    proc.communicate()
                    if isinstance(exc, KeyboardInterrupt):
                        raise
                    raise CompatInputError(
                        "compat-input-init compilation timed out"
                    ) from exc
                if proc.returncode != 0:
                    detail = output.decode("utf-8", "replace").strip()[-1000:]
                    raise CompatInputError(
                        f"compat-input-init compilation failed: {detail}"
                    )
            binary = target / _TRIPLE / "release" / "compat-input-init"
            fd = os.open(
                binary,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            )
            with os.fdopen(fd, "rb") as stream:
                if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                    raise CompatInputError(
                        "Built compat-input-init is not a regular file"
                    )
                data = stream.read(_MAX_INIT_BYTES + 1)
    except OSError as exc:
        raise CompatInputError(f"compat-input-init build failed: {exc}") from exc
    _validate_init_elf(data)
    return data


def _read_verified_init_bin(init_bin: Path) -> bytes:
    if init_bin.is_symlink():
        raise CompatInputError(f"Refusing symlink init binary: {init_bin}")
    try:
        fd = os.open(
            init_bin, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise CompatInputError(f"Init binary is not a regular file: {init_bin}")
            data = stream.read(_MAX_INIT_BYTES + 1)
    except OSError as exc:
        raise CompatInputError(f"Failed reading init binary {init_bin}: {exc}") from exc
    _validate_init_elf(data)
    return data


def prepare_pinned_phoenix_image(
    kernel_gzip: Path,
    scratch: Path,
    kernel_spec: KernelSpec,
) -> Path:
    """Verify pinned phoenix-7.2-15 Image.gz and decompress into scratch/Image."""
    if kernel_gzip.is_symlink():
        raise CompatInputError(f"Refusing symlink kernel archive: {kernel_gzip}")
    if str(kernel_gzip).startswith("/dev/"):
        raise CompatInputError(f"Refusing device path as kernel archive: {kernel_gzip}")
    if kernel_spec.decompressed_sha256 is None or kernel_spec.decompressed_size is None:
        raise CompatInputError(
            f"Manifest kernel profile {KERNEL_PROFILE!r} lacks decompressed pin"
        )

    try:
        fd = os.open(kernel_gzip, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise CompatInputError(
                    f"Kernel archive is not a regular file: {kernel_gzip}"
                )
            compressed = stream.read(kernel_spec.size + 1)
    except OSError as exc:
        raise CompatInputError(
            f"Failed reading kernel archive {kernel_gzip}: {exc}"
        ) from exc

    gz_sha = hashlib.sha256(compressed).hexdigest()
    if len(compressed) != kernel_spec.size or gz_sha != kernel_spec.sha256:
        raise CompatInputError(
            f"Kernel archive pin mismatch: got size={len(compressed)} sha256={gz_sha}, "
            f"expected size={kernel_spec.size} sha256={kernel_spec.sha256}"
        )

    image_path = scratch / "Image"
    hasher = hashlib.sha256()
    total = 0
    try:
        with gzip.GzipFile(
            filename="", mode="rb", fileobj=io.BytesIO(compressed)
        ) as gz:
            out_fd = os.open(
                image_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
            with os.fdopen(out_fd, "wb") as out:
                while True:
                    chunk = gz.read(256 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > _MAX_DECOMPRESSED_KERNEL_BYTES:
                        raise CompatInputError("Decompressed kernel exceeded size cap")
                    hasher.update(chunk)
                    out.write(chunk)
    except (OSError, EOFError, gzip.BadGzipFile) as exc:
        raise CompatInputError(f"Failed decompressing kernel archive: {exc}") from exc

    img_sha = hasher.hexdigest()
    if (
        total != kernel_spec.decompressed_size
        or img_sha != kernel_spec.decompressed_sha256
    ):
        raise CompatInputError(
            f"Decompressed kernel pin mismatch: got size={total} sha256={img_sha}, "
            f"expected size={kernel_spec.decompressed_size} sha256={kernel_spec.decompressed_sha256}"
        )
    return image_path


def build_probe_initramfs(init_bytes: bytes, nonce: str, output_path: Path) -> Path:
    """Create a minimal deterministic cpio.gz initramfs holding only PID 1 and nonce."""
    entries = [
        CpioEntry("dev", stat.S_IFDIR | 0o755),
        CpioEntry("proc", stat.S_IFDIR | 0o755),
        CpioEntry("sys", stat.S_IFDIR | 0o755),
        CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
        CpioEntry("init", stat.S_IFREG | 0o755, init_bytes),
        CpioEntry("probe-nonce", stat.S_IFREG | 0o400, nonce.encode("ascii")),
    ]
    cpio_bytes = encode_cpio_newc(entries)
    out_fd = os.open(
        output_path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o600,
    )
    with (
        os.fdopen(out_fd, "wb") as raw_out,
        gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_out, compresslevel=6, mtime=0
        ) as gz,
    ):
        gz.write(cpio_bytes)
    return output_path


def _run_qemu_capture(
    cmd: list[str], *, timeout_seconds: float
) -> tuple[str, int, bool, bool]:
    buf = bytearray()
    truncated = False
    timed_out = False
    with subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        start_new_session=True,
    ) as proc:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        os.set_blocking(fd, False)
        sel = selectors.DefaultSelector()
        sel.register(fd, selectors.EVENT_READ)
        deadline = time.monotonic() + timeout_seconds
        try:
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    timed_out = True
                    _terminate_process_group(proc)
                    break
                events = sel.select(timeout=min(0.25, remaining))
                eof = False
                for _key, _mask in events:
                    try:
                        chunk = os.read(fd, 8192)
                    except BlockingIOError:
                        continue
                    if not chunk:
                        eof = True
                        break
                    room = _MAX_CONSOLE_BYTES - len(buf)
                    if room > 0:
                        buf.extend(chunk[:room])
                    if len(chunk) > room:
                        truncated = True
                if eof:
                    break
                if proc.poll() is not None and not events:
                    break
            rc = proc.wait(timeout=5.0)
        except KeyboardInterrupt:
            _terminate_process_group(proc)
            raise
        finally:
            sel.close()
    return buf.decode("utf-8", errors="replace"), rc, timed_out, truncated


def run_compat_input_diagnostic(
    *,
    kernel_gzip: Path,
    scratch: Path,
    init_bin: Path | None = None,
    qemu_bin: str | None = None,
    timeout_seconds: float = _DEFAULT_GUEST_TIMEOUT_SECONDS,
) -> CompatInputReport:
    """Run the isolated ARM64 Phoenix 7.2-15 PR_SET_COMPAT_INPUT/evdev diagnostic."""
    if not (10.0 <= timeout_seconds <= 300.0):
        raise CompatInputError(
            f"timeout_seconds must be in [10, 300], got {timeout_seconds}"
        )
    if scratch.is_symlink() or not scratch.is_dir():
        raise CompatInputError(
            f"Scratch must be an existing non-symlink dir: {scratch}"
        )
    resolved_qemu = qemu_bin or shutil.which("qemu-system-aarch64")
    if resolved_qemu is None:
        raise CompatInputError("qemu-system-aarch64 not found in PATH")

    manifest = load_manifest()
    kernel_spec = manifest.select_kernel(KERNEL_PROFILE)

    with tempfile.TemporaryDirectory(
        prefix="frico-compat-input-", dir=scratch.resolve(strict=True)
    ) as work:
        work_path = Path(work)
        image_path = prepare_pinned_phoenix_image(kernel_gzip, work_path, kernel_spec)
        init_bytes = (
            _read_verified_init_bin(init_bin)
            if init_bin is not None
            else build_compat_input_init(work_path)
        )
        nonce = secrets.token_hex(16)
        initrd_path = build_probe_initramfs(
            init_bytes, nonce, work_path / "initramfs.cpio.gz"
        )
        cmd = build_qemu_command(
            qemu_bin=resolved_qemu,
            kernel_path=image_path,
            initramfs_path=initrd_path,
            cpu="cortex-a76",
            memory_mb=512,
            smp=1,
            init_path="/init",
        )
        console_text, exit_code, timed_out, truncated = _run_qemu_capture(
            cmd, timeout_seconds=timeout_seconds
        )

    return parse_console_report(
        console_text,
        nonce=nonce,
        kernel_spec=kernel_spec,
        qemu_exit_code=exit_code,
        timed_out=timed_out,
        truncated=truncated,
    )


def format_human_summary(report: CompatInputReport) -> str:
    """Format a concise sanitized summary of measured prctl and evdev ABI behavior."""
    lines = [
        f"kernel={report.kernel_profile} ({report.kernel_release}, {report.kernel_machine})",
        (
            f"device={report.device_name} sysname={report.device_sysname} "
            f"node=/dev/input/{report.device_event} id={report.device_id} "
            f"producer_prctl_get={report.producer_prctl_get}"
        ),
    ]
    for phase in report.phases:
        lines.append(
            f"phase={phase.name} prctl(set={phase.set_ret}/{phase.set_errno} "
            f"get={phase.get_ret}/{phase.get_errno}) "
            f"read16={phase.short_read16_ret}/{phase.short_read16_errno} "
            f"raw_bytes={phase.raw_bytes} abi={phase.event_abi} "
            f"as24={phase.as24_count}(rem={phase.as24_rem}) "
            f"as16={phase.as16_count}(rem={phase.as16_rem}) "
            f"write16={phase.write16_ret}/{phase.write16_errno} "
            f"write24={phase.write24_ret}/{phase.write24_errno} "
            f"ff44={phase.ff44_ret}/{phase.ff44_errno} "
            f"ff48={phase.ff48_ret}/{phase.ff48_errno}(id={phase.ff48_id}) "
            f"mask4={phase.mask4_ret}/{phase.mask4_errno} "
            f"mask8={phase.mask8_ret}/{phase.mask8_errno}"
        )
    lines.append(
        f"verdict={report.verdict} "
        f"uinput_ff(uploads={report.uinput_ff_uploads} "
        f"erases={report.uinput_ff_erases} playbacks={report.uinput_ff_playbacks})"
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the isolated ARM64 Phoenix 7.2-15 PR_SET_COMPAT_INPUT / evdev ABI diagnostic."
    )
    parser.add_argument(
        "--kernel-gzip",
        required=True,
        type=Path,
        help="Path to pinned phoenix-7.2-15-Image.gz.",
    )
    parser.add_argument(
        "--scratch",
        required=True,
        type=Path,
        help="Existing private scratch directory outside the checkout.",
    )
    parser.add_argument(
        "--init-bin",
        type=Path,
        default=None,
        help="Optional prebuilt static aarch64 compat-input-init ELF.",
    )
    parser.add_argument(
        "--qemu-bin",
        default=None,
        help="Optional path to qemu-system-aarch64.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=_DEFAULT_GUEST_TIMEOUT_SECONDS,
        help="Guest wall-clock timeout in seconds (default: 60).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)
    try:
        report = run_compat_input_diagnostic(
            kernel_gzip=args.kernel_gzip,
            scratch=args.scratch,
            init_bin=args.init_bin,
            qemu_bin=args.qemu_bin,
            timeout_seconds=args.timeout,
        )
    except CompatInputError as exc:
        print(f"compat-input error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
    else:
        print(format_human_summary(report))
    return 0 if report.verdict != "unexpected" else 1


if __name__ == "__main__":
    raise SystemExit(main())
