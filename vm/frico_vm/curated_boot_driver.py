# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Trusted offline host driver and fixed CLI for `foss-compose-boot-v1`.

Disjoint from the `#83`/`#106` noexec inspection launcher and `#165` native-boot path.
Accepts only an unforgeable `CuratedFixtureLease` minted in-process by
`prepare_curated_fixture`, compiles `compose-boot-witness` and `compose-boot-init`
offline solely from the Rust-verified `vm/compose-boot-init` source bundle, verifies
`phoenix-7.2-15` kernel snapshots through Rust, assembles and pins the exact
`foss-compose-boot-v1` initramfs, launches isolated QEMU ARM64 `virt` with one sealed
read-only raw NVMe FDset and no NIC, and verifies ordered nonce/context console
evidence, clean poweroff, and unchanged before/after sealed volume hashes.

No caller-chosen boot profile, init path, witness binary, command line, systemd unit,
disk image, manifest, or admission switch is permitted.

Ordinary host CLI invocation (from the repository root with paired installed Rust tools):

    # 1. Non-boot fixture staging, Btrfs checksum/owner/readback, and selector check
    PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver verify \\
        --packages /abs/path/to/verified-foss-inputs \\
        --work-dir /abs/path/to/private-0700-work

    # 2. Minimal isolated FOSS-only ARM64 QEMU composed boot proof (systemd PID 1, RO Btrfs, RAM tmpfs)
    PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver boot \\
        --packages /abs/path/to/verified-foss-inputs \\
        --kernel-gzip /abs/path/to/phoenix-7.2-15-Image.gz \\
        --work-dir /abs/path/to/private-0700-work

    # 3. Composed boot plus core services, system D-Bus properties, and target-loader verification
    PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver boot-services \\
        --packages /abs/path/to/verified-foss-inputs \\
        --kernel-gzip /abs/path/to/phoenix-7.2-15-Image.gz \\
        --work-dir /abs/path/to/private-0700-work

    # 4. Services boot plus the stock PAM-backed unprivileged `systemd --user` proof
    PYTHONPATH=vm python3 -m frico_vm.curated_boot_driver boot-user-services \\
        --packages /abs/path/to/verified-foss-inputs \\
        --user-service-packages /abs/path/to/five-user-service-archives \\
        --kernel-gzip /abs/path/to/phoenix-7.2-15-Image.gz \\
        --work-dir /abs/path/to/private-0700-work
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from dataclasses import dataclass
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import tempfile
from time import monotonic
from typing import Literal, NoReturn, TypedDict

from .curated_boot_fixture import (
    CURATED_BOOT_WITNESS,
    CuratedFixtureLease,
    CuratedFixtureSelection,
    FixtureCode,
    FixtureError,
    _ensure_repo_packages,
    _file_pin,
    prepare_curated_fixture,
    require_curated_fixture_lease,
    verify_curated_fixture,
)
from .curated_boot_qemu import (
    KERNEL_CMDLINE,
    build_curated_boot_qemu_command,
)
from .curated_boot_qemu import QEMU_BIN as _QEMU_BIN
from .curated_boot_user_services import (
    _BOOT_USER_SERVICES_MARKER_BYTES,
    FOSS_COMPOSE_USER_SERVICES_PROTOCOL,
    USER_SERVICE_PAYLOAD_BYTES,
    USER_SERVICE_PAYLOAD_SHA256,
    USER_SERVICE_SPEC_SHA256,
    CuratedUserServicesChecks,
    _user_services_checks,
    boot_curated_user_services_fixture,
    collect_user_service_payload,
)
from .guest_compose import (
    MAX_OUTPUT,
    REPO,
    SHA256,
    ComposeError,
    directory,
    read_at,
    run_bounded,
)
from .guest_compose_btrfs import _kernel_image, private_work_dir
from .initramfs import CpioEntry, encode_cpio_newc

__all__ = [
    "FOSS_COMPOSE_BOOT_PROTOCOL",
    "FOSS_COMPOSE_SERVICES_PROTOCOL",
    "FOSS_COMPOSE_USER_SERVICES_PROTOCOL",
    "KERNEL_CMDLINE",
    "BootErrorCode",
    "CuratedBootReport",
    "CuratedServicesChecks",
    "CuratedUserServicesChecks",
    "assemble_curated_boot_initramfs",
    "boot_curated_fixture",
    "boot_curated_services_fixture",
    "build_curated_boot_qemu_command",
    "main",
    "verify_guest_source_bundle",
    "write_compose_boot_pins",
]

FOSS_COMPOSE_BOOT_PROTOCOL: Literal["foss-compose-boot-v1"] = "foss-compose-boot-v1"
FOSS_COMPOSE_SERVICES_PROTOCOL: Literal["foss-compose-services-v1"] = (
    "foss-compose-services-v1"
)
_BOOT_SERVICES_MARKER_BYTES = b"foss-compose-services-v1\n"
_CARGO_BIN = Path("/usr/bin/cargo")
_GUEST_RUSTFLAGS = (
    "-Clinker=rust-lld -Clinker-flavor=ld.lld "
    "-Ctarget-feature=+crt-static -Crelocation-model=static"
)
_MAX_STATIC_ELF_BYTES = 8 * 1024 * 1024
_DEFAULT_BOOT_TIMEOUT = 240
_MAX_BOOT_TIMEOUT = 360
_ENV = {"LC_ALL": "C", "PATH": "/usr/bin"}
_NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
_GUEST_FAIL_RE = re.compile(r"^boot_guest_failed:([a-z0-9_-]{1,48})$")

BootErrorCode = Literal[
    "fixture_invalid",
    "fixture_substituted",
    "fixture_mismatched",
    "fixture_collision",
    "fixture_expired",
    "fixture_inputs",
    "fixture_tool_failed",
    "fixture_user_service_inputs",
    "boot_incomplete",
    "boot_context_mismatch",
    "boot_invalid_evidence",
    "boot_unclean_shutdown",
    "boot_guest_failed",
    "boot_timeout",
    "boot_qemu_failed",
]

_BOOT_MESSAGES: dict[BootErrorCode, str] = {
    "fixture_invalid": "The curated fixture has an invalid shape, capability or unminted hold.",
    "fixture_substituted": "A curated fixture input or selected descriptor was replaced or changed.",
    "fixture_mismatched": "The curated fixture or pinned boot artifact does not match the fixed identity.",
    "fixture_collision": "The curated target overlaps a base leaf or has a non-directory base ancestor.",
    "fixture_expired": "The curated fixture hold expired or was already consumed. Stage a fresh fixture.",
    "fixture_inputs": "The fixed PICO 4 FOSS inputs failed staging or verification.",
    "fixture_tool_failed": "An installed offline host tool was unavailable, timed out or failed.",
    "fixture_user_service_inputs": "The fixed user-service FOSS archives are missing, changed or failed verification.",
    "boot_incomplete": "The curated guest did not emit all required boot evidence lines.",
    "boot_context_mismatch": "The curated guest reported a context digest that does not match the expected run.",
    "boot_invalid_evidence": "The curated guest emitted malformed, out-of-order or unexpected boot evidence.",
    "boot_unclean_shutdown": "The curated guest did not reach clean kernel poweroff after passing.",
    "boot_guest_failed": "The curated guest reported an explicit failure code during boot verification.",
    "boot_timeout": "The curated guest exceeded its bounded execution timeout.",
    "boot_qemu_failed": "QEMU failed to start or exited with a non-zero status.",
}

_RUST_FIXTURE_CODES: dict[bytes, FixtureCode] = {
    b"fixture_invalid\n": "fixture_invalid",
    b"fixture_substituted\n": "fixture_substituted",
    b"fixture_mismatched\n": "fixture_mismatched",
    b"fixture_collision\n": "fixture_collision",
}


class CuratedServicesChecks(TypedDict):
    """Explicit boolean outcomes for `foss-compose-services-v1` (no raw bus/process data)."""

    sysusers: bool
    ldconfig: bool
    dbus_broker: bool
    logind: bool
    systemd1_architecture: bool
    login1_idle_hint: bool
    target_loader: bool


class _BootReportBase(TypedDict):
    passed: bool
    protocol: Literal["foss-compose-boot-v1"]
    qemu_started: bool
    clean_shutdown: bool
    timed_out: bool
    volume_byte_identical: bool
    effective_systemd_pid1: bool
    lower_read_only: Literal[True]
    writable_layer: Literal["ram_tmpfs"]
    network_enabled: Literal[False]
    target_activation_allowed: Literal[False]
    witness_target_path: Literal["usr/share/pico4/frame-controller-remapping.json"]


class CuratedBootReport(_BootReportBase, total=False):
    error: BootErrorCode
    error_message: str
    guest_result: str
    qemu_exit_code: int | None
    volume_sha256: str
    volume_bytes: int
    subvolid: int
    foss_root_index_sha256: str
    target_tree_sha256: str
    target_index_sha256: str
    guest_source_bundle_sha256: str
    nonce: str
    pins_sha256: str
    initramfs_sha256: str
    init_sha256: str
    witness_sha256: str
    context_sha256: str
    services_protocol: Literal["foss-compose-services-v1"]
    services_digest_sha256: str
    services_verified: bool
    core_services_verified: bool
    system_bus_properties_verified: bool
    target_loader_verified: bool
    services_checks: CuratedServicesChecks
    user_services_protocol: Literal["foss-compose-user-services-v1"]
    user_services_digest_sha256: str
    user_service_payload_sha256: str
    user_service_spec_sha256: str
    user_services_verified: bool
    user_services_checks: CuratedUserServicesChecks


@dataclass(frozen=True, slots=True)
class _TrustedBootArtifacts:
    """Internal verified artifact bundle produced only from reviewed guest sources."""

    init_elf: Path
    init_sha256: str
    witness_elf: Path
    witness_sha256: str
    pins_sha256: str


_QemuRunner = Callable[
    [list[str], int, Path, int], tuple[int | None, str | None, bytes]
]


def _services_checks(verified: bool) -> CuratedServicesChecks:
    return {
        "sysusers": verified,
        "ldconfig": verified,
        "dbus_broker": verified,
        "logind": verified,
        "systemd1_architecture": verified,
        "login1_idle_hint": verified,
        "target_loader": verified,
    }


def _set_services_outcome(report: CuratedBootReport, verified: bool) -> None:
    if "services_verified" in report:
        report["services_verified"] = verified
        report["core_services_verified"] = verified
        report["system_bus_properties_verified"] = verified
        report["target_loader_verified"] = verified
        report["services_checks"] = _services_checks(verified)
    if "user_services_verified" in report:
        report["user_services_verified"] = verified
        report["user_services_checks"] = _user_services_checks(verified)


def _empty_boot_report(
    *, include_boot_services: bool = False, include_user_services: bool = False
) -> CuratedBootReport:
    report: CuratedBootReport = {
        "passed": False,
        "protocol": FOSS_COMPOSE_BOOT_PROTOCOL,
        "qemu_started": False,
        "clean_shutdown": False,
        "timed_out": False,
        "volume_byte_identical": False,
        "effective_systemd_pid1": False,
        "lower_read_only": True,
        "writable_layer": "ram_tmpfs",
        "network_enabled": False,
        "target_activation_allowed": False,
        "witness_target_path": CURATED_BOOT_WITNESS.witness_target_path,
    }
    if include_boot_services:
        report["services_protocol"] = FOSS_COMPOSE_SERVICES_PROTOCOL
        report["services_verified"] = False
        report["core_services_verified"] = False
        report["system_bus_properties_verified"] = False
        report["target_loader_verified"] = False
        report["services_checks"] = _services_checks(False)
    if include_user_services:
        report["user_services_protocol"] = FOSS_COMPOSE_USER_SERVICES_PROTOCOL
        report["user_service_payload_sha256"] = USER_SERVICE_PAYLOAD_SHA256
        report["user_service_spec_sha256"] = USER_SERVICE_SPEC_SHA256
        report["user_services_verified"] = False
        report["user_services_checks"] = _user_services_checks(False)
    return report


def _fail_report(report: CuratedBootReport, code: BootErrorCode) -> CuratedBootReport:
    report["error"] = code
    report["error_message"] = _BOOT_MESSAGES[code]
    report["passed"] = False
    report["effective_systemd_pid1"] = False
    _set_services_outcome(report, False)
    return report


def _run_rust_curated(
    operation: Literal[
        "guest-source",
        "static-elf",
        "boot-pins",
        "boot-context",
        "boot-evidence",
        "boot-services-digest",
        "boot-services-evidence",
        "user-service-payload",
        "boot-user-services-digest",
        "boot-user-services-evidence",
    ],
    payload: bytes = b"",
    *,
    cwd: Path | None = None,
) -> subprocess.CompletedProcess[bytes]:
    _ensure_repo_packages()
    from frico._engine import (
        EngineSpec,
        EngineUnavailable,
        _pinned_engine,
        installed_engines,
    )

    try:
        with installed_engines(), _pinned_engine(EngineSpec.FRICO_RS) as fd:
            return subprocess.run(
                ["frico-rs", "curated-boot-v1", operation],
                executable=f"/proc/self/fd/{fd}",
                cwd=cwd,
                pass_fds=(fd,),
                input=payload,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                env=_ENV,
                timeout=30,
                check=False,
            )
    except (EngineUnavailable, OSError, subprocess.TimeoutExpired):
        raise FixtureError("fixture_tool_failed") from None


def verify_guest_source_bundle(repo_root: Path = REPO) -> None:
    """Verify the unmodified `vm/compose-boot-init` crate and shared sources via Rust."""
    result = _run_rust_curated("guest-source", cwd=repo_root)
    if result.returncode == 0 and result.stdout == b"curated_fixture_verified_v1\n":
        return
    if result.returncode == 2 and result.stdout in _RUST_FIXTURE_CODES:
        raise FixtureError(_RUST_FIXTURE_CODES[result.stdout])
    raise FixtureError("fixture_tool_failed")


def _load_verified_static_elf(path: Path, expected_sha256: str) -> bytes:
    if not SHA256.fullmatch(expected_sha256):
        raise FixtureError("fixture_invalid")
    try:
        with directory(path.parent) as parent:
            raw, _ = read_at(parent, path.name, _MAX_STATIC_ELF_BYTES)
    except (OSError, ComposeError):
        raise FixtureError("fixture_substituted") from None
    result = _run_rust_curated(
        "static-elf", f"{expected_sha256}\n".encode("ascii") + raw
    )
    if result.returncode == 0 and result.stdout == b"curated_static_elf_verified_v1\n":
        return raw
    if result.returncode == 2 and result.stdout in _RUST_FIXTURE_CODES:
        raise FixtureError(_RUST_FIXTURE_CODES[result.stdout])
    raise FixtureError("fixture_tool_failed")


def _write_readonly_file(path: Path, payload: bytes) -> str:
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
        0o400,
    )
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            chunk = os.write(fd, view[written:])
            if chunk <= 0:
                raise FixtureError("fixture_tool_failed")
            written += chunk
        os.fsync(fd)
    finally:
        os.close(fd)
    return _file_pin(path, len(payload))


def write_compose_boot_pins(
    selection: CuratedFixtureSelection,
    *,
    witness_sha256: str,
    output: Path,
) -> tuple[Path, str]:
    """Format and write the authoritative 205-byte `FRICO_COMPOSE_BOOT_PINS` file via Rust."""
    if not SHA256.fullmatch(witness_sha256) or not SHA256.fullmatch(
        selection.volume.sha256
    ):
        raise FixtureError("fixture_invalid")
    req = (
        f"{selection.volume.length} {selection.volume.sha256} {witness_sha256}\n"
    ).encode("ascii")
    result = _run_rust_curated("boot-pins", req)
    if result.returncode == 2 and result.stdout in _RUST_FIXTURE_CODES:
        raise FixtureError(_RUST_FIXTURE_CODES[result.stdout])
    if result.returncode != 0 or len(result.stdout) != 205:
        raise FixtureError("fixture_tool_failed")
    pins_sha = _write_readonly_file(output, result.stdout)
    return output.absolute(), pins_sha


def _build_trusted_guest_artifacts(
    selection: CuratedFixtureSelection,
    *,
    scratch: Path,
    repo_root: Path = REPO,
    user_graphics_manifest: Callable[[bytes], str] | None = None,
    user_xr_manifest: Callable[[bytes], str] | None = None,
    user_audio_client: Callable[[bytes], str] | None = None,
    user_xr_audio: bool = False,
    session_disk: bool = False,
) -> _TrustedBootArtifacts:
    """Compile static `compose-boot-witness` then `compose-boot-init` offline from verified source."""
    has_gfx = user_graphics_manifest is not None
    has_xr = user_xr_manifest is not None
    has_audio = user_audio_client is not None
    if type(session_disk) is not bool or (session_disk and not user_xr_audio):
        raise FixtureError("fixture_invalid")
    if type(user_xr_audio) is not bool or (
        not (has_gfx and has_xr and has_audio)
        if user_xr_audio
        else (has_xr and not has_gfx) or (has_audio and (has_gfx or has_xr))
    ):
        raise FixtureError("fixture_invalid")
    verify_guest_source_bundle(repo_root)
    manifest = repo_root / "vm/compose-boot-init/Cargo.toml"
    target_dir = scratch / "guest-build"
    base_env = {
        "LC_ALL": "C",
        "PATH": "/usr/bin",
        "HOME": str(scratch),
        "TMPDIR": str(scratch),
        "CARGO_HOME": os.environ.get("CARGO_HOME") or str(Path.home() / ".cargo"),
        "RUSTUP_HOME": os.environ.get("RUSTUP_HOME") or str(Path.home() / ".rustup"),
        "RUSTUP_AUTO_INSTALL": "0",
        "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_JOBS": "4",
        "RUSTFLAGS": _GUEST_RUSTFLAGS,
    }
    if user_graphics_manifest is not None or user_audio_client is not None:
        base_env["RUSTFLAGS"] += " -Zthreads=4"
    common_cmd = [
        str(_CARGO_BIN),
        "+nightly",
        "build",
        "--locked",
        "--offline",
        "--release",
        "--target",
        "aarch64-unknown-linux-musl",
        "--manifest-path",
        str(manifest),
        "--target-dir",
        str(target_dir),
        "--config",
        'build.rustc-wrapper=""',
    ]
    out_dir = target_dir / "aarch64-unknown-linux-musl/release"
    try:
        # Step 1: build compose-boot-witness WITHOUT FRICO_COMPOSE_BOOT_PINS set.
        subprocess.run(
            [*common_cmd, "--bin", "compose-boot-witness"],
            cwd=repo_root,
            env=base_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=True,
        )
        with directory(out_dir) as out_fd:
            witness_raw, _ = read_at(
                out_fd, "compose-boot-witness", _MAX_STATIC_ELF_BYTES
            )
        witness_path = scratch / "compose-boot-witness"
        witness_sha = _write_readonly_file(witness_path, witness_raw)
        _load_verified_static_elf(witness_path, witness_sha)

        # Step 2: write exact 205-byte FRICO_COMPOSE_BOOT_PINS for this sealed volume + witness.
        pins_path, pins_sha = write_compose_boot_pins(
            selection, witness_sha256=witness_sha, output=scratch / "compose-boot.pins"
        )

        # Step 3: build compose-boot-init WITH FRICO_COMPOSE_BOOT_PINS set to absolute path.
        init_env = {**base_env, "FRICO_COMPOSE_BOOT_PINS": str(pins_path)}
        if user_graphics_manifest is not None:
            graphics_pin = user_graphics_manifest(witness_raw)
            if not SHA256.fullmatch(graphics_pin):
                raise FixtureError("fixture_invalid")
            init_env["FRICO_USER_GRAPHICS_MANIFEST_SHA256"] = graphics_pin
        if user_xr_manifest is not None:
            xr_pin = user_xr_manifest(witness_raw)
            if not SHA256.fullmatch(xr_pin):
                raise FixtureError("fixture_invalid")
            init_env["FRICO_USER_XR_MANIFEST_SHA256"] = xr_pin
        if user_audio_client is not None:
            audio_pin = user_audio_client(witness_raw)
            if not SHA256.fullmatch(audio_pin):
                raise FixtureError("fixture_invalid")
            init_env["FRICO_USER_AUDIO_CLIENT_SHA256"] = audio_pin
        flavor = ["--features", "session-disk"] if session_disk else []
        subprocess.run(
            [*common_cmd, "--bin", "compose-boot-init", *flavor],
            cwd=repo_root,
            env=init_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=120,
            check=True,
        )
        with directory(out_dir) as out_fd:
            init_raw, _ = read_at(out_fd, "compose-boot-init", _MAX_STATIC_ELF_BYTES)
        init_path = scratch / "compose-boot-init"
        init_sha = _write_readonly_file(init_path, init_raw)
        _load_verified_static_elf(init_path, init_sha)
    except FixtureError:
        raise
    except (OSError, ComposeError, subprocess.SubprocessError):
        raise FixtureError("fixture_tool_failed") from None
    finally:
        shutil.rmtree(target_dir, ignore_errors=True)
    return _TrustedBootArtifacts(
        init_elf=init_path,
        init_sha256=init_sha,
        witness_elf=witness_path,
        witness_sha256=witness_sha,
        pins_sha256=pins_sha,
    )


def assemble_curated_boot_initramfs(
    selection: CuratedFixtureSelection,
    *,
    init_elf: bytes,
    witness_elf: bytes,
    nonce: str | None,
    output: Path,
    include_boot_services: bool = False,
    user_service_payload: bytes | None = None,
    session_disk: bool = False,
) -> str:
    """Build the fixed `foss-compose-boot-v1` gzip-compressed initramfs and return its SHA-256."""
    if (
        type(session_disk) is not bool
        or type(include_boot_services) is not bool
        or (
            nonce is not None or user_service_payload is None
            if session_disk
            else nonce is None or not _NONCE_RE.fullmatch(nonce)
        )
    ):
        raise FixtureError("fixture_invalid")
    if user_service_payload is not None and (
        not include_boot_services
        or type(user_service_payload) is not bytes
        or len(user_service_payload) != USER_SERVICE_PAYLOAD_BYTES
        or hashlib.sha256(user_service_payload).hexdigest()
        != USER_SERVICE_PAYLOAD_SHA256
    ):
        raise FixtureError("fixture_user_service_inputs")
    w = CURATED_BOOT_WITNESS
    if (
        selection.witness != w
        or len(selection.foss_root_index) != w.foss_root_index_bytes
        or hashlib.sha256(selection.foss_root_index).hexdigest()
        != w.foss_root_index_sha256
        or hashlib.sha256(selection.target_index).hexdigest() != w.target_index_sha256
        or hashlib.sha256(selection.target_cpio).hexdigest() != w.target_cpio_sha256
    ):
        raise FixtureError("fixture_mismatched")
    try:
        selection.target_snapshot.check_cpio_boundary()
    except ComposeError:
        raise FixtureError("fixture_invalid") from None
    for entry in selection.target_snapshot.entries:
        if not entry.path.startswith("target/"):
            raise FixtureError("fixture_invalid")

    entries: list[CpioEntry] = [
        CpioEntry(name, stat.S_IFDIR | 0o755)
        for name in ("dev", "proc", "sys", "work", "target")
    ]
    boot_identity = (
        CpioEntry(
            "boot-session-disk",
            stat.S_IFREG | 0o400,
            b"foss-compose-user-xr-audio-disk-v1\n",
        )
        if session_disk
        else CpioEntry("boot-nonce", stat.S_IFREG | 0o400, f"{nonce}\n".encode("ascii"))
    )
    entries.extend(
        (
            CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1),
            CpioEntry("init", stat.S_IFREG | 0o755, init_elf),
            # Per vm/compose-boot-init/README.md: only /init executes from initramfs.
            CpioEntry("boot-witness", stat.S_IFREG | 0o400, witness_elf),
            boot_identity,
            CpioEntry("target-index", stat.S_IFREG | 0o400, selection.target_index),
            CpioEntry(
                "foss-root-index", stat.S_IFREG | 0o400, selection.foss_root_index
            ),
        )
    )
    if include_boot_services:
        entries.append(
            CpioEntry(
                "boot-services", stat.S_IFREG | 0o400, _BOOT_SERVICES_MARKER_BYTES
            )
        )
    if user_service_payload is not None:
        entries.extend(
            (
                CpioEntry(
                    "boot-user-services",
                    stat.S_IFREG | 0o400,
                    _BOOT_USER_SERVICES_MARKER_BYTES,
                ),
                CpioEntry(
                    "user-service-payload", stat.S_IFREG | 0o400, user_service_payload
                ),
            )
        )
    entries.extend(selection.target_snapshot.entries)
    compressed = gzip.compress(encode_cpio_newc(entries), compresslevel=3, mtime=0)
    return _write_readonly_file(output, compressed)


def _expected_boot_context(
    *, nonce: str, volume_sha256: str, witness_sha256: str
) -> str:
    req = f"{nonce} {volume_sha256} {witness_sha256}\n".encode("ascii")
    result = _run_rust_curated("boot-context", req)
    if result.returncode == 2 and result.stdout in _RUST_FIXTURE_CODES:
        raise FixtureError(_RUST_FIXTURE_CODES[result.stdout])
    if result.returncode != 0:
        raise FixtureError("fixture_tool_failed")
    digest = result.stdout.decode("ascii", "replace").strip()
    if not SHA256.fullmatch(digest):
        raise FixtureError("fixture_tool_failed")
    return digest


def _expected_boot_services_digest(
    *, context_sha256: str, user_services: bool = False
) -> str:
    if not SHA256.fullmatch(context_sha256):
        raise FixtureError("fixture_invalid")
    result = _run_rust_curated(
        "boot-user-services-digest" if user_services else "boot-services-digest",
        f"{context_sha256}\n".encode("ascii"),
    )
    if result.returncode == 2 and result.stdout in _RUST_FIXTURE_CODES:
        raise FixtureError(_RUST_FIXTURE_CODES[result.stdout])
    if result.returncode != 0:
        raise FixtureError("fixture_tool_failed")
    digest = result.stdout.decode("ascii", "replace").strip()
    if not SHA256.fullmatch(digest):
        raise FixtureError("fixture_tool_failed")
    return digest


def _verify_boot_evidence(
    *,
    nonce: str,
    expected_context: str,
    console: bytes,
    require_services: bool = False,
    require_user_services: bool = False,
) -> tuple[BootErrorCode | None, str]:
    if len(console) > MAX_OUTPUT:
        return "boot_invalid_evidence", "invalid_evidence"
    payload = f"{nonce} {expected_context}\n".encode("ascii") + console
    if require_user_services:
        result = _run_rust_curated("boot-user-services-evidence", payload)
        expected_ok = b"curated_boot_user_services_evidence_pass_v1\n"
    elif require_services:
        result = _run_rust_curated("boot-services-evidence", payload)
        expected_ok = b"curated_boot_services_evidence_pass_v1\n"
    else:
        result = _run_rust_curated("boot-evidence", payload)
        expected_ok = b"curated_boot_evidence_pass_v1\n"
    if result.returncode == 0 and result.stdout == expected_ok:
        return None, "pass"
    token = result.stdout.decode("ascii", "replace").strip()
    if token == "boot_incomplete":
        return "boot_incomplete", "incomplete"
    if token == "boot_context_mismatch":
        return "boot_context_mismatch", "context_mismatch"
    if token == "boot_invalid_evidence":
        return "boot_invalid_evidence", "invalid_evidence"
    if token == "boot_unclean_shutdown":
        return "boot_unclean_shutdown", "unclean_shutdown"
    match = _GUEST_FAIL_RE.fullmatch(token)
    if match is not None:
        return "boot_guest_failed", f"fail:{match[1]}"
    if result.stdout in _RUST_FIXTURE_CODES:
        return _RUST_FIXTURE_CODES[result.stdout], "invalid_input"
    return "fixture_tool_failed", "tool_failed"


def _default_runner(
    command: list[str], fd: int, cwd: Path, timeout: int
) -> tuple[int | None, str | None, bytes]:
    rc, stop, console = run_bounded(command, fd=fd, cwd=cwd, timeout=timeout)
    if (
        (rc is not None and type(rc) is not int)
        or (stop is not None and not isinstance(stop, str))
        or not isinstance(console, bytes)
    ):
        raise FixtureError("fixture_tool_failed")
    return rc, stop, console


def _unpack_pinned_kernel(kernel_gzip: Path, output: Path) -> None:
    _ensure_repo_packages()
    from frico._engine import installed_engines

    with installed_engines():
        _kernel_image(kernel_gzip, output)


def _run_curated_boot(
    *,
    lease: object,
    kernel_gzip: Path,
    work_dir: Path,
    artifacts_builder: Callable[[CuratedFixtureSelection, Path], _TrustedBootArtifacts],
    timeout: int = _DEFAULT_BOOT_TIMEOUT,
    runner: _QemuRunner = _default_runner,
    kernel_unpacker: Callable[[Path, Path], None] = _unpack_pinned_kernel,
    qemu_bin: Path = _QEMU_BIN,
    initramfs_builder: Callable[[CuratedFixtureSelection, bytes, bytes, str, Path], str]
    | None = None,
    include_boot_services: bool = False,
    user_service_payload: bytes | None = None,
    user_graphics: bool = False,
    user_xr: bool = False,
) -> CuratedBootReport:
    """Execute the complete host boot lifecycle over an unforgeable curated fixture hold."""
    if type(include_boot_services) is not bool:
        return _fail_report(_empty_boot_report(), "fixture_invalid")
    user_mode = user_service_payload is not None
    report = _empty_boot_report(
        include_boot_services=include_boot_services, include_user_services=user_mode
    )
    try:
        if (
            type(user_graphics) is not bool
            or type(user_xr) is not bool
            or (user_xr and not user_graphics)
            or (
                user_graphics
                and not (
                    user_mode
                    and include_boot_services
                    and initramfs_builder is not None
                )
            )
        ):
            raise FixtureError("fixture_invalid")
        checked_lease = require_curated_fixture_lease(lease)
        if type(timeout) is not int or not 1 <= timeout <= _MAX_BOOT_TIMEOUT:
            raise FixtureError("fixture_invalid")
        try:
            private_dir = private_work_dir(work_dir)
        except (OSError, ComposeError):
            raise FixtureError("fixture_invalid") from None

        with checked_lease.borrow() as selection:
            report.update(
                volume_sha256=selection.volume.sha256,
                volume_bytes=selection.volume.length,
                subvolid=selection.volume.subvolid,
                foss_root_index_sha256=selection.witness.foss_root_index_sha256,
                target_tree_sha256=selection.witness.target_tree_sha256,
                target_index_sha256=selection.witness.target_index_sha256,
                guest_source_bundle_sha256=selection.witness.guest_source_bundle_sha256,
            )
            with tempfile.TemporaryDirectory(
                prefix="curated-boot-", dir=private_dir
            ) as temporary:
                scratch = Path(temporary)
                artifacts = artifacts_builder(selection, scratch)
                report.update(
                    init_sha256=artifacts.init_sha256,
                    witness_sha256=artifacts.witness_sha256,
                    pins_sha256=artifacts.pins_sha256,
                )
                init_bytes = _load_verified_static_elf(
                    artifacts.init_elf, artifacts.init_sha256
                )
                witness_bytes = _load_verified_static_elf(
                    artifacts.witness_elf, artifacts.witness_sha256
                )

                kernel_out = scratch / "Image"
                initramfs_out = scratch / "initramfs.cpio.gz"
                try:
                    kernel_unpacker(kernel_gzip, kernel_out)
                except ComposeError as exc:
                    if str(exc) == "kernel_pin":
                        raise FixtureError("fixture_mismatched") from None
                    raise FixtureError("fixture_substituted") from None
                except OSError:
                    raise FixtureError("fixture_substituted") from None

                nonce = secrets.token_hex(16)
                expected_context = _expected_boot_context(
                    nonce=nonce,
                    volume_sha256=selection.volume.sha256,
                    witness_sha256=artifacts.witness_sha256,
                )
                report["nonce"] = nonce
                report["context_sha256"] = expected_context
                if include_boot_services:
                    report["services_digest_sha256"] = _expected_boot_services_digest(
                        context_sha256=expected_context
                    )
                if user_mode:
                    report["user_services_digest_sha256"] = (
                        _expected_boot_services_digest(
                            context_sha256=expected_context, user_services=True
                        )
                    )
                if initramfs_builder is None:
                    report["initramfs_sha256"] = assemble_curated_boot_initramfs(
                        selection,
                        init_elf=init_bytes,
                        witness_elf=witness_bytes,
                        nonce=nonce,
                        output=initramfs_out,
                        include_boot_services=include_boot_services,
                        user_service_payload=user_service_payload,
                    )
                else:
                    report["initramfs_sha256"] = initramfs_builder(
                        selection, init_bytes, witness_bytes, nonce, initramfs_out
                    )

                remaining = int(selection.deadline - monotonic())
                if remaining < 1:
                    raise FixtureError("fixture_expired")
                bounded_timeout = min(timeout, remaining)

                dup_fd = os.dup(selection.volume.fd)
                try:
                    command = build_curated_boot_qemu_command(
                        kernel_image=kernel_out,
                        initramfs=initramfs_out,
                        volume_fd=dup_fd,
                        qemu_bin=qemu_bin,
                        user_graphics=user_graphics,
                        user_xr=user_xr,
                    )
                    rc, stop, console = runner(
                        command, dup_fd, scratch, bounded_timeout
                    )
                finally:
                    os.close(dup_fd)

                report["qemu_started"] = True
                report["qemu_exit_code"] = rc
                report["timed_out"] = stop == "timeout"

                evidence_err, guest_result = _verify_boot_evidence(
                    nonce=nonce,
                    expected_context=expected_context,
                    console=console,
                    require_services=include_boot_services,
                    require_user_services=user_mode,
                )
                if (
                    evidence_err is None
                    and initramfs_builder is None
                    and b"FRICO_USER_" in console
                ):
                    evidence_err = "boot_invalid_evidence"
                    guest_result = "invalid_evidence"
                report["guest_result"] = guest_result
                report["clean_shutdown"] = (
                    evidence_err is None and stop is None and rc == 0
                )
                if stop == "timeout":
                    _fail_report(report, "boot_timeout")
                elif evidence_err is not None:
                    _fail_report(report, evidence_err)
                elif stop is not None or rc != 0:
                    _fail_report(report, "boot_qemu_failed")

        report["volume_byte_identical"] = True
        if "error" not in report and report["clean_shutdown"]:
            report["passed"] = True
            report["effective_systemd_pid1"] = True
            _set_services_outcome(report, True)
        return report
    except FixtureError as exc:
        report["volume_byte_identical"] = False
        return _fail_report(report, exc.code)


def boot_curated_fixture(
    *,
    lease: CuratedFixtureLease,
    kernel_gzip: Path,
    work_dir: Path,
    timeout: int = _DEFAULT_BOOT_TIMEOUT,
) -> CuratedBootReport:
    """Production `foss-compose-boot-v1` minimal boot driver over an unforgeable curated lease.

    Builds static `compose-boot-witness` and `compose-boot-init` offline solely from the
    Rust-verified `vm/compose-boot-init` source bundle and never accepts caller-chosen
    boot profiles, init paths, command lines, units, or admission switches.
    """
    return _run_curated_boot(
        lease=lease,
        kernel_gzip=kernel_gzip,
        work_dir=work_dir,
        artifacts_builder=lambda sel, scratch: _build_trusted_guest_artifacts(
            sel, scratch=scratch
        ),
        timeout=timeout,
        include_boot_services=False,
    )


def boot_curated_services_fixture(
    *,
    lease: CuratedFixtureLease,
    kernel_gzip: Path,
    work_dir: Path,
    timeout: int = _DEFAULT_BOOT_TIMEOUT,
) -> CuratedBootReport:
    """Production `foss-compose-services-v1` boot driver over an unforgeable curated lease.

    Stages only the additional root-owned mode-0400 `/boot-services` marker in initramfs
    and requires the ordered `handoff` -> `services` -> `pass` -> clean poweroff sequence.
    """
    return _run_curated_boot(
        lease=lease,
        kernel_gzip=kernel_gzip,
        work_dir=work_dir,
        artifacts_builder=lambda sel, scratch: _build_trusted_guest_artifacts(
            sel, scratch=scratch
        ),
        timeout=timeout,
        include_boot_services=True,
    )


class _CliUsageError(ValueError):
    """Fixed-argument CLI parser error converted into a redacted JSON refusal."""


class _FixedArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise _CliUsageError(message)


def _build_cli_parser() -> _FixedArgumentParser:
    parser = _FixedArgumentParser(
        prog="python3 -m frico_vm.curated_boot_driver",
        description=(
            "Isolated FOSS-only curated Btrfs fixture verifier and ARM64 QEMU "
            "composed-boot driver (foss-compose-boot-v1). Fixed profiles and pins only."
        ),
        allow_abbrev=False,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_verify = sub.add_parser(
        "verify",
        help="Stage and verify the fixed FOSS base/target and sealed Btrfs fixture without booting QEMU.",
        allow_abbrev=False,
    )
    p_verify.add_argument(
        "--packages",
        type=Path,
        required=True,
        help="Directory holding the pinned offline FOSS archives, SHA256SUMS, and dsp-runtime.",
    )
    p_verify.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="Private mode-0700 working directory for disposable staging.",
    )

    for cmd_name, cmd_help in (
        (
            "boot",
            "Stage, seal, and run the minimal isolated FOSS-only ARM64 QEMU composed boot proof.",
        ),
        (
            "boot-services",
            (
                "Stage, seal, and run the isolated FOSS-only ARM64 QEMU composed boot plus "
                "core services, system D-Bus properties, and target-loader verification."
            ),
        ),
        (
            "boot-user-services",
            (
                "Run boot-services plus the RAM-only stock PAM-backed unprivileged "
                "systemd --user, user D-Bus, and fixed probe service proof."
            ),
        ),
    ):
        p_boot = sub.add_parser(
            cmd_name,
            help=cmd_help,
            allow_abbrev=False,
        )
        p_boot.add_argument(
            "--packages",
            type=Path,
            required=True,
            help="Directory holding the pinned offline FOSS archives, SHA256SUMS, and dsp-runtime.",
        )
        p_boot.add_argument(
            "--kernel-gzip",
            type=Path,
            required=True,
            help="Pinned phoenix-7.2-15-Image.gz kernel archive.",
        )
        if cmd_name == "boot-user-services":
            p_boot.add_argument(
                "--user-service-packages",
                type=Path,
                required=True,
                help="Directory holding the five pinned user-service FOSS archives.",
            )
        p_boot.add_argument(
            "--work-dir",
            type=Path,
            required=True,
            help="Private mode-0700 working directory for disposable staging.",
        )
        p_boot.add_argument(
            "--timeout",
            type=int,
            default=_DEFAULT_BOOT_TIMEOUT,
            help="Bounded QEMU execution timeout in seconds (1..360, default 240).",
        )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Fixed-argument CLI entrypoint for the isolated `foss-compose-boot-v1` path."""
    parser = _build_cli_parser()
    try:
        args = parser.parse_args(argv)
    except _CliUsageError:
        err = FixtureError("fixture_invalid")
        print(
            json.dumps(
                {
                    "passed": False,
                    "protocol": FOSS_COMPOSE_BOOT_PROTOCOL,
                    "error": err.code,
                    "error_message": err.user_message,
                },
                indent=2,
            )
        )
        return 2

    if args.command == "verify":
        try:
            receipt = verify_curated_fixture(
                packages=args.packages, work_dir=args.work_dir
            )
        except FixtureError as exc:
            print(
                json.dumps(
                    {
                        "passed": False,
                        "protocol": FOSS_COMPOSE_BOOT_PROTOCOL,
                        "guest_booted": False,
                        "host_mounted": False,
                        "error": exc.code,
                        "error_message": exc.user_message,
                    },
                    indent=2,
                )
            )
            return 2
        w = receipt.witness
        print(
            json.dumps(
                {
                    "passed": True,
                    "protocol": w.protocol,
                    "base_profile": w.base_profile,
                    "target_profile": w.target_profile,
                    "volume_sha256": receipt.volume_sha256,
                    "volume_bytes": receipt.volume_bytes,
                    "subvolid": receipt.subvolid,
                    "foss_root_index_sha256": w.foss_root_index_sha256,
                    "target_tree_sha256": w.target_tree_sha256,
                    "target_index_sha256": w.target_index_sha256,
                    "target_cpio_sha256": w.target_cpio_sha256,
                    "target_manifest_sha256": w.target_manifest_sha256,
                    "guest_source_bundle_sha256": w.guest_source_bundle_sha256,
                    "witness_target_path": w.witness_target_path,
                    "witness_target_sha256": w.witness_target_sha256,
                    "before_and_after_verified": receipt.before_and_after_verified,
                    "guest_booted": receipt.guest_booted,
                    "host_mounted": receipt.host_mounted,
                    "lower_read_only": receipt.lower_read_only,
                    "writable_layer": receipt.writable_layer,
                    "network_enabled": w.network_enabled,
                    "target_activation_allowed": w.target_activation_allowed,
                },
                indent=2,
            )
        )
        return 0

    services_mode = args.command in ("boot-services", "boot-user-services")
    user_mode = args.command == "boot-user-services"
    user_payload: bytes | None = None
    try:
        if user_mode:
            user_payload = collect_user_service_payload(args.user_service_packages)
        with prepare_curated_fixture(
            packages=args.packages, work_dir=args.work_dir
        ) as lease:
            if user_payload is not None:
                report = boot_curated_user_services_fixture(
                    lease=lease,
                    kernel_gzip=args.kernel_gzip,
                    work_dir=args.work_dir,
                    user_service_payload=user_payload,
                    timeout=args.timeout,
                )
            elif services_mode:
                report = boot_curated_services_fixture(
                    lease=lease,
                    kernel_gzip=args.kernel_gzip,
                    work_dir=args.work_dir,
                    timeout=args.timeout,
                )
            else:
                report = boot_curated_fixture(
                    lease=lease,
                    kernel_gzip=args.kernel_gzip,
                    work_dir=args.work_dir,
                    timeout=args.timeout,
                )
    except FixtureError as exc:
        report = _fail_report(
            _empty_boot_report(
                include_boot_services=services_mode, include_user_services=user_mode
            ),
            exc.code,
        )
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
