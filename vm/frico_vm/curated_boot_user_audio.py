# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in authenticated ARM64 user-session audio proof on curated Btrfs boot.

Extends ``boot-user-services`` at fixed 768 MiB guest RAM with zero Gamescope
or XR dependency. Compiles the offline ARM64 ``spa-alsa-probe`` client from
``system/audio`` and pins its SHA-256 into ``compose-boot-init``. The guest
stages only the two RAM wants symlinks (or masks ``wireplumber.service`` in
``no-wireplumber`` mode), one fixed RAM-upper PipeWire fallback-sink drop-in,
and one unprivileged ``frico-user-audio.service`` diagnostic unit.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import gzip
import hashlib
import importlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from typing import Final, Literal, TypedDict

from ._user_audio_contract import (
    CLIENT_ARCHIVE_PATH,
    FLAG,
    NEGATIVE_POLICY,
    POLICY,
    WORKER_ARCHIVE_PATH,
    UserAudioContractError,
    UserAudioEvidence,
    parse_user_audio_console_evidence,
)
from .curated_boot_driver import (
    CuratedBootReport,
    _build_trusted_guest_artifacts,
    _default_runner,
    _run_curated_boot,
    assemble_curated_boot_initramfs,
    verify_guest_source_bundle,
)
from .curated_boot_fixture import (
    CuratedFixtureSelection,
    FixtureError,
    _ensure_repo_packages,
    prepare_curated_fixture,
)
from .curated_boot_user_services import (
    USER_SERVICE_PAYLOAD_SHA256,
    collect_user_service_payload,
)
from .guest_compose import REPO, ComposeError
from .guest_compose_btrfs import private_work_dir
from .initramfs import CpioEntry, InitramfsError, encode_cpio_newc
from .manifest import ManifestError, validate_aarch64_elf_bytes

__all__ = [
    "AUDIO_BOOT_TIMEOUT",
    "NEGATIVE_POLICY",
    "POLICY",
    "AudioMode",
    "CuratedUserAudioReport",
    "UserAudioError",
    "assemble_user_audio_fragment",
    "boot_curated_user_audio",
    "main",
]

AudioMode = Literal["routed", "no-wireplumber"]

AUDIO_BOOT_TIMEOUT: Final[int] = 240
_CLIENT_MAX_BYTES: Final[int] = 2 * 1024 * 1024
_WITNESS_MAX_BYTES: Final[int] = 8 * 1024 * 1024
_SHA256_CHUNK_BYTES: Final[int] = 65_536


class UserAudioError(RuntimeError):
    """Raised when curated user-audio staging, building, or evidence fails."""


class CuratedUserAudioReport(TypedDict, total=False):
    passed: bool
    protocol: str
    mode: AudioMode
    guest_ram_mib: int
    client_sha256: str | None
    boot: CuratedBootReport | None
    audio: UserAudioEvidence | None
    user_service_inputs_unchanged: bool
    kernel_unchanged: bool
    volume_byte_identical: bool
    error: str


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as stream:
        while chunk := stream.read(_SHA256_CHUNK_BYTES):
            hasher.update(chunk)
    return hasher.hexdigest()


def _compile_user_audio_client(cache_dir: Path) -> bytes:
    """Compile the locked offline ARM64 ``spa-alsa-probe`` binary via ``system/audio``."""
    _ensure_repo_packages()
    audio_dir = str(REPO / "system/audio")
    if audio_dir not in sys.path:
        sys.path.insert(0, audio_dir)
    probe_mod = importlib.import_module("_frico_audio_probe")
    contract_mod = importlib.import_module("_frico_audio_contract")
    audio_diag_error = contract_mod.AudioDiagError
    out_bin = cache_dir / "spa-alsa-probe"
    try:
        probe_mod.compile_arm64_probe(out_bin, cache_dir / "build-cache")
    except audio_diag_error as exc:
        raise UserAudioError("audio_client_build") from exc
    try:
        st = out_bin.lstat()
        if (
            stat.S_ISLNK(st.st_mode)
            or not stat.S_ISREG(st.st_mode)
            or st.st_size <= 0
            or st.st_size > _CLIENT_MAX_BYTES
        ):
            raise UserAudioError("audio_client_invalid")
        raw = out_bin.read_bytes()
    except OSError as exc:
        raise UserAudioError("audio_client_invalid") from exc
    if len(raw) != st.st_size:
        raise UserAudioError("audio_client_invalid")
    try:
        validate_aarch64_elf_bytes(raw, "spa-alsa-probe")
    except ManifestError as exc:
        raise UserAudioError("audio_client_invalid") from exc
    return raw


def assemble_user_audio_fragment(
    output: Path,
    *,
    client_bytes: bytes,
    witness_bytes: bytes,
    negative: bool,
) -> str:
    """Write the opt-in gzip-compressed user-audio initramfs fragment and return client SHA-256."""
    if not client_bytes or len(client_bytes) > _CLIENT_MAX_BYTES:
        raise UserAudioError("audio_client_invalid")
    if not witness_bytes or len(witness_bytes) > _WITNESS_MAX_BYTES:
        raise UserAudioError("audio_witness_invalid")
    try:
        validate_aarch64_elf_bytes(client_bytes, "spa-alsa-probe")
        validate_aarch64_elf_bytes(witness_bytes, "compose-boot-witness")
    except ManifestError as exc:
        raise UserAudioError("audio_elf_invalid") from exc

    policy = NEGATIVE_POLICY if negative else POLICY
    entries = [
        CpioEntry(FLAG, stat.S_IFREG | 0o400, f"{policy}\n".encode("ascii")),
        CpioEntry("user-audio", stat.S_IFDIR | 0o755),
        CpioEntry(CLIENT_ARCHIVE_PATH, stat.S_IFREG | 0o555, client_bytes),
        CpioEntry(WORKER_ARCHIVE_PATH, stat.S_IFREG | 0o555, witness_bytes),
    ]
    try:
        payload = gzip.compress(encode_cpio_newc(entries), mtime=0)
        with output.open("xb") as stream:
            stream.write(payload)
        output.chmod(0o400)
    except (InitramfsError, OSError) as exc:
        raise UserAudioError("audio_archive_failed") from exc
    return hashlib.sha256(client_bytes).hexdigest()


def boot_curated_user_audio(
    *,
    packages: Path,
    user_service_packages: Path,
    kernel_gzip: Path,
    work_dir: Path,
    mode: AudioMode = "routed",
    timeout: int = AUDIO_BOOT_TIMEOUT,
) -> CuratedUserAudioReport:
    """Run the opt-in isolated 768 MiB ARM64 QEMU user-audio proof."""
    negative = mode == "no-wireplumber"
    protocol = NEGATIVE_POLICY if negative else POLICY
    report: CuratedUserAudioReport = {
        "passed": False,
        "protocol": protocol,
        "mode": mode,
        "guest_ram_mib": 768,
        "client_sha256": None,
        "boot": None,
        "audio": None,
        "user_service_inputs_unchanged": False,
        "kernel_unchanged": False,
        "volume_byte_identical": False,
    }
    try:
        if mode not in ("routed", "no-wireplumber"):
            raise UserAudioError("audio_mode_invalid")
        work = private_work_dir(work_dir)
        verify_guest_source_bundle(REPO)
        user_payload = collect_user_service_payload(user_service_packages)
        kernel_before = _sha256_file(kernel_gzip)

        with TemporaryDirectory(prefix="user-audio-", dir=work) as tmp_str:
            tmp = Path(tmp_str)
            client_bytes = _compile_user_audio_client(tmp / "client-build")
            audio_fragment = tmp / "audio.cpio.gz"
            client_sha = ""
            challenge = ""
            raw_console = b""

            def pin_audio(witness: bytes) -> str:
                nonlocal client_sha
                client_sha = assemble_user_audio_fragment(
                    audio_fragment,
                    client_bytes=client_bytes,
                    witness_bytes=witness,
                    negative=negative,
                )
                return client_sha

            def assemble(
                selection: CuratedFixtureSelection,
                init: bytes,
                witness: bytes,
                nonce: str,
                output: Path,
            ) -> str:
                nonlocal challenge
                challenge = nonce
                base = output.with_name("base.cpio.gz")
                assemble_curated_boot_initramfs(
                    selection,
                    init_elf=init,
                    witness_elf=witness,
                    nonce=nonce,
                    output=base,
                    include_boot_services=True,
                    user_service_payload=user_payload,
                )
                with output.open("xb") as combined:
                    for archive in (base, audio_fragment):
                        with archive.open("rb") as stream:
                            shutil.copyfileobj(stream, combined)
                output.chmod(0o400)
                return _sha256_file(output)

            def run(
                command: list[str], fd: int, cwd: Path, run_timeout: int
            ) -> tuple[int | None, str | None, bytes]:
                nonlocal raw_console
                outcome = _default_runner(command, fd, cwd, run_timeout)
                raw_console = outcome[2]
                return outcome

            with prepare_curated_fixture(packages=packages, work_dir=work) as lease:
                boot = _run_curated_boot(
                    lease=lease,
                    kernel_gzip=kernel_gzip,
                    work_dir=work,
                    artifacts_builder=lambda selection, scratch: (
                        _build_trusted_guest_artifacts(
                            selection,
                            scratch=scratch,
                            user_audio_client=pin_audio,
                        )
                    ),
                    timeout=timeout,
                    runner=run,
                    initramfs_builder=assemble,
                    include_boot_services=True,
                    user_service_payload=user_payload,
                    user_graphics=False,
                    user_xr=False,
                )
            report["boot"] = boot
            report["client_sha256"] = client_sha or None
            report["volume_byte_identical"] = bool(boot["volume_byte_identical"])
            if boot["passed"]:
                context_sha = str(boot["context_sha256"])
                audio_evidence = parse_user_audio_console_evidence(
                    raw_console.decode("utf-8", errors="replace"),
                    expected_nonce=challenge,
                    expected_context=context_sha,
                    expected_client_sha256=client_sha,
                    negative=negative,
                )
                user_after = collect_user_service_payload(user_service_packages)
                if (
                    user_after != user_payload
                    or hashlib.sha256(user_after).hexdigest()
                    != USER_SERVICE_PAYLOAD_SHA256
                ):
                    raise UserAudioError("audio_user_inputs_changed")
                report["user_service_inputs_unchanged"] = True
                if _sha256_file(kernel_gzip) != kernel_before:
                    raise UserAudioError("audio_kernel_changed")
                report["kernel_unchanged"] = True
                report["audio"] = audio_evidence
                report["passed"] = True
            elif "error" in boot:
                report["error"] = boot["error"]
    except FixtureError as exc:
        report["error"] = exc.code
    except UserAudioContractError as exc:
        report["error"] = str(exc)
    except UserAudioError as exc:
        report["error"] = str(exc)
    except (ComposeError, OSError, subprocess.SubprocessError):
        report["error"] = "audio_fixture"
    return report


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="python3 -m frico_vm.curated_boot_user_audio",
        description=(
            "Opt-in authenticated ARM64 user-session PipeWire + WirePlumber "
            "proof on the curated FOSS Btrfs boot (fixed 768 MiB guest RAM)."
        ),
    )
    parser.add_argument("--packages", type=Path, required=True)
    parser.add_argument("--user-service-packages", type=Path, required=True)
    parser.add_argument("--kernel-gzip", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument(
        "--mode",
        choices=("routed", "no-wireplumber"),
        default="routed",
    )
    parser.add_argument("--timeout", type=int, default=AUDIO_BOOT_TIMEOUT)
    return parser.parse_args(list(argv) if argv is not None else None)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    mode: AudioMode = args.mode
    report = boot_curated_user_audio(
        packages=args.packages,
        user_service_packages=args.user_service_packages,
        kernel_gzip=args.kernel_gzip,
        work_dir=args.work_dir,
        mode=mode,
        timeout=args.timeout,
    )
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
