# SPDX-License-Identifier: MIT
"""Verify and boot the packaged ARM64 PAM, XR, and audio session."""

import argparse
from collections.abc import Generator
from contextlib import contextmanager
from importlib import import_module
import json
import os
from pathlib import Path
import stat
import subprocess

from ._native_disk_image import sealed_snapshot
from ._session_disk_image import open_session_disk
from .curated_boot_driver import (
    _ensure_repo_packages,
    _expected_boot_context,
    _expected_boot_services_digest,
    _verify_boot_evidence,
)
from .curated_boot_user_graphics import _read_frames
from .curated_boot_user_xr import _read_xr_audio
from .guest_compose import ComposeError, directory, regular_at, stamp
from .guest_gamescope import SmokeError
from .session_disk_manifest import (
    DISK_FILENAME,
    FRAME_VERIFIER,
    INITRD_LOAD,
    KERNEL_LOAD,
    MANIFEST_FILENAME,
    MANIFEST_MAX,
    SessionDiskError,
    SessionManifest,
    parse_manifest,
)
from .session_disk_serial import BOOT_TIMEOUT, run_session_serial


def _read_manifest(package: Path, manifest_sha256: str) -> SessionManifest:
    with directory(package) as parent:
        info = os.fstat(parent)
        if (
            info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) not in (0o700, 0o500)
            or set(os.listdir(parent)) != {DISK_FILENAME, MANIFEST_FILENAME}
        ):
            raise SessionDiskError("session_package_members")
        with regular_at(
            parent, MANIFEST_FILENAME, failure="session_manifest"
        ) as stream:
            before = stamp(stream)
            info = os.fstat(stream.fileno())
            if (
                info.st_uid != os.geteuid()
                or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o400
                or not 0 < info.st_size <= MANIFEST_MAX
            ):
                raise SessionDiskError("session_manifest_file")
            data = stream.read(MANIFEST_MAX + 1)
            if len(data) != info.st_size or stamp(stream) != before:
                raise SessionDiskError("session_manifest_changed")
    return parse_manifest(data, manifest_sha256)


def verify_session_disk(
    package: Path, *, manifest_sha256: str, firmware: Path
) -> SessionManifest:
    manifest = _read_manifest(package, manifest_sha256)
    with open_session_disk(
        package / DISK_FILENAME, firmware, pin=manifest.image
    ) as disk:
        disk.verify_unchanged()
    return manifest


@contextmanager
def _frame_verifier(
    path: Path, manifest: SessionManifest
) -> Generator[int, None, None]:
    # The curated proof already uses this Rust executable. At launch, require the
    # reviewed bytes instead of compiling a new verifier or trusting a PATH entry.
    from frico._engine import _open_trusted_executable

    with (
        _open_trusted_executable(path, FRAME_VERIFIER) as fd,
        os.fdopen(os.dup(fd), "rb") as source,
        sealed_snapshot(
            source,
            size=manifest.frame_verifier.size_bytes,
            sha256=manifest.frame_verifier.sha256,
        ) as verified,
    ):
        yield verified.fileno()


def boot_session_disk(
    package: Path,
    *,
    manifest_sha256: str,
    firmware: Path,
    frame_verifier: Path,
) -> dict[str, object]:
    manifest = _read_manifest(package, manifest_sha256)
    _ensure_repo_packages()
    from frico._engine import installed_engines, require_engine

    with installed_engines():
        require_engine()
    try:
        import_module("PIL.Image")
    except ImportError as exc:
        raise SessionDiskError("missing_pillow") from exc
    with (
        _frame_verifier(frame_verifier, manifest) as verifier,
        open_session_disk(
            package / DISK_FILENAME, firmware, pin=manifest.image
        ) as disk,
    ):
        try:
            serial = run_session_serial(
                disk.qemu_args(),
                pass_fds=disk.pass_fds,
                manifest=manifest,
            )
        finally:
            disk.verify_unchanged()

        context = _expected_boot_context(
            nonce=serial.nonce,
            volume_sha256=manifest.image.root.sha256,
            witness_sha256=manifest.witness_sha256,
        )
        error, result = _verify_boot_evidence(
            nonce=serial.nonce,
            expected_context=context,
            console=serial.console,
            require_services=True,
            require_user_services=True,
        )
        if error is not None or serial.exit_code != 0:
            raise SessionDiskError(f"session_guest_proof:{result}")
        frames = _read_frames(
            serial.console,
            nonce=serial.nonce,
            manifest=manifest.graphics_manifest_sha256,
            verifier=verifier,
        )
        services = _expected_boot_services_digest(context_sha256=context)
        user_services = _expected_boot_services_digest(
            context_sha256=context, user_services=True
        )
        xr, audio, av = _read_xr_audio(
            serial.console,
            nonce=serial.nonce,
            context=context,
            services_digest=services,
            user_services_digest=user_services,
            graphics_manifest=manifest.graphics_manifest_sha256,
            xr_manifest=manifest.xr_manifest_sha256,
            audio_client_sha=manifest.audio_client_sha256,
            audio_mode=manifest.mode,
        )

    return {
        "passed": True,
        "audio_mode": manifest.mode,
        "manifest_sha256": manifest_sha256,
        "disk_sha256": manifest.image.disk.sha256,
        "root_sha256": manifest.image.root.sha256,
        "nonce": serial.nonce,
        "context_sha256": context,
        "services_digest_sha256": services,
        "user_services_digest_sha256": user_services,
        "service_checks_verified": 14,
        "stock_pam_session_verified": True,
        "frames": frames,
        "xr": xr,
        "audio": audio,
        "av": av,
        "elapsed_seconds": round(serial.elapsed_seconds, 3),
        "timeout_seconds": BOOT_TIMEOUT,
        "firmware_load": {
            "fdt_start": f"{serial.fdt_range[0]:#010x}",
            "fdt_end": f"{serial.fdt_range[1]:#010x}",
            "kernel_start": f"{KERNEL_LOAD:#010x}",
            "kernel_resident_end": f"{KERNEL_LOAD + manifest.kernel_resident_bytes:#010x}",
            "initrd_start": f"{INITRD_LOAD:#010x}",
            "initrd_end": f"{INITRD_LOAD + manifest.image.initramfs.size_bytes:#010x}",
        },
        "clean_shutdown": True,
        "disk_byte_identical": True,
        "root_byte_identical": True,
        "boot_ready": False,
        "flashable_image": False,
        "pico4_hardware_booted": False,
        "suitable_for_device_deployment": False,
    }


def _cli(args: argparse.Namespace) -> int:
    try:
        if args.action == "build":
            from .session_disk_build import SessionBuildInputs, build_session_packages

            result: object = build_session_packages(
                SessionBuildInputs(
                    packages=args.packages,
                    user_service_packages=args.user_service_packages,
                    gamescope_packages=args.gamescope_packages,
                    lavapipe_packages=args.lavapipe_packages,
                    kernel_gzip=args.kernel_gzip,
                ),
                work_dir=args.work_dir,
                output=args.output,
                withheld_output=args.withheld_output,
                verifier_output=args.verifier_output,
            )
        else:
            if args.action == "boot":
                result = boot_session_disk(
                    args.disk_set,
                    manifest_sha256=args.manifest_sha256,
                    firmware=args.firmware,
                    frame_verifier=args.frame_verifier,
                )
            else:
                manifest = verify_session_disk(
                    args.disk_set,
                    manifest_sha256=args.manifest_sha256,
                    firmware=args.firmware,
                )
                result = {"verified": True, "manifest": json.loads(manifest.encode())}
    except (
        ComposeError,
        SmokeError,
        OSError,
        RuntimeError,
        ValueError,
        subprocess.SubprocessError,
    ) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}, sort_keys=True))
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


def configure_session_disk_cli(parser: argparse.ArgumentParser) -> None:
    actions = parser.add_subparsers(dest="action", required=True)
    build = actions.add_parser("build", allow_abbrev=False)
    for name in (
        "packages",
        "user-service-packages",
        "gamescope-packages",
        "lavapipe-packages",
        "kernel-gzip",
        "work-dir",
        "output",
        "verifier-output",
    ):
        build.add_argument(f"--{name}", required=True, type=Path)
    build.add_argument("--withheld-output", type=Path)
    build.set_defaults(func=_cli)
    for action in ("verify", "boot"):
        launch = actions.add_parser(action, allow_abbrev=False)
        launch.add_argument("--disk-set", required=True, type=Path)
        launch.add_argument("--manifest-sha256", required=True)
        launch.add_argument("--firmware", required=True, type=Path)
        if action == "boot":
            launch.add_argument("--frame-verifier", required=True, type=Path)
        launch.set_defaults(func=_cli)
