# SPDX-License-Identifier: MIT
"""Build one matched session from the curated lease and reviewed FOSS inputs."""

from collections.abc import Iterable
from dataclasses import dataclass
import gzip
import hashlib
import os
from pathlib import Path
import shutil
import struct
from tempfile import TemporaryDirectory
from typing import TypedDict

from ._session_disk_image import FilePin, build_session_disk
from ._stream_digest import sha256_stream
from .curated_boot_driver import (
    _build_trusted_guest_artifacts,
    _load_verified_static_elf,
    _unpack_pinned_kernel,
    assemble_curated_boot_initramfs,
)
from .curated_boot_fixture import prepare_curated_fixture
from .curated_boot_qemu import KERNEL_CMDLINE
from .curated_boot_user_audio import (
    AudioMode,
    _compile_user_audio_client,
    assemble_user_audio_fragment,
)
from .curated_boot_user_graphics import (
    _build,
    _elf,
    _graphics_archive,
    verify_graphics_readback,
)
from .curated_boot_user_services import collect_user_service_payload
from .curated_boot_user_xr import (
    _compile_client,
    _sha256_path,
    _verify_combined_readback,
    _xr_archive,
    verify_lavapipe_readback,
)
from .guest_compose_btrfs import private_work_dir
from .session_disk_manifest import (
    DISK_FILENAME,
    FRAME_VERIFIER,
    FRAME_VERIFIER_MAX,
    GUEST_RESERVE,
    INITRD_MAX,
    KERNEL_MAX,
    MANIFEST_FILENAME,
    MIB,
    RAM_BYTES,
    ROOT_BYTES,
    SessionDiskError,
    SessionManifest,
    parse_manifest,
)


@dataclass(frozen=True, slots=True)
class SessionBuildInputs:
    packages: Path
    user_service_packages: Path
    gamescope_packages: Path
    lavapipe_packages: Path
    kernel_gzip: Path


class BuildReceipt(TypedDict):
    manifest_sha256: str
    disk_sha256: str
    root_sha256: str
    initramfs_bytes: int
    unpacked_initramfs_bytes: int
    kernel_bytes: int
    kernel_resident_bytes: int


def _pin_file(path: Path) -> FilePin:
    with path.open("rb") as stream:
        return FilePin(
            os.fstat(stream.fileno()).st_size,
            sha256_stream(stream),
        )


def _kernel_resident(kernel: Path, pin: FilePin) -> int:
    with kernel.open("rb") as stream:
        header = stream.read(64)
    if len(header) != 64 or header[56:60] != b"ARM\x64":
        raise SessionDiskError("session_kernel_header")
    text_offset, resident = struct.unpack_from("<QQ", header, 8)
    if text_offset != 0 or not 64 <= pin.size_bytes <= resident <= KERNEL_MAX:
        raise SessionDiskError("session_kernel_span")
    return resident


def _unpacked_bytes(initramfs: Path, pin: FilePin, resident: int) -> int:
    if not 0 < pin.size_bytes <= INITRD_MAX:
        raise SessionDiskError("session_initramfs_span")
    bound = RAM_BYTES - GUEST_RESERVE - resident - pin.size_bytes
    size = 0
    with gzip.open(initramfs, "rb") as stream:
        while chunk := stream.read(MIB):
            size += len(chunk)
            if size > bound:
                raise SessionDiskError("session_initramfs_memory")
    return size


def _append_members(output: Path, parts: Iterable[Path]) -> None:
    with output.open("xb") as stream:
        for part in parts:
            with part.open("rb") as payload:
                shutil.copyfileobj(payload, stream)
    output.chmod(0o400)


def _copy_root(fd: int, expected_sha256: str, output: Path) -> FilePin:
    with os.fdopen(os.dup(fd), "rb") as root, output.open("xb") as stream:
        root.seek(0)
        shutil.copyfileobj(root, stream)
    output.chmod(0o400)
    pin = _pin_file(output)
    if pin != FilePin(ROOT_BYTES, expected_sha256):
        raise SessionDiskError("session_root_copy")
    return pin


def _new_path(path: Path) -> Path:
    parent = private_work_dir(path.parent)
    absolute = parent / path.name
    if not path.name or os.path.lexists(absolute):
        raise SessionDiskError("session_build_destination")
    return absolute


def _write_manifest(output: Path, manifest: SessionManifest) -> str:
    data = manifest.encode()
    pin = hashlib.sha256(data).hexdigest()
    parse_manifest(data, pin)
    with (output / MANIFEST_FILENAME).open("xb") as stream:
        stream.write(data)
    (output / MANIFEST_FILENAME).chmod(0o400)
    return pin


def build_session_packages(
    inputs: SessionBuildInputs,
    *,
    work_dir: Path,
    output: Path,
    withheld_output: Path | None,
    verifier_output: Path,
) -> dict[AudioMode, BuildReceipt]:
    """Build the routed disk and optionally one control from the very same root."""
    work = private_work_dir(work_dir)
    destinations: dict[AudioMode, Path] = {"routed": _new_path(output)}
    if withheld_output is not None:
        destinations["no-wireplumber"] = _new_path(withheld_output)
    verifier_output = _new_path(verifier_output)
    if (
        verifier_output.name != FRAME_VERIFIER
        or len({*destinations.values(), verifier_output}) != len(destinations) + 1
    ):
        raise SessionDiskError("session_build_destination")

    created: list[Path] = []
    try:
        return _build_packages(inputs, work, destinations, verifier_output, created)
    except BaseException:
        for path in reversed(created):
            if path == verifier_output:
                path.unlink()
            else:
                shutil.rmtree(path)
        raise


def _build_packages(
    inputs: SessionBuildInputs,
    work: Path,
    destinations: dict[AudioMode, Path],
    verifier_output: Path,
    created: list[Path],
) -> dict[AudioMode, BuildReceipt]:
    receipts: dict[AudioMode, BuildReceipt] = {}
    with TemporaryDirectory(prefix="session-build-", dir=work) as folder:
        scratch = Path(folder)
        kernel = scratch / "Image"
        kernel_before = _sha256_path(inputs.kernel_gzip)
        _unpack_pinned_kernel(inputs.kernel_gzip, kernel)
        kernel_pin = _pin_file(kernel)
        resident = _kernel_resident(kernel, kernel_pin)
        arm64 = _build(scratch, arm64=True)
        gfx_client = _elf(arm64, "user-gamescope-client")
        gfx_launcher = _elf(arm64, "user-gamescope-exec")
        verifier = _build(scratch, arm64=False) / FRAME_VERIFIER
        verifier_pin = _pin_file(verifier)
        if not 0 < verifier_pin.size_bytes <= FRAME_VERIFIER_MAX:
            raise SessionDiskError("session_frame_verifier")
        xr_client = _compile_client(scratch, audio_barrier=True)
        audio_client = _compile_user_audio_client(scratch / "audio-client")
        user_payload = collect_user_service_payload(inputs.user_service_packages)
        root = scratch / "root.btrfs"
        base = scratch / "base.cpio.gz"
        graphics = scratch / "graphics.cpio.gz"
        xr = scratch / "xr.cpio.gz"
        audio = scratch / "audio.cpio.gz"
        gfx_pin = xr_pin = audio_pin = ""

        def pin_graphics(witness: bytes) -> str:
            nonlocal gfx_pin
            gfx_pin = _graphics_archive(
                graphics, inputs.gamescope_packages, gfx_client, gfx_launcher, witness
            )
            return gfx_pin

        def pin_xr(_witness: bytes) -> str:
            nonlocal xr_pin
            xr_pin = _xr_archive(
                xr, inputs.lavapipe_packages, xr_client, include_audio_marker=True
            )
            return xr_pin

        def pin_audio(witness: bytes) -> str:
            nonlocal audio_pin
            audio_pin = assemble_user_audio_fragment(
                audio, client_bytes=audio_client, witness_bytes=witness, negative=False
            )
            return audio_pin

        with (
            prepare_curated_fixture(packages=inputs.packages, work_dir=work) as lease,
            lease.borrow() as selection,
        ):
            artifacts = _build_trusted_guest_artifacts(
                selection,
                scratch=scratch,
                user_graphics_manifest=pin_graphics,
                user_xr_manifest=pin_xr,
                user_audio_client=pin_audio,
                user_xr_audio=True,
                session_disk=True,
            )
            witness = _load_verified_static_elf(
                artifacts.witness_elf, artifacts.witness_sha256
            )
            assemble_curated_boot_initramfs(
                selection,
                init_elf=_load_verified_static_elf(
                    artifacts.init_elf, artifacts.init_sha256
                ),
                witness_elf=witness,
                nonce=None,
                output=base,
                include_boot_services=True,
                user_service_payload=user_payload,
                session_disk=True,
            )
            root_pin = _copy_root(selection.volume.fd, selection.volume.sha256, root)

        verify_graphics_readback(inputs.gamescope_packages)
        verify_lavapipe_readback(inputs.lavapipe_packages)
        _verify_combined_readback(
            user_service_packages=inputs.user_service_packages,
            user_payload=user_payload,
            kernel_gzip=inputs.kernel_gzip,
            kernel_before=kernel_before,
        )
        for mode, destination in destinations.items():
            audio_part = audio
            if mode == "no-wireplumber":
                audio_part = scratch / "withheld.cpio.gz"
                withheld_pin = assemble_user_audio_fragment(
                    audio_part,
                    client_bytes=audio_client,
                    witness_bytes=witness,
                    negative=True,
                )
                if withheld_pin != audio_pin:
                    raise SessionDiskError("session_control_audio_pin")
            initramfs = scratch / f"{mode}.cpio.gz"
            _append_members(initramfs, (base, graphics, xr, audio_part))
            initramfs_pin = _pin_file(initramfs)
            unpacked = _unpacked_bytes(initramfs, initramfs_pin, resident)
            destination.mkdir(mode=0o700)
            created.append(destination)
            disk_path = destination / DISK_FILENAME
            image = build_session_disk(
                disk_path,
                kernel=kernel,
                kernel_pin=kernel_pin,
                initramfs=initramfs,
                initramfs_pin=initramfs_pin,
                root=root,
                root_pin=root_pin,
                bootargs=KERNEL_CMDLINE,
            )
            disk_path.chmod(0o400)
            manifest_sha = _write_manifest(
                destination,
                SessionManifest(
                    mode=mode,
                    image=image,
                    witness_sha256=artifacts.witness_sha256,
                    graphics_manifest_sha256=gfx_pin,
                    xr_manifest_sha256=xr_pin,
                    audio_client_sha256=audio_pin,
                    frame_verifier=verifier_pin,
                    kernel_resident_bytes=resident,
                    unpacked_initramfs_bytes=unpacked,
                ),
            )
            receipts[mode] = {
                "manifest_sha256": manifest_sha,
                "disk_sha256": image.disk.sha256,
                "root_sha256": root_pin.sha256,
                "initramfs_bytes": initramfs_pin.size_bytes,
                "unpacked_initramfs_bytes": unpacked,
                "kernel_bytes": kernel_pin.size_bytes,
                "kernel_resident_bytes": resident,
            }
            initramfs.unlink()
        with verifier_output.open("xb") as output_file:
            created.append(verifier_output)
            with verifier.open("rb") as source:
                shutil.copyfileobj(source, output_file)
        verifier_output.chmod(0o500)
        if _pin_file(verifier_output) != verifier_pin:
            raise SessionDiskError("session_frame_verifier")
    return receipts
