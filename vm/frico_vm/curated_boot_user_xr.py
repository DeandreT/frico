# SPDX-License-Identifier: MIT
"""Opt-in integrated Monado OpenXR + Gamescope proof on curated ARM64 boot."""

from __future__ import annotations

import argparse
from collections.abc import Sequence
import gzip
import hashlib
import importlib
from io import BytesIO
import json
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import ModuleType
from typing import Final, TypedDict

from ._static_elf import StaticElfRefusal, StaticElfUnavailable
from ._stream_digest import sha256_stream
from ._user_audio_contract import (
    NEGATIVE_POLICY as AUDIO_NEGATIVE_POLICY,
)
from ._user_audio_contract import (
    POLICY as AUDIO_POLICY,
)
from ._user_audio_contract import (
    USER_UNIT_NAME as AUDIO_USER_UNIT_NAME,
)
from ._user_audio_contract import (
    UserAudioContractError,
    UserAudioEvidence,
    _is_lower_hex,
    parse_user_audio_console_evidence,
)
from ._user_gamescope_packages import verify_graphics_readback
from .curated_boot_driver import (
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
from .curated_boot_user_audio import (
    AudioMode,
    UserAudioError,
    _compile_user_audio_client,
    assemble_user_audio_fragment,
)
from .curated_boot_user_graphics import (
    POLICY as GRAPHICS_POLICY,
)
from .curated_boot_user_graphics import (
    _build,
    _elf,
    _FrameVerdictError,
    _graphics_archive,
    _read_frames,
)
from .curated_boot_user_services import (
    USER_SERVICE_PAYLOAD_SHA256,
    collect_user_service_payload,
)
from .guest_compose import ComposeError
from .guest_compose_btrfs import private_work_dir
from .guest_gamescope import REPO, Initrd, SmokeError
from .guest_xr import (
    LAVAPIPE_MEMBERS,
    GuestXRError,
    _lavapipe_payload,
    _verify_archive,
)
from .initramfs import InitramfsError
from .manifest import ManifestError, resolve_input_file, validate_aarch64_elf_bytes

POLICY = "foss-compose-user-xr-v1"
AV_POLICY: Final[str] = "foss-compose-user-xr-audio-v1"
AV_FLAG: Final[str] = "boot-user-xr-audio"
AV_FLAG_BYTES: Final[bytes] = b"foss-compose-user-xr-audio-v1\n"
PREFIX = "user-xr"
XR_BOOT_TIMEOUT = 330
XR_AUDIO_BOOT_TIMEOUT: Final[int] = 360
XR_AUDIO_COMPILE_TIMEOUT: Final[int] = 120
JSON_LIMIT = 32 * 1024
_CLIENT_MAX_BYTES = 2 * 1024 * 1024
_LVP_MANIFEST = REPO / "graphics/manifests/holo_core_arm64_lavapipe.json"
_LVP_GUEST_LIB = "/run/frico-xr/lvp/libvulkan_lvp.so"
_EXPECTED_LVP_FILES = frozenset(
    {
        *(
            f"lvp/{soname}"
            for specs in LAVAPIPE_MEMBERS.values()
            for _, soname, _ in specs
        ),
        "lvp/lvp_icd.aarch64.json",
    }
)


class _XrSummary(TypedDict):
    client_report_sha256: str
    runtime_name: str
    system_name: str
    vulkan_device_name: str
    vulkan_device_type: str
    swapchain_format_selected: str
    swapchains_created: int
    rendered_frames_submitted: int
    session_states: list[str]
    recommended_view_size: list[int]
    eye_pixel_fnv1a: list[list[str]]


class _AvSummary(TypedDict):
    protocol: str
    mode: AudioMode
    audio_protocol: str
    graphics_manifest_sha256: str
    xr_manifest_sha256: str
    audio_client_sha256: str


def _sha256_path(path: Path) -> str:
    with path.open("rb") as stream:
        return sha256_stream(stream)


def _boot_timeout(audio_mode: AudioMode | None) -> int:
    return XR_BOOT_TIMEOUT if audio_mode is None else XR_AUDIO_BOOT_TIMEOUT


def _initial_report(audio_mode: AudioMode | None) -> dict[str, object]:
    report: dict[str, object] = {
        "passed": False,
        "xr_protocol": POLICY,
        "graphics_protocol": GRAPHICS_POLICY,
        "target_unit_activation_allowed": False,
        "diagnostic_monado_executable": "/usr/bin/monado-service",
        "diagnostic_monado_unit": "frico-user-monado.service",
        "diagnostic_client_unit": "frico-user-xr-client.service",
        "software_only": True,
        "hardware_tested": False,
        "visible_headset_output": False,
        "steam_tested": False,
    }
    if audio_mode is not None:
        report["av_protocol"] = AV_POLICY
        report["audio_protocol"] = (
            AUDIO_NEGATIVE_POLICY if audio_mode == "no-wireplumber" else AUDIO_POLICY
        )
        report["audio_mode"] = audio_mode
        report["diagnostic_audio_unit"] = AUDIO_USER_UNIT_NAME
    return report


def _stereo_frame_module() -> ModuleType:
    driver_root = str(REPO / "xr/driver")
    if driver_root not in sys.path:
        sys.path.insert(0, driver_root)
    return importlib.import_module("frico_xr_driver.stereo_frame")


def _require_real_dir(path: Path, reason: str) -> None:
    try:
        st = path.lstat()
    except OSError:
        raise SmokeError(reason) from None
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SmokeError(reason)


def _lavapipe_entries(inputs: Path) -> list[tuple[str, int, bytes]]:
    _require_real_dir(inputs, "xr_lavapipe_inputs")
    try:
        entries, _ = _lavapipe_payload(inputs)
    except (GuestXRError, InitramfsError, ManifestError, OSError, ValueError):
        raise SmokeError("xr_lavapipe_inputs") from None
    projected: list[tuple[str, int, bytes]] = []
    seen: set[str] = set()
    for entry in entries:
        if entry.path == "payload/lvp_icd.aarch64.json":
            try:
                metadata = json.loads(entry.data.decode("utf-8"))
                metadata["ICD"]["library_path"] = _LVP_GUEST_LIB
                data = (json.dumps(metadata, sort_keys=True) + "\n").encode("utf-8")
            except (UnicodeDecodeError, json.JSONDecodeError, KeyError, TypeError):
                raise SmokeError("xr_lavapipe_inputs") from None
            rel = "lvp/lvp_icd.aarch64.json"
        elif entry.path.startswith("payload/lib/"):
            name = Path(entry.path).name
            if not name or "/" in name:
                raise SmokeError("xr_lavapipe_inputs")
            rel = f"lvp/{name}"
            data = entry.data
        else:
            raise SmokeError("xr_lavapipe_inputs")
        if rel in seen:
            raise SmokeError("xr_lavapipe_inputs")
        seen.add(rel)
        projected.append((rel, stat.S_IFREG | 0o644, data))
    if seen != _EXPECTED_LVP_FILES:
        raise SmokeError("xr_lavapipe_inputs")
    return projected


def verify_lavapipe_readback(inputs: Path) -> None:
    """Re-verify every pinned Holo Core Lavapipe archive after the guest exits."""
    _require_real_dir(inputs, "xr_lavapipe_inputs")
    pins = {p["name"]: p for p in json.loads(_LVP_MANIFEST.read_bytes())["packages"]}
    for package in LAVAPIPE_MEMBERS:
        pin = pins[package]
        archive = resolve_input_file(
            inputs, pin["filename"], ("holo", "packages", pin["repo"])
        )
        if archive is None:
            raise SmokeError("xr_lavapipe_inputs")
        try:
            with _verify_archive(archive, pin["size"], pin["sha256"]):
                pass
        except (GuestXRError, OSError):
            raise SmokeError("xr_lavapipe_inputs") from None


def _compile_client(scratch: Path, *, audio_barrier: bool = False) -> bytes:
    if type(audio_barrier) is not bool:
        raise SmokeError("xr_client_build")
    stereo_frame = _stereo_frame_module()
    output_bin = scratch / "stereo-frame"
    try:
        if audio_barrier:
            stereo_frame.compile_stereo_frame_client(
                output_bin,
                work_dir=scratch,
                visible_capture=False,
                audio_barrier=True,
                timeout_seconds=XR_AUDIO_COMPILE_TIMEOUT,
            )
        else:
            stereo_frame.compile_stereo_frame_client(
                output_bin,
                work_dir=scratch,
                visible_capture=False,
            )
        with output_bin.open("rb") as stream:
            raw = stream.read(_CLIENT_MAX_BYTES + 1)
        if not 0 < len(raw) <= _CLIENT_MAX_BYTES:
            raise SmokeError("xr_client_build")
        validate_aarch64_elf_bytes(raw, "stereo-frame")
    except (
        ManifestError,
        OSError,
        RuntimeError,
        subprocess.SubprocessError,
        TypeError,
    ):
        raise SmokeError("xr_client_build") from None
    return raw


def _xr_archive(
    output: Path,
    lavapipe_inputs: Path,
    client: bytes,
    *,
    include_audio_marker: bool = False,
) -> str:
    """Build the independent gzip/newc fragment for the read-only RAM XR subtree."""
    if (
        type(include_audio_marker) is not bool
        or not 0 < len(client) <= _CLIENT_MAX_BYTES
    ):
        raise SmokeError("xr_client_build")
    try:
        validate_aarch64_elf_bytes(client, "stereo-frame")
    except ManifestError:
        raise SmokeError("xr_client_build") from None

    lvp_entries = _lavapipe_entries(lavapipe_inputs)
    rows: list[str] = []
    with (
        output.open("xb") as image,
        gzip.GzipFile(
            filename="", mode="wb", fileobj=image, compresslevel=3, mtime=0
        ) as member,
    ):
        initrd = Initrd(member)
        initrd.file("boot-user-xr", f"{POLICY}\n".encode(), 0o400)
        if include_audio_marker:
            initrd.file(AV_FLAG, AV_FLAG_BYTES, 0o400)
        initrd.file(f"{PREFIX}/bin/stereo-frame", client, 0o755)
        rows.append(
            f"bin/stereo-frame\tf\t0755\t{len(client)}\t"
            f"{hashlib.sha256(client).hexdigest()}\n"
        )
        for rel, mode, data in lvp_entries:
            initrd.put(f"{PREFIX}/{rel}", mode, BytesIO(data), len(data))
            sha = hashlib.sha256(data).hexdigest()
            rows.append(f"{rel}\tf\t{mode & 0o7777:04o}\t{len(data)}\t{sha}\n")
        rows.extend(
            f"{name.removeprefix(PREFIX + '/')}\td\t0755\n"
            for name, mode in initrd.entries.items()
            if name.startswith(PREFIX + "/") and stat.S_ISDIR(mode)
        )
        manifest = "".join(sorted(rows)).encode()
        initrd.file("user-xr-manifest", manifest, 0o400)
        initrd.put("TRAILER!!!", 0)
    output.chmod(0o400)
    return hashlib.sha256(manifest).hexdigest()


def _extract_xr_summary(
    lines: list[bytes],
    *,
    nonce: str,
    context: str,
    graphics_manifest: str,
    xr_manifest: str,
) -> tuple[_XrSummary, int, int]:
    handoff_line = f"FRICO_COMPOSE_BOOT {nonce} handoff {context}".encode()
    gfx_header = (
        f"FRICO_USER_GRAPHICS {nonce} {GRAPHICS_POLICY} {context} {graphics_manifest}"
    ).encode()
    xr_header = f"FRICO_USER_XR {nonce} {POLICY} {context} {xr_manifest}".encode()
    pass_line = f"FRICO_COMPOSE_BOOT {nonce} pass {context}".encode()

    headers = [i for i, line in enumerate(lines) if b"FRICO_USER_XR " in line]
    if len(headers) != 1:
        raise SmokeError("xr_evidence")
    start = index = headers[0]
    if lines[start] != xr_header:
        raise SmokeError("xr_context")

    handoff_indices = [
        i for i, line in enumerate(lines[:start]) if line == handoff_line
    ]
    gfx_indices = [i for i, line in enumerate(lines[:start]) if line == gfx_header]
    gfx_ends = [
        i for i, line in enumerate(lines[:start]) if line == b"FRICO_USER_GRAPHICS_END"
    ]
    if (
        len(handoff_indices) != 1
        or len(gfx_indices) != 1
        or len(gfx_ends) != 2
        or not (handoff_indices[0] < gfx_indices[0] < gfx_ends[0] < gfx_ends[1] < start)
    ):
        raise SmokeError("xr_context")

    index += 1
    if index >= len(lines):
        raise SmokeError("xr_evidence")
    fields = lines[index].split(b" ")
    if (
        len(fields) != 3
        or fields[0] != b"FRICO_USER_XR_REPORT"
        or not fields[1].isdigit()
        or len(fields[1]) > 5
    ):
        raise SmokeError("xr_evidence")
    size = int(fields[1])
    if not 0 < size <= JSON_LIMIT or fields[1] != str(size).encode():
        raise SmokeError("xr_evidence")
    rows = (size + 63) // 64
    index += 1
    packet = lines[index : index + rows]
    if len(packet) != rows or any(len(line) != 128 for line in packet[:-1]):
        raise SmokeError("xr_evidence")
    encoded = b"".join(packet)
    index += rows
    if (
        index >= len(lines)
        or lines[index] != b"FRICO_USER_XR_END"
        or len(encoded) != 2 * size
    ):
        raise SmokeError("xr_evidence")
    try:
        raw_report = bytes.fromhex(encoded.decode("ascii"))
    except ValueError:
        raise SmokeError("xr_evidence") from None
    report_sha = hashlib.sha256(raw_report).hexdigest()
    if raw_report.hex().encode() != encoded or report_sha.encode() != fields[2]:
        raise SmokeError("xr_evidence")

    if any(b"FRICO_USER_XR" in line for line in (*lines[:start], *lines[index + 1 :])):
        raise SmokeError("xr_evidence")
    if pass_line not in lines[index + 1 :]:
        raise SmokeError("xr_context")

    try:
        parsed = json.loads(raw_report.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SmokeError("xr_evidence") from None
    if not isinstance(parsed, dict):
        raise SmokeError("xr_evidence")

    stereo_frame = _stereo_frame_module()
    ok, _errors, summary = stereo_frame.evaluate_stereo_frame_outcome(
        case_name="stereo_vulkan_render",
        socket_ready=True,
        rc=0,
        report=parsed,
        service_log="",
        client_stderr="",
        expected_frames=2,
    )
    if not ok or summary.get("rendered_frames_submitted") != 2:
        raise SmokeError("xr_stereo_verdict")

    frames = parsed["frames"]
    eye_hashes = [
        [str(frame["left_eye"]["pixel_fnv1a"]), str(frame["right_eye"]["pixel_fnv1a"])]
        for frame in frames
    ]
    return (
        {
            "client_report_sha256": report_sha,
            "runtime_name": str(summary["runtime_name"]),
            "system_name": str(summary["system_name"]),
            "vulkan_device_name": str(summary["vulkan_device_name"]),
            "vulkan_device_type": str(summary["vulkan_device_type"]),
            "swapchain_format_selected": str(summary["swapchain_format_selected"]),
            "swapchains_created": int(summary["swapchains_created"]),
            "rendered_frames_submitted": int(summary["rendered_frames_submitted"]),
            "session_states": [str(state) for state in summary["session_states"]],
            "recommended_view_size": [int(v) for v in parsed["recommended_view_size"]],
            "eye_pixel_fnv1a": eye_hashes,
        },
        start,
        index,
    )


def _read_xr(
    console: bytes,
    *,
    nonce: str,
    context: str,
    graphics_manifest: str,
    xr_manifest: str,
) -> _XrSummary:
    lines = console.splitlines()
    if any(b"FRICO_USER_AUDIO" in line or b"FRICO_USER_AV" in line for line in lines):
        raise SmokeError("xr_evidence")
    summary, _, _ = _extract_xr_summary(
        lines,
        nonce=nonce,
        context=context,
        graphics_manifest=graphics_manifest,
        xr_manifest=xr_manifest,
    )
    return summary


def _read_xr_audio(
    console: bytes,
    *,
    nonce: str,
    context: str,
    services_digest: str,
    user_services_digest: str,
    graphics_manifest: str,
    xr_manifest: str,
    audio_client_sha: str,
    audio_mode: AudioMode,
) -> tuple[_XrSummary, UserAudioEvidence, _AvSummary]:
    if (
        audio_mode not in ("routed", "no-wireplumber")
        or not _is_lower_hex(nonce, 32)
        or not _is_lower_hex(context, 64)
        or not _is_lower_hex(services_digest, 64)
        or not _is_lower_hex(user_services_digest, 64)
        or not _is_lower_hex(graphics_manifest, 64)
        or not _is_lower_hex(xr_manifest, 64)
        or not _is_lower_hex(audio_client_sha, 64)
    ):
        raise SmokeError("xr_audio_context")

    lines = console.splitlines()
    handoff_line = f"FRICO_COMPOSE_BOOT {nonce} handoff {context}".encode("ascii")
    services_line = f"FRICO_COMPOSE_BOOT {nonce} services {services_digest}".encode(
        "ascii"
    )
    user_services_line = (
        f"FRICO_COMPOSE_BOOT {nonce} user-services {user_services_digest}"
    ).encode("ascii")
    pass_line = f"FRICO_COMPOSE_BOOT {nonce} pass {context}".encode("ascii")

    boot_markers = [
        (i, line) for i, line in enumerate(lines) if b"FRICO_COMPOSE_BOOT" in line
    ]
    if [line for _, line in boot_markers] != [
        handoff_line,
        services_line,
        user_services_line,
        pass_line,
    ]:
        raise SmokeError("xr_audio_context")
    handoff_idx, services_idx, user_services_idx, pass_idx = (
        i for i, _ in boot_markers
    )

    gfx_header = (
        f"FRICO_USER_GRAPHICS {nonce} {GRAPHICS_POLICY} {context} {graphics_manifest}"
    ).encode("ascii")
    gfx_markers = [
        (i, line) for i, line in enumerate(lines) if b"FRICO_USER_GRAPHICS" in line
    ]
    if (
        len(gfx_markers) != 5
        or gfx_markers[0][1] != gfx_header
        or not gfx_markers[1][1].startswith(b"FRICO_USER_GRAPHICS_FRAME ")
        or gfx_markers[2][1] != b"FRICO_USER_GRAPHICS_END"
        or not gfx_markers[3][1].startswith(b"FRICO_USER_GRAPHICS_FRAME ")
        or gfx_markers[4][1] != b"FRICO_USER_GRAPHICS_END"
        or not (
            handoff_idx
            < services_idx
            < user_services_idx
            < gfx_markers[0][0]
            < gfx_markers[2][0]
            < gfx_markers[4][0]
        )
    ):
        raise SmokeError("xr_audio_context")
    gfx_end_1 = gfx_markers[4][0]

    xr_summary, xr_start, xr_end = _extract_xr_summary(
        lines,
        nonce=nonce,
        context=context,
        graphics_manifest=graphics_manifest,
        xr_manifest=xr_manifest,
    )
    if not (gfx_end_1 < xr_start < xr_end):
        raise SmokeError("xr_audio_context")

    negative = audio_mode == "no-wireplumber"
    audio_policy = AUDIO_NEGATIVE_POLICY if negative else AUDIO_POLICY
    audio_header = (
        f"FRICO_USER_AUDIO {nonce} {audio_policy} {context} {audio_client_sha}"
    ).encode("ascii")
    audio_markers = [
        (i, line) for i, line in enumerate(lines) if b"FRICO_USER_AUDIO" in line
    ]
    if len(audio_markers) != 2:
        raise SmokeError("xr_audio_evidence")
    (audio_start, audio_start_line), (audio_end, audio_end_line) = audio_markers
    if (
        audio_start_line != audio_header
        or audio_end_line != b"FRICO_USER_AUDIO_END"
        or not (xr_end < audio_start < audio_end)
    ):
        raise SmokeError("xr_audio_context")

    av_line = (
        f"FRICO_USER_AV {nonce} {AV_POLICY} {context} "
        f"{graphics_manifest} {xr_manifest} {audio_client_sha} {audio_mode}"
    ).encode("ascii")
    av_markers = [(i, line) for i, line in enumerate(lines) if b"FRICO_USER_AV" in line]
    if len(av_markers) != 1:
        raise SmokeError("xr_audio_evidence")
    av_idx, actual_av = av_markers[0]
    if actual_av != av_line or not (audio_end < av_idx < pass_idx):
        raise SmokeError("xr_audio_context")

    try:
        audio_block = (
            b"\n".join(lines[audio_start : audio_end + 1]).decode("utf-8") + "\n"
        )
    except UnicodeDecodeError:
        raise SmokeError("xr_audio_evidence") from None
    audio_evidence = parse_user_audio_console_evidence(
        audio_block,
        expected_nonce=nonce,
        expected_context=context,
        expected_client_sha256=audio_client_sha,
        negative=negative,
    )
    av_summary: _AvSummary = {
        "protocol": AV_POLICY,
        "mode": audio_mode,
        "audio_protocol": audio_policy,
        "graphics_manifest_sha256": graphics_manifest,
        "xr_manifest_sha256": xr_manifest,
        "audio_client_sha256": audio_client_sha,
    }
    return xr_summary, audio_evidence, av_summary


def _verify_combined_readback(
    *,
    user_service_packages: Path,
    user_payload: bytes,
    kernel_gzip: Path,
    kernel_before: str,
) -> None:
    payload_after = collect_user_service_payload(user_service_packages)
    if (
        payload_after != user_payload
        or hashlib.sha256(payload_after).hexdigest() != USER_SERVICE_PAYLOAD_SHA256
    ):
        raise UserAudioError("audio_user_inputs_changed")
    if _sha256_path(kernel_gzip) != kernel_before:
        raise UserAudioError("audio_kernel_changed")


def _parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--packages", type=Path, required=True)
    parser.add_argument("--user-service-packages", type=Path, required=True)
    parser.add_argument("--gamescope-packages", type=Path, required=True)
    parser.add_argument("--lavapipe-packages", type=Path, required=True)
    parser.add_argument("--kernel-gzip", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument(
        "--audio-mode",
        choices=("routed", "no-wireplumber"),
        default=None,
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    _ensure_repo_packages()
    from frico_system.package_projection import ArchiveError

    args = _parse_args(argv)
    audio_mode: AudioMode | None = args.audio_mode
    combined = audio_mode is not None
    report = _initial_report(audio_mode)
    try:
        importlib.import_module("PIL.Image")
    except ImportError:
        report["error"] = "missing_pillow"
        print(json.dumps(report, sort_keys=True))
        return 1
    try:
        work = private_work_dir(args.work_dir)
        verify_guest_source_bundle()
        with TemporaryDirectory(prefix="curated-xr-", dir=work) as temp:
            scratch = Path(temp)
            arm64 = _build(scratch, arm64=True)
            gfx_client = _elf(arm64, "user-gamescope-client")
            gfx_launcher = _elf(arm64, "user-gamescope-exec")
            verifier = _build(scratch, arm64=False) / "user-gamescope-frames"
            xr_client = _compile_client(scratch, audio_barrier=combined)
            audio_client = (
                _compile_user_audio_client(scratch / "audio-client")
                if combined
                else None
            )
            payload = collect_user_service_payload(args.user_service_packages)
            kernel_before = _sha256_path(args.kernel_gzip) if combined else ""
            raw_console = b""
            gfx_manifest = ""
            xr_manifest = ""
            audio_client_sha = ""
            challenge = ""
            gfx_fragment = scratch / "graphics.cpio.gz"
            xr_fragment = scratch / "xr.cpio.gz"
            audio_fragment = scratch / "audio.cpio.gz"

            def pin_graphics(witness: bytes) -> str:
                nonlocal gfx_manifest
                gfx_manifest = _graphics_archive(
                    gfx_fragment,
                    args.gamescope_packages,
                    gfx_client,
                    gfx_launcher,
                    witness,
                )
                return gfx_manifest

            def pin_xr(_witness: bytes) -> str:
                nonlocal xr_manifest
                xr_manifest = _xr_archive(
                    xr_fragment,
                    args.lavapipe_packages,
                    xr_client,
                    include_audio_marker=combined,
                )
                return xr_manifest

            def pin_audio(witness: bytes) -> str:
                nonlocal audio_client_sha
                if audio_client is None:
                    raise UserAudioError("audio_client_invalid")
                audio_client_sha = assemble_user_audio_fragment(
                    audio_fragment,
                    client_bytes=audio_client,
                    witness_bytes=witness,
                    negative=audio_mode == "no-wireplumber",
                )
                return audio_client_sha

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
                    user_service_payload=payload,
                )
                archives: tuple[Path, ...] = (
                    (base, gfx_fragment, xr_fragment, audio_fragment)
                    if combined
                    else (base, gfx_fragment, xr_fragment)
                )
                with output.open("xb") as combined_image:
                    for archive in archives:
                        with archive.open("rb") as stream:
                            shutil.copyfileobj(stream, combined_image)
                output.chmod(0o400)
                with output.open("rb") as image:
                    return sha256_stream(image)

            def run(
                command: list[str], fd: int, cwd: Path, timeout: int
            ) -> tuple[int | None, str | None, bytes]:
                nonlocal raw_console
                outcome = _default_runner(command, fd, cwd, timeout)
                raw_console = outcome[2]
                return outcome

            with prepare_curated_fixture(
                packages=args.packages, work_dir=work
            ) as lease:
                boot = _run_curated_boot(
                    lease=lease,
                    kernel_gzip=args.kernel_gzip,
                    work_dir=work,
                    artifacts_builder=lambda selection, tmp: (
                        _build_trusted_guest_artifacts(
                            selection,
                            scratch=tmp,
                            user_graphics_manifest=pin_graphics,
                            user_xr_manifest=pin_xr,
                            user_audio_client=pin_audio if combined else None,
                            user_xr_audio=combined,
                        )
                    ),
                    timeout=_boot_timeout(audio_mode),
                    runner=run,
                    initramfs_builder=assemble,
                    include_boot_services=True,
                    user_service_payload=payload,
                    user_graphics=True,
                    user_xr=True,
                )
            report["boot"] = boot
            if boot["passed"]:
                context_sha = str(boot["context_sha256"])
                frames = _read_frames(
                    raw_console,
                    nonce=challenge,
                    manifest=gfx_manifest,
                    verifier=verifier,
                )
                if audio_mode is None:
                    xr_summary = _read_xr(
                        raw_console,
                        nonce=challenge,
                        context=context_sha,
                        graphics_manifest=gfx_manifest,
                        xr_manifest=xr_manifest,
                    )
                    verify_graphics_readback(args.gamescope_packages)
                    verify_lavapipe_readback(args.lavapipe_packages)
                    report["frames"] = frames
                    report["xr"] = xr_summary
                    report["graphics_manifest_sha256"] = gfx_manifest
                    report["xr_manifest_sha256"] = xr_manifest
                    report["graphics_inputs_unchanged"] = True
                    report["lavapipe_inputs_unchanged"] = True
                else:
                    xr_summary, audio_summary, av_summary = _read_xr_audio(
                        raw_console,
                        nonce=challenge,
                        context=context_sha,
                        services_digest=str(boot.get("services_digest_sha256", "")),
                        user_services_digest=str(
                            boot.get("user_services_digest_sha256", "")
                        ),
                        graphics_manifest=gfx_manifest,
                        xr_manifest=xr_manifest,
                        audio_client_sha=audio_client_sha,
                        audio_mode=audio_mode,
                    )
                    verify_graphics_readback(args.gamescope_packages)
                    verify_lavapipe_readback(args.lavapipe_packages)
                    _verify_combined_readback(
                        user_service_packages=args.user_service_packages,
                        user_payload=payload,
                        kernel_gzip=args.kernel_gzip,
                        kernel_before=kernel_before,
                    )
                    report["frames"] = frames
                    report["xr"] = xr_summary
                    report["audio"] = audio_summary
                    report["av"] = av_summary
                    report["graphics_manifest_sha256"] = gfx_manifest
                    report["xr_manifest_sha256"] = xr_manifest
                    report["audio_client_sha256"] = audio_client_sha
                    report["graphics_inputs_unchanged"] = True
                    report["lavapipe_inputs_unchanged"] = True
                    report["user_service_inputs_unchanged"] = True
                    report["kernel_unchanged"] = True
                report["passed"] = True
    except FixtureError as exc:
        report["error"] = exc.code
    except SmokeError as exc:
        report["error"] = str(exc)
        if isinstance(exc, _FrameVerdictError) and exc.detail is not None:
            report["error_detail"] = exc.detail
    except (UserAudioContractError, UserAudioError) as exc:
        report["error"] = str(exc)
    except (
        ArchiveError,
        ComposeError,
        OSError,
        StaticElfRefusal,
        StaticElfUnavailable,
        subprocess.SubprocessError,
    ):
        report["error"] = "xr_fixture"
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
