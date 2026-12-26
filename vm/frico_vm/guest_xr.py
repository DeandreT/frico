# SPDX-License-Identifier: MIT
"""Opt-in full-system ARM64 Monado/Lavapipe check of a verified native disk."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Generator, Mapping
from contextlib import contextmanager, nullcontext
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import select
import shlex
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from types import FrameType
from typing import Any, Protocol

from . import _guest_xr_zink_evidence
from ._guest_xr_zink_evidence import ZINK_CASES, evaluate_zink_case
from ._package_snapshot import PackageSnapshotError, verified_package_path
from ._static_elf import (
    StaticElfRefusal,
    StaticElfUnavailable,
    static_elf_refusal_message,
    verify_static_aarch64_elf,
)
from .initramfs import (
    CpioEntry,
    InitramfsError,
    _decompress_package_tar,
    encode_cpio_newc,
)
from .manifest import (
    ManifestError,
    resolve_input_file,
    sha256_file,
    validate_aarch64_elf_bytes,
)
from .native_boot import (
    NATIVE_BOOT_TARGET,
    NativeBootError,
    NativeBootVerification,
    _validate_native_ext4_regular_file,
    build_native_boot_qemu_command,
    verify_native_boot_inputs,
)
from .runner import (
    MAX_CONSOLE_BYTES,
    RunnerError,
    _decompress_gzip_kernel,
    _terminate_process_group,
)

REPO = Path(__file__).resolve().parents[2]
ZINK_EXPECTED_FNV1A_64 = _guest_xr_zink_evidence.ZINK_EXPECTED_FNV1A_64
ZINK_EXPECTED_SAMPLES = _guest_xr_zink_evidence.ZINK_EXPECTED_SAMPLES
_is_bool = _guest_xr_zink_evidence._is_bool
_is_int = _guest_xr_zink_evidence._is_int
_is_rgba = _guest_xr_zink_evidence._is_rgba
XR_RUN = "/run/frico-native-xr"
XR_TARGET = "frico-guest-xr.target"
MIB = 1024 * 1024
MAX_INITRD_BYTES = 80 * MIB
MAX_UNPACKED_INITRD_BYTES = 212 * MIB
MAX_CLIENT_BYTES = 2 * MIB
MAX_SUPERVISOR_BYTES = 512 * 1024
GUEST_MEMORY_MIB = 1024
GUEST_TIMEOUT_SECONDS = 120
ZINK_GUEST_TIMEOUT_SECONDS = 180
ZINK_SERVICE_TIMEOUT_SECONDS = 155
MAX_EXT4_MANIFEST_BYTES = 64 * MIB
SUPERVISOR_CRATE = REPO / "vm/guest-xr"
SUPERVISOR_TARGET = "aarch64-unknown-linux-musl"
ZINK_PROBE_SOURCE = REPO / "vm/zink-probe/src/main.rs"
ZINK_GLIBC_TARGET = "aarch64-linux-gnu.2.34"
ZINK_RUST_TARGET = "aarch64-unknown-linux-gnu"
DEFAULT_KHRONOS_INCLUDE_DIR = Path("/usr/include")
ZINK_REQUIRED_HEADERS: tuple[tuple[str, str], ...] = (
    ("EGL", "egl.h"),
    ("EGL", "eglplatform.h"),
    ("EGL", "eglext.h"),
    ("GLES2", "gl2.h"),
    ("GLES2", "gl2platform.h"),
    ("KHR", "khrplatform.h"),
)
CASES = (
    "stereo_vulkan_render",
    "stereo_negative_no_service",
    "stereo_negative_no_icd",
    "stereo_negative_software_gpu_rejected",
)

# These verified Holo Core/Overpressure native members must come from the disk,
# never from the test payload. libc and PID 1 are checked by native boot preflight.
DISK_RUNTIME = {
    "/usr/bin/monado-service": "01a0202a919511379178a26f76a7d90c21f705373f85c82fff90fa2fec23d8e6",
    "/usr/lib/libopenxr_loader.so.1.1.53": "4bcd5e266abc06e99758e73ea92512332c810be6a19bdcdb43424af99daefc23",
    "/usr/lib/libopenxr_monado.so": "b24c015249dacca6d3c86cff04c7526250b7a94f893a65cb22751496d278af3e",
    "/usr/lib/libvulkan.so.1.4.328": "9858a253ce4a125eb0408f5b309657dd96f5f032b630d2cd8a54a8f445eda238",
    "/usr/share/openxr/1/openxr_monado.json": "a6fe164702281f786bcc9c3a4e1951d8fedade04bd56570ce503c6f62ebee538",
}

# Pinned GLVND, Mesa 26.3 Gallium Zink, Turnip, and lm_sensors disk providers
# required only when --check-zink is requested (verified from pinned archives).
DISK_ZINK_PROVIDERS = {
    "/usr/lib/libEGL.so.1.1.0": "79223aa30df1184b99a70f7935c699b0f9f624bad1b4a63fbfdc23871d356587",
    "/usr/lib/libGLESv2.so.2.1.0": "15bdc3b5c87d70c18ac299358916270c3a37dd6ad20236c59fb2ec741994e041",
    "/usr/lib/libGLdispatch.so.0.0.0": "a0175a0a42544c21b534461f3af476aa4eb3c1ff014ed74e2cb5fb9324290382",
    "/usr/lib/libEGL_mesa.so.0.0.0": "e53003030042c8b7c5ddbbfc6d062a99f96267c3f90309a23c60f18e102bcb17",
    "/usr/lib/libgallium-26.3.0-devel.so": "b36c74477743ddd2dc5981809586d96480d1d1d093646587e3833738037a4571",
    "/usr/lib/libsensors.so.5.0.0": "1f0f05ab968f5fec401ecd476096cd7190d61a61cc97d9330dd4e5c45a84e794",
    "/usr/share/glvnd/egl_vendor.d/50_mesa.json": "cd3881df4227c13ca7f9cfe6c78820f21d5f7a00a41b299214f6f827e63be369",
    "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json": "cc9f974db555ed4db5d4dc7f6a90efe6a69db1c4ac677684cfffd4d0addb9032",
    "/usr/lib/libvulkan_freedreno.so": "9106f6912b452fa95a1f6a1c2289dcc5adb7e4369cc6a8d45de8462314eb5497",
}
DISK_ZINK_SYMLINKS = {
    "/usr/lib/libEGL.so.1": "libEGL.so.1.1.0",
    "/usr/lib/libGLESv2.so.2": "libGLESv2.so.2.1.0",
    "/usr/lib/libGLdispatch.so.0": "libGLdispatch.so.0.0.0",
    "/usr/lib/libEGL_mesa.so.0": "libEGL_mesa.so.0.0.0",
    "/usr/lib/libsensors.so.5": "libsensors.so.5.0.0",
}
DISK_ZINK_FORBIDDEN = (
    "/usr/lib/libvulkan_lvp.so",
    "/usr/share/vulkan/icd.d/lvp_icd.aarch64.json",
)

# Package version/archive digests remain in the existing Lavapipe manifest.
# Each tuple is (archive member basename, guest SONAME, exact byte size).
LAVAPIPE_MEMBERS = {
    "vulkan-swrast": (("libvulkan_lvp.so", "libvulkan_lvp.so", 11_419_128),),
    "llvm-libs": (("libLLVM.so.21.1", "libLLVM.so.21.1", 158_334_088),),
    "libedit": (("libedit.so.0.0.75", "libedit.so.0", 264_288),),
    "libxml2": (("libxml2.so.16.1.1", "libxml2.so.16", 1_379_144),),
    "icu": (
        ("libicudata.so.78.1", "libicudata.so.78", 33_161_984),
        ("libicuuc.so.78.1", "libicuuc.so.78", 2_426_960),
    ),
    "xcb-util-keysyms": (("libxcb-keysyms.so.1.0.0", "libxcb-keysyms.so.1", 67_368),),
}
ICD_MEMBER = "usr/share/vulkan/icd.d/lvp_icd.aarch64.json"

UNITS = {
    XR_TARGET: """[Unit]
Description=Frico guest XR diagnostic
DefaultDependencies=no
Wants=frico-guest-xr.service frico-guest-xr-poweroff.service
""",
    "frico-guest-xr.service": """[Unit]
Description=Unprivileged guest Monado stereo matrix
DefaultDependencies=no

[Service]
Type=oneshot
DynamicUser=yes
User=frico-guest-xr
RuntimeDirectory=frico-guest-xr
RuntimeDirectoryMode=0700
UMask=0077
StandardInput=null
StandardOutput=tty
StandardError=inherit
TTYPath=/dev/console
ExecStart=/run/frico-native-xr/bin/guest-xr
TimeoutStartSec=95s
TimeoutStopSec=4s
KillMode=control-group
LimitCORE=0
""",
    "frico-guest-xr-poweroff.service": """[Unit]
Description=Power off after the Frico guest XR diagnostic
DefaultDependencies=no
After=frico-guest-xr.service

[Service]
Type=oneshot
ExecStart=/usr/bin/systemctl --no-block poweroff
""",
}


class GuestXRError(RuntimeError):
    """Guest XR preflight, staging, or execution failure."""


class _StereoEvaluator(Protocol):
    # Match the sibling evaluator's input: a decoded JSON object, validated
    # by that evaluator. Consumers only read the returned evidence.
    def evaluate_stereo_frame_outcome(
        self,
        case_name: str,
        rc: int,
        report: dict[str, Any] | None,
        client_stderr: str,
        service_log: str,
        socket_ready: bool,
        *,
        expected_frames: int = 2,
        view_charts: bool = False,
    ) -> tuple[bool, list[str], Mapping[str, object]]: ...


class _StereoHelpers(_StereoEvaluator, Protocol):
    @property
    def DEFAULT_VULKAN_INCLUDE_DIR(self) -> Path: ...

    def compile_stereo_frame_client(
        self,
        output_bin: Path,
        *,
        work_dir: Path,
        openxr_include_dir: Path = ...,
        vulkan_include_dir: Path = ...,
        timeout_seconds: int = 60,
        visible_capture: bool = False,
    ) -> Path: ...


def _check_archive_size(path: Path, size: int) -> None:
    metadata = path.lstat()
    if not stat.S_ISREG(metadata.st_mode) or metadata.st_size != size:
        raise GuestXRError(f"Unexpected archive type or size: {path.name}")


@contextmanager
def _verify_archive(path: Path, size: int, digest: str) -> Generator[Path, None, None]:
    _check_archive_size(path, size)
    try:
        with verified_package_path(
            path, size, digest, follow_symlinks=False
        ) as archive:
            yield archive
    except PackageSnapshotError as exc:
        raise GuestXRError(str(exc)) from exc


def _extract_pinned_members(
    path: Path,
    allowed: dict[str, int],
    *,
    decompress: Callable[[Path], bytes] | None = None,
) -> dict[str, bytes]:
    # The shared 32 MiB generic member cap intentionally remains unchanged.
    # Only these exact-size allowlisted members can use the archive's existing
    # bounded decompression directly (LLVM is 151 MiB).
    result = {}
    raw = (decompress if decompress is not None else _decompress_package_tar)(path)
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            if name not in allowed:
                continue
            if name in result or not member.isfile() or member.size != allowed[name]:
                raise GuestXRError(
                    f"Unexpected member type, size or duplicate in {path.name}: {name}"
                )
            stream = archive.extractfile(member)
            if stream is None:
                raise GuestXRError(f"Cannot read {name} in {path.name}")
            with stream:
                result[name] = stream.read(allowed[name] + 1)
            if len(result[name]) != allowed[name]:
                raise GuestXRError(f"Short payload read for {name} in {path.name}")
    if result.keys() != allowed.keys():
        raise GuestXRError(
            f"Missing allowlisted members in {path.name}: {sorted(allowed.keys() - result.keys())}"
        )
    return result


def _lavapipe_payload(
    inputs: Path,
    *,
    decompress: Callable[[Path], bytes] | None = None,
    private_inputs: bool = False,
) -> tuple[list[CpioEntry], list[dict[str, Any]]]:
    manifest = REPO / "graphics/manifests/holo_core_arm64_lavapipe.json"
    pins = {p["name"]: p for p in json.loads(manifest.read_bytes())["packages"]}
    payload = []
    provenance = []
    for package, specs in LAVAPIPE_MEMBERS.items():
        pin = pins[package]
        archive = resolve_input_file(
            inputs, pin["filename"], ("holo", "packages", pin["repo"])
        )
        if archive is None:
            raise GuestXRError(f"Missing pinned Lavapipe input: {pin['filename']}")
        allowed = {f"usr/lib/{member}": size for member, _, size in specs}
        if package == "vulkan-swrast":
            allowed[ICD_MEMBER] = 174
        if private_inputs:
            # Visible XR has already verified the copy in its own private staging directory.
            _check_archive_size(archive, pin["size"])
            if sha256_file(archive) != (pin["size"], pin["sha256"]):
                raise GuestXRError(f"Archive SHA-256 mismatch: {archive.name}")
            archive_context = nullcontext(archive)
        else:
            archive_context = _verify_archive(archive, pin["size"], pin["sha256"])
        with archive_context as admitted:
            extracted = _extract_pinned_members(
                admitted, allowed, decompress=decompress
            )
        for member, soname, _ in specs:
            data = extracted[f"usr/lib/{member}"]
            validate_aarch64_elf_bytes(data, f"{package}:{member}")
            payload.append(
                CpioEntry(f"payload/lib/{soname}", stat.S_IFREG | 0o644, data=data)
            )
        if ICD_MEMBER in extracted:
            icd = json.loads(extracted[ICD_MEMBER])
            if icd["ICD"]["library_path"] != "/usr/lib/libvulkan_lvp.so":
                raise GuestXRError("Pinned Lavapipe ICD has an unexpected library path")
            icd["ICD"]["library_path"] = f"{XR_RUN}/lib/libvulkan_lvp.so"
            payload.append(
                _text_entry(
                    "payload/lvp_icd.aarch64.json",
                    json.dumps(icd, sort_keys=True) + "\n",
                )
            )
        provenance.append(
            {key: pin[key] for key in ("name", "version", "filename", "sha256")}
        )
    return payload, provenance


def _text_entry(path: str, text: str, *, executable: bool = False) -> CpioEntry:
    return CpioEntry(
        path, stat.S_IFREG | (0o755 if executable else 0o644), data=text.encode()
    )


def _verifier_digests(expected: dict[str, str]) -> dict[str, str]:
    for path, pinned in DISK_RUNTIME.items():
        if expected.get(path.lstrip("/")) != pinned:
            raise GuestXRError(
                f"Verified disk does not contain pinned runtime member {path}"
            )
    systemd = expected.get("usr/lib/systemd/systemd", "")
    if not re.fullmatch(r"[0-9a-f]{64}", systemd):
        raise GuestXRError("Verified disk is missing its systemd digest")
    return {"/usr/lib/systemd/systemd": systemd, **DISK_RUNTIME}


def _verify_zink_disk_providers(
    ext4_manifest_path: str | Path | None,
) -> dict[str, str]:
    if not ext4_manifest_path:
        raise GuestXRError(
            "--check-zink requires a verified native ext4 manifest with pinned GLVND and Mesa 26.3 Zink providers"
        )
    manifest_path = Path(ext4_manifest_path)
    try:
        st = manifest_path.lstat()
    except OSError as exc:
        raise GuestXRError(
            f"Cannot stat verified ext4 manifest for --check-zink: {exc}"
        ) from exc
    if not stat.S_ISREG(st.st_mode):
        raise GuestXRError(
            f"Refusing non-regular or symlink ext4 manifest for --check-zink: {manifest_path}"
        )
    if st.st_size > MAX_EXT4_MANIFEST_BYTES:
        raise GuestXRError(
            f"Ext4 manifest exceeds {MAX_EXT4_MANIFEST_BYTES} bytes: {manifest_path}"
        )
    try:
        doc = json.loads(manifest_path.read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise GuestXRError(
            f"Failed reading verified ext4 manifest for --check-zink: {exc}"
        ) from exc
    entries = doc.get("entries") if isinstance(doc, dict) else None
    if not isinstance(entries, list) or not entries:
        raise GuestXRError("Verified ext4 manifest has missing or empty entries list")

    by_path: dict[str, dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            raise GuestXRError("Verified ext4 manifest contains malformed entry")
        rel = item["path"].lstrip("/")
        if not rel:
            continue
        if rel in by_path:
            raise GuestXRError(
                f"Verified ext4 manifest contains duplicate entry /{rel}"
            )
        by_path[rel] = item

    problems: list[str] = []
    for abs_path, pinned_sha in DISK_ZINK_PROVIDERS.items():
        rel = abs_path.lstrip("/")
        rec = by_path.get(rel)
        if rec is None:
            problems.append(f"missing {abs_path}")
        elif rec.get("kind") != "file" or rec.get("sha256") != pinned_sha:
            problems.append(f"unpinned or non-file {abs_path}")
    for abs_path, expected_link in DISK_ZINK_SYMLINKS.items():
        rel = abs_path.lstrip("/")
        rec = by_path.get(rel)
        if rec is None:
            problems.append(f"missing symlink {abs_path}")
        elif rec.get("kind") != "symlink" or rec.get("linkname") != expected_link:
            problems.append(f"unexpected symlink target for {abs_path}")
    for abs_path in DISK_ZINK_FORBIDDEN:
        if abs_path.lstrip("/") in by_path:
            problems.append(f"forbidden Lavapipe file on disk: {abs_path}")
    if problems:
        raise GuestXRError(
            "--check-zink requires a verified Gamescope-enabled native disk with pinned GLVND and "
            "Mesa 26.3 Zink providers (no on-disk Lavapipe): " + "; ".join(problems)
        )
    return dict(DISK_ZINK_PROVIDERS)


def _units_for_mode(check_zink: bool) -> dict[str, str]:
    if not check_zink:
        return UNITS
    units = dict(UNITS)
    units["frico-guest-xr.service"] = units["frico-guest-xr.service"].replace(
        "TimeoutStartSec=95s\n",
        f"Environment=FRICO_GUEST_XR_CHECK_ZINK=1\nTimeoutStartSec={ZINK_SERVICE_TIMEOUT_SECONDS}s\n",
        1,
    )
    return units


def _build_bootstrap(
    output: Path,
    inputs: Path,
    verification: NativeBootVerification,
    client: bytes,
    supervisor: bytes,
    *,
    zink_probe: bytes | None = None,
    extra_disk_digests: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], list[dict[str, Any]]]:
    entries = [
        CpioEntry(path, stat.S_IFDIR | 0o755)
        for path in (
            "dev",
            "proc",
            "sys",
            "run",
            "sysroot",
            "units",
            "payload",
            "payload/lib",
            "payload/bin",
        )
    ]
    entries.append(
        CpioEntry("dev/console", stat.S_IFCHR | 0o600, rdev_major=5, rdev_minor=1)
    )
    payload, provenance = _lavapipe_payload(inputs)
    payload.append(
        CpioEntry(
            "payload/bin/frico-xr-stereo-frame", stat.S_IFREG | 0o755, data=client
        )
    )
    payload.append(
        CpioEntry("payload/bin/guest-xr", stat.S_IFREG | 0o755, data=supervisor)
    )
    if zink_probe is not None:
        payload.append(
            CpioEntry(
                "payload/bin/frico-zink-probe", stat.S_IFREG | 0o755, data=zink_probe
            )
        )
    payload_hashes = {
        f"{XR_RUN}/{p.path.removeprefix('payload/')}": hashlib.sha256(
            p.data
        ).hexdigest()
        for p in payload
    }
    hashes = {
        **_verifier_digests(verification.expected_guest_digests),
        **(extra_disk_digests or {}),
        **payload_hashes,
    }
    entries.extend(payload)
    entries.append(
        _text_entry(
            "payload/SHA256SUMS",
            "".join(f"{digest}  {path}\n" for path, digest in hashes.items()),
        )
    )
    entries.append(CpioEntry("init", stat.S_IFREG | 0o755, data=supervisor))
    units = _units_for_mode(zink_probe is not None)
    entries.extend(_text_entry(f"units/{name}", body) for name, body in units.items())
    archive_data = encode_cpio_newc(entries)
    if len(archive_data) > MAX_UNPACKED_INITRD_BYTES:
        raise GuestXRError("Unpacked XR initramfs exceeds its dedicated byte cap")
    compressed = gzip.compress(archive_data, compresslevel=6, mtime=0)
    if len(compressed) > MAX_INITRD_BYTES:
        raise GuestXRError("Compressed XR initramfs exceeds its dedicated byte cap")
    with output.open("xb") as stream:
        stream.write(compressed)
    return len(compressed), payload_hashes, provenance


def _stereo_helpers() -> _StereoHelpers:
    # Match the sibling-repo import convention used by native_boot.py.
    sys.path.insert(0, str(REPO / "xr/driver"))
    previous = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        from frico_xr_driver import stereo_frame

        return stereo_frame
    finally:
        sys.dont_write_bytecode = previous
        sys.path.pop(0)


def _build_client(stereo: _StereoHelpers, scratch: Path) -> bytes:
    binary = scratch / "frico-xr-stereo-frame"
    headers = scratch / "headers"
    for name in ("openxr", "vulkan", "vk_video"):
        source = stereo.DEFAULT_VULKAN_INCLUDE_DIR.parent / name
        if name != "vk_video" or source.is_dir():
            shutil.copytree(source, headers / name)
    stereo.compile_stereo_frame_client(
        binary,
        work_dir=scratch,
        openxr_include_dir=headers / "openxr",
        vulkan_include_dir=headers / "vulkan",
        timeout_seconds=90,
    )
    with binary.open("rb") as stream:
        data = stream.read(MAX_CLIENT_BYTES + 1)
    if len(data) > MAX_CLIENT_BYTES:
        raise GuestXRError("Stereo client exceeds its dedicated byte cap")
    validate_aarch64_elf_bytes(data, "stereo client")
    return data


def _validate_supervisor_elf(data: bytes) -> None:
    try:
        verify_static_aarch64_elf("exec_512k", data)
    except StaticElfRefusal as exc:
        raise GuestXRError(
            static_elf_refusal_message(exc.code, "guest XR supervisor")
        ) from None
    except StaticElfUnavailable as exc:
        raise GuestXRError(str(exc)) from None


def _build_supervisor(scratch: Path) -> bytes:
    cargo = shutil.which("cargo")
    if not cargo:
        raise GuestXRError(
            "Cached nightly Cargo is required for the guest XR supervisor"
        )
    manifest = SUPERVISOR_CRATE / "Cargo.toml"
    env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
    ):
        env.pop(name, None)
    env.update(
        RUSTUP_AUTO_INSTALL="0",
        CARGO_NET_OFFLINE="true",
        LC_ALL="C",
        TMPDIR=str(scratch),
        CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="rust-lld",
        RUSTFLAGS="-Zthreads=4 -Clinker-flavor=ld.lld -Ctarget-feature=+crt-static -Crelocation-model=static",
    )
    timeout = 90
    with tempfile.TemporaryDirectory(
        prefix="guest-xr-build-", dir=scratch
    ) as temporary:
        build = Path(temporary)
        target_dir = build / "target"
        _run_guest_build(
            [
                cargo,
                "+nightly",
                "build",
                "--release",
                "--locked",
                "--offline",
                "--manifest-path",
                str(manifest),
                "--target-dir",
                str(target_dir),
                "--target",
                SUPERVISOR_TARGET,
                "--bin",
                "guest-xr",
                "-j",
                "4",
            ],
            env,
            build,
            time.monotonic() + timeout,
            timeout,
            label="Guest XR supervisor",
        )
        artifact = target_dir / SUPERVISOR_TARGET / "release/guest-xr"
        fd = os.open(artifact, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise GuestXRError(
                    "Guest XR supervisor build did not produce a regular file"
                )
            data = stream.read(MAX_SUPERVISOR_BYTES + 1)
    if len(data) > MAX_SUPERVISOR_BYTES:
        raise GuestXRError("Guest XR supervisor exceeds its dedicated byte cap")
    _validate_supervisor_elf(data)
    return data


def compile_zink_probe(
    output_bin: Path,
    *,
    work_dir: Path,
    src_path: Path = ZINK_PROBE_SOURCE,
    include_root: Path = DEFAULT_KHRONOS_INCLUDE_DIR,
    timeout_seconds: int = 90,
) -> bytes:
    """Build the locked Rust probe offline with the guest's GNU ABI ceiling."""
    if src_path.name != "main.rs" or src_path.parent.name != "src":
        raise GuestXRError(f"Expected the Zink probe crate entry point: {src_path}")
    crate = src_path.parent.parent
    manifest = crate / "Cargo.toml"
    for path in (src_path, manifest, crate / "Cargo.lock", crate / "build.rs"):
        if not path.is_file() or path.is_symlink():
            raise GuestXRError(f"Missing or non-regular Zink probe source: {path}")

    for subdir, header in ZINK_REQUIRED_HEADERS:
        if not (include_root / subdir / header).is_file():
            raise GuestXRError(
                f"Missing Khronos header {include_root / subdir / header} required for --check-zink"
            )

    tools: dict[str, str] = {}
    for name in ("zig", "cargo", "rustc", "readelf"):
        executable = shutil.which(name)
        if not executable:
            tool = "zig compiler" if name == "zig" else name
            raise GuestXRError(
                f"{tool} not found in PATH for --check-zink probe compilation"
            )
        tools[name] = executable
    if timeout_seconds <= 0:
        raise GuestXRError("Zink probe build timeout must be positive")
    env = os.environ.copy()
    for name in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "CARGO_BUILD_BUILD_DIR",
        "CARGO_TARGET_DIR",
    ):
        env.pop(name, None)
    env.update(
        RUSTUP_AUTO_INSTALL="0",
        CARGO_NET_OFFLINE="true",
        LC_ALL="C",
        RUSTFLAGS="-Zthreads=4 -Zlocation-detail=none -Zon-broken-pipe=kill "
        "-C force-unwind-tables=no -C link-self-contained=no",
    )
    deadline = time.monotonic() + timeout_seconds

    with tempfile.TemporaryDirectory(
        prefix="zink-build-", dir=work_dir.resolve()
    ) as temporary:
        build = Path(temporary)
        hdr_dir = build / "headers"
        hdr_dir.mkdir()
        for subdir in ("EGL", "GLES2", "KHR"):
            (hdr_dir / subdir).symlink_to((include_root / subdir).resolve())
        env["ZINK_PROBE_HEADERS"] = str(hdr_dir)
        for scope in ("LOCAL", "GLOBAL"):
            cache = build / f"zig-{scope.lower()}"
            cache.mkdir()
            env[f"ZIG_{scope}_CACHE_DIR"] = str(cache)
        env["TMPDIR"] = str(build)
        linker = build / "link-aarch64"
        linker.write_text(
            "#!/bin/sh\n"
            'for arg do\n  shift\n  case "$arg" in\n'
            "    -Wl,--fix-cortex-a53-843419|-fuse-ld=lld) ;;\n"
            '    *) set -- "$@" "$arg" ;;\n  esac\ndone\n'
            "exec "
            + shlex.join([tools["zig"], "cc", "-target", ZINK_GLIBC_TARGET])
            + ' "$@"\n',
            encoding="utf-8",
        )
        linker.chmod(0o700)
        env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = str(linker)

        cmd = [
            tools["cargo"],
            "+nightly",
            "build",
            "--release",
            "--locked",
            "--offline",
            "--manifest-path",
            str(manifest.resolve()),
            "--target-dir",
            str(build / "target"),
            "--target",
            ZINK_RUST_TARGET,
            "--bin",
            "zink-probe",
            "-j",
            "4",
        ]
        # Like the stereo client, use installed GNU std if present; otherwise
        # combine Cargo's locked dependency closure with the installed rust-src vendor.
        sysroot = _run_guest_build(
            [tools["rustc"], "+nightly", "--print", "sysroot"],
            env,
            build,
            deadline,
            timeout_seconds,
        ).strip()
        rustlib = Path(sysroot) / "lib/rustlib"
        if not any((rustlib / ZINK_RUST_TARGET / "lib").glob("libstd-*.rlib")):
            std_vendor = rustlib / "src/rust/library/vendor"
            if not std_vendor.is_dir():
                raise GuestXRError(
                    "ARM64 GNU Rust std or matching vendored nightly rust-src is required for Zink"
                )
            vendor = build / "vendor"
            config = _run_guest_build(
                [
                    tools["cargo"],
                    "+nightly",
                    "vendor",
                    "--offline",
                    "--locked",
                    "--versioned-dirs",
                    "--manifest-path",
                    str(manifest.resolve()),
                    str(vendor),
                ],
                env,
                build,
                deadline,
                timeout_seconds,
            )
            for dependency in std_vendor.iterdir():
                destination = vendor / dependency.name
                if dependency.is_dir() and not destination.exists():
                    destination.symlink_to(dependency, target_is_directory=True)
            config_path = build / "vendored-std.toml"
            config_path.write_text(config, encoding="utf-8")
            cmd.extend(
                ("-Z", "build-std=std,panic_abort", "--config", str(config_path))
            )

        _run_guest_build(cmd, env, build, deadline, timeout_seconds)
        artifact = build / "target" / ZINK_RUST_TARGET / "release/zink-probe"
        with artifact.open("rb") as stream:
            data = stream.read(MAX_CLIENT_BYTES + 1)
        if len(data) > MAX_CLIENT_BYTES:
            raise GuestXRError("Zink probe exceeds its dedicated byte cap")
        validate_aarch64_elf_bytes(data, "zink probe")
        abi = _run_guest_build(
            [tools["readelf"], "-dVW", str(artifact)],
            env,
            build,
            deadline,
            timeout_seconds,
        )
        _verify_zink_probe_abi(abi)
        output_bin.parent.mkdir(parents=True, exist_ok=True)
        output_bin.write_bytes(data)
        output_bin.chmod(0o755)
    return data


def _run_guest_build(
    cmd: list[str],
    env: dict[str, str],
    cwd: Path,
    deadline: float,
    timeout: int,
    *,
    label: str = "Zink probe",
) -> str:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise GuestXRError(f"{label} compilation timed out after {timeout}s")
    with subprocess.Popen(
        cmd,
        env=env,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    ) as proc:
        try:
            output, diagnostic = proc.communicate(timeout=remaining)
        except (KeyboardInterrupt, subprocess.TimeoutExpired) as exc:
            _terminate_process_group(proc)
            proc.communicate()
            if isinstance(exc, KeyboardInterrupt):
                raise
            raise GuestXRError(
                f"{label} compilation timed out after {timeout}s"
            ) from exc
    if proc.returncode != 0:
        detail = (diagnostic or output).decode("utf-8", "replace").strip()
        raise GuestXRError(
            f"{label} compilation failed (rc={proc.returncode}): {detail[-1000:]}"
        )
    return output.decode("utf-8", "replace")


def _verify_zink_probe_abi(readelf: str) -> None:
    needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", readelf)
    if needed != ["libc.so.6"]:
        raise GuestXRError(f"Zink probe has unexpected dynamic dependencies: {needed}")
    versions = re.findall(r"\bName:\s+GLIBC_(\S+)", readelf)
    if not versions:
        raise GuestXRError("Zink probe has no GLIBC version evidence")
    for version in versions:
        match = re.fullmatch(r"(\d+)\.(\d+)(?:\.(\d+))?", version)
        if not match or (int(match[1]), int(match[2]), int(match[3] or 0)) > (2, 34, 0):
            raise GuestXRError(
                f"Zink probe requires unsupported GLIBC_{version} (maximum is 2.34)"
            )


def _run_qemu(
    cmd: list[str], scratch: Path, *, timeout_seconds: float | None = None
) -> tuple[int | None, bool, bytes]:
    limit = GUEST_TIMEOUT_SECONDS if timeout_seconds is None else timeout_seconds
    with subprocess.Popen(
        cmd,
        cwd=scratch,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        start_new_session=True,
    ) as proc:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + limit
        output = bytearray()
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select(
                    [fd], [], [], max(0, deadline - time.monotonic())
                )
                if not ready:
                    break
                chunk = os.read(fd, min(8192, MAX_CONSOLE_BYTES + 1 - len(output)))
                if not chunk:
                    return (
                        proc.wait(timeout=max(0, deadline - time.monotonic())),
                        False,
                        bytes(output),
                    )
                output.extend(chunk)
                if len(output) > MAX_CONSOLE_BYTES:
                    raise GuestXRError(
                        f"Guest console exceeded {MAX_CONSOLE_BYTES} bytes"
                    )
            return None, True, bytes(output)
        except subprocess.TimeoutExpired:
            return None, True, bytes(output)
        finally:
            if proc.poll() is None:
                _terminate_process_group(proc)


_CASE_BLOCK = re.compile(
    r"^FRICO_GUEST_XR_BEGIN (\w+) ([01]) ([0-9]{1,3})\n"
    r"(.*?)^FRICO_GUEST_XR_STDERR\n(.*?)^FRICO_GUEST_XR_SERVICE\n(.*?)^FRICO_GUEST_XR_END$",
    re.MULTILINE | re.DOTALL,
)
_ZINK_BLOCK = re.compile(
    r"^FRICO_GUEST_ZINK_BEGIN (\w+) ([0-9]{1,3})\n"
    r"(.*?)^FRICO_GUEST_ZINK_STDERR\n(.*?)^FRICO_GUEST_ZINK_END$",
    re.MULTILINE | re.DOTALL,
)


def evaluate_console(
    output: bytes,
    exit_code: int | None,
    timed_out: bool,
    stereo: _StereoEvaluator,
    *,
    check_zink: bool = False,
) -> tuple[dict[str, Any], list[str]]:
    text = output.decode("utf-8", errors="replace").replace("\r\n", "\n")
    errors = []
    observations: dict[str, Any] = {}
    if timed_out or exit_code != 0:
        errors.append(
            f"QEMU did not shut down normally (exit={exit_code}, timed_out={timed_out})"
        )
    lines = text.splitlines()
    if "FRICO_GUEST_XR_BOOT_FAILED" in lines:
        errors.append("Guest XR bootstrap failed (FRICO_GUEST_XR_BOOT_FAILED)")
    markers = [
        "FRICO_GUEST_XR_DISK_AND_RAM_OK",
        "FRICO_GUEST_XR_MAPPED_RUNTIME_OK",
        "FRICO_GUEST_XR_DONE",
    ]
    if check_zink:
        markers.append("FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK")
    for marker in markers:
        if lines.count(marker) != 1:
            errors.append(f"Missing or duplicated guest proof marker: {marker}")
    if (
        re.search(r"^FRICO_GUEST_XR_UNPRIVILEGED [1-9][0-9]* 700$", text, re.MULTILINE)
        is None
        or "reboot: Power down" not in text
    ):
        errors.append("Missing ordinary-user or kernel poweroff evidence")
    blocks = list(_CASE_BLOCK.finditer(text))
    if tuple(m[1] for m in blocks) != CASES or text.count(
        "FRICO_GUEST_XR_BEGIN "
    ) != len(CASES):
        errors.append("Missing, duplicated, or out-of-order stereo case evidence")
        return observations, errors
    for block in blocks:
        name, ready, rc, body, stderr, service_log = block.groups()
        try:
            report = json.loads(body)
        except (ValueError, RecursionError):
            errors.append(f"{name}: invalid stereo client JSON")
            continue
        if name == CASES[0] and (
            not isinstance(report, dict) or report.get("rendered_frames_submitted") != 2
        ):
            errors.append(f"{name}: expected exactly two submitted frames")
        try:
            passed, failures, detail = stereo.evaluate_stereo_frame_outcome(
                name,
                int(rc),
                report,
                stderr,
                service_log,
                ready == "1",
            )
        except (TypeError, ValueError, AttributeError) as exc:
            errors.append(f"{name}: malformed stereo client evidence: {exc}")
            continue
        observations[name] = {"passed": passed, **detail}
        errors.extend(failures)
    if not check_zink:
        if (
            "FRICO_GUEST_ZINK_BEGIN " in text
            or "FRICO_GUEST_XR_ZINK_MAPPED_RUNTIME_OK" in text
        ):
            errors.append(
                "Unexpected Zink case evidence when --check-zink was not requested"
            )
        return observations, errors

    zink_blocks = list(_ZINK_BLOCK.finditer(text))
    if (
        tuple(m[1] for m in zink_blocks) != ZINK_CASES
        or text.count("FRICO_GUEST_ZINK_BEGIN ") != len(ZINK_CASES)
        or text.count("FRICO_GUEST_ZINK_STDERR") != len(ZINK_CASES)
        or text.count("FRICO_GUEST_ZINK_END") != len(ZINK_CASES)
    ):
        errors.append("Missing, duplicated, or out-of-order Zink case evidence")
        return observations, errors
    for block in zink_blocks:
        name, rc_str, body, stderr = block.groups()
        try:
            report = json.loads(body)
        except (ValueError, RecursionError):
            errors.append(f"{name}: invalid Zink probe JSON")
            continue
        passed, failures, detail = evaluate_zink_case(name, int(rc_str), report, stderr)
        observations[name] = {"passed": passed, **detail}
        errors.extend(failures)
    return observations, errors


def _unchanged_disk(disk: Path, original: tuple[int, str]) -> str:
    current = _validate_native_ext4_regular_file(disk)
    if current != original:
        raise GuestXRError("Native disk size or SHA-256 changed during the diagnostic")
    return current[1]


def run_check(
    bundle: Path,
    inputs: Path,
    work_dir: Path,
    expected_sha256: str | None = None,
    *,
    check_zink: bool = False,
) -> dict[str, Any]:
    if not work_dir.is_dir() or work_dir.is_symlink():
        raise GuestXRError(
            "--work-dir must be an existing, non-symlink scratch directory"
        )
    work_dir = work_dir.resolve()
    if any(
        work_dir.is_relative_to(root)
        for root in (REPO, bundle.resolve(), inputs.resolve())
    ):
        raise GuestXRError("--work-dir must be outside the checkout, bundle and inputs")
    verification = verify_native_boot_inputs(bundle, inputs)
    if not verification.passed:
        raise GuestXRError("Preflight failed:\n  " + "\n  ".join(verification.errors))
    _verifier_digests(verification.expected_guest_digests)
    zink_disk_digests = (
        _verify_zink_disk_providers(verification.ext4_manifest_path)
        if check_zink
        else None
    )
    assert (
        verification.ext4_path and verification.ext4_sha256 and verification.kernel_path
    )
    initial = verification.ext4_size_bytes, verification.ext4_sha256
    if expected_sha256 is not None and initial[1] != expected_sha256:
        raise GuestXRError("Native disk SHA-256 differs from --expected-disk-sha256")
    disk = Path(verification.ext4_path)
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu:
        raise GuestXRError("qemu-system-aarch64 not found in PATH")
    stereo = _stereo_helpers()
    with tempfile.TemporaryDirectory(
        prefix="frico-guest-xr-", dir=work_dir
    ) as temporary:
        scratch = Path(temporary).resolve()
        kernel = scratch / "Image"
        initrd = scratch / "bootstrap.cpio.gz"
        _decompress_gzip_kernel(Path(verification.kernel_path), kernel)
        client = _build_client(stereo, scratch)
        supervisor = _build_supervisor(scratch)
        zink_probe = (
            compile_zink_probe(scratch / "frico-zink-probe", work_dir=scratch)
            if check_zink
            else None
        )
        initrd_size, payload, provenance = _build_bootstrap(
            initrd,
            inputs,
            verification,
            client,
            supervisor,
            zink_probe=zink_probe,
            extra_disk_digests=zink_disk_digests,
        )
        cmd = build_native_boot_qemu_command(
            qemu_bin=qemu,
            kernel_path=kernel,
            initramfs_path=initrd,
            ext4_root_path=disk,
            memory_mb=GUEST_MEMORY_MIB,
        )
        cmd[1:1] = ["-accel", "tcg"]
        cmd[-1] = cmd[-1].replace(
            f"systemd.unit={NATIVE_BOOT_TARGET}", f"systemd.unit={XR_TARGET}"
        )
        _unchanged_disk(disk, initial)
        try:
            rc, timed_out, output = _run_qemu(
                cmd,
                scratch,
                timeout_seconds=ZINK_GUEST_TIMEOUT_SECONDS
                if check_zink
                else GUEST_TIMEOUT_SECONDS,
            )
        finally:
            after = _unchanged_disk(disk, initial)
    cases, errors = evaluate_console(
        output, rc, timed_out, stereo, check_zink=check_zink
    )
    result: dict[str, Any] = {
        "passed": not errors,
        "boot_ready": False,
        "flashable_image": False,
        "hardware_tested": False,
        "simulation": (
            "Monado simulated HMD, null compositor, Mesa Zink EGL/GLES over CPU Lavapipe"
            if check_zink
            else "Monado simulated HMD, null compositor, CPU Lavapipe"
        ),
        "disk_sha256_before": initial[1],
        "disk_sha256_after": after,
        "bundle_manifest_sha256": verification.bundle_manifest_sha256,
        "kernel_sha256": verification.kernel_sha256,
        "initramfs_bytes": initrd_size,
        "guest_memory_mib": GUEST_MEMORY_MIB,
        "payload_packages": provenance,
        "payload_sha256": payload,
        "cases": cases,
        "errors": errors,
    }
    if check_zink:
        result["check_zink"] = True
        result["disk_zink_providers"] = zink_disk_digests
    if errors:
        result["console_tail"] = output[-8192:].decode("utf-8", errors="replace")
    return result


def _sha256_arg(value: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("expected a 64-digit SHA-256")
    return value.lower()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True, type=Path)
    parser.add_argument("--inputs-dir", required=True, type=Path)
    parser.add_argument(
        "--work-dir", required=True, type=Path, help="existing private scratch parent"
    )
    parser.add_argument("--expected-disk-sha256", type=_sha256_arg)
    parser.add_argument(
        "--check-zink",
        action="store_true",
        help="also run opt-in Mesa Zink EGL/GLES offscreen checks (requires Gamescope-enabled native disk)",
    )
    args = parser.parse_args(argv)

    def terminate(signum: int, _frame: FrameType | None) -> None:
        raise KeyboardInterrupt(f"signal {signum}")

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        report = run_check(
            args.bundle_dir,
            args.inputs_dir,
            args.work_dir,
            args.expected_disk_sha256,
            check_zink=args.check_zink,
        )
    except KeyboardInterrupt:
        print("Guest XR interrupted", file=sys.stderr)
        return 130
    except (
        GuestXRError,
        NativeBootError,
        ManifestError,
        InitramfsError,
        RunnerError,
        OSError,
        RuntimeError,
        ValueError,
        tarfile.TarError,
        subprocess.SubprocessError,
    ) as exc:
        print(f"Guest XR: {exc}", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
