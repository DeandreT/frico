# SPDX-License-Identifier: MIT
"""Opt-in full-system ARM64 Monado/Lavapipe check of a verified native disk."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
from typing import Any

from .initramfs import (
    CpioEntry,
    InitramfsError,
    _decompress_package_tar,
    encode_cpio_newc,
    extract_allowlisted_entries,
)
from .manifest import (
    DEFAULT_MANIFEST_PATH,
    ManifestError,
    load_manifest,
    resolve_input_file,
    sha256_file,
    validate_aarch64_elf_bytes,
)
from .native_boot import (
    NATIVE_BOOT_TARGET,
    NativeBootError,
    _validate_native_ext4_regular_file,
    build_native_boot_qemu_command,
    verify_native_boot_inputs,
)
from .runner import MAX_CONSOLE_BYTES, RunnerError, _decompress_gzip_kernel, _terminate_process_group

REPO = Path(__file__).resolve().parents[2]
XR_RUN = "/run/frico-native-xr"
XR_TARGET = "frico-guest-xr.target"
MIB = 1024 * 1024
MAX_INITRD_BYTES = 80 * MIB
MAX_UNPACKED_INITRD_BYTES = 212 * MIB
MAX_CLIENT_BYTES = 2 * MIB
GUEST_MEMORY_MIB = 1024
GUEST_TIMEOUT_SECONDS = 120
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

INIT = """#!/usr/bin/busybox sh
set -eu
BB=/usr/bin/busybox
trap 'echo FRICO_GUEST_XR_BOOT_FAILED; "$BB" poweroff -f' EXIT
"$BB" mount -t proc proc /proc
"$BB" mount -t sysfs sysfs /sys
"$BB" mount -t devtmpfs devtmpfs /dev
"$BB" mount -t tmpfs -o mode=0755,nosuid,nodev,size=32m tmpfs /run
i=0
while [ ! -b /dev/nvme0n1 ] && [ "$i" -lt 80 ]; do
    "$BB" usleep 100000
    i=$((i+1))
done
"$BB" mount -t ext4 -o ro,noload /dev/nvme0n1 /sysroot
test -x /sysroot/usr/lib/systemd/systemd
"$BB" mkdir -p /run/frico-native-xr /run/systemd/system
"$BB" mount -t tmpfs -o mode=0755,nosuid,nodev,size=224m tmpfs /run/frico-native-xr
"$BB" cp -R /payload/. /run/frico-native-xr/
"$BB" cp /units/* /run/systemd/system/
"$BB" mount --move /run /sysroot/run
exec "$BB" switch_root /sysroot /usr/lib/systemd/systemd
"""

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
ExecStart=/run/frico-native-xr/check.sh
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


def _verify_archive(path: Path, size: int, digest: str) -> None:
    if not stat.S_ISREG(path.lstat().st_mode) or path.stat().st_size != size:
        raise GuestXRError(f"Unexpected archive type or size: {path.name}")
    if sha256_file(path) != (size, digest):
        raise GuestXRError(f"Archive SHA-256 mismatch: {path.name}")


def _extract_pinned_members(path: Path, allowed: dict[str, int]) -> dict[str, bytes]:
    # The shared 32 MiB generic member cap intentionally remains unchanged.
    # Only these exact-size allowlisted members can use the archive's existing
    # bounded decompression directly (LLVM is 151 MiB).
    result = {}
    with tarfile.open(fileobj=io.BytesIO(_decompress_package_tar(path)), mode="r:") as archive:
        for member in archive:
            name = member.name.removeprefix("./")
            if name not in allowed:
                continue
            if name in result or not member.isfile() or member.size != allowed[name]:
                raise GuestXRError(f"Unexpected member type, size or duplicate in {path.name}: {name}")
            stream = archive.extractfile(member)
            if stream is None:
                raise GuestXRError(f"Cannot read {name} in {path.name}")
            with stream:
                result[name] = stream.read(allowed[name] + 1)
            if len(result[name]) != allowed[name]:
                raise GuestXRError(f"Short payload read for {name} in {path.name}")
    if result.keys() != allowed.keys():
        raise GuestXRError(f"Missing allowlisted members in {path.name}: {sorted(allowed.keys() - result.keys())}")
    return result


def _lavapipe_payload(inputs: Path) -> tuple[list[CpioEntry], list[dict[str, Any]]]:
    manifest = REPO / "graphics/manifests/holo_core_arm64_lavapipe.json"
    pins = {p["name"]: p for p in json.loads(manifest.read_bytes())["packages"]}
    payload = []
    provenance = []
    for package, specs in LAVAPIPE_MEMBERS.items():
        pin = pins[package]
        archive = resolve_input_file(inputs, pin["filename"], ("holo", "packages", pin["repo"]))
        if archive is None:
            raise GuestXRError(f"Missing pinned Lavapipe input: {pin['filename']}")
        _verify_archive(archive, pin["size"], pin["sha256"])
        allowed = {f"usr/lib/{member}": size for member, _, size in specs}
        if package == "vulkan-swrast":
            allowed[ICD_MEMBER] = 174
        extracted = _extract_pinned_members(archive, allowed)
        for member, soname, _ in specs:
            data = extracted[f"usr/lib/{member}"]
            validate_aarch64_elf_bytes(data, f"{package}:{member}")
            payload.append(CpioEntry(f"payload/lib/{soname}", stat.S_IFREG | 0o644, data=data))
        if ICD_MEMBER in extracted:
            icd = json.loads(extracted[ICD_MEMBER])
            if icd["ICD"]["library_path"] != "/usr/lib/libvulkan_lvp.so":
                raise GuestXRError("Pinned Lavapipe ICD has an unexpected library path")
            icd["ICD"]["library_path"] = f"{XR_RUN}/lib/libvulkan_lvp.so"
            payload.append(_text_entry("payload/lvp_icd.aarch64.json", json.dumps(icd, sort_keys=True) + "\n"))
        provenance.append({key: pin[key] for key in ("name", "version", "filename", "sha256")})
    return payload, provenance


def _text_entry(path: str, text: str, *, executable: bool = False) -> CpioEntry:
    return CpioEntry(path, stat.S_IFREG | (0o755 if executable else 0o644), data=text.encode())


def _verifier_digests(expected: dict[str, str]) -> dict[str, str]:
    for path, pinned in DISK_RUNTIME.items():
        if expected.get(path.lstrip("/")) != pinned:
            raise GuestXRError(f"Verified disk does not contain pinned runtime member {path}")
    systemd = expected.get("usr/lib/systemd/systemd", "")
    if not re.fullmatch(r"[0-9a-f]{64}", systemd):
        raise GuestXRError("Verified disk is missing its systemd digest")
    return {"/usr/lib/systemd/systemd": systemd, **DISK_RUNTIME}


def _build_bootstrap(
    output: Path, inputs: Path, verification: Any, client: bytes,
) -> tuple[int, dict[str, str], list[dict[str, Any]]]:
    entries = [CpioEntry(path, stat.S_IFDIR | 0o755) for path in (
        "dev", "proc", "sys", "run", "sysroot", "usr", "usr/bin", "usr/lib", "units",
        "payload", "payload/lib", "payload/bin",
    )]
    entries.extend(CpioEntry(name, stat.S_IFLNK | 0o777, data=f"usr/{name}".encode()) for name in ("bin", "lib"))
    bootstrap_members = {
        "busybox": ("usr/bin/busybox",),
        "glibc": ("usr/lib/ld-linux-aarch64.so.1", "usr/lib/libc.so.6"),
    }
    packages = {p.name: p for p in load_manifest(DEFAULT_MANIFEST_PATH).packages}
    for package, allowed in bootstrap_members.items():
        pin = packages[package]
        archive = resolve_input_file(inputs, pin.filename, ("holo", "packages", pin.repo))
        if archive is None:
            raise GuestXRError(f"Missing pinned bootstrap input: {pin.filename}")
        _verify_archive(archive, pin.size, pin.sha256)
        entries.extend(extract_allowlisted_entries(archive, allowed))
    payload, provenance = _lavapipe_payload(inputs)
    payload.append(CpioEntry("payload/bin/frico-xr-stereo-frame", stat.S_IFREG | 0o755, data=client))
    payload_hashes = {f"{XR_RUN}/{p.path.removeprefix('payload/')}": hashlib.sha256(p.data).hexdigest() for p in payload}
    hashes = {**_verifier_digests(verification.expected_guest_digests), **payload_hashes}
    entries.extend(payload)
    entries.append(_text_entry("payload/SHA256SUMS", "".join(f"{digest}  {path}\n" for path, digest in hashes.items())))
    entries.append(_text_entry("init", INIT, executable=True))
    guest = Path(__file__).with_name("guest_xr_guest.sh").read_text(encoding="utf-8")
    entries.append(_text_entry("payload/check.sh", guest, executable=True))
    entries.extend(_text_entry(f"units/{name}", body) for name, body in UNITS.items())
    archive_data = encode_cpio_newc(entries)
    if len(archive_data) > MAX_UNPACKED_INITRD_BYTES:
        raise GuestXRError("Unpacked XR initramfs exceeds its dedicated byte cap")
    compressed = gzip.compress(archive_data, compresslevel=6, mtime=0)
    if len(compressed) > MAX_INITRD_BYTES:
        raise GuestXRError("Compressed XR initramfs exceeds its dedicated byte cap")
    with output.open("xb") as stream:
        stream.write(compressed)
    return len(compressed), payload_hashes, provenance


def _stereo_helpers() -> Any:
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


def _build_client(stereo: Any, scratch: Path) -> bytes:
    binary = scratch / "frico-xr-stereo-frame"
    headers = scratch / "headers"
    for name in ("openxr", "vulkan", "vk_video"):
        source = stereo.DEFAULT_VULKAN_INCLUDE_DIR.parent / name
        if name != "vk_video" or source.is_dir():
            shutil.copytree(source, headers / name)
    stereo.compile_stereo_frame_client(
        binary, work_dir=scratch, openxr_include_dir=headers / "openxr",
        vulkan_include_dir=headers / "vulkan", timeout_seconds=90,
    )
    with binary.open("rb") as stream:
        data = stream.read(MAX_CLIENT_BYTES + 1)
    if len(data) > MAX_CLIENT_BYTES:
        raise GuestXRError("Stereo client exceeds its dedicated byte cap")
    validate_aarch64_elf_bytes(data, "stereo client")
    return data


def _run_qemu(cmd: list[str], scratch: Path) -> tuple[int | None, bool, bytes]:
    with subprocess.Popen(
        cmd, cwd=scratch, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, bufsize=0, start_new_session=True,
    ) as proc:
        assert proc.stdout is not None
        fd = proc.stdout.fileno()
        deadline = time.monotonic() + GUEST_TIMEOUT_SECONDS
        output = bytearray()
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([fd], [], [], max(0, deadline - time.monotonic()))
                if not ready:
                    break
                chunk = os.read(fd, min(8192, MAX_CONSOLE_BYTES + 1 - len(output)))
                if not chunk:
                    return proc.wait(timeout=max(0, deadline - time.monotonic())), False, bytes(output)
                output.extend(chunk)
                if len(output) > MAX_CONSOLE_BYTES:
                    raise GuestXRError(f"Guest console exceeded {MAX_CONSOLE_BYTES} bytes")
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


def evaluate_console(
    output: bytes, exit_code: int | None, timed_out: bool, stereo: Any,
) -> tuple[dict[str, Any], list[str]]:
    text = output.decode("utf-8", errors="replace").replace("\r\n", "\n")
    errors = []
    observations: dict[str, Any] = {}
    if timed_out or exit_code != 0:
        errors.append(f"QEMU did not shut down normally (exit={exit_code}, timed_out={timed_out})")
    for marker in ("FRICO_GUEST_XR_DISK_AND_RAM_OK", "FRICO_GUEST_XR_MAPPED_RUNTIME_OK", "FRICO_GUEST_XR_DONE"):
        if text.splitlines().count(marker) != 1:
            errors.append(f"Missing or duplicated guest proof marker: {marker}")
    if (
        re.search(r"^FRICO_GUEST_XR_UNPRIVILEGED [1-9][0-9]* 700$", text, re.MULTILINE) is None
        or "reboot: Power down" not in text
    ):
        errors.append("Missing ordinary-user or kernel poweroff evidence")
    blocks = list(_CASE_BLOCK.finditer(text))
    if tuple(m[1] for m in blocks) != CASES or text.count("FRICO_GUEST_XR_BEGIN ") != len(CASES):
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
                name, int(rc), report, stderr, service_log, ready == "1",
            )
        except (TypeError, ValueError, AttributeError) as exc:
            errors.append(f"{name}: malformed stereo client evidence: {exc}")
            continue
        observations[name] = {"passed": passed, **detail}
        errors.extend(failures)
    return observations, errors


def _unchanged_disk(disk: Path, original: tuple[int, str]) -> str:
    current = _validate_native_ext4_regular_file(disk)
    if current != original:
        raise GuestXRError("Native disk size or SHA-256 changed during the diagnostic")
    return current[1]


def run_check(bundle: Path, inputs: Path, work_dir: Path, expected_sha256: str | None = None) -> dict[str, Any]:
    if not work_dir.is_dir() or work_dir.is_symlink():
        raise GuestXRError("--work-dir must be an existing, non-symlink scratch directory")
    work_dir = work_dir.resolve()
    if any(work_dir.is_relative_to(root) for root in (REPO, bundle.resolve(), inputs.resolve())):
        raise GuestXRError("--work-dir must be outside the checkout, bundle and inputs")
    verification = verify_native_boot_inputs(bundle, inputs)
    if not verification.passed:
        raise GuestXRError("Preflight failed:\n  " + "\n  ".join(verification.errors))
    _verifier_digests(verification.expected_guest_digests)
    assert verification.ext4_path and verification.ext4_sha256 and verification.kernel_path
    initial = verification.ext4_size_bytes, verification.ext4_sha256
    if expected_sha256 is not None and initial[1] != expected_sha256:
        raise GuestXRError("Native disk SHA-256 differs from --expected-disk-sha256")
    disk = Path(verification.ext4_path)
    qemu = shutil.which("qemu-system-aarch64")
    if not qemu:
        raise GuestXRError("qemu-system-aarch64 not found in PATH")
    stereo = _stereo_helpers()
    with tempfile.TemporaryDirectory(prefix="frico-guest-xr-", dir=work_dir) as temporary:
        scratch = Path(temporary).resolve()
        kernel = scratch / "Image"
        initrd = scratch / "bootstrap.cpio.gz"
        _decompress_gzip_kernel(Path(verification.kernel_path), kernel)
        client = _build_client(stereo, scratch)
        initrd_size, payload, provenance = _build_bootstrap(initrd, inputs, verification, client)
        cmd = build_native_boot_qemu_command(
            qemu_bin=qemu, kernel_path=kernel, initramfs_path=initrd, ext4_root_path=disk,
            memory_mb=GUEST_MEMORY_MIB,
        )
        cmd[1:1] = ["-accel", "tcg"]
        cmd[-1] = cmd[-1].replace(f"systemd.unit={NATIVE_BOOT_TARGET}", f"systemd.unit={XR_TARGET}")
        _unchanged_disk(disk, initial)
        try:
            rc, timed_out, output = _run_qemu(cmd, scratch)
        finally:
            after = _unchanged_disk(disk, initial)
    cases, errors = evaluate_console(output, rc, timed_out, stereo)
    result = {
        "passed": not errors,
        "boot_ready": False,
        "flashable_image": False,
        "hardware_tested": False,
        "simulation": "Monado simulated HMD, null compositor, CPU Lavapipe",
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
    if errors:
        result["console_tail"] = output[-8192:].decode("utf-8", errors="replace")
    return result


def _sha256_arg(value: str) -> str:
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise argparse.ArgumentTypeError("expected a 64-digit SHA-256")
    return value.lower()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle-dir", required=True, type=Path)
    parser.add_argument("--inputs-dir", required=True, type=Path)
    parser.add_argument("--work-dir", required=True, type=Path, help="existing private scratch parent")
    parser.add_argument("--expected-disk-sha256", type=_sha256_arg)
    args = parser.parse_args()

    def terminate(signum: int, _frame: Any) -> None:
        raise KeyboardInterrupt(f"signal {signum}")

    previous = signal.signal(signal.SIGTERM, terminate)
    try:
        report = run_check(args.bundle_dir, args.inputs_dir, args.work_dir, args.expected_disk_sha256)
    except KeyboardInterrupt:
        print("Guest XR interrupted", file=sys.stderr)
        return 130
    except (GuestXRError, NativeBootError, ManifestError, InitramfsError, RunnerError,
            OSError, RuntimeError, ValueError, tarfile.TarError, subprocess.SubprocessError) as exc:
        print(f"Guest XR: {exc}", file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous)
    print(json.dumps(report, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
