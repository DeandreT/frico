# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Public native-boot API and isolated read-only QEMU orchestration."""

from __future__ import annotations

from contextlib import ExitStack
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import secrets
import select
import shutil
import stat
import subprocess
import tempfile
import time
from types import ModuleType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ._native_android import AndroidCapture

from ._native_boot_assets import (
    _import_frico_target_dsp_helper_asset,
    _import_frico_target_standalone_session,  # noqa: F401 - Established test helper.
    resolve_dsp_helper_identity,
)
from ._native_boot_bootstrap import (
    build_native_boot_qemu_command,
    build_native_bootstrap_initramfs,
)
from ._native_boot_console import (
    _import_frico_xr_driver_smoke,  # noqa: F401 - Established test helper.
    _import_frico_xr_monado_diag,  # noqa: F401 - Established test helper.
    evaluate_native_boot_console,
    parse_native_boot_console,
)
from ._native_boot_contract import (
    ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S,
    DSP_HELPER_REL,
    FORBIDDEN_NATIVE_EXACT_PATHS,
    FORBIDDEN_NATIVE_SUBSTRINGS,
    GUEST_CLEANLINESS_ABSENT_PATHS,
    LOGIND_UNIT,
    MAX_MANIFEST_JSON_BYTES,
    MAX_NATIVE_EXT4_BYTES,
    NATIVE_BOOT_TARGET,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    NATIVE_SYSTEMD_PATH,
    REQUIRED_NATIVE_ROOT_PATHS,
    STANDALONE_HELPER_REL,
    STANDALONE_LIBEXEC_DIR,
    STANDALONE_UNIT_REL,
    SYSTEMD_BUS_NAMES,
    NativeBootError,
    NativeBootReport,
    NativeBootVerification,
    ParsedNativeConsole,
    _has_systemd_bus_policy,
)
from ._native_boot_inputs import (
    _import_frico_native,
    _import_frico_system_ext4,
    _import_frico_system_native_boundary,
    _read_json_file_bounded,
    _validate_native_ext4_regular_file,  # noqa: F401 - Consumed by the separate guest-XR entrypoint.
    _verify_file_digest,
)
from ._native_boot_inputs import (
    audit_native_ext4_manifest as _audit_native_ext4_manifest,
)
from ._native_boot_scripts import (
    _render_ephemeral_systemd_units,  # noqa: F401 - Established test helper.
    build_native_probe_args,
)
from ._native_boot_services import (
    evaluate_ephemeral_overlay_services,
    evaluate_standalone_check_output,
    parse_dbus_list_names,
)
from .initramfs import MAX_EXTRACTED_FILE_BYTES
from .manifest import (
    DEFAULT_MANIFEST_PATH,
    ManifestError,
    RuntimeManifest,
    inspect_arm64_kernel_image,
    load_manifest,
    resolve_input_file,
    validate_aarch64_elf_file,
)
from .runner import (
    MAX_CONSOLE_BYTES,
    NONCE_PATTERN,
    RunnerError,
    _decompress_gzip_kernel,
    _terminate_process_group,
)

__all__ = [
    "ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S",
    "DSP_HELPER_REL",
    "FORBIDDEN_NATIVE_EXACT_PATHS",
    "FORBIDDEN_NATIVE_SUBSTRINGS",
    "GUEST_CLEANLINESS_ABSENT_PATHS",
    "LOGIND_UNIT",
    "MAX_MANIFEST_JSON_BYTES",
    "MAX_NATIVE_EXT4_BYTES",
    "NATIVE_BOOT_TARGET",
    "NATIVE_KEY_DIGEST_CHECKS",
    "NATIVE_LD_LIST_BASE_TARGETS",
    "NATIVE_LD_LIST_XR_EXTENDED_TARGETS",
    "NATIVE_SYSTEMD_PATH",
    "REQUIRED_NATIVE_ROOT_PATHS",
    "STANDALONE_HELPER_REL",
    "STANDALONE_LIBEXEC_DIR",
    "STANDALONE_UNIT_REL",
    "SYSTEMD_BUS_NAMES",
    "NativeBootError",
    "NativeBootReport",
    "NativeBootVerification",
    "ParsedNativeConsole",
    "audit_native_ext4_manifest",
    "build_native_boot_qemu_command",
    "build_native_bootstrap_initramfs",
    "build_native_probe_args",
    "evaluate_ephemeral_overlay_services",
    "evaluate_native_boot_console",
    "evaluate_standalone_check_output",
    "parse_dbus_list_names",
    "parse_native_boot_console",
    "run_native_filesystem_boot_check",
    "verify_native_boot_inputs",
]


def _expected_dsp_helper_asset(claimed_sha256: object) -> tuple[str, int, int]:
    """Resolve the DSP identity through the established lazy asset loader."""
    return resolve_dsp_helper_identity(
        _import_frico_target_dsp_helper_asset, claimed_sha256
    )


def audit_native_ext4_manifest(
    ext4_manifest: dict[str, Any],
) -> tuple[
    list[str], dict[str, Any], dict[str, str], tuple[str, ...], list[dict[str, str]]
]:
    """Audit a verified frico_system ext4 manifest for clean native boot suitability.

    Returns ``(errors, capabilities, expected_guest_digests, ld_list_targets, static_profile_gaps)``.
    Refuses any VM/test/mock/synthetic-ID contamination baked into the native ext4 image.
    """
    return _audit_native_ext4_manifest(
        ext4_manifest,
        expected_dsp_helper_asset=_expected_dsp_helper_asset,
    )


def _guard_native_ext4_path(path: Path) -> None:
    raw = str(path)
    if any(ch in raw for ch in ("\x00", "\n", "\r")):
        raise NativeBootError(f"Unsafe characters in native ext4 path: {raw!r}")
    if raw.startswith("/dev/"):
        raise NativeBootError(
            f"Refusing block device path as native ext4 image: {path}"
        )
    if path.is_symlink():
        raise NativeBootError(f"Refusing symlink native ext4 image path: {path}")


def _measure_native_ext4(path: Path) -> tuple[int, str]:
    _guard_native_ext4_path(path)
    sys_ext4 = _import_frico_system_ext4()
    try:
        measured: tuple[str, int] = sys_ext4.measure_native_ext4_image(
            path, max_image_bytes=MAX_NATIVE_EXT4_BYTES
        )
    except sys_ext4.Ext4Error as exc:
        raise NativeBootError(str(exc)) from exc
    digest, size = measured
    return size, digest


def _verify_explicit_ext4(
    path: Path,
    manifest: dict[str, Any],
    system_ext4_mod: ModuleType | None,
) -> tuple[int, str | None, list[str]]:
    _guard_native_ext4_path(path)
    sys_ext4 = _import_frico_system_ext4()
    if system_ext4_mod is not None and system_ext4_mod is not sys_ext4:
        raise NativeBootError(
            "Explicit ext4 verification requires the paired frico_system verifier"
        )
    report = sys_ext4.verify_ext4_image(
        path,
        manifest=manifest,
        check_all_bytes=True,
        max_image_bytes=MAX_NATIVE_EXT4_BYTES,
        require_ext4_magic=True,
    )
    if isinstance(report, dict) and report.get("verified") is False:
        errors = report.get("errors")
        if (
            isinstance(errors, list)
            and errors
            and all(isinstance(error, str) for error in errors)
        ):
            return 0, None, [f"ext4 verify: {error}" for error in errors]
    if isinstance(report, dict) and (
        report.get("verified") is True
        and report.get("image_sha256_verified") is True
        and report.get("manifest_supplied") is True
        and report.get("check_all_bytes") is True
        and report.get("e2fsck_clean") is True
        and type(report.get("expected_regular_files")) is int
        and type(report.get("checked_file_bytes")) is int
        and 0 <= report["checked_file_bytes"] == report["expected_regular_files"]
    ):
        size, digest = report.get("image_size_bytes"), report.get("image_sha256")
        if (
            type(size) is int
            and 2048 <= size <= MAX_NATIVE_EXT4_BYTES
            and (isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest))
        ):
            return size, digest, []
    raise NativeBootError(
        "Malformed or incomplete frico_system ext4 verification evidence"
    )


def _read_bundled_ext4_manifest(path: Path, expected: dict[str, Any]) -> dict[str, Any]:
    """Parse the same bounded bytes that match the native verifier's manifest pin."""
    try:
        fd = os.open(path, os.O_PATH | os.O_NOFOLLOW)
        try:
            info = os.fstat(fd)
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise NativeBootError(
                    f"Bundled ext4 manifest must be a regular file: {path}"
                )
            if info.st_size > MAX_MANIFEST_JSON_BYTES:
                raise NativeBootError(
                    f"Bundled ext4 manifest exceeds size limit: {path}"
                )
            with open(f"/proc/self/fd/{fd}", "rb") as stream:
                raw = stream.read(MAX_MANIFEST_JSON_BYTES + 1)
        finally:
            os.close(fd)
    except OSError as exc:
        raise NativeBootError(
            f"Bundled ext4 manifest not accessible: {path} ({exc})"
        ) from exc
    expected_size = expected.get("manifest_size_bytes")
    expected_sha = expected.get("manifest_sha256")
    if (
        len(raw) > MAX_MANIFEST_JSON_BYTES
        or type(expected_size) is not int
        or len(raw) != expected_size
        or not isinstance(expected_sha, str)
        or not re.fullmatch(r"[0-9a-f]{64}", expected_sha)
    ):
        raise NativeBootError(
            "Bundled ext4 manifest changed after native bundle verification"
        )
    boundary = _import_frico_system_native_boundary()
    try:
        digest, matched = boundary.check_manifest_pin(
            raw, expected_sha, allow_large=True
        )
    except boundary.ArtifactEngineUnavailable as exc:
        raise NativeBootError(str(exc)) from None
    if not matched or digest != expected_sha:
        raise NativeBootError(
            "Bundled ext4 manifest changed after native bundle verification"
        )
    result = json.loads(raw.decode("utf-8"))
    if not isinstance(result, dict):
        raise NativeBootError("Bundled ext4 manifest root must be a JSON object")
    return result


def verify_native_boot_inputs(
    bundle_dir: Path,
    inputs_dir: Path,
    *,
    manifest: RuntimeManifest | None = None,
    ext4_image: Path | None = None,
    ext4_manifest_path: Path | None = None,
    xr_probe_bin: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
    ephemeral_overlay: bool = False,
    native_mod: ModuleType | None = None,
    system_ext4_mod: ModuleType | None = None,
    require_pico_lifecycle: bool = False,
) -> NativeBootVerification:
    """Strictly read-only offline verification of a native board bundle, clean ext4, and bootstrap pins."""
    eff_manifest = (
        manifest if manifest is not None else load_manifest(DEFAULT_MANIFEST_PATH)
    )
    errors: list[str] = []
    bootstrap_packages: list[dict[str, Any]] = []
    external_probe_digests: dict[str, str] = {}

    # 1. Verify the Frico native board bundle strictly read-only via frico_native.verify_native_bundle
    bundle_manifest_sha: str | None = None
    kernel_path: Path | None = None
    kernel_sha256: str | None = None
    resolved_ext4: Path | None = None
    resolved_ext4_man: Path | None = None
    ext4_sha256: str | None = None
    ext4_size = 0
    ext4_entry_count = 0
    capabilities: dict[str, Any] = {}
    expected_digests: dict[str, str] = {}
    ld_targets: tuple[str, ...] = ()
    static_gaps: list[dict[str, str]] = []

    nat = native_mod
    try:
        nat = native_mod if native_mod is not None else _import_frico_native()
        b_res = nat.verify_native_bundle(bundle_dir)
    except Exception as exc:  # noqa: BLE001 - Convert sibling verifier failures to preflight diagnostics.
        errors.append(f"Native board bundle verification error: {exc}")
        b_res = None

    if isinstance(b_res, dict):
        if (
            require_pico_lifecycle
            and b_res.get("pico_only_driver_verified") is not True
        ):
            errors.append("Expected verified PICO-only driver selection")
        bundle_manifest_sha = b_res.get("manifest_sha256")
        if not b_res.get("verified"):
            for b_err in b_res.get("errors", []):
                errors.append(f"native bundle: {b_err}")
        if not b_res.get("board_verified"):
            errors.append("Native bundle board/ verification did not pass")
        if not b_res.get("target_verified"):
            errors.append("Native bundle target/ verification did not pass")

        cand_kernel = bundle_dir / "board" / "Image.gz"
        if cand_kernel.is_file() and not cand_kernel.is_symlink():
            kernel_path = cand_kernel
            try:
                kh = inspect_arm64_kernel_image(cand_kernel)
                kernel_sha256 = kh.sha256
                kp_spec = eff_manifest.alternate_kernels.get("phoenix-7.2-15")
                if kp_spec is None:
                    errors.append(
                        "VM manifest missing pinned phoenix-7.2-15 kernel entry"
                    )
                elif kh.sha256 != kp_spec.sha256 or kh.size != kp_spec.size:
                    errors.append(
                        f"Bundle kernel board/Image.gz digest/size mismatch vs pinned phoenix-7.2-15 "
                        f"(got {kh.sha256}/{kh.size}, expected {kp_spec.sha256}/{kp_spec.size})"
                    )
            except ManifestError as exc:
                errors.append(f"Bundle kernel ARM64 Image header check failed: {exc}")
        else:
            errors.append(f"Bundle missing regular board/Image.gz: {cand_kernel}")

        # Resolve clean native ext4 image + manifest (either bundled or explicitly supplied)
        if ext4_image is not None:
            if ext4_manifest_path is None:
                errors.append(
                    "--ext4-image requires --ext4-manifest for read-only verification"
                )
            else:
                resolved_ext4 = ext4_image
                resolved_ext4_man = ext4_manifest_path
                try:
                    ext4_man_obj = _read_json_file_bounded(
                        ext4_manifest_path, "ext4 manifest"
                    )
                    ext4_size, ext4_sha256, ext4_errors = _verify_explicit_ext4(
                        ext4_image,
                        ext4_man_obj,
                        system_ext4_mod,
                    )
                    errors.extend(ext4_errors)
                    (
                        audit_errs,
                        capabilities,
                        expected_digests,
                        ld_targets,
                        static_gaps,
                    ) = audit_native_ext4_manifest(ext4_man_obj)
                    errors.extend(audit_errs)
                    ext4_entry_count = int(capabilities.get("ext4_entry_count", 0))
                except Exception as exc:  # noqa: BLE001 - Report explicit disk verification errors.
                    errors.append(f"Explicit ext4 image verification failed: {exc}")
        else:
            if ext4_manifest_path is not None:
                errors.append("--ext4-manifest requires --ext4-image")
            elif b_res.get("combined_rootfs_verified") is not True:
                errors.append(
                    "Native bundle has no verified rootfs/pico4-native-combined.ext4 "
                    "(rebuild with frico_native --base-dir ... --assemble-rootfs or pass --ext4-image + --ext4-manifest)"
                )
            else:
                resolved_ext4 = bundle_dir / "rootfs" / "pico4-native-combined.ext4"
                resolved_ext4_man = (
                    bundle_dir / "rootfs" / "pico4-native-combined.ext4.manifest.json"
                )
                try:
                    # This is a new open at the VM boundary: the native bundle
                    # report does not own the inode the VM is about to consume.
                    if native_mod is not None and nat is not _import_frico_native():
                        raise NativeBootError(
                            "Bundled ext4 verification requires the native bundle verifier"
                        )
                    identity = b_res.get("combined_rootfs_identity")
                    if not isinstance(identity, dict):
                        raise NativeBootError(
                            "Native bundle verification supplied no ext4 identity"
                        )
                    ext4_size, ext4_sha256 = _measure_native_ext4(resolved_ext4)
                    if (ext4_size, ext4_sha256) != (
                        identity.get("size_bytes"),
                        identity.get("sha256"),
                    ):
                        raise NativeBootError(
                            "Bundled ext4 image changed after native bundle verification"
                        )
                    ext4_man_obj = _read_bundled_ext4_manifest(
                        resolved_ext4_man, identity
                    )
                    (
                        audit_errs,
                        capabilities,
                        expected_digests,
                        ld_targets,
                        static_gaps,
                    ) = audit_native_ext4_manifest(ext4_man_obj)
                    errors.extend(audit_errs)
                    ext4_entry_count = int(capabilities.get("ext4_entry_count", 0))
                except (NativeBootError, ValueError) as exc:
                    errors.append(str(exc))

    # 2. Verify ONLY the 2 pinned FOSS bootstrap packages (busybox + glibc) in --inputs-dir
    #    Used strictly to assemble the ephemeral external switch_root initramfs.
    if not inputs_dir.is_dir():
        errors.append(f"Bootstrap inputs directory not found: {inputs_dir}")
    else:
        for pkg in eff_manifest.packages:
            if pkg.name not in ("busybox", "glibc"):
                continue
            pkg_path = resolve_input_file(
                inputs_dir, pkg.filename, ("holo", "packages", pkg.repo)
            )
            if pkg_path is None:
                errors.append(
                    f"Missing pinned bootstrap package {pkg.filename!r} under {inputs_dir} "
                    f"(required strictly for external ephemeral switch_root initramfs)"
                )
                continue
            ok, msg, actual_size, actual_sha = _verify_file_digest(
                pkg_path, pkg.size, pkg.sha256
            )
            if not ok:
                errors.append(f"Bootstrap package {pkg.name}: {msg}")
            else:
                bootstrap_packages.append(
                    {
                        "name": pkg.name,
                        "version": pkg.version,
                        "filename": pkg.filename,
                        "size_bytes": actual_size,
                        "sha256": actual_sha,
                        "role": "external_ephemeral_initramfs_only",
                    }
                )

    # 3. Verify optional external ARM64 probe binaries (staged strictly in /run tmpfs, NEVER in ext4)
    for label, guest_key, probe_path in (
        (
            "External ARM64 OpenXR probe (--xr-probe-bin)",
            "run/frico-native-check/bin/frico-xr-probe",
            xr_probe_bin,
        ),
        (
            "External ARM64 OpenVR/Basalt driver probe (--xr-driver-probe-bin)",
            "run/frico-native-check/bin/frico-driver-smoke",
            xr_driver_probe_bin,
        ),
    ):
        if probe_path is None:
            continue
        if probe_path.is_symlink():
            errors.append(f"Refusing symlink {label}: {probe_path}")
            continue
        try:
            psize, psha = validate_aarch64_elf_file(
                probe_path,
                label,
                follow_symlinks=False,
                max_bytes=MAX_EXTRACTED_FILE_BYTES,
            )
        except ManifestError as exc:
            errors.append(str(exc))
            continue
        if psize > MAX_EXTRACTED_FILE_BYTES:
            errors.append(f"{label} exceeds size limit ({psize} bytes)")
            continue
        if capabilities and not capabilities.get("has_xr_extended_libs"):
            errors.append(
                f"{label} requires a native rootfs with xr-extended libraries "
                "(libvulkan.so.1, libdrm, wayland, fmt, opencv, onetbb)"
            )
            continue
        external_probe_digests[guest_key] = psha

    if ephemeral_overlay and capabilities:
        missing_ov_reqs = [
            req_name
            for req_name in (
                "has_mount_binary",
                "has_empty_machine_id_mountpoint",
                "has_dbus_system_bus",
                "has_mutable_boot_tools",
            )
            if not capabilities.get(req_name)
        ]
        if missing_ov_reqs:
            errors.append(
                "--ephemeral-overlay requires a pico4-runtime-class native ext4 missing: "
                + ", ".join(missing_ov_reqs)
            )
        if _has_systemd_bus_policy(capabilities, "org.freedesktop.login1"):
            missing_logind_paths = capabilities["missing_logind_paths"]
            if missing_logind_paths:
                errors.append(
                    "--ephemeral-overlay requires native logind with the login1 policy; missing: "
                    + ", ".join("/" + path for path in missing_logind_paths)
                )

    return NativeBootVerification(
        passed=len(errors) == 0,
        bundle_dir=str(bundle_dir),
        kernel_path=str(kernel_path) if kernel_path else None,
        kernel_sha256=kernel_sha256,
        ext4_path=str(resolved_ext4) if resolved_ext4 else None,
        ext4_manifest_path=str(resolved_ext4_man) if resolved_ext4_man else None,
        ext4_sha256=ext4_sha256,
        ext4_size_bytes=ext4_size,
        ext4_entry_count=ext4_entry_count,
        bundle_manifest_sha256=bundle_manifest_sha,
        profile_capabilities=capabilities,
        expected_guest_digests=expected_digests,
        ld_list_targets=ld_targets,
        static_profile_gaps=tuple(static_gaps),
        external_probe_digests=external_probe_digests,
        bootstrap_packages=tuple(bootstrap_packages),
        errors=tuple(errors),
    )


@dataclass(frozen=True)
class _NativeSerialRun:
    console: str
    truncated: bool
    handshake_sent: bool
    exit_code: int | None
    timed_out: bool
    elapsed: float


def _run_native_serial(
    command: list[str],
    *,
    nonce: str,
    timeout: float,
    fds: tuple[int, ...] = (),
    cwd: Path | None = None,
    gpt_root: bool = False,
) -> _NativeSerialRun:
    t0 = time.monotonic()
    deadline = t0 + timeout
    proc = subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
        start_new_session=True,
        pass_fds=fds,
        cwd=cwd,
    )
    assert proc.stdin is not None and proc.stdout is not None
    output = bytearray()
    truncated = handshake_sent = timed_out = False
    try:
        stdout_fd = proc.stdout.fileno()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                timed_out = True
                break
            ready, _, _ = select.select([stdout_fd], [], [], min(0.2, remaining))
            if not ready:
                continue
            chunk = os.read(stdout_fd, 4096)
            if not chunk:
                break
            room = MAX_CONSOLE_BYTES - len(output)
            output.extend(chunk[:room])
            truncated |= len(chunk) > room
            if handshake_sent:
                continue
            start = (
                output.find(b"FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1") if gpt_root else 0
            )
            if gpt_root and start < 0:
                continue
            if re.search(rb"FRICO_VM_HANDSHAKE_READY\r?\n", output[max(0, start) :]):
                try:
                    proc.stdin.write(f"FRICO_PING {nonce}\n".encode("ascii"))
                    proc.stdin.flush()
                    handshake_sent = True
                except BrokenPipeError:
                    pass
        if not timed_out:
            try:
                proc.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                timed_out = True
    finally:
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        if proc.poll() is None:
            _terminate_process_group(proc)
    return _NativeSerialRun(
        output.decode("utf-8", errors="replace"),
        truncated,
        handshake_sent,
        proc.poll(),
        timed_out,
        time.monotonic() - t0,
    )


def run_native_filesystem_boot_check(
    bundle_dir: Path,
    inputs_dir: Path,
    *,
    manifest: RuntimeManifest | None = None,
    ext4_image: Path | None = None,
    ext4_manifest_path: Path | None = None,
    xr_probe_bin: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
    qemu_bin: str | None = None,
    cpu: str = "cortex-a76",
    memory_mb: int = 512,
    smp: int = 2,
    timeout_sec: float = 60.0,
    probe_mode: str = "normal",
    nonce: str | None = None,
    workdir: Path | None = None,
    ephemeral_overlay: bool = False,
    vendor_default: bool = False,
    pico_lifecycle_header: Path | None = None,
    stock_user: bool = False,
    stock_wifi: bool = False,
    wifi_authorization: bool = False,
    android: AndroidCapture | None = None,
    usb_root: bool = False,
) -> NativeBootReport:
    """Verify an unmodified Frico native bundle + clean ext4, boot read-only under QEMU, and prove byte identity."""
    if not (1.0 <= timeout_sec <= 120.0):
        raise NativeBootError(
            f"timeout_sec must be between 1 and 120, got {timeout_sec}"
        )
    eff_manifest = (
        manifest if manifest is not None else load_manifest(DEFAULT_MANIFEST_PATH)
    )

    if type(usb_root) is not bool or (usb_root and android is None):
        raise NativeBootError("USB root requires the Android stock user profile")
    if android is not None:
        from ._native_android import AndroidCapture

        if (
            type(android) is not AndroidCapture
            or android != AndroidCapture()
            or not stock_user
            or stock_wifi
            or nonce is not None
            or (cpu, memory_mb, smp, timeout_sec) != ("cortex-a76", 768, 2, 120)
        ):
            raise NativeBootError(
                "Android requires fresh evidence and the fixed stock user profile"
            )
    if type(wifi_authorization) is not bool or (wifi_authorization and not stock_wifi):
        raise NativeBootError("Wi-Fi authorization requires the stock Wi-Fi proof")
    if type(stock_wifi) is not bool or (stock_wifi and not stock_user):
        raise NativeBootError("Stock Wi-Fi requires the stock user proof")
    if type(stock_user) is not bool or (
        stock_user and pico_lifecycle_header is not None
    ):
        raise NativeBootError("Stock user and PICO lifecycle require separate boots")
    pinned_boot = stock_user or pico_lifecycle_header is not None
    if pinned_boot and (
        not vendor_default
        or not ephemeral_overlay
        or probe_mode != "normal"
        or any(
            item is not None
            for item in (
                manifest,
                ext4_image,
                ext4_manifest_path,
                xr_probe_bin,
                xr_driver_probe_bin,
                qemu_bin,
            )
        )
    ):
        raise NativeBootError(
            "This check requires the pinned vendor-default bundle and guest"
        )
    ver = verify_native_boot_inputs(
        bundle_dir,
        inputs_dir,
        manifest=eff_manifest,
        ext4_image=ext4_image,
        ext4_manifest_path=ext4_manifest_path,
        xr_probe_bin=xr_probe_bin,
        xr_driver_probe_bin=xr_driver_probe_bin,
        ephemeral_overlay=ephemeral_overlay,
        require_pico_lifecycle=pinned_boot,
    )
    if not ver.passed:
        raise NativeBootError(
            "Pre-boot native bundle / ext4 verification failed:\n  - "
            + "\n  - ".join(ver.errors)
        )

    assert ver.kernel_path is not None and ver.kernel_sha256 is not None
    assert ver.ext4_path is not None and ver.ext4_sha256 is not None
    kernel_path = Path(ver.kernel_path)
    ext4_path = Path(ver.ext4_path)
    ext4_size_before, ext4_sha_before = ver.ext4_size_bytes, ver.ext4_sha256
    if wifi_authorization:
        from ._native_authorization import require_authorization_image

        require_authorization_image(ext4_size_before, ext4_sha_before)
    elif stock_wifi:
        from ._native_wifi import require_wifi_image

        require_wifi_image(ext4_size_before, ext4_sha_before)
    elif stock_user:
        from ._native_user import require_user_image

        require_user_image(ext4_size_before, ext4_sha_before)
    if pico_lifecycle_header is not None:
        from ._native_pico import require_production_image

        require_production_image(ext4_size_before, ext4_sha_before)

    resolved_qemu = (
        "/usr/bin/qemu-system-aarch64"
        if android is not None
        else qemu_bin or shutil.which("qemu-system-aarch64")
    )
    if not resolved_qemu:
        raise NativeBootError("qemu-system-aarch64 not found in PATH")

    run_nonce = nonce if nonce is not None else f"frico-{secrets.token_hex(8)}"
    if not NONCE_PATTERN.match(run_nonce):
        raise NativeBootError(f"Invalid handshake nonce {run_nonce!r}")

    if workdir is not None:
        try:
            workdir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise NativeBootError(f"Failed creating workdir {workdir}: {exc}") from exc

    with (
        tempfile.TemporaryDirectory(prefix="frico-native-boot-", dir=workdir) as tmpdir,
        ExitStack() as snapshots,
    ):
        tmp_root = Path(tmpdir)
        os.chmod(tmp_root, 0o700)
        boot_disk = ext4_path
        if pinned_boot:
            # Never reopen caller-owned paths for execution after admission.
            from ._package_snapshot import PackageSnapshotError, verified_package_path

            try:
                kernel_path = snapshots.enter_context(
                    verified_package_path(
                        kernel_path,
                        eff_manifest.alternate_kernels["phoenix-7.2-15"].size,
                        ver.kernel_sha256,
                        follow_symlinks=False,
                        directory=tmp_root,
                    )
                )
                boot_disk = snapshots.enter_context(
                    verified_package_path(
                        ext4_path,
                        ext4_size_before,
                        ext4_sha_before,
                        follow_symlinks=False,
                        directory=tmp_root,
                    )
                )
            except PackageSnapshotError as exc:
                raise NativeBootError(str(exc)) from exc
        boot_kernel = tmp_root / "Image"
        try:
            _decompress_gzip_kernel(kernel_path, boot_kernel)
        except RunnerError as exc:
            raise NativeBootError(str(exc)) from exc

        initramfs_path = tmp_root / "ephemeral-bootstrap.cpio.gz"
        has_standalone = bool(ver.profile_capabilities.get("has_standalone_session"))
        has_dsp_helper = bool(ver.profile_capabilities.get("has_dsp_runtime_helper"))
        _, rd_pin, rd_size, disclosure = build_native_bootstrap_initramfs(
            eff_manifest,
            inputs_dir,
            initramfs_path,
            expected_digest_paths=tuple(sorted(ver.expected_guest_digests.keys())),
            ld_list_targets=ver.ld_list_targets,
            xr_probe_bin=xr_probe_bin,
            xr_driver_probe_bin=xr_driver_probe_bin,
            has_standalone_session=has_standalone,
            has_dsp_runtime_helper=has_dsp_helper,
            ephemeral_overlay=ephemeral_overlay,
            request_logind=_has_systemd_bus_policy(
                ver.profile_capabilities, "org.freedesktop.login1"
            ),
            vendor_default=vendor_default,
            pico_lifecycle_header=pico_lifecycle_header,
            stock_user=stock_user,
            stock_wifi=stock_wifi,
            wifi_authorization=wifi_authorization,
            android_user=android is not None,
            usb_root=usb_root,
        )

        serial: _NativeSerialRun | None = None
        if android is not None:
            from ._native_android import run_android

            try:
                cmd = run_android(
                    android,
                    boot_kernel,
                    initramfs_path,
                    rd_size,
                    rd_pin,
                    boot_disk,
                    ext4_size_before,
                    ext4_sha_before,
                    run_nonce,
                    usb_root=usb_root,
                )
            except Exception as error:
                if usb_root:
                    # An early collector failure bypasses the normal two postchecks.
                    for label, path in (
                        ("private", boot_disk),
                        ("original", ext4_path),
                    ):
                        try:
                            if _measure_native_ext4(path) != (
                                ext4_size_before,
                                ext4_sha_before,
                            ):
                                note = f"{label} USB disk changed"
                            else:
                                continue
                        except (OSError, NativeBootError) as check_error:
                            note = f"{label} USB disk check failed: {check_error}"
                        add_note = getattr(error, "add_note", None)
                        if callable(add_note):
                            add_note(note)
                        else:  # Python 3.10: preserve the original collector exception.
                            vars(error).setdefault("__notes__", []).append(note)
                raise
        else:
            cmd = build_native_boot_qemu_command(
                qemu_bin=resolved_qemu,
                kernel_path=boot_kernel,
                initramfs_path=initramfs_path,
                ext4_root_path=boot_disk,
                cpu=cpu,
                memory_mb=memory_mb,
                smp=smp,
                probe_mode=probe_mode,
                vendor_default=vendor_default,
            )
            serial = _run_native_serial(cmd, nonce=run_nonce, timeout=timeout_sec)
        if pinned_boot and _measure_native_ext4(boot_disk) != (
            ext4_size_before,
            ext4_sha_before,
        ):
            raise NativeBootError("Private boot disk changed")

    # Post-boot byte-identity check on the unmodified native ext4 disk
    ext4_size_after, ext4_sha_after = _measure_native_ext4(ext4_path)
    if android is not None:
        from ._native_android import validate

        serial = validate(android, usb_root=usb_root)
        disclosure.update(
            mechanism="android_v2_xip_stock_user",
            image_sha256=android.image_sha256,
            layout=android.layout,
        )
    assert serial is not None

    (
        parsed,
        checks,
        failures,
        observed_gaps,
        unexpected_failed,
        ld_results,
        ext_monado_report,
        ext_driver_report,
    ) = evaluate_native_boot_console(
        serial.console,
        truncated=serial.truncated,
        nonce=run_nonce,
        usb_root=usb_root,
        handshake_sent=serial.handshake_sent,
        qemu_exit_code=serial.exit_code,
        timed_out=serial.timed_out,
        ext4_sha256_before=ext4_sha_before,
        ext4_sha256_after=ext4_sha_after,
        ext4_size_before=ext4_size_before,
        ext4_size_after=ext4_size_after,
        profile_capabilities=ver.profile_capabilities,
        expected_guest_digests=ver.expected_guest_digests,
        ld_list_targets=ver.ld_list_targets,
        static_profile_gaps=ver.static_profile_gaps,
        external_probe_digests=ver.external_probe_digests,
        expect_external_xr_probe=xr_probe_bin is not None,
        expect_external_driver_probe=xr_driver_probe_bin is not None,
        ephemeral_overlay=ephemeral_overlay,
        vendor_default=vendor_default,
    )

    standalone_report: dict[str, Any] | None = None
    if ver.profile_capabilities.get("has_standalone_session"):
        _, _, standalone_report = evaluate_standalone_check_output(
            parsed.fields.get("FRICO_NATIVE_STANDALONE_CHECK_RC"),
            parsed.standalone_check_json_raw,
            require_unprivileged_and_runtime_dir=ephemeral_overlay,
        )

    system_services_report: dict[str, Any] | None = None
    if ephemeral_overlay:
        _, _, system_services_report = evaluate_ephemeral_overlay_services(
            parsed, ver.profile_capabilities, usb_root=usb_root
        )

    if pico_lifecycle_header is not None:
        from ._native_pico import lifecycle_passed

        checks["pico_only_lifecycle"] = lifecycle_passed(serial.console)
        if not checks["pico_only_lifecycle"]:
            failures = (*failures, "Unprivileged PICO-only lifecycle proof failed")
    if stock_user:
        from ._native_user import user_witness

        witness = user_witness(serial.console, run_nonce)
        checks["stock_user_manager"] = witness is not None
        if witness is None:
            failures = (*failures, "Missing or inconsistent stock user evidence")
        elif system_services_report is not None:
            system_services_report["stock_user"] = witness
    if stock_wifi:
        from ._native_wifi import wifi_witness

        wifi = wifi_witness(serial.console, run_nonce)
        checks["stock_wifi"] = wifi is not None
        if wifi is None:
            failures = (*failures, "Missing or inconsistent stock Wi-Fi evidence")
        elif system_services_report is not None:
            system_services_report["stock_wifi"] = wifi
    if wifi_authorization:
        from ._native_authorization import authorization_witness

        authorization = authorization_witness(serial.console, run_nonce)
        checks["wifi_authorization"] = authorization is not None
        if authorization is None:
            failures = (
                *failures,
                "Missing or inconsistent Wi-Fi authorization evidence",
            )
        elif system_services_report is not None:
            system_services_report["wifi_authorization"] = authorization
    overall_passed = bool(checks) and all(checks.values()) and len(failures) == 0
    scope_boundaries = {
        "execution_target": (
            "host_qemu_system_aarch64_virt_unmodified_native_ext4_ephemeral_ram_overlay"
            if ephemeral_overlay
            else "host_qemu_system_aarch64_virt_unmodified_native_ext4"
        ),
        "network_isolated": True,
        "host_folder_shares": False,
        "physical_devices": False,
        "disk_read_only": True,
        "ephemeral_ram_overlay_used": ephemeral_overlay,
        "native_ext4_mutated": False,
        "systemd_pid1_substituted": False,
        "fake_users_or_ids_baked": False,
        "user_login_or_pam_tested": stock_user,
        "mock_openxr_runtime_used": False,
        "fake_apps_injected": False,
        "monado_service_started": False,
        "live_openxr_instance_created": False,
        "xr_driver_init_called": False
        if pico_lifecycle_header is None
        else (True if checks["pico_only_lifecycle"] else None),
        "xr_basalt_tracking_api_called": False,
        "boot_ready": False,
        "suitable_for_device_deployment": False,
        "pico4_hardware_booted": False,
        "steamvr_executed": False,
        "proprietary_or_eula_artifacts": False,
    }

    return NativeBootReport(
        overall_passed=overall_passed,
        bundle_dir=str(bundle_dir),
        kernel_path=ver.kernel_path,
        kernel_sha256=ver.kernel_sha256,
        ext4_path=str(ext4_path),
        ext4_sha256_before=ext4_sha_before,
        ext4_sha256_after=ext4_sha_after,
        ext4_size_before=ext4_size_before,
        ext4_size_after=ext4_size_after,
        ext4_byte_identical=(
            ext4_sha_before == ext4_sha_after and ext4_size_before == ext4_size_after
        ),
        qemu_binary=resolved_qemu,
        qemu_command=tuple(cmd),
        cpu_model=cpu,
        memory_mb=memory_mb,
        smp=smp,
        probe_mode=probe_mode,
        nonce=run_nonce,
        handshake_sent=serial.handshake_sent,
        qemu_exit_code=serial.exit_code,
        timed_out=serial.timed_out,
        elapsed_seconds=serial.elapsed,
        console_truncated=serial.truncated,
        ephemeral_instrumentation=disclosure,
        profile_capabilities=ver.profile_capabilities,
        profile_gaps_observed=observed_gaps,
        failed_units_observed=parsed.failed_units,
        unexpected_failed_units=unexpected_failed,
        guest_fields=parsed.fields,
        ld_list_results=ld_results,
        external_monado_abi_report=ext_monado_report,
        external_driver_smoke_report=ext_driver_report,
        checks=checks,
        failures=failures,
        standalone_check_report=standalone_report,
        ephemeral_overlay=ephemeral_overlay,
        system_services_report=system_services_report,
        scope_boundaries=scope_boundaries,
        console_output=serial.console,
    )
