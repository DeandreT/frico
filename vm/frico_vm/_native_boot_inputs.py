# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only native disk and manifest checks performed before QEMU starts."""

from __future__ import annotations

from collections.abc import Callable
import importlib
import json
from pathlib import Path
import stat
import sys
from types import ModuleType
from typing import Any

from ._native_boot_assets import verify_native_guest_assets
from ._native_boot_contract import (
    ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S,
    DSP_HELPER_REL,
    FORBIDDEN_NATIVE_EXACT_PATHS,
    FORBIDDEN_NATIVE_SUBSTRINGS,
    IDENTITY_REL,
    LOGIND_UNIT,
    MAX_MANIFEST_JSON_BYTES,
    MAX_NATIVE_EXT4_BYTES,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    REQUIRED_NATIVE_ROOT_PATHS,
    STANDALONE_HELPER_REL,
    STANDALONE_UNIT_REL,
    SYSTEMD_BUS_NAMES,
    NativeBootError,
    _repo_root,
)
from .manifest import ManifestError, archive_file_digests


def _import_frico_native() -> ModuleType:
    native_src = _repo_root() / "native" / "src"
    if not (native_src / "frico_native" / "builder.py").is_file():
        raise NativeBootError(f"Sibling native/ module not found at {native_src}")
    src_str = str(native_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_native.builder")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_native.builder: {exc}") from exc


def _import_frico_system_ext4() -> ModuleType:
    sys_src = _repo_root() / "system" / "src"
    if not (sys_src / "frico_system" / "ext4.py").is_file():
        raise NativeBootError(f"Sibling system/ module not found at {sys_src}")
    src_str = str(sys_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_system.ext4")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_system.ext4: {exc}") from exc


def _import_frico_system_native_boundary() -> ModuleType:
    sys_src = _repo_root() / "system" / "src"
    if not (sys_src / "frico_system" / "native_boundary.py").is_file():
        raise NativeBootError(f"Sibling system/ module not found at {sys_src}")
    src_str = str(sys_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_system.native_boundary")
    except Exception as exc:
        raise NativeBootError(
            f"Failed importing frico_system.native_boundary: {exc}"
        ) from exc


def _verify_file_digest(
    path: Path, expected_size: int, expected_sha256: str
) -> tuple[bool, str, int, str]:
    result = next(archive_file_digests((path,), follow_symlinks=True))
    if isinstance(result, ManifestError):
        return False, str(result), 0, ""
    actual_size, actual_sha = result
    if actual_size != expected_size:
        return (
            False,
            f"size mismatch: got {actual_size}, expected {expected_size}",
            actual_size,
            actual_sha,
        )
    if actual_sha != expected_sha256:
        return (
            False,
            f"SHA-256 mismatch: got {actual_sha}, expected {expected_sha256}",
            actual_size,
            actual_sha,
        )
    return True, "ok", actual_size, actual_sha


def _validate_native_ext4_regular_file(ext4_path: Path) -> tuple[int, str]:
    raw_str = str(ext4_path)
    if any(ch in raw_str for ch in ("\x00", "\n", "\r")):
        raise NativeBootError(f"Unsafe characters in native ext4 path: {raw_str!r}")
    if raw_str.startswith("/dev/"):
        raise NativeBootError(
            f"Refusing block device path as native ext4 image: {ext4_path}"
        )
    if ext4_path.is_symlink():
        raise NativeBootError(f"Refusing symlink native ext4 image path: {ext4_path}")
    sys_ext4 = _import_frico_system_ext4()
    try:
        digest, size = sys_ext4.measure_native_ext4_image(
            ext4_path, max_image_bytes=MAX_NATIVE_EXT4_BYTES
        )
    except sys_ext4.Ext4Error as exc:
        raise NativeBootError(str(exc)) from exc
    if type(size) is not int or not isinstance(digest, str):
        raise NativeBootError("Malformed frico_system ext4 measurement evidence")
    return size, digest


def _read_json_file_bounded(path: Path, label: str) -> dict[str, Any]:
    if path.is_symlink():
        raise NativeBootError(f"Refusing symlink {label}: {path}")
    try:
        st = path.lstat()
    except OSError as exc:
        raise NativeBootError(f"{label} not accessible: {path} ({exc})") from exc
    if not stat.S_ISREG(st.st_mode):
        raise NativeBootError(f"{label} must be a regular file: {path}")
    if st.st_size > MAX_MANIFEST_JSON_BYTES:
        raise NativeBootError(f"{label} exceeds size limit ({st.st_size} bytes)")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise NativeBootError(f"Malformed {label} at {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise NativeBootError(f"{label} root must be a JSON object: {path}")
    return data


def audit_native_ext4_manifest(
    ext4_manifest: dict[str, Any],
    *,
    expected_dsp_helper_asset: Callable[[object], tuple[str, int, int]],
) -> tuple[
    list[str], dict[str, Any], dict[str, str], tuple[str, ...], list[dict[str, str]]
]:
    """Audit a verified frico_system ext4 manifest for clean native boot suitability.

    Returns ``(errors, capabilities, expected_guest_digests, ld_list_targets, static_profile_gaps)``.
    Refuses any VM/test/mock/synthetic-ID contamination baked into the native ext4 image.
    """
    errors: list[str] = []
    entries = ext4_manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        return (["ext4 manifest has missing or empty entries list"], {}, {}, (), [])

    by_path: dict[str, dict[str, Any]] = {}
    for item in entries:
        if not isinstance(item, dict) or not isinstance(item.get("path"), str):
            continue
        rel = item["path"].lstrip("/")
        if rel:
            by_path[rel] = item

    assets = verify_native_guest_assets(
        by_path,
        errors,
        expected_dsp_helper_asset=expected_dsp_helper_asset,
    )
    has_verified_standalone = assets.standalone is not None
    has_verified_dsp_helper = assets.dsp

    for rel, rec in sorted(by_path.items()):
        if rel in FORBIDDEN_NATIVE_EXACT_PATHS:
            errors.append(f"Native ext4 contains forbidden VM/test artifact: /{rel}")
            continue
        for sub in FORBIDDEN_NATIVE_SUBSTRINGS:
            if sub in rel:
                errors.append(
                    f"Native ext4 contains forbidden VM/test substring {sub!r}: /{rel}"
                )
                break
        if (
            rel != STANDALONE_UNIT_REL
            and rel.rsplit("/", 1)[-1] == "frico-pico4-monado.service"
            and (".wants/" in rel or ".requires/" in rel)
        ):
            errors.append(
                f"Native ext4 pre-enables disabled-by-default standalone unit via /{rel}"
            )
            has_verified_standalone = False
        if (
            "pico4-dsp-runtime" in rel
            and rel != DSP_HELPER_REL
            and ("systemd/" in rel or ".wants/" in rel or ".requires/" in rel)
        ):
            errors.append(
                f"Native ext4 contains forbidden systemd unit/activation for manual-only DSP helper: /{rel}"
            )
            has_verified_dsp_helper = False
        if rel == "etc/machine-id":
            if rec.get("kind") != "file":
                errors.append(
                    f"Native ext4 /etc/machine-id must be an empty regular file if present, got {rec.get('kind')!r}"
                )
            else:
                mid_sha = rec.get("sha256")
                if mid_sha not in ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S:
                    errors.append(
                        "Native ext4 contains a pre-populated static /etc/machine-id "
                        f"(sha256={mid_sha!r}); clean native images must omit it or ship an empty 0-byte mountpoint"
                    )

    # 2. Required genuine OS core paths on the native ext4
    for req in REQUIRED_NATIVE_ROOT_PATHS:
        rec = by_path.get(req)
        if rec is None:
            errors.append(f"Native ext4 missing required native OS file: /{req}")
        elif req == "usr/lib/systemd/systemd" and rec.get("kind") != "file":
            errors.append(
                f"Native ext4 /usr/lib/systemd/systemd must be a regular file, got {rec.get('kind')!r}"
            )

    # 3. Profile capability detection (honest, manifest-driven)
    mid_rec = by_path.get("etc/machine-id")
    has_empty_machine_id = (
        mid_rec is not None
        and mid_rec.get("kind") == "file"
        and mid_rec.get("sha256") in ALLOWED_UNINITIALIZED_MACHINE_ID_SHA256S
    )
    has_mount_bin = "usr/bin/mount" in by_path
    has_ld_so_cache = "etc/ld.so.cache" in by_path
    has_manager_profile = (
        "usr/share/steamos-manager/devices/pico-phoenix.toml" in by_path
    )
    has_python3_runtime = "usr/bin/python3" in by_path
    dbus_markers = (
        "usr/bin/dbus-broker",
        "usr/bin/dbus-broker-launch",
        "usr/bin/dbus-send",
        "usr/bin/busctl",
        "usr/lib/systemd/system/dbus.socket",
        "usr/lib/systemd/system/dbus.service",
        "usr/lib/systemd/system/dbus-broker.service",
        "usr/lib/sysusers.d/dbus.conf",
        "usr/share/dbus-1/system.conf",
    )
    has_dbus_system_bus = all(p in by_path for p in dbus_markers)
    systemd_dbus_policies = {
        name: f"usr/share/dbus-1/system.d/{name}.conf" in by_path
        for name in SYSTEMD_BUS_NAMES
    }
    has_systemd_dbus_policies = all(systemd_dbus_policies.values())
    missing_logind_paths = [
        path
        for path in (
            "usr/lib/systemd/systemd-logind",
            f"usr/lib/systemd/system/{LOGIND_UNIT}",
        )
        if path not in by_path
    ]
    has_mutable_boot_tools = all(
        p in by_path
        for p in (
            "usr/bin/ldconfig",
            "usr/bin/systemd-sysusers",
            "usr/lib/systemd/systemd-random-seed",
            "usr/bin/getent",
            "usr/bin/stat",
            "usr/bin/id",
        )
    )
    xr_ext_markers = (
        "usr/lib/libvulkan.so.1.4.328",
        "usr/lib/libfmt.so.12.1.0",
        "usr/lib/libdrm.so.2",
        "usr/lib/libwayland-client.so.0",
    )
    has_xr_extended_libs = all(p in by_path for p in xr_ext_markers)

    capabilities: dict[str, Any] = {
        "has_native_systemd": "usr/lib/systemd/systemd" in by_path,
        "has_systemd_shutdown": "usr/lib/systemd/systemd-shutdown" in by_path,
        "has_os_release": "usr/lib/os-release" in by_path
        and "etc/os-release" in by_path,
        "has_bash_and_coreutils": all(
            p in by_path
            for p in (
                "usr/bin/bash",
                "usr/bin/uname",
                "usr/bin/sha256sum",
                "usr/bin/readlink",
            )
        ),
        "has_mount_binary": has_mount_bin,
        "has_empty_machine_id_mountpoint": has_empty_machine_id,
        "has_ld_so_cache": has_ld_so_cache,
        "has_xr_extended_libs": has_xr_extended_libs,
        "has_manager_profile": has_manager_profile,
        "has_standalone_session": has_verified_standalone,
        "has_dsp_runtime_helper": has_verified_dsp_helper,
        "has_python3_runtime": has_python3_runtime,
        "has_dbus_system_bus": has_dbus_system_bus,
        "has_systemd_dbus_policies": has_systemd_dbus_policies,
        "systemd_dbus_policies": systemd_dbus_policies,
        "missing_logind_paths": missing_logind_paths,
        "has_mutable_boot_tools": has_mutable_boot_tools,
        "ext4_entry_count": len(by_path),
    }

    # 4. Static profile gaps observed directly from the manifest
    static_gaps: list[dict[str, str]] = []
    if has_dbus_system_bus and not has_systemd_dbus_policies:
        static_gaps.append(
            {
                "gap": "missing_systemd_dbus_policies",
                "detail": "System D-Bus broker is present; missing upstream systemd D-Bus policies: "
                + ", ".join(
                    f"/usr/share/dbus-1/system.d/{name}.conf"
                    for name, present in systemd_dbus_policies.items()
                    if not present
                ),
            }
        )
    if (
        has_verified_standalone
        and assets.standalone == "legacy-python"
        and not has_python3_runtime
    ):
        static_gaps.append(
            {
                "gap": "missing_python3_for_standalone_helper",
                "detail": (
                    f"/{STANDALONE_HELPER_REL} invokes '#!/usr/bin/env python3', "
                    "but /usr/bin/python3 is absent from this base profile."
                ),
            }
        )
    elif (
        has_verified_standalone
        and not has_python3_runtime
        and any(
            path in by_path
            for path in ("usr/bin/pico4-fan", "usr/libexec/pico4/battery-guard")
        )
    ):
        static_gaps.append(
            {
                "gap": "missing_python3_for_standalone_power_helpers",
                "detail": "The upstream pico4-power helpers require /usr/bin/python3.",
            }
        )
    if not has_empty_machine_id:
        static_gaps.append(
            {
                "gap": "missing_empty_etc_machine_id",
                "detail": (
                    "/etc/machine-id is absent on this clean native rootfs; on a read-only root, "
                    "systemd 257 requires an empty 0-byte /etc/machine-id mountpoint (or 'uninitialized\\n') "
                    "to bind-mount a transient /run/machine-id cleanly."
                ),
            }
        )
    if not has_mount_bin:
        static_gaps.append(
            {
                "gap": "missing_usr_bin_mount",
                "detail": (
                    "/usr/bin/mount (util-linux) is absent on this clean native rootfs; upstream systemd "
                    ".mount units (tmp.mount, dev-hugepages.mount, dev-mqueue.mount, sys-kernel-debug.mount, "
                    "sys-kernel-tracing.mount) fail with 203/EXEC until util-linux mount/umount are included."
                ),
            }
        )
    if not has_ld_so_cache:
        static_gaps.append(
            {
                "gap": "missing_etc_ld_so_cache_on_ro_etc",
                "detail": (
                    "/etc/ld.so.cache is absent (offline assembly skips ldconfig); ldconfig.service fails "
                    "with status=1/FAILURE when /etc is mounted read-only."
                ),
            }
        )
    if not has_xr_extended_libs:
        missing_xr = [p for p in xr_ext_markers if p not in by_path]
        static_gaps.append(
            {
                "gap": "missing_xr_extended_libraries",
                "detail": (
                    "Base profile omits xr-extended runtime libraries ("
                    + ", ".join("/" + p for p in missing_xr)
                    + "); PICO 4 Monado/Basalt/Vulkan binaries require system/base --profile xr-extended."
                ),
            }
        )

    # 5. Extract expected guest SHA-256 digests from the verified ext4 manifest
    expected_digests: dict[str, str] = {}
    for rel, _, req_always in NATIVE_KEY_DIGEST_CHECKS:
        if rel == DSP_HELPER_REL and not has_verified_dsp_helper:
            continue
        if (
            rel in (STANDALONE_HELPER_REL, STANDALONE_UNIT_REL, IDENTITY_REL)
            and not has_verified_standalone
        ):
            continue
        rec = by_path.get(rel)
        if rec is None:
            if req_always:
                errors.append(f"Native ext4 missing expected key file: /{rel}")
            continue
        if rec.get("kind") == "file" and isinstance(rec.get("sha256"), str):
            expected_digests[rel] = rec["sha256"]
        elif req_always:
            errors.append(
                f"Native ext4 /{rel} has no regular-file SHA-256 digest in manifest"
            )

    # 6. Determine authentic native ELF ld.so --list targets present in the filesystem
    ld_targets: list[str] = []
    for t in NATIVE_LD_LIST_BASE_TARGETS:
        if t.lstrip("/") in by_path:
            ld_targets.append(t)
    if has_xr_extended_libs:
        for t in NATIVE_LD_LIST_XR_EXTENDED_TARGETS:
            if t.lstrip("/") in by_path:
                ld_targets.append(t)

    return errors, capabilities, expected_digests, tuple(ld_targets), static_gaps
