# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Validate isolated guest evidence and format driver, linkage, and stereo reports."""

from __future__ import annotations

from pathlib import Path
import re
from typing import Any

from frico_xr_driver._smoke_manifest import (
    DriverClosureManifest,
    ServiceBasaltDeltaManifest,
)


def _validate_isolation_block(
    iso: object, *, allow_empty_mnt: bool = False
) -> list[str]:
    """Validate target isolation facts.

    Strict default (``allow_empty_mnt=False``) for host ``bwrap`` sandboxes requires
    ``/mnt`` to be absent. System QEMU guests (``allow_empty_mnt=True``) may have an
    empty FHS ``/mnt`` directory (``mnt_entry_count == 0``), while non-empty ``/mnt``
    is always rejected.
    """
    errors: list[str] = []
    if not isinstance(iso, dict):
        return ["Missing isolation block in probe JSON"]

    if iso.get("home_entry_count") != 0:
        errors.append(
            f"Sandbox /home not empty: home_entry_count={iso.get('home_entry_count')!r}"
        )
    if iso.get("has_dev_dri") is not False:
        errors.append("Sandbox unexpectedly exposed /dev/dri")
    if iso.get("has_dev_usb") is not False:
        errors.append("Sandbox unexpectedly exposed /dev/bus/usb")

    has_mnt = iso.get("has_host_mnt")
    mnt_count = iso.get("mnt_entry_count")
    if has_mnt is False or allow_empty_mnt and has_mnt is True and mnt_count == 0:
        pass
    else:
        errors.append(
            f"Sandbox unexpectedly exposed /mnt (has_host_mnt={has_mnt!r}, "
            f"mnt_entry_count={mnt_count!r}, allow_empty_mnt={allow_empty_mnt})"
        )
    return errors


def validate_smoke_output(
    manifest: DriverClosureManifest,
    probe_json: dict[str, Any],
    *,
    allow_empty_mnt: bool = False,
) -> list[str]:
    """Validate live ARM64 OpenVR smoke probe JSON against manifest postconditions & isolation."""
    errors: list[str] = []
    facts = manifest.expected_smoke_facts

    if probe_json.get("ok") is not True:
        errors.append(
            f"Probe reported ok={probe_json.get('ok')!r} at stage={probe_json.get('stage')!r} "
            f"(error={probe_json.get('error')!r})"
        )
    if probe_json.get("init_called") is not False:
        errors.append("init_called must be False (driver Init() must never run)")
    if probe_json.get("machine") != facts.get("machine", "aarch64"):
        errors.append(f"Unexpected target machine: {probe_json.get('machine')!r}")
    if probe_json.get("page_size") != facts.get("page_size", 4096):
        errors.append(f"Unexpected target page_size: {probe_json.get('page_size')!r}")
    if probe_json.get("dlopen_flags") != "RTLD_NOW|RTLD_LOCAL":
        errors.append(f"Unexpected dlopen_flags: {probe_json.get('dlopen_flags')!r}")
    if probe_json.get("server_interface") != facts.get(
        "server_interface", "IServerTrackedDeviceProvider_004"
    ):
        errors.append(
            f"Unexpected server_interface: {probe_json.get('server_interface')!r}"
        )
    if probe_json.get("watchdog_interface") != facts.get(
        "watchdog_interface", "IVRWatchdogProvider_001"
    ):
        errors.append(
            f"Unexpected watchdog_interface: {probe_json.get('watchdog_interface')!r}"
        )
    if probe_json.get("unsupported_interface") != facts.get(
        "unsupported_interface", "IVRDriver_FricoUnsupported_999"
    ):
        errors.append(
            f"Unexpected unsupported_interface: {probe_json.get('unsupported_interface')!r}"
        )
    if (
        probe_json.get("server_non_null") is not True
        or probe_json.get("server_rc") != 0
    ):
        errors.append(
            f"Supported server interface failed: non_null={probe_json.get('server_non_null')!r}, "
            f"rc={probe_json.get('server_rc')!r}"
        )
    if (
        probe_json.get("watchdog_non_null") is not True
        or probe_json.get("watchdog_rc") != 0
    ):
        errors.append(
            f"Supported watchdog interface failed: non_null={probe_json.get('watchdog_non_null')!r}, "
            f"rc={probe_json.get('watchdog_rc')!r}"
        )
    exp_nf = facts.get("expected_interface_not_found_rc", 105)
    if (
        probe_json.get("unsupported_null") is not True
        or probe_json.get("unsupported_rc") != exp_nf
    ):
        errors.append(
            f"Unsupported interface rejection failed: null={probe_json.get('unsupported_null')!r}, "
            f"rc={probe_json.get('unsupported_rc')!r} (expected {exp_nf})"
        )

    errors.extend(
        _validate_isolation_block(
            probe_json.get("isolation"), allow_empty_mnt=allow_empty_mnt
        )
    )

    reported_ifaces = set(probe_json.get("reported_interface_versions") or [])
    for req_iface in facts.get("expected_interface_versions", []):
        if req_iface not in reported_ifaces:
            errors.append(
                f"Missing expected OpenVR driver interface version: {req_iface}"
            )

    loaded = list(probe_json.get("loaded_objects") or [])
    loaded_set = set(loaded)
    for obj in loaded:
        if obj != "linux-vdso.so.1" and not (obj.startswith(("/usr/", "/lib/"))):
            errors.append(
                f"Unexpected non-sysroot loaded object in target linkmap: {obj!r}"
            )
    for req_obj in facts.get("required_loaded_objects", []):
        if req_obj not in loaded_set:
            errors.append(f"Required ARM64 shared library not loaded: {req_obj}")

    return errors


def parse_ld_list_output(stdout: str, stderr: str = "") -> dict[str, Any]:
    """Parse ``LD_WARN=yes LD_BIND_NOW=yes ld-linux-aarch64.so.1 --list`` output."""
    resolved: dict[str, str] = {}
    not_found: list[str] = []
    undefined_symbols: list[str] = []
    non_sysroot_paths: list[str] = []

    for raw in stdout.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        if "undefined symbol:" in ln:
            undefined_symbols.append(ln)
            continue
        m_nf = re.match(r"^(\S+)\s+=>\s+not found$", ln)
        if m_nf:
            not_found.append(m_nf.group(1))
            continue
        m_res = re.match(r"^(\S+)\s+=>\s+(/\S+)\s+\(0x[0-9a-fA-F]+\)$", ln)
        if m_res:
            soname, path = m_res.group(1), m_res.group(2)
            resolved[soname] = path
            if not (path.startswith(("/usr/", "/lib/"))):
                non_sysroot_paths.append(path)
            continue
        m_abs = re.match(r"^(/\S+)\s+\(0x[0-9a-fA-F]+\)$", ln)
        if m_abs:
            path = m_abs.group(1)
            resolved[Path(path).name] = path
            if not (path.startswith(("/usr/", "/lib/"))):
                non_sysroot_paths.append(path)

    for raw in stderr.splitlines():
        ln = raw.strip()
        if not ln:
            continue
        if "undefined symbol:" in ln or "cannot open shared object" in ln:
            undefined_symbols.append(ln)

    return {
        "resolved_count": len(resolved),
        "resolved": resolved,
        "not_found": not_found,
        "undefined_symbols": undefined_symbols,
        "non_sysroot_paths": non_sysroot_paths,
    }


def validate_vit_smoke_output(
    delta: ServiceBasaltDeltaManifest,
    vit_json: dict[str, Any],
    *,
    allow_empty_mnt: bool = False,
) -> list[str]:
    """Validate isolated ARM64 ``--vit`` Basalt RTLD_NOW + API version smoke JSON."""
    errors: list[str] = []
    bfacts = delta.expected_linkage_facts.get("basalt", {})

    if vit_json.get("ok") is not True:
        errors.append(
            f"Basalt VIT probe reported ok={vit_json.get('ok')!r} at stage={vit_json.get('stage')!r} "
            f"(error={vit_json.get('error')!r})"
        )
    if vit_json.get("mode") != "vit":
        errors.append(f"Expected mode='vit', got {vit_json.get('mode')!r}")
    if vit_json.get("tracking_api_called") is not False:
        errors.append("tracking_api_called must be False")
    if vit_json.get("machine") != "aarch64":
        errors.append(f"Unexpected machine: {vit_json.get('machine')!r}")
    if vit_json.get("page_size") != 4096:
        errors.append(f"Unexpected page_size: {vit_json.get('page_size')!r}")
    if vit_json.get("dlopen_flags") != "RTLD_NOW|RTLD_LOCAL":
        errors.append(f"Unexpected dlopen_flags: {vit_json.get('dlopen_flags')!r}")
    if vit_json.get("vit_version_rc") != 0:
        errors.append(
            f"vit_api_get_version returned nonzero: {vit_json.get('vit_version_rc')!r}"
        )
    exp_ver = bfacts.get("expected_vit_version", [2, 0, 1])
    if vit_json.get("vit_version") != exp_ver:
        errors.append(
            f"Unexpected vit_version {vit_json.get('vit_version')!r} (expected {exp_ver!r})"
        )

    found_exports = set(vit_json.get("found_vit_exports") or [])
    for req_sym in bfacts.get("required_vit_exports", []):
        if req_sym not in found_exports:
            errors.append(f"Missing required Basalt VIT export: {req_sym}")

    errors.extend(
        _validate_isolation_block(
            vit_json.get("isolation"), allow_empty_mnt=allow_empty_mnt
        )
    )

    loaded = list(vit_json.get("loaded_objects") or [])
    loaded_set = set(loaded)
    for obj in loaded:
        if obj != "linux-vdso.so.1" and not (obj.startswith(("/usr/", "/lib/"))):
            errors.append(
                f"Unexpected non-sysroot loaded object in Basalt linkmap: {obj!r}"
            )
    for soname in bfacts.get("required_resolved_sonames", []):
        if (
            f"/usr/lib/{soname}" not in loaded_set
            and f"/lib/{soname}" not in loaded_set
        ):
            errors.append(f"Required Basalt dependency not loaded: {soname}")

    return errors


def _render_text(command: str, payload: dict[str, Any]) -> str:
    if command == "verify-inputs":
        lines = [
            f"Manifest : {payload['manifest_name']}",
            f"Pkg Dir  : {payload['pkg_dir']}",
            f"Verified : {payload['verified_count']}/{payload['expected_count']} archives",
            f"Status   : {'PASS' if payload['passed'] else 'FAIL'}",
        ]
        for err in payload.get("errors", []):
            lines.append(f"  ERROR: {err}")
        return "\n".join(lines)

    if command == "integration-delta":
        lines = [
            f"Manifest             : {payload['manifest_name']}",
            (
                f"Total Closure        : {payload['total_packages']} packages "
                f"({payload['total_compressed_bytes'] / 1e6:.2f} MB compressed), "
                f"{payload['total_verified_elf_members']} ELF64 AArch64 libs"
            ),
            f"Reused Sibling Pins  : {payload['reused_sibling_packages_count']} packages",
        ]
        for p in payload["reused_sibling_packages"]:
            extra = ", ".join(p["additional_extract_files"]) or "<none>"
            lines.append(f"  - {p['name']:16s} {p['version']} (extra members: {extra})")
        lines.append(
            f"Additional New Pins  : {payload['additional_packages_count']} packages "
            f"({payload['additional_compressed_bytes'] / 1e6:.2f} MB compressed)"
        )
        for p in payload["additional_packages"]:
            lines.append(
                f"  - {p['name']:16s} {p['version']:20s} {p['size'] / 1e6:5.2f} MB  "
                f"SPDX={p['verified_spdx_license']}  lock={p['overpressure_lock_match']}"
            )
        return "\n".join(lines)

    if command == "service-basalt-delta":
        lines = [
            f"Delta Manifest       : {payload['delta_name']}",
            (
                f"Base Driver Closure  : {payload['base_driver_packages_count']} packages "
                f"({payload['base_driver_compressed_bytes'] / 1e6:.2f} MB)"
            ),
            (
                f"Combined Closure     : {payload['combined_packages_count']} packages "
                f"({payload['combined_compressed_bytes'] / 1e6:.2f} MB), "
                f"+{payload['delta_verified_elf_members']} ELF64 AArch64 members"
            ),
            f"Reused Sibling Delta : {len(payload['reused_sibling_delta_packages'])} packages",
        ]
        for p in payload["reused_sibling_delta_packages"]:
            lines.append(
                f"  - {p['name']:18s} {p['version']:16s} {p['size'] / 1e6:5.2f} MB  from={p['already_pinned_in']}"
            )
        lines.append(
            f"New Minimal Packages : {payload['new_packages_count']} packages "
            f"({payload['new_packages_compressed_bytes'] / 1e6:.2f} MB)"
        )
        for p in payload["new_packages"]:
            lines.append(
                f"  - {p['name']:18s} {p['version']:16s} {p['size'] / 1e6:5.2f} MB  "
                f"SPDX={p['verified_spdx_license']}  lock={p['overpressure_lock_match']}"
            )
        lines.append("Extra Base Members   :")
        for base_name, files in payload["extra_extract_from_base"].items():
            lines.append(f"  - {base_name}: {', '.join(files)}")
        return "\n".join(lines)

    if command == "check-service-basalt":
        if payload.get("dry_run"):
            return f"Dry-run OK : {payload['manifest_name']} ({payload['verified_packages']} verified archives)"
        ms = payload["ld_list"]["monado_service"]
        bs = payload["ld_list"]["basalt"]
        vp = payload["basalt_vit_probe"]
        return "\n".join(
            [
                "Frico Isolated ARM64 Monado Service + Basalt Linkage Verification",
                "=" * 66,
                f"Status           : PASS (service_launched={payload['service_launched']}, tracking_api_called={payload['tracking_api_called']})",
                f"monado-service   : ld.so --list rc={ms['returncode']}, {ms['resolved_count']} resolved, 0 missing, 0 undefined",
                f"libbasalt.so     : ld.so --list rc={bs['returncode']}, {bs['resolved_count']} resolved, 0 missing, 0 undefined",
                (
                    f"Basalt RTLD_NOW  : vit_api_get_version() = {'.'.join(str(x) for x in vp['vit_version'])} "
                    f"(rc={vp['vit_version_rc']}, {len(vp['found_vit_exports'])} VIT exports verified, {vp['loaded_objects_count']} loaded objs)"
                ),
                (
                    f"Isolation        : home_entries={vp['isolation']['home_entry_count']}, "
                    f"dri={vp['isolation']['has_dev_dri']}, usb={vp['isolation']['has_dev_usb']}, "
                    f"mnt={vp['isolation']['has_host_mnt']}"
                ),
            ]
        )

    if command == "stereo-frame-contract":
        rc = payload["reused_closure"]
        return "\n".join(
            [
                f"Contract         : {payload['contract_name']} ({payload['graphics_extension']})",
                f"Reused Closure   : {rc['unique_package_count']} packages ({rc['total_compressed_bytes'] / 1e6:.2f} MB compressed)",
                f"Cases            : {', '.join(payload['cases'])}",
                "Boundaries       : simulated HMD + null compositor + Lavapipe emulation only (not physical PICO 4 GPU/display)",
            ]
        )

    if command == "check-stereo-frame":
        if payload.get("dry_run"):
            st = payload["staging_verified"]
            return f"Dry-run OK : {payload['contract']['contract_name']} ({st['verified_package_count']} verified archives)"
        lines = [
            "Frico Isolated ARM64 OpenXR XR_KHR_vulkan_enable2 Stereo Frame Verification",
            "=" * 74,
            f"Status           : {'PASS' if payload['passed'] else 'FAIL'} (emulation only; not physical PICO 4 GPU/display)",
        ]
        for cname, cdata in payload.get("cases", {}).items():
            lines.append(
                f"  - {cname:40s} : {'PASS' if cdata.get('passed') else 'FAIL'}"
            )
        for err in payload.get("errors", []):
            lines.append(f"  ERROR: {err}")
        return "\n".join(lines)

    if payload.get("dry_run"):
        return "\n".join(
            [
                f"Dry-run OK : {payload['manifest_name']}",
                f"Driver     : {payload['driver_path']}",
                f"Verified   : {payload['verified_packages']} local package archives",
                f"Work Dir   : {payload['work_dir']}",
            ]
        )

    pr = payload["probe"]
    return "\n".join(
        [
            "Frico Isolated ARM64 driver_monado.so Load & ABI Smoke Test",
            "=" * 64,
            f"Status           : PASS (ok={pr['ok']}, init_called={pr['init_called']})",
            f"Target Runtime   : {pr['machine']} ({pr['page_size']} B pages)",
            f"Driver           : {pr['driver_path']} ({pr['dlopen_flags']})",
            f"Server Provider  : {pr['server_interface']} -> non-NULL (rc={pr['server_rc']})",
            f"Watchdog Provider: {pr['watchdog_interface']} -> non-NULL (rc={pr['watchdog_rc']})",
            f"Unsupported Check: {pr['unsupported_interface']} -> NULL (rc={pr['unsupported_rc']})",
            f"Reported Ifaces  : {len(pr['reported_interface_versions'])} OpenVR driver versions",
            f"Loaded Objects   : {pr['loaded_objects_count']} ELF objects (sysroot-only)",
            (
                f"Isolation        : home_entries={pr['isolation']['home_entry_count']}, "
                f"dri={pr['isolation']['has_dev_dri']}, usb={pr['isolation']['has_dev_usb']}, "
                f"mnt={pr['isolation']['has_host_mnt']}"
            ),
        ]
    )
