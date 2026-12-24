# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Base, native kernel, and target package pins."""

from __future__ import annotations

import urllib.parse

from .plan_state import StagingPlan
from .policy import (
    _NATIVE_REVIEWED_LICENSE_MAP,
    ALLOWED_PACKAGE_ARCHES,
    MAX_CHECKSUM_FILE_BYTES,
    MAX_SINGLE_FILE_BYTES,
    NATIVE_PINS_REL,
    STEAMFRAME_SYSTEMD_MANIFEST_REL,
    SYSTEM_SUBSET_RECIPE_REL,
    TARGET_CATALOG_REL,
    VM_MANIFEST_REL,
    XR_MONADO_DIAG_REL,
    DevToolError,
    PinnedInput,
    _load_fixed_json,
    _load_fixed_python_module,
    _normalize_licenses,
    _validate_basename,
    _validate_foss_metadata,
    _validate_sha256,
    _validate_url,
)


def add_target_curated_and_checksums(plan: StagingPlan) -> None:
    target_mod = _load_fixed_python_module(
        plan.repo_root, TARGET_CATALOG_REL, "target catalog"
    )
    curated = getattr(target_mod, "CURATED_PACKAGES", None)
    upstream_pin = getattr(target_mod, "UPSTREAM_PIN", None)
    if not isinstance(curated, (tuple, list)) or not curated:
        raise DevToolError(
            "Shipped target catalog CURATED_PACKAGES is missing or empty"
        )
    if not isinstance(upstream_pin, dict):
        raise DevToolError("Shipped target catalog UPSTREAM_PIN is missing or invalid")

    for idx, pkg in enumerate(curated):
        label = f"target.CURATED_PACKAGES[{idx}]"
        fname = _validate_basename(getattr(pkg, "filename", None), f"{label}.filename")
        sha = _validate_sha256(getattr(pkg, "sha256", None), f"{label}.sha256")
        arch = getattr(pkg, "arch", None)
        if not isinstance(arch, str) or arch not in ALLOWED_PACKAGE_ARCHES:
            raise DevToolError(
                f"{label}.arch must be in {sorted(ALLOWED_PACKAGE_ARCHES)}: {arch!r}"
            )
        licenses = _normalize_licenses(getattr(pkg, "upstream_license", None), label)
        _validate_foss_metadata(fname, licenses, label)
        url = _validate_url(
            getattr(pkg, "origin_url", None),
            f"{label}.origin_url",
            allowed_hosts=plan.allowed_hosts,
            allowed_schemes=plan.allowed_schemes,
        )
        plan.add_item(
            PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=None,
                max_bytes=MAX_SINGLE_FILE_BYTES,
                licenses=licenses,
                role="target-pico4",
                source_manifest=str(TARGET_CATALOG_REL),
            )
        )

    sums_url = _validate_url(
        upstream_pin.get("sha256sums_url"),
        "target.UPSTREAM_PIN.sha256sums_url",
        allowed_hosts=plan.allowed_hosts,
        allowed_schemes=plan.allowed_schemes,
    )
    sums_sha = _validate_sha256(
        upstream_pin.get("sha256sums_sha256"),
        "target.UPSTREAM_PIN.sha256sums_sha256",
    )
    sums_tail = urllib.parse.urlsplit(sums_url).path.rsplit("/", 1)[-1]
    if sums_tail != "SHA256SUMS":
        raise DevToolError(
            f"target.UPSTREAM_PIN.sha256sums_url must end with '/SHA256SUMS': {sums_url!r}"
        )
    plan.add_item(
        PinnedInput(
            filename="SHA256SUMS",
            url=sums_url,
            sha256=sums_sha,
            expected_size=None,
            max_bytes=MAX_CHECKSUM_FILE_BYTES,
            licenses=("Unlicense",),
            role="target-checksums",
            source_manifest=str(TARGET_CATALOG_REL),
        )
    )


def add_native_kernel_release(
    plan: StagingPlan, only_canonical_names: set[str] | None = None
) -> None:
    # Import pins.py directly without importing unfinished native/__init__.py.
    native_mod = _load_fixed_python_module(
        plan.repo_root, NATIVE_PINS_REL, "native pins"
    )
    kfiles = getattr(native_mod, "KERNEL_RELEASE_FILES", None)
    if not isinstance(kfiles, (tuple, list)) or len(kfiles) != 4:
        raise DevToolError(
            "Shipped native pins KERNEL_RELEASE_FILES must define 4 kernel release files"
        )
    matched: set[str] = set()
    for idx, kpin in enumerate(kfiles):
        label = f"native.KERNEL_RELEASE_FILES[{idx}]"
        canonical = _validate_basename(
            getattr(kpin, "canonical_name", None), f"{label}.canonical_name"
        )
        if only_canonical_names is not None and canonical not in only_canonical_names:
            continue
        matched.add(canonical)
        accepted = getattr(kpin, "accepted_input_names", ())
        if not isinstance(accepted, (tuple, list)) or canonical not in accepted:
            raise DevToolError(
                f"{label}.accepted_input_names must include canonical_name {canonical!r}"
            )
        # Use recognized phoenix-7.2-15-Image.gz alias when accepted so VM and native share one file.
        if "phoenix-7.2-15-Image.gz" in accepted:
            fname = "phoenix-7.2-15-Image.gz"
        else:
            fname = canonical
        fname = _validate_basename(fname, f"{label}.filename")
        sha = _validate_sha256(getattr(kpin, "sha256", None), f"{label}.sha256")
        exp_size = getattr(kpin, "expected_size", None)
        max_b = getattr(kpin, "max_bytes", None)
        if (
            not isinstance(exp_size, int)
            or isinstance(exp_size, bool)
            or exp_size <= 0
            or exp_size > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(
                f"{label}.expected_size must be a positive integer <= {MAX_SINGLE_FILE_BYTES} bytes"
            )
        if (
            not isinstance(max_b, int)
            or isinstance(max_b, bool)
            or max_b < exp_size
            or max_b > MAX_SINGLE_FILE_BYTES
        ):
            raise DevToolError(f"{label}.max_bytes is invalid: {max_b!r}")
        raw_lic = getattr(kpin, "upstream_license", None)
        if not isinstance(raw_lic, str) or not raw_lic.strip():
            raise DevToolError(f"{label}.upstream_license must be a non-empty string")
        mapped_lic = _NATIVE_REVIEWED_LICENSE_MAP.get((canonical, raw_lic))
        licenses = mapped_lic if mapped_lic is not None else (raw_lic,)
        _validate_foss_metadata(fname, licenses, label)
        url = _validate_url(
            getattr(kpin, "url", None),
            f"{label}.url",
            allowed_hosts=plan.allowed_hosts,
            allowed_schemes=plan.allowed_schemes,
        )
        plan.add_item(
            PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=exp_size,
                max_bytes=exp_size,
                licenses=licenses,
                role="native-kernel",
                source_manifest=str(NATIVE_PINS_REL),
            )
        )
    if only_canonical_names is not None and matched != only_canonical_names:
        missing_k = sorted(only_canonical_names - matched)
        raise DevToolError(
            f"Reused native kernel file(s) missing from {NATIVE_PINS_REL}: {missing_k}"
        )


def add_vm_base(
    plan: StagingPlan,
    *,
    kernel_profile: str,
    include_steamframe: bool,
    include_xr: bool,
) -> None:
    vm_data = _load_fixed_json(plan.repo_root, VM_MANIFEST_REL)
    scope = vm_data.get("scope_boundaries")
    if (
        not isinstance(scope, dict)
        or scope.get("proprietary_or_eula_artifacts") is not False
    ):
        raise DevToolError(
            "VM manifest must explicitly declare proprietary_or_eula_artifacts=false"
        )

    if kernel_profile == "default":
        kernel_obj = vm_data.get("kernel")
    else:
        alt_kernels = vm_data.get("alternate_kernels")
        if not isinstance(alt_kernels, dict) or kernel_profile not in alt_kernels:
            available = ["default"] + (
                sorted(alt_kernels.keys()) if isinstance(alt_kernels, dict) else []
            )
            raise DevToolError(
                f"Unknown kernel profile {kernel_profile!r}; shipped profiles: {', '.join(available)}"
            )
        kernel_obj = alt_kernels[kernel_profile]

    if not isinstance(kernel_obj, dict):
        raise DevToolError(
            f"Invalid kernel specification for profile {kernel_profile!r}"
        )

    plan.add_item(
        plan.parse_sized_entry(
            kernel_obj,
            role=f"kernel:{kernel_profile}",
            label=f"kernel[{kernel_profile}]",
            source_manifest=str(VM_MANIFEST_REL),
        )
    )

    base_pkgs = vm_data.get("packages")
    if not isinstance(base_pkgs, list) or not base_pkgs:
        raise DevToolError("VM manifest packages list is missing or empty")
    for idx, pkg in enumerate(base_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(f"VM manifest packages[{idx}] must be an object")
        plan.add_item(
            plan.parse_sized_entry(
                pkg,
                role="vm-base",
                label=f"packages[{idx}]",
                source_manifest=str(VM_MANIFEST_REL),
                require_arch=True,
            )
        )

    if include_xr:
        xr_profile = vm_data.get("xr_profile")
        if not isinstance(xr_profile, dict) or not isinstance(
            xr_profile.get("packages"), list
        ):
            raise DevToolError("VM manifest xr_profile.packages is missing")
        for idx, pkg in enumerate(xr_profile["packages"]):
            if not isinstance(pkg, dict):
                raise DevToolError(
                    f"VM manifest xr_profile.packages[{idx}] must be an object"
                )
            plan.add_item(
                plan.parse_sized_entry(
                    pkg,
                    role="vm-xr",
                    label=f"xr_profile.packages[{idx}]",
                    source_manifest=str(VM_MANIFEST_REL),
                    require_arch=True,
                )
            )

    if include_steamframe:
        ext4_profile = vm_data.get("ext4_profile")
        if isinstance(ext4_profile, dict) and isinstance(
            ext4_profile.get("packages"), list
        ):
            for idx, pkg in enumerate(ext4_profile["packages"]):
                if not isinstance(pkg, dict):
                    raise DevToolError(
                        f"VM manifest ext4_profile.packages[{idx}] must be an object"
                    )
                plan.add_item(
                    plan.parse_sized_entry(
                        pkg,
                        role="vm-ext4",
                        label=f"ext4_profile.packages[{idx}]",
                        source_manifest=str(VM_MANIFEST_REL),
                        require_arch=True,
                    )
                )

        # Steam Frame systemd 257 FOSS dependency closure (intentionally omits Debian kernel).
        sf_data = _load_fixed_json(plan.repo_root, STEAMFRAME_SYSTEMD_MANIFEST_REL)
        sf_scope = sf_data.get("scope_boundaries")
        if (
            not isinstance(sf_scope, dict)
            or sf_scope.get("proprietary_or_eula_artifacts") is not False
            or sf_scope.get("steam_client_included") is not False
            or sf_scope.get("firmware_or_keys_included") is not False
        ):
            raise DevToolError(
                "Steam Frame systemd manifest must declare proprietary_or_eula_artifacts=false, "
                "steam_client_included=false, and firmware_or_keys_included=false"
            )
        sf_pkgs = sf_data.get("packages")
        if not isinstance(sf_pkgs, list) or not sf_pkgs:
            raise DevToolError(
                "Steam Frame systemd manifest packages list is missing or empty"
            )
        for idx, pkg in enumerate(sf_pkgs):
            if not isinstance(pkg, dict):
                raise DevToolError(
                    f"Steam Frame systemd packages[{idx}] must be an object"
                )
            plan.add_item(
                plan.parse_sized_entry(
                    pkg,
                    role="steamframe-systemd",
                    label=f"steamframe.packages[{idx}]",
                    source_manifest=str(STEAMFRAME_SYSTEMD_MANIFEST_REL),
                    require_arch=True,
                )
            )

        # Pinned curated PICO 4 adaptation packages + SHA256SUMS directly from target/ catalog.
        add_target_curated_and_checksums(plan)

        # Minimal real Monado client-ABI Vulkan loader dependency directly from xr/ diag module.
        xr_diag_mod = _load_fixed_python_module(
            plan.repo_root, XR_MONADO_DIAG_REL, "xr monado diagnostic"
        )
        vk_pin = getattr(xr_diag_mod, "VULKAN_ICD_LOADER_DELTA_PIN", None)
        if not isinstance(vk_pin, dict):
            raise DevToolError(
                "Shipped xr monado diagnostic VULKAN_ICD_LOADER_DELTA_PIN is missing or invalid"
            )
        plan.add_item(
            plan.parse_sized_entry(
                vk_pin,
                role="xr-monado-delta",
                label="xr.VULKAN_ICD_LOADER_DELTA_PIN",
                source_manifest=str(XR_MONADO_DIAG_REL),
                require_arch=True,
            )
        )


def add_system_subset(plan: StagingPlan) -> None:
    sys_data = _load_fixed_json(plan.repo_root, SYSTEM_SUBSET_RECIPE_REL)
    if sys_data.get("license_policy") != "foss-only":
        raise DevToolError(
            "System subset recipe must enforce license_policy='foss-only'"
        )
    limits = sys_data.get("limits")
    raw_cap = (
        limits.get("max_compressed_pkg_bytes")
        if isinstance(limits, dict)
        else MAX_SINGLE_FILE_BYTES
    )
    if not isinstance(raw_cap, int) or isinstance(raw_cap, bool) or raw_cap <= 0:
        raise DevToolError(
            "System subset recipe limits.max_compressed_pkg_bytes is invalid"
        )
    pkg_cap = min(raw_cap, MAX_SINGLE_FILE_BYTES)

    sys_pkgs = sys_data.get("packages")
    if not isinstance(sys_pkgs, list) or not sys_pkgs:
        raise DevToolError("System subset recipe packages list is missing or empty")
    for idx, pkg in enumerate(sys_pkgs):
        if not isinstance(pkg, dict):
            raise DevToolError(
                f"System subset recipe packages[{idx}] must be an object"
            )
        label = f"system_subset.packages[{idx}]"
        fname = _validate_basename(pkg.get("filename"), f"{label}.filename")
        sha = _validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        licenses = _normalize_licenses(pkg.get("license"), label)
        _validate_foss_metadata(fname, licenses, label)
        url = _validate_url(
            pkg.get("origin_url"),
            f"{label}.origin_url",
            allowed_hosts=plan.allowed_hosts,
            allowed_schemes=plan.allowed_schemes,
        )
        plan.add_item(
            PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=None,
                max_bytes=pkg_cap,
                licenses=licenses,
                role="system-subset",
                source_manifest=str(SYSTEM_SUBSET_RECIPE_REL),
            )
        )
