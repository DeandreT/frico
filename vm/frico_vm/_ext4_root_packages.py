# SPDX-License-Identifier: MIT
"""Locate pinned package sets and extract the required supplemental members."""

from __future__ import annotations

from collections.abc import Sequence
import hashlib
from pathlib import Path
import stat
from types import ModuleType
from typing import TYPE_CHECKING

from ._ext4_root_contract import Ext4RootError
from ._package_snapshot import PackageSnapshotError, verified_package_path
from .initramfs import CpioEntry, InitramfsError, extract_allowlisted_entries
from .manifest import (
    ManifestError,
    MemberDigestSpec,
    PackageSpec,
    RuntimeManifest,
    resolve_input_file,
    validate_aarch64_elf_bytes,
)

if TYPE_CHECKING:
    from frico_target.catalog import PackageSelection
    from frico_xr_driver.smoke import DriverClosureManifest, ServiceBasaltDeltaManifest

FRAME_PREFERRED_DRIVER_PACKAGES: dict[str, tuple[str, str]] = {
    "libdrm": ("archlinux-deckard-hotfixes-0.3.x", "2.4.134-1"),
    "systemd-libs": ("archlinux-deckard-hotfixes-0.3.x", "257.7-2.2"),
    "wayland": ("archlinux-deckard-hotfixes-0.3.x", "1.26.0-1"),
}


def _load_composed_driver_manifest(
    driver_smoke: ModuleType,
) -> tuple[DriverClosureManifest, ServiceBasaltDeltaManifest, DriverClosureManifest]:
    """Load and compose xr/driver/ base + service/Basalt delta manifests, verifying Frame pins."""
    try:
        base_manifest: DriverClosureManifest = driver_smoke.load_manifest()
        delta_manifest: ServiceBasaltDeltaManifest = (
            driver_smoke.load_service_basalt_delta()
        )
        full_manifest: DriverClosureManifest = (
            driver_smoke.compose_service_basalt_manifest(base_manifest, delta_manifest)
        )
    except Exception as exc:
        raise Ext4RootError(f"Failed loading xr/driver/ manifests: {exc}") from exc

    pkgs_by_name = {pkg.name: pkg for pkg in full_manifest.packages}
    for pkg_name, (exp_repo, exp_ver) in FRAME_PREFERRED_DRIVER_PACKAGES.items():
        pkg = pkgs_by_name.get(pkg_name)
        if pkg is None or pkg.repo != exp_repo or pkg.version != exp_ver:
            raise Ext4RootError(
                f"Expected Steam Frame {pkg_name} {exp_ver} ({exp_repo}) in xr/driver/ manifest, "
                f"got {pkg.version if pkg else None!r} ({pkg.repo if pkg else None!r})"
            )
    return base_manifest, delta_manifest, full_manifest


def _resolve_target_pkg_dir(
    inputs_dir: Path, selections: Sequence[PackageSelection]
) -> tuple[Path, Path | None]:
    """Locate the directory containing the 12 curated target packages and SHA256SUMS (flat dir preferred)."""
    pkg_dir = inputs_dir
    if selections:
        first_name = selections[0].filename
        if not (inputs_dir / first_name).is_file():
            for sub in ("overpressure", "target", "packages"):
                cand_dir = inputs_dir / sub
                if (cand_dir / first_name).is_file():
                    pkg_dir = cand_dir
                    break
    sha_path = pkg_dir / "SHA256SUMS"
    if not sha_path.is_file():
        sha_path_opt = resolve_input_file(
            inputs_dir, "SHA256SUMS", ("overpressure", "target", "packages")
        )
        return pkg_dir, sha_path_opt
    return pkg_dir, sha_path


def _collect_vm_supplemental_entries(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    *,
    enable_xr: bool,
) -> tuple[list[CpioEntry], dict[str, str]]:
    """Extract & verify BusyBox, glibc libm/libdl, and optional XR libs from vm/ manifest."""
    if manifest.xr_profile is None:
        raise Ext4RootError(
            "Manifest missing 'xr_profile' required for libm/libdl/XR member pins"
        )

    base_by_name = {pkg.name: pkg for pkg in manifest.packages}
    for req in ("busybox", "glibc"):
        if req not in base_by_name:
            raise Ext4RootError(
                f"Manifest missing required supplemental package {req!r}"
            )

    glibc_extra = manifest.xr_profile.extra_extract_from_base.get("glibc", ())
    if not glibc_extra:
        raise Ext4RootError(
            "Manifest xr_profile missing glibc libm/libdl extra_extract_from_base"
        )

    extraction_plan: list[tuple[PackageSpec, tuple[str, ...]]] = [
        (base_by_name["busybox"], base_by_name["busybox"].extract_files),
        (base_by_name["glibc"], glibc_extra),
    ]
    expected_digests: dict[str, MemberDigestSpec] = {}
    if "usr/bin/busybox" in manifest.expected_member_digests:
        expected_digests["usr/bin/busybox"] = manifest.expected_member_digests[
            "usr/bin/busybox"
        ]
    for rel in glibc_extra:
        if rel in manifest.xr_profile.expected_member_digests:
            expected_digests[rel] = manifest.xr_profile.expected_member_digests[rel]

    if enable_xr:
        for pkg in manifest.xr_profile.packages:
            extraction_plan.append((pkg, pkg.extract_files))
        expected_digests.update(manifest.xr_profile.expected_member_digests)

    entries: list[CpioEntry] = []
    verified_digests: dict[str, str] = {}

    for pkg, allowlist in extraction_plan:
        pkg_path = resolve_input_file(
            inputs_dir, pkg.filename, ("holo", "packages", pkg.repo)
        )
        if pkg_path is None:
            raise Ext4RootError(
                f"Missing supplemental package {pkg.filename!r} under {inputs_dir}"
            )
        try:
            with verified_package_path(
                pkg_path, pkg.size, pkg.sha256, follow_symlinks=True
            ) as archive:
                pkg_entries = extract_allowlisted_entries(archive, allowlist)
        except PackageSnapshotError as exc:
            raise Ext4RootError(
                f"Supplemental package integrity mismatch for {pkg.filename}: {exc}"
            ) from exc
        except InitramfsError as exc:
            raise Ext4RootError(str(exc)) from exc

        for entry in pkg_entries:
            spec = expected_digests.get(entry.path)
            if spec is not None:
                if not stat.S_ISREG(entry.mode):
                    raise Ext4RootError(
                        f"Expected regular file for verified member {entry.path!r}"
                    )
                actual_sha = hashlib.sha256(entry.data).hexdigest()
                if actual_sha != spec.sha256:
                    raise Ext4RootError(
                        f"Extracted supplemental member SHA-256 mismatch for {entry.path!r}: "
                        f"got {actual_sha}, expected {spec.sha256}"
                    )
                if spec.require_aarch64_elf:
                    try:
                        validate_aarch64_elf_bytes(entry.data, entry.path)
                    except ManifestError as exc:
                        raise Ext4RootError(str(exc)) from exc
                verified_digests[entry.path] = actual_sha
            entries.append(entry)

    missing_verified = sorted(
        set(expected_digests.keys()) - set(verified_digests.keys())
    )
    if missing_verified:
        raise Ext4RootError(
            "Supplemental expected_member_digests were not verified: "
            + ", ".join(missing_verified)
        )
    return entries, verified_digests
