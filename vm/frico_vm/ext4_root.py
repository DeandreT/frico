# SPDX-License-Identifier: MIT
"""Verify inputs and orchestrate private ext4 rootfs assembly."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import importlib.util
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
from types import ModuleType
from typing import TYPE_CHECKING, Any

from ._boot_probe_init import (
    BOOT_PROBE_OPTIONS_NAME,
    BootProbeInitError,
    _build_boot_probe_init,
    encode_boot_probe_options,
)
from ._ext4_root_contract import (
    FORBIDDEN_UNCROPPED_TARGET_PATHS,
    JOINT_TARGET_KEY_CHECKS,
    STEAMFRAME_INIT_PATH,
    STEAMFRAME_SMOKE_TARGET,
    Ext4RootError,
)
from ._ext4_root_packages import (
    FRAME_PREFERRED_DRIVER_PACKAGES,
    _collect_vm_supplemental_entries,
    _load_composed_driver_manifest,
    _resolve_target_pkg_dir,
)
from ._ext4_root_probe import (
    FRICO_JOINT_PROBE_SERVICE,
    build_frico_joint_systemd_entries,
    render_steamframe_joint_probe_script,
)
from ._ext4_root_staging import (
    REQUIRED_DRIVER_TARGET_OVERLAPS,
    _materialize_entries,
    _open_or_create_confined_dir,  # noqa: F401 - Compatibility import.
    _resolve_staged_file_sha256,
    _validate_rel_entry_path,  # noqa: F401 - Compatibility import.
    merge_verified_entries,
    reconcile_driver_entries_with_target,
)
from ._package_snapshot import PackageSnapshotError, verified_package_path
from .initramfs import (
    MAX_EXTRACTED_FILE_BYTES,
    CpioEntry,
    InitramfsError,
    collect_verified_holo_entries,
    extract_allowlisted_entries,
    render_mock_xr_runtime_manifest,
)
from .manifest import (
    InputVerificationReport,
    ManifestError,
    RuntimeManifest,
    VerifiedInput,
    archive_file_digests,
    resolve_input_file,
    validate_aarch64_elf_file,
    verify_inputs,
)

if TYPE_CHECKING:
    from frico_system.assembler import (
        DirectoryLayerSpec,
        InjectFileSpec,
        PackageSpec,
        SymlinkSpec,
    )

__all__ = [
    "FORBIDDEN_UNCROPPED_TARGET_PATHS",
    "FRAME_PREFERRED_DRIVER_PACKAGES",
    "FRICO_JOINT_PROBE_SERVICE",
    "JOINT_TARGET_KEY_CHECKS",
    "REQUIRED_DRIVER_TARGET_OVERLAPS",
    "STEAMFRAME_INIT_PATH",
    "STEAMFRAME_SMOKE_TARGET",
    "Ext4RootBuildReport",
    "Ext4RootError",
    "OverlayMountSpec",
    "build_ext4_rootfs",
    "build_frico_joint_systemd_entries",
    "merge_verified_entries",
    "reconcile_driver_entries_with_target",
    "render_steamframe_joint_probe_script",
    "verify_steamframe_joint_inputs",
]


@dataclass(frozen=True)
class OverlayMountSpec:
    path: Path
    target_prefix: str = ""
    verify_manifest: bool = False


@dataclass(frozen=True)
class Ext4RootBuildReport:
    manifest_name: str
    kernel_profile: str
    enable_xr: bool
    output_path: str
    system_manifest_path: str
    size: int
    sha256: str
    volume_label: str
    entry_count: int
    e2fsck_verified: bool
    frico_system_packages: tuple[str, ...]
    verified_member_digests: dict[str, str]
    caller_xr_fixtures: dict[str, str]
    overlay_count: int
    init_path: str
    steamframe: bool = False
    target_overlay_tree_sha256: str | None = None
    target_packages: tuple[str, ...] = ()
    target_member_digests: dict[str, str] = field(default_factory=dict)
    deduped_paths: tuple[str, ...] = ()
    driver_smoke_enabled: bool = False
    target_verified_overlaps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "manifest_name": self.manifest_name,
            "kernel_profile": self.kernel_profile,
            "enable_xr": self.enable_xr,
            "steamframe": self.steamframe,
            "driver_smoke_enabled": self.driver_smoke_enabled,
            "output_path": self.output_path,
            "system_manifest_path": self.system_manifest_path,
            "size": self.size,
            "sha256": self.sha256,
            "volume_label": self.volume_label,
            "entry_count": self.entry_count,
            "e2fsck_verified": self.e2fsck_verified,
            "frico_system_packages": list(self.frico_system_packages),
            "verified_member_digests": dict(self.verified_member_digests),
            "caller_xr_fixtures": dict(self.caller_xr_fixtures),
            "overlay_count": self.overlay_count,
            "init_path": self.init_path,
        }
        if self.steamframe:
            payload["target_overlay_tree_sha256"] = self.target_overlay_tree_sha256
            payload["target_packages"] = list(self.target_packages)
            payload["target_member_digests"] = dict(self.target_member_digests)
            payload["deduped_paths"] = list(self.deduped_paths)
            if self.driver_smoke_enabled:
                payload["target_verified_overlaps"] = list(
                    self.target_verified_overlaps
                )
        return payload


def _repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _import_frico_system() -> tuple[ModuleType, ModuleType]:
    """Import sibling system/src/frico_system strictly read-only without modifying system/."""
    try:
        from frico_system import assembler, vfs  # type: ignore[import-not-found]

        return assembler, vfs
    except ImportError:
        system_src = _repo_root() / "system" / "src"
        if not (system_src / "frico_system").is_dir():
            raise Ext4RootError(
                f"Sibling frico_system package not found at {system_src}; cannot assemble ext4 root"
            )
        if str(system_src) not in sys.path:
            sys.path.insert(0, str(system_src))
        try:
            from frico_system import assembler, vfs  # type: ignore[import-not-found]

            return assembler, vfs
        except ImportError as exc:
            raise Ext4RootError(
                f"Failed importing frico_system from {system_src}: {exc}"
            ) from exc


def _import_frico_steamframe() -> ModuleType:
    """Import sibling steamframe/src/frico_steamframe.systemd_vm strictly read-only."""
    try:
        from frico_steamframe import systemd_vm  # type: ignore[import-not-found]

        return systemd_vm
    except ImportError:
        sf_src = _repo_root() / "steamframe" / "src"
        if not (sf_src / "frico_steamframe").is_dir():
            raise Ext4RootError(
                f"Sibling frico_steamframe package not found at {sf_src}; cannot run --steamframe mode"
            )
        if str(sf_src) not in sys.path:
            sys.path.insert(0, str(sf_src))
        try:
            from frico_steamframe import systemd_vm  # type: ignore[import-not-found]

            return systemd_vm
        except ImportError as exc:
            raise Ext4RootError(
                f"Failed importing frico_steamframe from {sf_src}: {exc}"
            ) from exc


def _import_frico_target() -> tuple[ModuleType, ModuleType, ModuleType]:
    """Import sibling target/src/frico_target.{catalog,stager,verifier} strictly read-only."""
    try:
        from frico_target import catalog, stager, verifier  # type: ignore[import-not-found]

        return catalog, stager, verifier
    except ImportError:
        tgt_src = _repo_root() / "target" / "src"
        if not (tgt_src / "frico_target").is_dir():
            raise Ext4RootError(
                f"Sibling frico_target package not found at {tgt_src}; cannot stage curated PICO 4 target"
            )
        if str(tgt_src) not in sys.path:
            sys.path.insert(0, str(tgt_src))
        try:
            from frico_target import catalog, stager, verifier  # type: ignore[import-not-found]

            return catalog, stager, verifier
        except ImportError as exc:
            raise Ext4RootError(
                f"Failed importing frico_target from {tgt_src}: {exc}"
            ) from exc


_XR_MONADO_DIAG_CACHE: ModuleType | None = None


def _import_frico_xr_monado_diag() -> ModuleType:
    """Import sibling xr/tools/real_monado_openxr_diag.py strictly read-only."""
    global _XR_MONADO_DIAG_CACHE
    if _XR_MONADO_DIAG_CACHE is not None:
        return _XR_MONADO_DIAG_CACHE
    diag_path = _repo_root() / "xr" / "tools" / "real_monado_openxr_diag.py"
    if not diag_path.is_file():
        raise Ext4RootError(
            f"Sibling real Monado OpenXR diagnostic not found at {diag_path}; cannot run --steamframe --enable-xr"
        )
    spec = importlib.util.spec_from_file_location(
        "_frico_xr_real_monado_diag_ro", diag_path
    )
    if spec is None or spec.loader is None:
        raise Ext4RootError(f"Failed creating module spec for {diag_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception as exc:
        sys.modules.pop(spec.name, None)
        raise Ext4RootError(f"Failed importing {diag_path}: {exc}") from exc
    _XR_MONADO_DIAG_CACHE = mod
    return mod


def _import_frico_xr_driver_smoke() -> ModuleType:
    """Import sibling xr/driver/frico_xr_driver.smoke strictly read-only."""
    try:
        from frico_xr_driver import smoke as driver_smoke  # type: ignore[import-not-found]

        return driver_smoke
    except ImportError:
        drv_dir = _repo_root() / "xr" / "driver"
        if not (drv_dir / "frico_xr_driver" / "smoke.py").is_file():
            raise Ext4RootError(
                f"Sibling frico_xr_driver package not found at {drv_dir}; cannot run --xr-driver-probe-bin"
            )
        if str(drv_dir) not in sys.path:
            sys.path.insert(0, str(drv_dir))
        try:
            from frico_xr_driver import smoke as driver_smoke  # type: ignore[import-not-found]

            return driver_smoke
        except ImportError as exc:
            raise Ext4RootError(
                f"Failed importing frico_xr_driver from {drv_dir}: {exc}"
            ) from exc


def verify_steamframe_joint_inputs(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    *,
    kernel_override: Path | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    enable_xr: bool = False,
    xr_probe_bin: Path | None = None,
    xr_mock_runtime: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
) -> InputVerificationReport:
    """Verify flat offline inputs across vm/, steamframe/, curated target/, and optional xr/ delta pins."""
    if os.path.islink(inputs_dir) or not inputs_dir.is_dir():
        raise Ext4RootError(
            f"Inputs directory must be an existing non-symlink directory: {inputs_dir}"
        )
    base_report = verify_inputs(
        manifest,
        inputs_dir,
        kernel_override=kernel_override,
        kernel_profile=kernel_profile,
        allow_unpinned_kernel=allow_unpinned_kernel,
        enable_xr=enable_xr,
        enable_ext4=True,
        steamframe=True,
        xr_probe_bin=xr_probe_bin,
        xr_mock_runtime=xr_mock_runtime,
    )

    errors = list(base_report.errors)
    verified = list(base_report.verified_inputs)
    seen_verified_paths: set[str] = {
        str(Path(item.path).resolve()) for item in verified
    }

    # Verify all 19 Steam Frame systemd FOSS packages (no Debian kernel needed)
    systemd_vm = _import_frico_steamframe()
    sf_manifest = systemd_vm.load_systemd_manifest()
    sf_packages = [
        (
            pkg,
            resolve_input_file(
                inputs_dir, pkg.filename, ("packages", "holo", "deckard", pkg.repo)
            ),
        )
        for pkg in sf_manifest.packages
    ]

    # Verify curated PICO 4 target/ SHA256SUMS + all 12 curated FOSS packages
    target_catalog, _, _ = _import_frico_target()
    selections = target_catalog.resolve_package_selection(profile="default")
    pkg_dir, sha_path = _resolve_target_pkg_dir(inputs_dir, selections)
    expected_sums_sha = str(target_catalog.UPSTREAM_PIN["sha256sums_sha256"])
    sha_target = sha_path if sha_path is not None and sha_path.is_file() else None
    target_packages = [
        (sel, (pkg_dir / sel.filename) if (pkg_dir / sel.filename).is_file() else None)
        for sel in selections
    ]

    vk_pin: dict[str, Any] | None = None
    vk_filename = ""
    vk_path: Path | None = None
    if enable_xr:
        # Verify the minimal vulkan-icd-loader delta pin needed for real PICO 4 libopenxr_monado.so client ABI.
        xr_diag = _import_frico_xr_monado_diag()
        vk_pin = xr_diag.VULKAN_ICD_LOADER_DELTA_PIN
        assert vk_pin is not None
        vk_filename = str(vk_pin["filename"])
        vk_path = resolve_input_file(
            inputs_dir,
            vk_filename,
            ("holo", "packages", str(vk_pin.get("repo", "extra"))),
        )

    paths_to_hash: list[Path] = [
        pkg_path for _, pkg_path in sf_packages if pkg_path is not None
    ]
    if sha_target is not None:
        paths_to_hash.append(sha_target)
    paths_to_hash.extend(
        tpkg_path for _, tpkg_path in target_packages if tpkg_path is not None
    )
    if enable_xr and vk_path is not None:
        paths_to_hash.append(vk_path)
    digests = archive_file_digests(paths_to_hash, follow_symlinks=True)

    for pkg, pkg_path in sf_packages:
        if pkg_path is None:
            errors.append(
                f"Missing Steam Frame package {pkg.filename!r} under {inputs_dir}"
            )
            continue
        result = next(digests)
        if isinstance(result, ManifestError):
            errors.append(str(result))
            continue
        size, digest = result
        ok = True
        if size != pkg.size:
            errors.append(
                f"Steam Frame package size mismatch for {pkg.filename}: got {size}, expected {pkg.size}"
            )
            ok = False
        if digest != pkg.sha256:
            errors.append(
                f"Steam Frame package SHA-256 mismatch for {pkg.filename}: got {digest}, expected {pkg.sha256}"
            )
            ok = False
        if ok:
            resolved = str(pkg_path.resolve())
            if resolved not in seen_verified_paths:
                seen_verified_paths.add(resolved)
                verified.append(
                    VerifiedInput(
                        role="steamframe_package",
                        name=f"{pkg.name}-{pkg.version}",
                        path=str(pkg_path),
                        size=size,
                        sha256=digest,
                        pinned=True,
                    )
                )

    if sha_target is None:
        errors.append(f"Missing curated PICO 4 target SHA256SUMS under {inputs_dir}")
    else:
        sums_result = next(digests)
        if isinstance(sums_result, ManifestError):
            errors.append(str(sums_result))
        else:
            sums_size, sums_sha = sums_result
            if sums_sha != expected_sums_sha:
                errors.append(
                    f"Target SHA256SUMS digest mismatch for {sha_target}: "
                    f"got {sums_sha}, expected {expected_sums_sha}"
                )
            else:
                resolved = str(sha_target.resolve())
                if resolved not in seen_verified_paths:
                    seen_verified_paths.add(resolved)
                    verified.append(
                        VerifiedInput(
                            role="target_sha256sums",
                            name="overpressure-packages-2026.12.6-SHA256SUMS",
                            path=str(sha_target),
                            size=sums_size,
                            sha256=sums_sha,
                            pinned=True,
                        )
                    )

    for sel, tpkg_path in target_packages:
        if tpkg_path is None:
            errors.append(
                f"Missing curated PICO 4 target package {sel.filename!r} under {pkg_dir}"
            )
            continue
        target_result = next(digests)
        if isinstance(target_result, ManifestError):
            errors.append(str(target_result))
            continue
        tsize, tdigest = target_result
        if tdigest != sel.sha256:
            errors.append(
                f"Target package SHA-256 mismatch for {sel.filename}: got {tdigest}, expected {sel.sha256}"
            )
        else:
            resolved = str(tpkg_path.resolve())
            if resolved not in seen_verified_paths:
                seen_verified_paths.add(resolved)
                verified.append(
                    VerifiedInput(
                        role="pico4_target_package",
                        name=sel.pkgname,
                        path=str(tpkg_path),
                        size=tsize,
                        sha256=tdigest,
                        pinned=True,
                    )
                )

    if enable_xr:
        assert vk_pin is not None
        if vk_path is None:
            errors.append(
                f"Missing Vulkan ICD loader package {vk_filename!r} under {inputs_dir}"
            )
        else:
            vk_result = next(digests)
            if isinstance(vk_result, ManifestError):
                errors.append(str(vk_result))
            else:
                vsize, vdigest = vk_result
                vk_ok = True
                if vsize != int(vk_pin["size"]):
                    errors.append(
                        f"Vulkan ICD loader package size mismatch for {vk_filename}: "
                        f"got {vsize}, expected {vk_pin['size']}"
                    )
                    vk_ok = False
                if vdigest != str(vk_pin["sha256"]):
                    errors.append(
                        f"Vulkan ICD loader package SHA-256 mismatch for {vk_filename}: "
                        f"got {vdigest}, expected {vk_pin['sha256']}"
                    )
                    vk_ok = False
                if vk_ok:
                    resolved = str(vk_path.resolve())
                    if resolved not in seen_verified_paths:
                        seen_verified_paths.add(resolved)
                        verified.append(
                            VerifiedInput(
                                role="xr_vulkan_delta_package",
                                name=f"{vk_pin['name']}-{vk_pin['version']}",
                                path=str(vk_path),
                                size=vsize,
                                sha256=vdigest,
                                pinned=True,
                            )
                        )

    if xr_driver_probe_bin is not None:
        if not enable_xr:
            errors.append("--xr-driver-probe-bin requires --enable-xr")
        if xr_driver_probe_bin.is_symlink():
            errors.append(
                f"Refusing symlink --xr-driver-probe-bin: {xr_driver_probe_bin}"
            )
        else:
            try:
                dsize, dsha = validate_aarch64_elf_file(
                    xr_driver_probe_bin,
                    "Frico ARM64 OpenVR/Basalt driver smoke probe",
                    follow_symlinks=False,
                    max_bytes=MAX_EXTRACTED_FILE_BYTES,
                )
            except ManifestError as exc:
                errors.append(str(exc))
            else:
                if dsize > MAX_EXTRACTED_FILE_BYTES:
                    errors.append(
                        f"Frico ARM64 OpenVR/Basalt driver smoke probe exceeds size limit ({dsize} bytes)"
                    )
                else:
                    resolved = str(xr_driver_probe_bin.resolve())
                    if resolved not in seen_verified_paths:
                        seen_verified_paths.add(resolved)
                        verified.append(
                            VerifiedInput(
                                role="xr_driver_probe_bin",
                                name=xr_driver_probe_bin.name,
                                path=str(xr_driver_probe_bin),
                                size=dsize,
                                sha256=dsha,
                                pinned=False,
                            )
                        )

        driver_smoke = _import_frico_xr_driver_smoke()
        _, _, full_driver_manifest = _load_composed_driver_manifest(driver_smoke)
        try:
            drv_report = driver_smoke.verify_package_inputs(
                full_driver_manifest, inputs_dir
            )
        except Exception as exc:  # noqa: BLE001 - Surface sibling verification failures in the input report.
            errors.append(f"Driver closure input verification failed: {exc}")
        else:
            for err in drv_report.get("errors", ()):
                errors.append(f"Driver closure: {err}")
            for rec in drv_report.get("verified_packages", ()):
                resolved = str(Path(rec["path"]).resolve())
                if resolved not in seen_verified_paths:
                    seen_verified_paths.add(resolved)
                    verified.append(
                        VerifiedInput(
                            role="xr_driver_package",
                            name=str(rec["name"]),
                            path=str(rec["path"]),
                            size=int(rec["size"]),
                            sha256=str(rec["sha256"]),
                            pinned=True,
                        )
                    )

    manifest_label = f"{base_report.manifest_name}+steamframe+pico4-target"
    if xr_driver_probe_bin is not None:
        manifest_label += "+xr-driver-basalt"

    return InputVerificationReport(
        manifest_name=manifest_label,
        kernel_profile=base_report.kernel_profile,
        enable_xr=enable_xr,
        passed=len(errors) == 0,
        kernel_path=base_report.kernel_path,
        kernel_header=base_report.kernel_header,
        verified_inputs=tuple(verified),
        errors=tuple(errors),
    )


def build_ext4_rootfs(
    manifest: RuntimeManifest,
    inputs_dir: Path,
    output_path: Path,
    *,
    work_dir: Path,
    kernel_override: Path | None = None,
    kernel_profile: str | None = None,
    allow_unpinned_kernel: bool = False,
    enable_xr: bool = False,
    xr_probe_bin: Path | None = None,
    xr_mock_runtime: Path | None = None,
    xr_driver_probe_bin: Path | None = None,
    overlays: tuple[OverlayMountSpec, ...] = (),
    init_path: str = "/init",
    init_script: str | None = None,
    steamframe: bool = False,
    post_xr_units: tuple[CpioEntry, ...] = (),
) -> Ext4RootBuildReport:
    """Assemble a verified private 0600 ext4 root image via sibling frico_system.

    When ``steamframe=True``, composes authentic Steam Frame systemd 257.7-2.2 PID 1
    (from sibling ``frico_steamframe``), supplemental Holo Core BusyBox/libm/libdl/XR libs
    (from ``vm/`` manifest), and the curated 12-package PICO 4 overlay (staged and verified
    via sibling ``frico_target``) — omitting uncropped ``pico4-base`` presets and rejecting
    unverified overlays or user-supplied init overrides. When ``xr_driver_probe_bin`` is
    also provided, adds verified ARM64 driver/Basalt/monado-service shared libraries via
    ``frico_xr_driver.smoke.verified_driver_guest_entries`` without duplicating target files.
    """
    if manifest.ext4_profile is None:
        raise Ext4RootError(
            "Manifest does not define an optional 'ext4_profile' section"
        )
    if enable_xr and (xr_probe_bin is None or xr_mock_runtime is None):
        raise Ext4RootError(
            "--enable-xr requires both --xr-probe-bin and --xr-mock-runtime paths"
        )
    enable_driver_smoke = xr_driver_probe_bin is not None
    if enable_driver_smoke and not (steamframe and enable_xr):
        raise Ext4RootError(
            "--xr-driver-probe-bin requires --root-mode ext4 --steamframe --enable-xr"
        )

    if steamframe:
        if allow_unpinned_kernel:
            raise Ext4RootError(
                "Verified --steamframe mode does not allow --allow-unpinned-kernel"
            )
        if overlays:
            raise Ext4RootError(
                "Verified --steamframe mode does not accept caller --overlay-dir/--verified-overlay-dir; "
                "curated target/ is staged and verified automatically"
            )
        if init_path != STEAMFRAME_INIT_PATH:
            raise Ext4RootError(
                f"Verified --steamframe mode pins init_path to {STEAMFRAME_INIT_PATH!r}, got {init_path!r}"
            )
        if init_script is not None:
            raise Ext4RootError(
                "Verified --steamframe mode does not allow custom /init scripts"
            )

    effective_kp = kernel_profile or manifest.ext4_profile.default_kernel_profile
    if steamframe:
        verification = verify_steamframe_joint_inputs(
            manifest,
            inputs_dir,
            kernel_override=kernel_override,
            kernel_profile=effective_kp,
            allow_unpinned_kernel=False,
            enable_xr=enable_xr,
            xr_probe_bin=xr_probe_bin,
            xr_mock_runtime=xr_mock_runtime,
            xr_driver_probe_bin=xr_driver_probe_bin,
        )
    else:
        verification = verify_inputs(
            manifest,
            inputs_dir,
            kernel_override=kernel_override,
            kernel_profile=effective_kp,
            allow_unpinned_kernel=allow_unpinned_kernel,
            enable_xr=enable_xr,
            enable_ext4=True,
            xr_probe_bin=xr_probe_bin,
            xr_mock_runtime=xr_mock_runtime,
        )
    if not verification.passed:
        raise Ext4RootError(
            "Input integrity verification failed before ext4 assembly: "
            + "; ".join(verification.errors)
        )

    sys_asm, sys_vfs = _import_frico_system()

    mock_profile = "steam_frame_ref"
    if enable_xr and manifest.xr_profile is not None:
        mock_profile = str(
            manifest.xr_profile.expected_guest_xr_facts.get(
                "mock_profile", "steam_frame_ref"
            )
        )

    deduped_paths: tuple[str, ...] = ()
    target_overlay_tree_sha: str | None = None
    target_pkg_names: tuple[str, ...] = ()
    target_member_digests: dict[str, str] = {}
    target_verified_overlaps: tuple[str, ...] = ()

    work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stage_root = Path(
        tempfile.mkdtemp(prefix="frico-vm-ext4-stage-", dir=str(work_dir))
    )
    os.chmod(stage_root, 0o700)

    try:
        base_stage = stage_root / "base"
        inject_stage = stage_root / "inject"
        base_stage.mkdir(mode=0o700)
        inject_stage.mkdir(mode=0o700)

        sys_pkgs: list[PackageSpec] = []
        overlay_specs: list[DirectoryLayerSpec] = []
        extra_symlinks: list[SymlinkSpec] = []

        if steamframe:
            # Stage & verify the 12 curated PICO 4 FOSS packages FIRST via sibling frico_target
            # so any driver/ entries overlapping curated target/ can be verified byte+mode-identical
            # and never duplicated or silently replaced across base_dir/overlay.
            target_catalog, target_stager, target_verifier = _import_frico_target()
            selections = target_catalog.resolve_package_selection(profile="default")
            pkg_dir, sha_path = _resolve_target_pkg_dir(inputs_dir, selections)
            if sha_path is None:
                raise Ext4RootError(
                    f"Missing curated PICO 4 target SHA256SUMS under {inputs_dir}"
                )
            target_stage_dir = stage_root / "pico4-target"
            try:
                target_manifest = target_stager.stage_pico4_target(
                    pkg_dir,
                    target_stage_dir,
                    sha256sums_path=sha_path,
                    profile="default",
                    work_dir=stage_root,
                    validate_xr=True,
                )
                target_verify = target_verifier.verify_staged_target(
                    target_stage_dir,
                    validate_xr=True,
                )
            except Exception as exc:
                raise Ext4RootError(
                    f"Curated PICO 4 target staging/verification failed: {exc}"
                ) from exc
            if not target_verify.get("verified"):
                raise Ext4RootError(
                    "Curated PICO 4 target verifier failed: "
                    + "; ".join(str(e) for e in target_verify.get("errors", ()))
                )

            target_overlay_tree_sha = str(
                target_manifest.get("overlay_tree_sha256", "")
            )
            target_pkg_names = tuple(
                f"{p.get('pkgname', '')}-{p.get('pkgver', '')}"
                for p in target_manifest.get("packages", [])
                if isinstance(p, dict)
            )
            staged_by_path = {
                str(rec.get("relative_path", "")).lstrip("/"): rec
                for rec in target_manifest.get("staged_files", [])
                if isinstance(rec, dict)
            }
            for rel_path, _, _ in JOINT_TARGET_KEY_CHECKS:
                target_member_digests[rel_path] = _resolve_staged_file_sha256(
                    staged_by_path, rel_path
                )

            overlay_specs.append(
                sys_asm.DirectoryLayerSpec(
                    path=target_stage_dir / "overlay",
                    layer_kind="overlay",
                    target_prefix="",
                    verify_manifest=False,
                )
            )

            systemd_vm = _import_frico_steamframe()
            sf_manifest = systemd_vm.load_systemd_manifest()
            try:
                sf_entries = systemd_vm.verified_systemd_guest_entries(
                    sf_manifest,
                    inputs_dir,
                    include_smoke_units=True,
                    include_test_machine_id=True,
                )
            except Exception as exc:
                raise Ext4RootError(
                    f"Steam Frame systemd guest staging failed: {exc}"
                ) from exc

            vm_supp_entries, verified_members = _collect_vm_supplemental_entries(
                manifest, inputs_dir, enable_xr=enable_xr
            )
            monado_vulkan_entries: list[CpioEntry] = []
            if enable_xr:
                # Reuse sibling xr/tools/real_monado_openxr_diag.verify_inputs_dir to verify all 6
                # client-ABI packages + FOSS licenses + Build-IDs, and extract ONLY libvulkan.so.1*
                # from vulkan-icd-loader-1.4.328.1-1-aarch64.pkg.tar.zst with VM extraction modes.
                xr_diag = _import_frico_xr_monado_diag()
                try:
                    diag_report, diag_extracted = xr_diag.verify_inputs_dir(inputs_dir)
                except Exception as exc:
                    raise Ext4RootError(
                        f"Real Monado OpenXR client-ABI input verification failed: {exc}"
                    ) from exc
                vk_pin = xr_diag.VULKAN_ICD_LOADER_DELTA_PIN
                vk_extract = tuple(vk_pin["extract_files"])
                vk_pkg_path = resolve_input_file(
                    inputs_dir,
                    str(vk_pin["filename"]),
                    ("holo", "packages", str(vk_pin.get("repo", "extra"))),
                )
                if vk_pkg_path is None:
                    raise Ext4RootError(
                        f"Missing verified Vulkan ICD loader archive: {vk_pin['filename']}"
                    )
                try:
                    with verified_package_path(
                        vk_pkg_path,
                        vk_pin["size"],
                        vk_pin["sha256"],
                        follow_symlinks=True,
                        directory=stage_root,
                    ) as archive:
                        vk_entries = extract_allowlisted_entries(archive, vk_extract)
                except (InitramfsError, PackageSnapshotError) as exc:
                    raise Ext4RootError(str(exc)) from exc
                for ventry in vk_entries:
                    if ventry.path not in diag_extracted:
                        raise Ext4RootError(
                            f"Verified vulkan-icd-loader missing expected file {ventry.path!r}"
                        )
                    dkind, dpayload = diag_extracted[ventry.path]
                    if (
                        dkind == "symlink"
                        and stat.S_ISLNK(ventry.mode)
                        and ventry.data.decode("utf-8") == dpayload
                    ) or (
                        dkind == "file"
                        and stat.S_ISREG(ventry.mode)
                        and ventry.data == dpayload
                    ):
                        monado_vulkan_entries.append(ventry)
                    else:
                        raise Ext4RootError(
                            f"Mismatch between verified vulkan-icd-loader member and extracted entry at {ventry.path!r}"
                        )
                for rel, meta in diag_report.get("verified_member_digests", {}).items():
                    if (
                        rel in vk_extract
                        and isinstance(meta, dict)
                        and isinstance(meta.get("sha256"), str)
                    ):
                        verified_members[rel] = meta["sha256"]

            driver_lib_entries: list[CpioEntry] = []
            if enable_driver_smoke:
                # Reuse frico_xr_driver.smoke.verified_driver_guest_entries directly (no duplicate extractor).
                driver_smoke = _import_frico_xr_driver_smoke()
                _, _, full_driver_manifest = _load_composed_driver_manifest(
                    driver_smoke
                )
                try:
                    raw_driver_entries = driver_smoke.verified_driver_guest_entries(
                        full_driver_manifest, inputs_dir
                    )
                except Exception as exc:
                    raise Ext4RootError(
                        f"Verified xr/driver/ guest entry extraction failed: {exc}"
                    ) from exc
                driver_lib_entries, target_verified_overlaps = (
                    reconcile_driver_entries_with_target(
                        list(raw_driver_entries), staged_by_path
                    )
                )
                for rel_extra in (
                    "usr/bin/monado-service",
                    "usr/lib/libbasalt.so.2.0.1",
                ):
                    target_member_digests[rel_extra] = _resolve_staged_file_sha256(
                        staged_by_path, rel_extra
                    )

            joint_unit_entries = build_frico_joint_systemd_entries(
                enable_xr=enable_xr,
                mock_profile=mock_profile,
                enable_driver_smoke=enable_driver_smoke,
            )
            all_base_entries, deduped_paths = merge_verified_entries(
                list(sf_entries)
                + vm_supp_entries
                + monado_vulkan_entries
                + driver_lib_entries
                + joint_unit_entries
                + list(post_xr_units)
            )
            # Enforce zero non-directory overlap between base_stage and curated target/ overlay (no replacement).
            non_dir_base_paths = {
                e.path for e in all_base_entries if not stat.S_ISDIR(e.mode)
            }
            unexpected_overlaps = sorted(
                non_dir_base_paths & set(staged_by_path.keys())
            )
            if unexpected_overlaps:
                raise Ext4RootError(
                    "Refusing base/overlay replacement overlap against curated target/ on: "
                    + ", ".join("/" + p for p in unexpected_overlaps)
                )
        else:
            try:
                all_base_entries, verified_members = collect_verified_holo_entries(
                    manifest, inputs_dir, enable_xr=enable_xr
                )
            except InitramfsError as exc:
                raise Ext4RootError(str(exc)) from exc

        _materialize_entries(base_stage, all_base_entries)

        inject_specs: list[InjectFileSpec] = []
        caller_xr_fixtures: dict[str, str] = {}

        if enable_xr:
            assert xr_probe_bin is not None and xr_mock_runtime is not None
            xr_bins_to_inject: list[tuple[str, Path, str]] = [
                (
                    "/usr/bin/frico-xr-probe",
                    xr_probe_bin,
                    "Frico ARM64 OpenXR probe CLI",
                ),
                (
                    "/usr/lib/libfrico_mock_openxr_runtime.so",
                    xr_mock_runtime,
                    "Frico mock OpenXR runtime",
                ),
            ]
            if enable_driver_smoke:
                assert xr_driver_probe_bin is not None
                if xr_driver_probe_bin.is_symlink():
                    raise Ext4RootError(
                        f"Refusing symlink --xr-driver-probe-bin: {xr_driver_probe_bin}"
                    )
                xr_bins_to_inject.append(
                    (
                        "/usr/bin/frico-driver-smoke",
                        xr_driver_probe_bin,
                        "Frico ARM64 OpenVR/Basalt driver smoke probe",
                    )
                )
            for guest_path, host_path, label in xr_bins_to_inject:
                try:
                    fsize, fsha = validate_aarch64_elf_file(
                        host_path,
                        label,
                        follow_symlinks=not (
                            enable_driver_smoke and host_path is xr_driver_probe_bin
                        ),
                        max_bytes=MAX_EXTRACTED_FILE_BYTES,
                    )
                except ManifestError as exc:
                    raise Ext4RootError(str(exc)) from exc
                if fsize > MAX_EXTRACTED_FILE_BYTES:
                    raise Ext4RootError(f"{label} exceeds size limit ({fsize} bytes)")
                inject_specs.append(
                    sys_asm.InjectFileSpec(
                        src=host_path,
                        dest=guest_path,
                        mode=0o755,
                        sha256=fsha,
                    )
                )
                caller_xr_fixtures[guest_path.lstrip("/")] = fsha

            # Explicit simulation runtime manifest at separate path; never overwrites target Monado active_runtime.json.
            mock_json_bytes = render_mock_xr_runtime_manifest()
            mock_json_path = inject_stage / "frico_mock_runtime.json"
            mock_json_path.write_bytes(mock_json_bytes)
            inject_specs.append(
                sys_asm.InjectFileSpec(
                    src=mock_json_path,
                    dest="/etc/openxr/frico_mock_runtime.json",
                    mode=0o644,
                    sha256=hashlib.sha256(mock_json_bytes).hexdigest(),
                )
            )

        if not steamframe:
            # Standalone ext4 mode: inject verification /init when booting /init + pinned ext4_profile package.
            if init_path == "/init":
                if init_script is not None:
                    init_bytes = init_script.encode("utf-8")
                else:
                    try:
                        options_bytes = encode_boot_probe_options(
                            expect_ext4_root=True,
                            enable_xr=enable_xr,
                            mock_profile=mock_profile if enable_xr else None,
                        )
                        init_bytes = _build_boot_probe_init(stage_root)
                    except BootProbeInitError as exc:
                        raise Ext4RootError(str(exc)) from exc
                    options_file = inject_stage / BOOT_PROBE_OPTIONS_NAME
                    options_file.write_bytes(options_bytes)
                    os.chmod(options_file, 0o400)
                    inject_specs.append(
                        sys_asm.InjectFileSpec(
                            src=options_file,
                            dest=f"/{BOOT_PROBE_OPTIONS_NAME}",
                            mode=0o400,
                            sha256=hashlib.sha256(options_bytes).hexdigest(),
                        )
                    )
                init_file = inject_stage / "init"
                init_file.write_bytes(init_bytes)
                os.chmod(init_file, 0o755)
                inject_specs.append(
                    sys_asm.InjectFileSpec(
                        src=init_file,
                        dest="/init",
                        mode=0o755,
                        sha256=hashlib.sha256(init_bytes).hexdigest(),
                    )
                )

            for pkg in manifest.ext4_profile.packages:
                pkg_path = resolve_input_file(
                    inputs_dir,
                    pkg.filename,
                    ("overpressure", "p4", "holo", "packages", pkg.repo),
                )
                if pkg_path is None:
                    raise Ext4RootError(
                        f"Missing ext4 profile package {pkg.filename!r} under {inputs_dir}"
                    )
                sys_pkgs.append(
                    sys_asm.PackageSpec(
                        path=pkg_path,
                        sha256=pkg.sha256,
                        origin_url=pkg.url,
                        declared_license=", ".join(pkg.license)
                        if pkg.license
                        else None,
                    )
                )

            overlay_specs = [
                sys_asm.DirectoryLayerSpec(
                    path=ov.path,
                    layer_kind="overlay",
                    target_prefix=ov.target_prefix,
                    verify_manifest=ov.verify_manifest,
                )
                for ov in overlays
            ]
            extra_symlinks = [
                sys_asm.SymlinkSpec(
                    path="/etc/os-release", target="../usr/lib/os-release"
                ),
            ]

        config = sys_asm.AssemblyConfig(
            name=f"{manifest.name}-steamframe-ext4"
            if steamframe
            else f"{manifest.name}-ext4",
            description=(
                "Private read-only ARM64 ext4 rootfs combining Steam Frame FOSS systemd 257.7-2.2 PID 1, "
                "curated PICO 4 target/ payload, and isolated Frico verification probe (non-deployment)."
                if steamframe
                else "Private read-only ARM64 ext4 rootfs assembled via frico_system for isolated QEMU boot verification (not a flashable device image)."
            ),
            completeness="partial_subset",
            layout="usr-merge",
            volume_label=manifest.ext4_profile.volume_label,
            license_policy="foss-only",
            allowed_arches=frozenset({"aarch64", "any"}),
            require_aarch64_elf=True,
            allow_suid=False,
            ensure_runtime_dirs=True,
            embed_manifest=True,
            limits=sys_vfs.ResourceLimits(max_image_mib=512),
            base_dir=sys_asm.DirectoryLayerSpec(path=base_stage, layer_kind="base_dir"),
            packages=sys_pkgs,
            overlays=overlay_specs,
            inject_files=inject_specs,
            symlinks=extra_symlinks,
        )

        try:
            sys_manifest = sys_asm.assemble_ext4(
                config,
                output_path,
                work_dir=work_dir,
                verify=True,
                check_all_bytes=True,
            )
        except Exception as exc:
            raise Ext4RootError(f"frico_system ext4 assembly failed: {exc}") from exc

        entries_by_path = {
            str(e.get("path", "")).lstrip("/"): e
            for e in sys_manifest.get("entries", [])
            if isinstance(e, dict)
        }

        if steamframe:
            # Verify embedded assembly-info.json & curated target key digests in assembled ext4 manifest
            asm_rec = entries_by_path.get("usr/share/frico/assembly-info.json")
            if asm_rec is None or not isinstance(asm_rec.get("sha256"), str):
                raise Ext4RootError(
                    "Assembled ext4 manifest missing /usr/share/frico/assembly-info.json"
                )
            target_member_digests["usr/share/frico/assembly-info.json"] = str(
                asm_rec["sha256"]
            )

            for forbidden in FORBIDDEN_UNCROPPED_TARGET_PATHS:
                if forbidden in entries_by_path:
                    raise Ext4RootError(
                        f"Forbidden uncropped/privileged target file appeared in --steamframe ext4 image: /{forbidden}"
                    )

            for rel_path, expected_sha in target_member_digests.items():
                rec = entries_by_path.get(rel_path)
                if rec is None:
                    raise Ext4RootError(
                        f"Assembled ext4 manifest missing expected target file: /{rel_path}"
                    )
                if rec.get("kind") == "file" and rec.get("sha256") != expected_sha:
                    raise Ext4RootError(
                        f"Assembled ext4 SHA-256 mismatch for /{rel_path}: "
                        f"got {rec.get('sha256')!r}, expected {expected_sha!r}"
                    )
        else:
            # Standalone ext4 mode: verify pinned pico4-base member digests
            for mpath, mspec in manifest.ext4_profile.expected_member_digests.items():
                rec = entries_by_path.get(mpath)
                if rec is None:
                    raise Ext4RootError(
                        f"Assembled ext4 manifest missing expected PICO 4 open component file: {mpath}"
                    )
                actual_sha = rec.get("sha256")
                if actual_sha != mspec.sha256:
                    raise Ext4RootError(
                        f"Assembled ext4 SHA-256 mismatch for {mpath}: got {actual_sha!r}, expected {mspec.sha256!r}"
                    )
                verified_members[mpath] = str(actual_sha)

        image_info = sys_manifest["image"]
        ver_info = sys_manifest.get("verification", {})
        sys_pkg_names = tuple(
            f"{p.get('pkgname', '')}-{p.get('pkgver', '')}"
            for p in sys_manifest.get("packages", [])
            if isinstance(p, dict)
        )
        return Ext4RootBuildReport(
            manifest_name=manifest.name,
            kernel_profile=verification.kernel_profile,
            enable_xr=enable_xr,
            output_path=str(output_path),
            system_manifest_path=str(sys_manifest["manifest_path"]),
            size=int(image_info["image_size_bytes"]),
            sha256=str(image_info["image_sha256"]),
            volume_label=str(
                image_info.get("volume_label", manifest.ext4_profile.volume_label)
            ),
            entry_count=int(sys_manifest["entry_count"]),
            e2fsck_verified=bool(ver_info.get("verified", False)),
            frico_system_packages=sys_pkg_names,
            verified_member_digests=verified_members,
            caller_xr_fixtures=caller_xr_fixtures,
            overlay_count=len(overlay_specs),
            init_path=init_path,
            steamframe=steamframe,
            target_overlay_tree_sha256=target_overlay_tree_sha,
            target_packages=target_pkg_names,
            target_member_digests=target_member_digests,
            deduped_paths=deduped_paths,
            driver_smoke_enabled=enable_driver_smoke,
            target_verified_overlaps=target_verified_overlaps,
        )
    finally:
        shutil.rmtree(stage_root, ignore_errors=True)
