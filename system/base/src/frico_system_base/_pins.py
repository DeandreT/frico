# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded manifest planning, package provenance, and pinned input verification."""

from __future__ import annotations

from collections.abc import Sequence
import json
import os
from pathlib import Path
import stat
from typing import TYPE_CHECKING, Any, TypedDict

from ._base_contract import (
    MAX_JSON_READ_BYTES,
    BaseBuildError,
    VmManifestAPI,
    XrClosureAPI,
    _is_target_path,
    _PackagePinRecord,
    _target_exclusion_sets,
    _validate_profile,
)
from ._imports import (
    import_frico_steamframe,
    import_frico_target,
    import_frico_vm,
    import_frico_xr_driver,
    repo_root,
)
from .profiles import (
    AUDIO_PINS_RELPATH,
    DELIBERATE_VERSION_CHOICES,
    FORBIDDEN_PACKAGE_NAMES,
    NETWORK_PINS_RELPATH,
    PICO4_RUNTIME_DELTA_RELPATH,
    PICO4_RUNTIME_VERSION_CHOICES,
    PREFERRED_FRAME_VERSIONS,
    PROFILE_MINIMAL,
    PROFILE_PICO4_RUNTIME,
    PROFILE_XR_EXTENDED,
    TURNIP_MANIFEST_RELPATH,
    known_absent_for_profile,
    profile_metadata,
)
from .safety import BaseSafetyError, validate_existing_dir

if TYPE_CHECKING:
    from frico_vm.manifest import RuntimeManifest
    from frico_xr_driver.smoke import DriverClosureManifest

    from frico_steamframe.systemd_vm import SystemdManifest


class _PackagePin(TypedDict):
    name: str
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    size: int
    sha256: str
    licenses: tuple[str, ...]
    manifest_sources: list[str]


class _ExcludedPackage(TypedDict):
    name: str
    version: str
    filename: str
    excluded_paths: list[str]
    reason: str


class _PinPlan(TypedDict):
    sf_manifest: SystemdManifest
    vm_manifest: RuntimeManifest
    xr_base_manifest: DriverClosureManifest | None
    turnip_data: dict[str, Any] | None
    audio_data: dict[str, Any] | None
    network_data: dict[str, Any] | None
    pico4_delta_data: dict[str, Any] | None
    delta_only_pkg_names: list[str]
    excluded_target_pkgs: list[_ExcludedPackage]
    target_exact_paths: frozenset[str]
    target_prefixes: tuple[str, ...]
    pins_by_name: dict[str, _PackagePin]
    is_shipped_default: bool


class _ResolvedPlan(_PinPlan):
    verified_records: list[_PackagePinRecord]
    errors: list[str]


_SEARCH_SUBDIRS: tuple[str, ...] = (
    "holo",
    "packages",
    "overpressure",
    "p4",
    "core",
    "extra",
)


def _filter_xr_driver_base_manifest(
    xr_smoke: XrClosureAPI,
    full_manifest: DriverClosureManifest,
    target_pkg_names: frozenset[str],
    target_exact_paths: frozenset[str],
    target_prefixes: tuple[str, ...],
) -> tuple[DriverClosureManifest, list[_ExcludedPackage]]:
    """Filter a composed ``DriverClosureManifest`` to base-only ARM64 libraries (no PICO target/)."""
    kept_pkgs = []
    excluded_target_pkgs: list[_ExcludedPackage] = []
    excluded_member_paths: set[str] = set()

    for pkg in full_manifest.packages:
        is_target_pkg = (
            pkg.name in target_pkg_names
            or pkg.repo.startswith("overpressure")
            or pkg.name.startswith("pico4-")
        )
        if is_target_pkg:
            excluded_target_pkgs.append(
                {
                    "name": pkg.name,
                    "version": pkg.version,
                    "filename": pkg.filename,
                    "excluded_paths": sorted(pkg.extract_files),
                    "reason": "Supplied independently by frico_target curated overlay.",
                }
            )
            excluded_member_paths.update(pkg.extract_files)
            continue

        for rel in pkg.extract_files:
            if _is_target_path(rel, target_exact_paths, target_prefixes):
                raise BaseBuildError(
                    f"Base XR library package {pkg.name!r} attempts to provide target/ path: /{rel}"
                )
        kept_pkgs.append(pkg)

    if not kept_pkgs:
        raise BaseBuildError(
            "Filtered base-only XR driver manifest contains zero packages"
        )

    kept_digests = {
        rel: spec
        for rel, spec in full_manifest.expected_member_digests.items()
        if rel not in excluded_member_paths
        and not _is_target_path(rel, target_exact_paths, target_prefixes)
    }

    filtered = xr_smoke.DriverClosureManifest(
        schema_version=full_manifest.schema_version,
        name=f"{full_manifest.name}:base-libs-only",
        description=(
            "Base-only ARM64 Steam Frame / Holo Core runtime libraries for Monado & Basalt "
            "(PICO 4 target/ packages excluded)."
        ),
        scope_boundaries=dict(full_manifest.scope_boundaries),
        primary_sources=dict(full_manifest.primary_sources),
        driver_target=dict(full_manifest.driver_target),
        packages=tuple(kept_pkgs),
        expected_member_digests=kept_digests,
        expected_smoke_facts=dict(full_manifest.expected_smoke_facts),
        source_path=full_manifest.source_path,
    )
    excluded_target_pkgs.sort(key=lambda item: item["name"])
    return filtered, excluded_target_pkgs


def _normalize_inputs_dirs(inputs_dir: Path | Sequence[Path]) -> tuple[Path, ...]:
    """Validate one or more existing non-symlink staged-input directories."""
    if isinstance(inputs_dir, (str, os.PathLike)):
        raw_list: list[Path] = [Path(inputs_dir)]
    else:
        raw_list = [Path(p) for p in inputs_dir]
    if not raw_list:
        raise BaseBuildError("At least one inputs_dir must be provided")
    resolved: list[Path] = []
    seen: set[Path] = set()
    for idx, raw in enumerate(raw_list):
        label = "inputs_dir" if len(raw_list) == 1 else f"inputs_dir[{idx}]"
        try:
            rd = validate_existing_dir(raw, label)
        except BaseSafetyError as exc:
            raise BaseBuildError(str(exc)) from exc
        if rd not in seen:
            seen.add(rd)
            resolved.append(rd)
    return tuple(resolved)


def _read_manifest_json_bounded(path: Path, label: str) -> dict[str, Any]:
    """Read a JSON manifest file boundedly with O_NOFOLLOW."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise BaseBuildError(f"Cannot safely open {label} {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JSON_READ_BYTES:
            raise BaseBuildError(f"{label} is not a regular bounded JSON file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(MAX_JSON_READ_BYTES + 1)
        if len(raw) > MAX_JSON_READ_BYTES:
            raise BaseBuildError(f"{label} exceeded size limit: {path}")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise BaseBuildError(f"{label} root must be a JSON object")
        return data
    except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
        raise BaseBuildError(f"Failed parsing {label} {path}: {exc}") from exc
    finally:
        os.close(fd)


def _extract_json_pkg_records(
    raw_list: object,
    *,
    label: str,
    name_key: str,
    size_key: str,
    license_key: str,
) -> list[dict[str, Any]]:
    if not isinstance(raw_list, list) or not raw_list:
        raise BaseBuildError(f"{label} must define a non-empty package list")
    out: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            raise BaseBuildError(f"{label} entry[{idx}] must be a JSON object")
        name = item.get(name_key)
        repo = item.get("repo")
        version = item.get("version")
        arch = item.get("arch")
        filename = item.get("filename")
        url = item.get("url")
        size = item.get(size_key)
        sha256 = item.get("sha256")
        raw_lic = item.get(license_key)
        if not isinstance(name, str) or not name.strip():
            raise BaseBuildError(f"{label} entry[{idx}] missing string {name_key!r}")
        if not isinstance(repo, str) or not repo.strip():
            raise BaseBuildError(f"{label} {name!r} missing string 'repo'")
        if not isinstance(version, str) or not version.strip():
            raise BaseBuildError(f"{label} {name!r} missing string 'version'")
        if arch not in ("aarch64", "any"):
            raise BaseBuildError(f"{label} {name!r} has unsupported arch {arch!r}")
        if (
            not isinstance(filename, str)
            or not filename.strip()
            or "/" in filename
            or "\\" in filename
            or "\x00" in filename
        ):
            raise BaseBuildError(f"{label} {name!r} has unsafe filename {filename!r}")
        if not isinstance(url, str) or not url.strip():
            raise BaseBuildError(f"{label} {name!r} missing string 'url'")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise BaseBuildError(
                f"{label} {name!r} has invalid positive integer {size_key!r}"
            )
        if (
            not isinstance(sha256, str)
            or len(sha256) != 64
            or not all(c in "0123456789abcdef" for c in sha256)
        ):
            raise BaseBuildError(f"{label} {name!r} has invalid 64-hex 'sha256'")
        if isinstance(raw_lic, str) and raw_lic.strip():
            licenses = (raw_lic.strip(),)
        elif (
            isinstance(raw_lic, list)
            and raw_lic
            and all(isinstance(x, str) and x.strip() for x in raw_lic)
        ):
            licenses = tuple(x.strip() for x in raw_lic)
        else:
            raise BaseBuildError(f"{label} {name!r} missing non-empty {license_key!r}")
        out.append(
            {
                "name": name,
                "repo": repo,
                "version": version,
                "arch": arch,
                "filename": filename,
                "url": url,
                "size": size,
                "sha256": sha256,
                "licenses": licenses,
            }
        )
    return out


def _load_manifest_pins_only(
    *,
    profile: str,
    systemd_manifest_path: Path | None = None,
    vm_manifest_path: Path | None = None,
    xr_driver_manifest_path: Path | None = None,
    xr_delta_manifest_path: Path | None = None,
    turnip_manifest_path: Path | None = None,
    audio_pins_path: Path | None = None,
    network_pins_path: Path | None = None,
    pico4_delta_manifest_path: Path | None = None,
) -> _PinPlan:
    """Load sibling manifests and cross-check package pin consistency offline (no archive reads)."""
    sf_vm, _, _ = import_frico_steamframe()
    vm_manifest_mod, _ = import_frico_vm()
    target_catalog, _ = import_frico_target()
    needs_xr = profile in (PROFILE_XR_EXTENDED, PROFILE_PICO4_RUNTIME)
    needs_pico4_runtime = profile == PROFILE_PICO4_RUNTIME
    xr_smoke = import_frico_xr_driver() if needs_xr else None

    try:
        sf_manifest = sf_vm.load_systemd_manifest(systemd_manifest_path)
    except Exception as exc:
        raise BaseBuildError(
            f"Failed loading Steam Frame systemd manifest: {exc}"
        ) from exc

    try:
        vm_manifest = vm_manifest_mod.load_manifest(vm_manifest_path)
    except Exception as exc:
        raise BaseBuildError(f"Failed loading Holo Core VM manifest: {exc}") from exc
    if vm_manifest.xr_profile is None:
        raise BaseBuildError(
            "VM manifest does not define required 'xr_profile' OpenXR loader section"
        )

    target_pkg_names, target_exact_paths, target_prefixes = _target_exclusion_sets(
        target_catalog
    )

    xr_base_manifest = None
    excluded_target_pkgs: list[_ExcludedPackage] = []
    if needs_xr:
        assert xr_smoke is not None
        try:
            drv_m = xr_smoke.load_manifest(
                xr_driver_manifest_path
                if xr_driver_manifest_path is not None
                else xr_smoke.DEFAULT_MANIFEST_PATH
            )
            delta_m = xr_smoke.load_service_basalt_delta(
                xr_delta_manifest_path
                if xr_delta_manifest_path is not None
                else xr_smoke.DEFAULT_SERVICE_BASALT_DELTA_PATH
            )
            full_m = xr_smoke.compose_service_basalt_manifest(drv_m, delta_m)
        except Exception as exc:
            raise BaseBuildError(
                f"Failed loading/composing xr/driver manifests: {exc}"
            ) from exc
        xr_base_manifest, excluded_target_pkgs = _filter_xr_driver_base_manifest(
            xr_smoke, full_m, target_pkg_names, target_exact_paths, target_prefixes
        )

    rroot = repo_root()
    turnip_data: dict[str, Any] | None = None
    audio_data: dict[str, Any] | None = None
    network_data: dict[str, Any] | None = None
    pico4_delta_data: dict[str, Any] | None = None
    delta_only_pkg_names: list[str] = []

    if needs_pico4_runtime:
        turnip_path = (
            turnip_manifest_path
            if turnip_manifest_path is not None
            else (rroot / TURNIP_MANIFEST_RELPATH)
        )
        audio_path = (
            audio_pins_path
            if audio_pins_path is not None
            else (rroot / AUDIO_PINS_RELPATH)
        )
        network_path = (
            network_pins_path
            if network_pins_path is not None
            else (rroot / NETWORK_PINS_RELPATH)
        )
        p4_delta_path = (
            pico4_delta_manifest_path
            if pico4_delta_manifest_path is not None
            else (rroot / PICO4_RUNTIME_DELTA_RELPATH)
        )
        turnip_data = _read_manifest_json_bounded(
            turnip_path, "graphics Turnip manifest"
        )
        audio_data = _read_manifest_json_bounded(audio_path, "system/audio ABI pins")
        network_data = _read_manifest_json_bounded(network_path, "system/network pins")
        pico4_delta_data = _read_manifest_json_bounded(
            p4_delta_path, "system/base pico4-runtime delta manifest"
        )
        if pico4_delta_data.get("schema_version") != 1:
            raise BaseBuildError(
                f"Unsupported pico4-runtime delta schema_version: {pico4_delta_data.get('schema_version')!r}"
            )

    is_shipped_default = bool(
        sf_manifest.is_shipped_default
        and vm_manifest_path is None
        and xr_driver_manifest_path is None
        and xr_delta_manifest_path is None
        and turnip_manifest_path is None
        and audio_pins_path is None
        and network_pins_path is None
        and pico4_delta_manifest_path is None
    )

    # Register & cross-check every required package pin across manifests (refuse any conflict or Lavapipe/proprietary).
    pins_by_name: dict[str, _PackagePin] = {}

    def _register_pkg(
        *,
        name: str,
        repo: str,
        version: str,
        arch: str,
        filename: str,
        url: str,
        size: int,
        sha256: str,
        licenses: tuple[str, ...],
        source_label: str,
    ) -> None:
        low_name = name.lower()
        low_fn = filename.lower()
        if (
            low_name in FORBIDDEN_PACKAGE_NAMES
            or "lavapipe" in low_name
            or "vulkan-swrast" in low_fn
            or "lvp" in low_name
        ):
            raise BaseBuildError(
                f"Refusing forbidden Lavapipe/emulation/proprietary package {name!r} ({filename}) from {source_label}"
            )
        if name in target_pkg_names or name.startswith("pico4-"):
            raise BaseBuildError(
                f"Refusing PICO target/ overlay package {name!r} inside clean base from {source_label}"
            )
        existing = pins_by_name.get(name)
        if existing is not None:
            if (
                existing["filename"] != filename
                or existing["version"] != version
                or existing["size"] != size
                or existing["sha256"] != sha256
            ):
                raise BaseBuildError(
                    f"Conflicting pin for package {name!r} between {existing['manifest_sources']} "
                    f"({existing['filename']} sha256={existing['sha256'][:12]}) and {source_label} "
                    f"({filename} sha256={sha256[:12]})"
                )
            if source_label not in existing["manifest_sources"]:
                existing["manifest_sources"].append(source_label)
                existing["manifest_sources"].sort()
            return
        pins_by_name[name] = {
            "name": name,
            "repo": repo,
            "version": version,
            "arch": arch,
            "filename": filename,
            "url": url,
            "size": size,
            "sha256": sha256,
            "licenses": tuple(licenses),
            "manifest_sources": [source_label],
        }

    for pkg in sf_manifest.packages:
        _register_pkg(
            name=pkg.name,
            repo=pkg.repo,
            version=pkg.version,
            arch=pkg.arch,
            filename=pkg.filename,
            url=pkg.url,
            size=pkg.size,
            sha256=pkg.sha256,
            licenses=tuple(pkg.license),
            source_label="steamframe:systemd_257_foss",
        )

    # From vm/ manifest, take ONLY xr_profile packages (openxr, jsoncpp, gcc-libs) + glibc pin check.
    # Deliberately excludes vm/'s older bash-5.3.3-2, generic Arch filesystem-2025.10.12-1, and busybox.
    vm_glibc = next((p for p in vm_manifest.packages if p.name == "glibc"), None)
    if vm_glibc is not None:
        _register_pkg(
            name=vm_glibc.name,
            repo=vm_glibc.repo,
            version=vm_glibc.version,
            arch=vm_glibc.arch,
            filename=vm_glibc.filename,
            url=vm_glibc.url,
            size=vm_glibc.size,
            sha256=vm_glibc.sha256,
            licenses=tuple(vm_glibc.license),
            source_label="vm:holo_core_xr_profile",
        )
    for pkg in vm_manifest.xr_profile.packages:
        _register_pkg(
            name=pkg.name,
            repo=pkg.repo,
            version=pkg.version,
            arch=pkg.arch,
            filename=pkg.filename,
            url=pkg.url,
            size=pkg.size,
            sha256=pkg.sha256,
            licenses=tuple(pkg.license),
            source_label="vm:holo_core_xr_profile",
        )

    if xr_base_manifest is not None:
        for pkg in xr_base_manifest.packages:
            _register_pkg(
                name=pkg.name,
                repo=pkg.repo,
                version=pkg.version,
                arch=pkg.arch,
                filename=pkg.filename,
                url=pkg.url,
                size=pkg.size,
                sha256=pkg.sha256,
                licenses=(pkg.verified_spdx_license,),
                source_label="xr_driver:monado_basalt_base_libs",
            )

    if needs_pico4_runtime:
        assert turnip_data is not None and audio_data is not None
        assert network_data is not None and pico4_delta_data is not None
        for rec in _extract_json_pkg_records(
            turnip_data.get("packages"),
            label="graphics/manifests/steamframe_arm64_turnip.json",
            name_key="name",
            size_key="size",
            license_key="license",
        ):
            _register_pkg(**rec, source_label="graphics:steamframe_arm64_turnip")
        for rec in _extract_json_pkg_records(
            audio_data.get("audio_packages"),
            label="system/audio/audio_abi_pins.json",
            name_key="pkgname",
            size_key="size_bytes",
            license_key="licenses",
        ):
            _register_pkg(**rec, source_label="system_audio:audio_abi_1.6.8")
        for rec in _extract_json_pkg_records(
            network_data.get("network_packages"),
            label="system/network/network_pins.json",
            name_key="pkgname",
            size_key="size_bytes",
            license_key="licenses",
        ):
            _register_pkg(**rec, source_label="system_network:network_pins")

        sibling_pkg_names = set(pins_by_name)
        for rec in _extract_json_pkg_records(
            pico4_delta_data.get("packages"),
            label="system/base/manifests/pico4_runtime_delta.json",
            name_key="name",
            size_key="size_bytes",
            license_key="licenses",
        ):
            if rec["name"] not in sibling_pkg_names:
                delta_only_pkg_names.append(rec["name"])
            _register_pkg(**rec, source_label="system_base:pico4_runtime_delta")
        delta_only_pkg_names.sort()

    # Enforce preferred Frame versions on shipped default manifests.
    if is_shipped_default:
        for pkg_name, expected_ver in sorted(PREFERRED_FRAME_VERSIONS.items()):
            rec = pins_by_name.get(pkg_name)
            if rec is not None and rec["version"] != expected_ver:
                raise BaseBuildError(
                    f"Frame version policy mismatch for {pkg_name!r}: "
                    f"got {rec['version']!r}, expected {expected_ver!r}"
                )

    return {
        "sf_manifest": sf_manifest,
        "vm_manifest": vm_manifest,
        "xr_base_manifest": xr_base_manifest,
        "turnip_data": turnip_data,
        "audio_data": audio_data,
        "network_data": network_data,
        "pico4_delta_data": pico4_delta_data,
        "delta_only_pkg_names": delta_only_pkg_names,
        "excluded_target_pkgs": excluded_target_pkgs,
        "target_exact_paths": target_exact_paths,
        "target_prefixes": target_prefixes,
        "pins_by_name": pins_by_name,
        "is_shipped_default": is_shipped_default,
    }


def _locate_package_across_dirs(
    vm_manifest_mod: VmManifestAPI,
    inputs_dirs: tuple[Path, ...],
    filename: str,
    repo: str,
) -> Path | None:
    search_subdirs = _SEARCH_SUBDIRS + (repo,)
    for base_dir in inputs_dirs:
        cand = vm_manifest_mod.resolve_input_file(base_dir, filename, search_subdirs)
        if cand is not None:
            return cand
    return None


def _load_manifests_and_resolve_pins(
    inputs_dirs: tuple[Path, ...],
    *,
    profile: str,
    systemd_manifest_path: Path | None = None,
    vm_manifest_path: Path | None = None,
    xr_driver_manifest_path: Path | None = None,
    xr_delta_manifest_path: Path | None = None,
    turnip_manifest_path: Path | None = None,
    audio_pins_path: Path | None = None,
    network_pins_path: Path | None = None,
    pico4_delta_manifest_path: Path | None = None,
) -> _ResolvedPlan:
    """Load sibling manifests, verify cross-manifest pin consistency, and verify local archives."""
    vm_manifest_mod, _ = import_frico_vm()
    info = _load_manifest_pins_only(
        profile=profile,
        systemd_manifest_path=systemd_manifest_path,
        vm_manifest_path=vm_manifest_path,
        xr_driver_manifest_path=xr_driver_manifest_path,
        xr_delta_manifest_path=xr_delta_manifest_path,
        turnip_manifest_path=turnip_manifest_path,
        audio_pins_path=audio_pins_path,
        network_pins_path=network_pins_path,
        pico4_delta_manifest_path=pico4_delta_manifest_path,
    )
    pins_by_name = info["pins_by_name"]

    # Resolve and SHA-256 verify every required local package archive before extraction.
    dirs_display = ", ".join(str(d) for d in inputs_dirs)
    packages: list[tuple[_PackagePin, Path | str]] = []
    for name in sorted(pins_by_name):
        rec = pins_by_name[name]
        cand = _locate_package_across_dirs(
            vm_manifest_mod, inputs_dirs, rec["filename"], rec["repo"]
        )
        if cand is None:
            packages.append(
                (
                    rec,
                    f"Missing pinned package archive {rec['filename']!r} under [{dirs_display}]",
                )
            )
        elif cand.is_symlink() or not cand.is_file():
            packages.append(
                (rec, f"Package archive must be a regular non-symlink file: {cand}")
            )
        else:
            packages.append((rec, cand))

    digests = vm_manifest_mod.archive_file_digests(
        (path for _, path in packages if isinstance(path, Path)), follow_symlinks=False
    )
    verified_records: list[_PackagePinRecord] = []
    errors: list[str] = []
    for rec, cand in packages:
        if isinstance(cand, str):
            errors.append(cand)
            continue
        result = next(digests)
        if isinstance(result, vm_manifest_mod.ManifestError):
            errors.append(f"Failed hashing {rec['filename']}: {result}")
            continue
        actual_size, actual_sha = result
        if actual_size != rec["size"]:
            errors.append(
                f"Size mismatch for {rec['filename']}: got {actual_size}, expected {rec['size']}"
            )
            continue
        if actual_sha != rec["sha256"]:
            errors.append(
                f"SHA-256 mismatch for {rec['filename']}: got {actual_sha}, expected {rec['sha256']}"
            )
            continue
        verified_records.append(
            _PackagePinRecord(
                name=rec["name"],
                repo=rec["repo"],
                version=rec["version"],
                arch=rec["arch"],
                filename=rec["filename"],
                url=rec["url"],
                size=rec["size"],
                sha256=rec["sha256"],
                licenses=rec["licenses"],
                manifest_sources=tuple(rec["manifest_sources"]),
                resolved_path=cand,
            )
        )

    return {**info, "verified_records": verified_records, "errors": errors}


def describe_profile_inputs(
    profile: str = PROFILE_PICO4_RUNTIME,
    *,
    systemd_manifest_path: Path | None = None,
    vm_manifest_path: Path | None = None,
    xr_driver_manifest_path: Path | None = None,
    xr_delta_manifest_path: Path | None = None,
    turnip_manifest_path: Path | None = None,
    audio_pins_path: Path | None = None,
    network_pins_path: Path | None = None,
    pico4_delta_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Return a strictly offline machine-readable pin plan for root workflow integration.

    Delegates reuse of existing sibling manifests and separates out only the genuinely
    new delta packages owned by ``system/base/`` (empty for ``minimal`` and ``xr-extended``).
    Performs zero network access and reads no local package archives.
    """
    profile = _validate_profile(profile)
    info = _load_manifest_pins_only(
        profile=profile,
        systemd_manifest_path=systemd_manifest_path,
        vm_manifest_path=vm_manifest_path,
        xr_driver_manifest_path=xr_driver_manifest_path,
        xr_delta_manifest_path=xr_delta_manifest_path,
        turnip_manifest_path=turnip_manifest_path,
        audio_pins_path=audio_pins_path,
        network_pins_path=network_pins_path,
        pico4_delta_manifest_path=pico4_delta_manifest_path,
    )
    pins_by_name = info["pins_by_name"]
    reused_manifests: list[dict[str, str]] = [
        {
            "role": "steamframe_systemd",
            "repo_relpath": "steamframe/manifests/steamframe_systemd_257_foss.json",
            "fetch_inputs_flag": "--steamframe",
        },
        {
            "role": "vm_openxr",
            "repo_relpath": "vm/manifests/holo_core_aarch64_preview.json",
            "fetch_inputs_flag": "--steamframe",
        },
    ]
    if profile in (PROFILE_XR_EXTENDED, PROFILE_PICO4_RUNTIME):
        reused_manifests.extend(
            [
                {
                    "role": "xr_driver_closure",
                    "repo_relpath": "xr/driver/manifests/pico4_driver_monado_closure.json",
                    "fetch_inputs_flag": "--include xr-runtime",
                },
                {
                    "role": "xr_monado_basalt_delta",
                    "repo_relpath": "xr/driver/manifests/pico4_monado_basalt_delta.json",
                    "fetch_inputs_flag": "--include xr-runtime",
                },
            ]
        )
    if profile == PROFILE_PICO4_RUNTIME:
        reused_manifests.extend(
            [
                {
                    "role": "graphics_turnip",
                    "repo_relpath": TURNIP_MANIFEST_RELPATH,
                    "fetch_inputs_flag": "--include turnip",
                },
                {
                    "role": "system_audio",
                    "repo_relpath": AUDIO_PINS_RELPATH,
                    "fetch_inputs_flag": "--include audio",
                },
                {
                    "role": "system_network",
                    "repo_relpath": NETWORK_PINS_RELPATH,
                    "fetch_inputs_flag": "--include network",
                },
            ]
        )

    def _serialize_pin(rec: _PackagePin) -> dict[str, Any]:
        return {
            "name": rec["name"],
            "repo": rec["repo"],
            "version": rec["version"],
            "arch": rec["arch"],
            "filename": rec["filename"],
            "url": rec["url"],
            "size_bytes": rec["size"],
            "sha256": rec["sha256"],
            "licenses": list(rec["licenses"]),
            "manifest_sources": list(rec["manifest_sources"]),
        }

    all_packages = [_serialize_pin(pins_by_name[n]) for n in sorted(pins_by_name)]
    delta_names = set(info["delta_only_pkg_names"])
    delta_packages = [_serialize_pin(pins_by_name[n]) for n in sorted(delta_names)]

    return {
        "schema_version": 1,
        "generator": "frico_system_base",
        **profile_metadata(profile),
        "is_shipped_default_manifests": info["is_shipped_default"],
        "lavapipe_excluded": True,
        "target_overlay_excluded": True,
        "reused_manifests": reused_manifests,
        "delta_manifest_relpath": (
            PICO4_RUNTIME_DELTA_RELPATH if profile == PROFILE_PICO4_RUNTIME else None
        ),
        "package_count": len(all_packages),
        "total_compressed_bytes": sum(p["size_bytes"] for p in all_packages),
        "delta_package_count": len(delta_packages),
        "delta_compressed_bytes": sum(p["size_bytes"] for p in delta_packages),
        "delta_packages": delta_packages,
        "all_packages": all_packages,
        "excluded_target_packages": info["excluded_target_pkgs"],
        "boot_ready": False,
        "flashable_image": False,
    }


def plan_clean_base(
    inputs_dir: Path | Sequence[Path],
    *,
    profile: str = PROFILE_MINIMAL,
    systemd_manifest_path: Path | None = None,
    vm_manifest_path: Path | None = None,
    xr_driver_manifest_path: Path | None = None,
    xr_delta_manifest_path: Path | None = None,
    turnip_manifest_path: Path | None = None,
    audio_pins_path: Path | None = None,
    network_pins_path: Path | None = None,
    pico4_delta_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Validate required pinned FOSS inputs offline without writing any output files."""
    profile = _validate_profile(profile)
    resolved_dirs = _normalize_inputs_dirs(inputs_dir)

    info = _load_manifests_and_resolve_pins(
        resolved_dirs,
        profile=profile,
        systemd_manifest_path=systemd_manifest_path,
        vm_manifest_path=vm_manifest_path,
        xr_driver_manifest_path=xr_driver_manifest_path,
        xr_delta_manifest_path=xr_delta_manifest_path,
        turnip_manifest_path=turnip_manifest_path,
        audio_pins_path=audio_pins_path,
        network_pins_path=network_pins_path,
        pico4_delta_manifest_path=pico4_delta_manifest_path,
    )
    total_bytes = sum(r["size"] for r in info["pins_by_name"].values())
    choices = list(DELIBERATE_VERSION_CHOICES)
    if profile == PROFILE_PICO4_RUNTIME:
        choices.extend(PICO4_RUNTIME_VERSION_CHOICES)
    res: dict[str, Any] = {
        "schema_version": 1,
        "generator": "frico_system_base",
        **profile_metadata(profile),
        "inputs_dir": str(resolved_dirs[0]),
        "inputs_dirs": [str(d) for d in resolved_dirs],
        "is_shipped_default_manifests": info["is_shipped_default"],
        "ready": len(info["errors"]) == 0,
        "expected_package_count": len(info["pins_by_name"]),
        "verified_package_count": len(info["verified_records"]),
        "total_compressed_bytes": total_bytes,
        "packages": [r.to_dict() for r in info["verified_records"]],
        "excluded_target_packages": info["excluded_target_pkgs"],
        "deliberate_version_choices": choices,
        "known_absent": known_absent_for_profile(profile),
        "errors": info["errors"],
        "boot_ready": False,
        "flashable_image": False,
    }
    return res
