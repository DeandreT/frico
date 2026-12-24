# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline builder, verifier, viability auditor, and ext4 handoff for clean ARM64 SteamOS base.

Reuses existing public sibling APIs strictly read-only without building a second package
manager or duplicating archive extractors:
  - ``frico_steamframe.systemd_vm`` (pinned 19-package Frame systemd/bash/filesystem/coreutils)
  - ``frico_vm.manifest`` & ``frico_vm.initramfs`` (Holo Core OpenXR loader + allowlisted extraction)
  - ``frico_xr_driver.smoke`` (optional verified 37-package ARM64 Monado/Basalt base library closure)
  - ``frico_target.catalog`` & ``frico_target.verifier`` (target-disjoint guard & overlay verification)
  - ``frico_system`` (rootless offline ext4 assembly & readback verification)
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tarfile
import tempfile
from typing import Any

from ._imports import (
    import_frico_steamframe,
    import_frico_system,
    import_frico_target,
    import_frico_vm,
    import_frico_xr_driver,
    repo_root,
)
from .profiles import (
    AUDIO_PINS_RELPATH,
    BASE_FHS_DIRS,
    COMPAT_SYMLINKS,
    CORE_CLEAN_EXTRA_EXTRACT,
    DELIBERATE_VERSION_CHOICES,
    EMPTY_FILE_SHA256,
    FORBIDDEN_PACKAGE_NAMES,
    NETWORK_PINS_RELPATH,
    PICO4_RUNTIME_DELTA_RELPATH,
    PICO4_RUNTIME_EXACT_EXTRACT,
    PICO4_RUNTIME_PREFIX_EXTRACT,
    PICO4_RUNTIME_VERSION_CHOICES,
    PREFERRED_FRAME_VERSIONS,
    PROFILE_MINIMAL,
    PROFILE_PICO4_RUNTIME,
    PROFILE_XR_EXTENDED,
    SUPPORTED_PROFILES,
    SYSTEMD_VM_TEST_ONLY_DROP_PATHS,
    TURNIP_MANIFEST_RELPATH,
    known_absent_for_profile,
    profile_metadata,
)
from .safety import (
    BaseSafetyError,
    assert_private_dir_mode,
    check_clean_entry_policy,
    create_private_fresh_dir,
    normalize_relpath,
    open_or_mkdir_confined_dir,
    validate_existing_dir,
    write_confined_new_file,
)

MAX_JSON_READ_BYTES = 16 * 1024 * 1024
MAX_BASE_FILE_BYTES = 64 * 1024 * 1024
MAX_PKG_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_BASE_ENTRIES = 50_000
DEFAULT_SOURCE_DATE_EPOCH = 1796973319  # overpressure/packages 2026.12.6 reproducible timestamp
DEFAULT_QEMU_CPU = "cortex-a76"

_SEARCH_SUBDIRS: tuple[str, ...] = ("holo", "packages", "overpressure", "p4", "core", "extra")
_ELF_SEARCH_DIRS: tuple[str, ...] = ("usr/lib", "usr/lib/systemd")


class BaseBuildError(RuntimeError):
    """Raised when planning, collecting, validating, or materializing the clean base fails."""


class BaseVerifyError(ValueError):
    """Raised when an existing clean base output cannot be safely opened or fails checks."""


@dataclass
class _StagedEntry:
    path: str
    kind: str  # "dir", "file", "symlink"
    mode: int
    data: bytes = b""
    size: int | None = None
    linkname: str | None = None
    sha256: str | None = None
    sources: list[str] = field(default_factory=list)

    @property
    def byte_size(self) -> int:
        if self.kind != "file":
            return 0
        return self.size if self.size is not None else len(self.data)

    def add_source(self, src: str) -> None:
        if src not in self.sources:
            self.sources.append(src)
            self.sources.sort()

    def to_manifest_record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "path": self.path,
            "kind": self.kind,
            "mode": f"{self.mode:04o}",
            "sources": list(self.sources),
        }
        if self.kind == "file":
            rec["size_bytes"] = self.byte_size
            rec["sha256"] = self.sha256
        elif self.kind == "symlink":
            rec["linkname"] = self.linkname
        return rec


@dataclass(frozen=True)
class _PackagePinRecord:
    name: str
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    size: int
    sha256: str
    licenses: tuple[str, ...]
    manifest_sources: tuple[str, ...]
    resolved_path: Path

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "repo": self.repo,
            "version": self.version,
            "arch": self.arch,
            "filename": self.filename,
            "url": self.url,
            "size_bytes": self.size,
            "sha256": self.sha256,
            "licenses": list(self.licenses),
            "manifest_sources": list(self.manifest_sources),
        }


def _validate_profile(profile: str) -> str:
    if profile not in SUPPORTED_PROFILES:
        raise BaseBuildError(
            f"Unsupported profile {profile!r}; choose from: {', '.join(SUPPORTED_PROFILES)}"
        )
    return profile


def _target_exclusion_sets(target_catalog: Any) -> tuple[frozenset[str], frozenset[str], tuple[str, ...]]:
    """Return ``(target_pkg_names, exact_target_paths, target_prefixes)`` from ``frico_target``."""
    pkg_names: set[str] = set()
    exact_paths: set[str] = set()
    prefixes: set[str] = set()
    for sel in target_catalog.CURATED_PACKAGES:
        pkg_names.add(sel.pkgname)
        exact_paths.update(sel.allow_exact)
        exact_paths.update(sel.required_paths)
        prefixes.update(sel.allow_prefixes)
    return frozenset(pkg_names), frozenset(exact_paths), tuple(sorted(prefixes))


def _is_target_path(rel_path: str, exact_paths: frozenset[str], prefixes: tuple[str, ...]) -> bool:
    return rel_path in exact_paths or any(rel_path.startswith(pref) for pref in prefixes)


def _filter_xr_driver_base_manifest(
    xr_smoke: Any,
    full_manifest: Any,
    target_pkg_names: frozenset[str],
    target_exact_paths: frozenset[str],
    target_prefixes: tuple[str, ...],
) -> tuple[Any, list[dict[str, Any]]]:
    """Filter a composed ``DriverClosureManifest`` to base-only ARM64 libraries (no PICO target/)."""
    kept_pkgs = []
    excluded_target_pkgs: list[dict[str, Any]] = []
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
        raise BaseBuildError("Filtered base-only XR driver manifest contains zero packages")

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
    raw_list: Any,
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
            raise BaseBuildError(f"{label} {name!r} has invalid positive integer {size_key!r}")
        if not isinstance(sha256, str) or len(sha256) != 64 or not all(c in "0123456789abcdef" for c in sha256):
            raise BaseBuildError(f"{label} {name!r} has invalid 64-hex 'sha256'")
        if isinstance(raw_lic, str) and raw_lic.strip():
            licenses = (raw_lic.strip(),)
        elif isinstance(raw_lic, list) and raw_lic and all(isinstance(x, str) and x.strip() for x in raw_lic):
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
) -> dict[str, Any]:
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
        raise BaseBuildError(f"Failed loading Steam Frame systemd manifest: {exc}") from exc

    try:
        vm_manifest = vm_manifest_mod.load_manifest(vm_manifest_path)
    except Exception as exc:
        raise BaseBuildError(f"Failed loading Holo Core VM manifest: {exc}") from exc
    if vm_manifest.xr_profile is None:
        raise BaseBuildError("VM manifest does not define required 'xr_profile' OpenXR loader section")

    target_pkg_names, target_exact_paths, target_prefixes = _target_exclusion_sets(target_catalog)

    xr_base_manifest = None
    excluded_target_pkgs: list[dict[str, Any]] = []
    if needs_xr:
        assert xr_smoke is not None
        try:
            drv_m = xr_smoke.load_manifest(
                xr_driver_manifest_path if xr_driver_manifest_path is not None else xr_smoke.DEFAULT_MANIFEST_PATH
            )
            delta_m = xr_smoke.load_service_basalt_delta(
                xr_delta_manifest_path
                if xr_delta_manifest_path is not None
                else xr_smoke.DEFAULT_SERVICE_BASALT_DELTA_PATH
            )
            full_m = xr_smoke.compose_service_basalt_manifest(drv_m, delta_m)
        except Exception as exc:
            raise BaseBuildError(f"Failed loading/composing xr/driver manifests: {exc}") from exc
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
        turnip_path = turnip_manifest_path if turnip_manifest_path is not None else (rroot / TURNIP_MANIFEST_RELPATH)
        audio_path = audio_pins_path if audio_pins_path is not None else (rroot / AUDIO_PINS_RELPATH)
        network_path = network_pins_path if network_pins_path is not None else (rroot / NETWORK_PINS_RELPATH)
        p4_delta_path = (
            pico4_delta_manifest_path
            if pico4_delta_manifest_path is not None
            else (rroot / PICO4_RUNTIME_DELTA_RELPATH)
        )
        turnip_data = _read_manifest_json_bounded(turnip_path, "graphics Turnip manifest")
        audio_data = _read_manifest_json_bounded(audio_path, "system/audio ABI pins")
        network_data = _read_manifest_json_bounded(network_path, "system/network pins")
        pico4_delta_data = _read_manifest_json_bounded(p4_delta_path, "system/base pico4-runtime delta manifest")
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
    pins_by_name: dict[str, dict[str, Any]] = {}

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
    vm_manifest_mod: Any,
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
) -> dict[str, Any]:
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
    verified_records: list[_PackagePinRecord] = []
    errors: list[str] = []
    dirs_display = ", ".join(str(d) for d in inputs_dirs)
    for name in sorted(pins_by_name):
        rec = pins_by_name[name]
        cand = _locate_package_across_dirs(vm_manifest_mod, inputs_dirs, rec["filename"], rec["repo"])
        if cand is None:
            errors.append(f"Missing pinned package archive {rec['filename']!r} under [{dirs_display}]")
            continue
        if cand.is_symlink() or not cand.is_file():
            errors.append(f"Package archive must be a regular non-symlink file: {cand}")
            continue
        try:
            actual_size, actual_sha = vm_manifest_mod.sha256_file(cand)
        except Exception as exc:
            errors.append(f"Failed hashing {rec['filename']}: {exc}")
            continue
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

    info["verified_records"] = verified_records
    info["errors"] = errors
    return info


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
    pins_by_name: dict[str, dict[str, Any]] = info["pins_by_name"]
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

    def _serialize_pin(rec: dict[str, Any]) -> dict[str, Any]:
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


def _compute_base_tree_sha256(entries: list[_StagedEntry], *, profile: str) -> str:
    hasher = hashlib.sha256()
    hasher.update(f"frico-system-base-v1\nprofile={profile}\n".encode("utf-8"))
    for ent in sorted(entries, key=lambda e: (e.path, e.kind)):
        line = (
            f"{ent.path}\t{ent.kind}\t{ent.mode:04o}\t"
            f"{ent.byte_size}\t"
            f"{ent.sha256 or ''}\t{ent.linkname or ''}\n"
        )
        hasher.update(line.encode("utf-8"))
    return hasher.hexdigest()


def _merge_cpio_entry(
    staged: dict[str, _StagedEntry],
    entry: Any,
    *,
    source_label: str,
    sys_vfs: Any,
    target_exact_paths: frozenset[str],
    target_prefixes: tuple[str, ...],
) -> None:
    norm = normalize_relpath(entry.path, context=f"{source_label} entry")
    if stat.S_ISDIR(entry.mode):
        kind = "dir"
        mode = stat.S_IMODE(entry.mode)
        data = b""
        linkname = None
        digest = None
    elif stat.S_ISLNK(entry.mode):
        kind = "symlink"
        mode = 0o777
        data = b""
        linkname = entry.data.decode("utf-8")
        digest = None
    elif stat.S_ISREG(entry.mode):
        kind = "file"
        mode = stat.S_IMODE(entry.mode)
        data = bytes(entry.data)
        linkname = None
        digest = hashlib.sha256(data).hexdigest()
    else:
        raise BaseBuildError(f"Refusing special/unsupported entry mode {entry.mode:#o} at /{norm}")

    if _is_target_path(norm, target_exact_paths, target_prefixes):
        raise BaseBuildError(
            f"Refusing PICO target/ path /{norm} from {source_label} inside clean base"
        )
    check_clean_entry_policy(
        norm,
        kind,
        mode,
        linkname,
        sys_vfs=sys_vfs,
        forbidden_target_paths=target_exact_paths,
    )

    existing = staged.get(norm)
    if existing is None:
        staged[norm] = _StagedEntry(
            path=norm,
            kind=kind,
            mode=mode,
            data=data,
            linkname=linkname,
            sha256=digest,
            sources=[source_label],
        )
        return

    if existing.kind != kind:
        raise BaseBuildError(
            f"Path type collision at /{norm}: {existing.kind} ({existing.sources}) vs {kind} ({source_label})"
        )
    if kind == "dir":
        # Preserve more specific FHS dir modes (e.g. 0555 proc/sys, 0750 root, 1777 tmp)
        # while rejecting conflicting non-default modes.
        if existing.mode != mode:
            if existing.mode == 0o755:
                existing.mode = mode
            elif mode != 0o755:
                raise BaseBuildError(
                    f"Directory mode conflict at /{norm}: {existing.mode:04o} vs {mode:04o}"
                )
        existing.add_source(source_label)
        return
    if kind == "symlink":
        if existing.linkname != linkname:
            raise BaseBuildError(
                f"Symlink target conflict at /{norm}: {existing.linkname!r} ({existing.sources}) "
                f"vs {linkname!r} ({source_label})"
            )
        existing.add_source(source_label)
        return
    if existing.sha256 != digest or existing.mode != mode:
        raise BaseBuildError(
            f"File content/mode conflict at /{norm} (refusing silent overwrite): "
            f"{existing.sources} ({existing.sha256[:12]}, mode {existing.mode:04o}) vs "
            f"{source_label} ({(digest or '')[:12]}, mode {mode:04o})"
        )
    existing.add_source(source_label)


def _extract_vm_openxr_loader_entries(
    vm_manifest: Any,
    vm_manifest_mod: Any,
    vm_initramfs: Any,
    records_by_name: dict[str, _PackagePinRecord],
) -> tuple[list[tuple[str, Any]], dict[str, dict[str, Any]]]:
    """Verify and extract real Holo Core OpenXR loader + jsoncpp + libstdc++/libdl via vm/ helpers."""
    xr_prof = vm_manifest.xr_profile
    assert xr_prof is not None

    extracted: list[tuple[str, Any]] = []
    verified_members: dict[str, dict[str, Any]] = {}

    for pkg in xr_prof.packages:
        rec = records_by_name[pkg.name]
        entries = vm_initramfs.extract_allowlisted_entries(rec.resolved_path, pkg.extract_files)
        for ent in entries:
            extracted.append((f"vm_openxr:{pkg.name}", ent))

    for base_pkg_name, extra_files in sorted(xr_prof.extra_extract_from_base.items()):
        rec = records_by_name.get(base_pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"VM xr_profile references base package {base_pkg_name!r} missing from verified pins"
            )
        entries = vm_initramfs.extract_allowlisted_entries(rec.resolved_path, extra_files)
        for ent in entries:
            extracted.append((f"vm_openxr:{base_pkg_name}", ent))

    # Verify every expected OpenXR member digest & AArch64 ELF header in memory
    by_path = {ent.path: ent for _, ent in extracted}
    for rel, spec in sorted(xr_prof.expected_member_digests.items()):
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            raise BaseBuildError(f"Expected Holo OpenXR member missing after extraction: /{rel}")
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != spec.sha256:
            raise BaseBuildError(
                f"Holo OpenXR member SHA-256 mismatch for /{rel}: got {actual_sha}, expected {spec.sha256}"
            )
        if spec.require_aarch64_elf:
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
        verified_members[rel] = {
            "sha256": actual_sha,
            "size_bytes": len(ent.data),
            "source": "vm:holo_core_xr_profile",
        }
    return extracted, verified_members


def _extract_core_clean_expansions(
    sf_manifest: Any,
    vm_initramfs: Any,
    records_by_name: dict[str, _PackagePinRecord],
    extra_extract_map: dict[str, tuple[str, ...]],
) -> list[tuple[str, Any]]:
    """Extract clean upstream non-test files/symlinks from the already-verified 19 Frame archives."""
    extracted: list[tuple[str, Any]] = []
    sf_pkg_names = {p.name for p in sf_manifest.packages}
    for pkg_name in sorted(extra_extract_map):
        if pkg_name not in sf_pkg_names:
            continue
        rec = records_by_name[pkg_name]
        allow = extra_extract_map[pkg_name]
        if not allow:
            continue
        entries = vm_initramfs.extract_allowlisted_entries(rec.resolved_path, allow)
        for ent in entries:
            extracted.append((f"steamframe_clean:{pkg_name}", ent))
    return extracted


def _extract_prefix_filtered_entries(
    pkg_path: Path,
    vm_initramfs: Any,
    *,
    allow_prefixes: tuple[str, ...] = (),
    allow_exact: tuple[str, ...] = (),
    strip_suid_exact: tuple[str, ...] = (),
    exclude_prefixes: tuple[str, ...] = (),
    exclude_substrings: tuple[str, ...] = (),
    exclude_suffixes: tuple[str, ...] = (),
) -> list[Any]:
    """Bounded tar extraction reusing vm_initramfs decompression & CpioEntry with prefix/exclude filters.

    Handles in-archive tar hardlinks cleanly (e.g. tzdata UTC -> Etc/UCT) without touching host paths,
    skips package metadata dotfiles (.PKGINFO/.MTREE/.BUILDINFO/.INSTALL), strips SUID/SGID only on
    explicitly allowlisted paths (e.g., util-linux mount/umount for rootless allow_suid=False images),
    and refuses any other SUID/SGID or special device/FIFO members.
    """
    tar_bytes = vm_initramfs._decompress_package_tar(pkg_path)
    exact_set = set(allow_exact)
    strip_suid_set = set(strip_suid_exact)
    matched_exact: set[str] = set()
    extracted: list[Any] = []
    regular_by_path: dict[str, tuple[int, bytes]] = {}
    deferred_hardlinks: list[tuple[str, str]] = []

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:") as tf:
        for member in tf.getmembers():
            raw_name = member.name
            if raw_name in (".", "./") or raw_name.startswith(".") and not raw_name.startswith("./"):
                continue
            rel = raw_name[2:] if raw_name.startswith("./") else raw_name
            rel = rel.lstrip("/")
            if not rel or rel.startswith("."):
                continue
            norm = normalize_relpath(rel, context=f"{pkg_path.name} member")

            # Cache regular file bytes for potential in-archive hardlink resolution (e.g., tzdata).
            if member.isfile():
                if (member.mode & 0o6000) and norm not in strip_suid_set:
                    # Only refuse SUID/SGID if matched by allowlist below; never cache unexpected SUID files.
                    pass
                else:
                    fh = tf.extractfile(member)
                    file_bytes = fh.read() if fh is not None else b""
                    eff_mode = stat.S_IMODE(member.mode) & ~0o6000 if norm in strip_suid_set else stat.S_IMODE(member.mode)
                    regular_by_path[norm] = (eff_mode, file_bytes)

            is_allowed = norm in exact_set or any(norm.startswith(p) for p in allow_prefixes)
            if not is_allowed:
                continue
            if any(norm.startswith(ep) for ep in exclude_prefixes):
                continue
            if any(sub in norm for sub in exclude_substrings):
                continue
            if any(norm.endswith(suf) for suf in exclude_suffixes):
                continue

            if member.isdir():
                if member.mode & 0o6000:
                    raise BaseBuildError(f"Refusing SUID/SGID directory mode in {pkg_path.name}: /{norm}")
                extracted.append(
                    vm_initramfs.CpioEntry(path=norm, mode=stat.S_IFDIR | stat.S_IMODE(member.mode))
                )
            elif member.isfile():
                if (member.mode & 0o6000) and norm not in strip_suid_set:
                    raise BaseBuildError(f"Refusing SUID/SGID file mode in {pkg_path.name}: /{norm}")
                mode_bits, file_bytes = regular_by_path[norm]
                extracted.append(
                    vm_initramfs.CpioEntry(path=norm, mode=stat.S_IFREG | mode_bits, data=file_bytes)
                )
                matched_exact.add(norm)
            elif member.issym():
                extracted.append(
                    vm_initramfs.CpioEntry(
                        path=norm,
                        mode=stat.S_IFLNK | 0o777,
                        data=member.linkname.encode("utf-8"),
                    )
                )
                matched_exact.add(norm)
            elif member.islnk():
                raw_target = member.linkname
                tgt = raw_target[2:] if raw_target.startswith("./") else raw_target
                tgt_norm = normalize_relpath(tgt.lstrip("/"), context=f"{pkg_path.name} hardlink target")
                deferred_hardlinks.append((norm, tgt_norm))
                matched_exact.add(norm)
            else:
                raise BaseBuildError(
                    f"Refusing special file type {member.type!r} in {pkg_path.name}: /{norm}"
                )

    for link_path, tgt_norm in deferred_hardlinks:
        target_info = regular_by_path.get(tgt_norm)
        if target_info is None:
            raise BaseBuildError(
                f"Unresolved in-archive hardlink /{link_path} -> /{tgt_norm} in {pkg_path.name}"
            )
        mode_bits, file_bytes = target_info
        extracted.append(
            vm_initramfs.CpioEntry(path=link_path, mode=stat.S_IFREG | mode_bits, data=file_bytes)
        )

    missing_exact = sorted(exact_set - matched_exact)
    if missing_exact:
        raise BaseBuildError(
            f"Expected exact member(s) missing from {pkg_path.name}: {', '.join(missing_exact)}"
        )
    return extracted


def _extract_pico4_runtime_entries(
    info: dict[str, Any],
    vm_manifest_mod: Any,
    vm_initramfs: Any,
    records_by_name: dict[str, _PackagePinRecord],
    *,
    exact_extract_override: dict[str, tuple[str, ...]] | None = None,
    prefix_extract_override: dict[str, dict[str, tuple[str, ...]]] | None = None,
) -> tuple[list[tuple[str, Any]], dict[str, dict[str, Any]]]:
    """Extract & verify native Turnip, audio, network/BT, D-Bus, calib3d, and Python 3.13 entries."""
    exact_map = (
        exact_extract_override if exact_extract_override is not None else PICO4_RUNTIME_EXACT_EXTRACT
    )
    prefix_map = (
        prefix_extract_override if prefix_extract_override is not None else PICO4_RUNTIME_PREFIX_EXTRACT
    )
    extracted: list[tuple[str, Any]] = []

    for pkg_name in sorted(exact_map):
        rec = records_by_name.get(pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"pico4-runtime exact extraction references unverified package {pkg_name!r}"
            )
        allow = exact_map[pkg_name]
        if not allow:
            continue
        entries = vm_initramfs.extract_allowlisted_entries(rec.resolved_path, allow)
        for ent in entries:
            extracted.append((f"pico4_runtime:{pkg_name}", ent))

    for pkg_name in sorted(prefix_map):
        rec = records_by_name.get(pkg_name)
        if rec is None:
            raise BaseBuildError(
                f"pico4-runtime prefix extraction references unverified package {pkg_name!r}"
            )
        rule = prefix_map[pkg_name]
        entries = _extract_prefix_filtered_entries(
            rec.resolved_path,
            vm_initramfs,
            allow_prefixes=tuple(rule.get("allow_prefixes", ())),
            allow_exact=tuple(rule.get("allow_exact", ())),
            strip_suid_exact=tuple(rule.get("strip_suid_exact", ())),
            exclude_prefixes=tuple(rule.get("exclude_prefixes", ())),
            exclude_substrings=tuple(rule.get("exclude_substrings", ())),
            exclude_suffixes=tuple(rule.get("exclude_suffixes", ())),
        )
        for ent in entries:
            extracted.append((f"pico4_runtime:{pkg_name}", ent))

    by_path = {ent.path: ent for _, ent in extracted}
    verified_members: dict[str, dict[str, Any]] = {}

    # Cross-check stock audio member digests from system/audio/audio_abi_pins.json when present.
    audio_data = info.get("audio_data") or {}
    audio_expected = audio_data.get("expected_member_digests") or {}
    for rel in (
        "usr/lib/spa-0.2/alsa/libspa-alsa.so",
        "usr/lib/libpipewire-0.3.so.0.1608.0",
        "usr/lib/libasound.so.2.0.0",
    ):
        spec = audio_expected.get(rel)
        if not isinstance(spec, dict) or not isinstance(spec.get("sha256"), str):
            continue
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            raise BaseBuildError(f"Expected stock audio ABI member missing in pico4-runtime: /{rel}")
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != spec["sha256"]:
            raise BaseBuildError(
                f"Stock audio ABI SHA-256 mismatch for /{rel}: got {actual_sha}, expected {spec['sha256']}"
            )
        if spec.get("require_aarch64_elf"):
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
        verified_members[rel] = {
            "sha256": actual_sha,
            "size_bytes": len(ent.data),
            "source": "system_audio:audio_abi_1.6.8",
        }

    # Verify key runtime members, including stock D-Bus policies from the verified systemd archive.
    key_checks: tuple[tuple[str, bool, str], ...] = (
        ("usr/share/vulkan/icd.d/freedreno_icd.aarch64.json", False, "graphics:steamframe_arm64_turnip"),
        ("usr/lib/libvulkan_freedreno.so", True, "graphics:steamframe_arm64_turnip"),
        ("usr/lib/libdbus-1.so.3.38.3", True, "graphics:steamframe_arm64_turnip"),
        ("usr/bin/dbus-broker", True, "system_base:pico4_runtime_delta"),
        ("usr/bin/pipewire", True, "system_audio:audio_abi_1.6.8"),
        ("usr/bin/wireplumber", True, "system_audio:audio_abi_1.6.8"),
        ("usr/bin/NetworkManager", True, "system_network:network_pins"),
        ("usr/lib/iwd/iwd", True, "system_network:network_pins"),
        ("usr/lib/bluetooth/bluetoothd", True, "system_network:network_pins"),
        ("usr/lib/libopencv_calib3d.so.4.12.0", True, "xr_driver:monado_basalt_base_libs"),
        ("usr/bin/python3.13", True, "system_base:pico4_runtime_delta"),
        ("usr/bin/mount", True, "system_base:pico4_runtime_delta"),
        ("usr/bin/umount", True, "system_base:pico4_runtime_delta"),
        ("usr/share/dbus-1/system.d/org.freedesktop.systemd1.conf", False, "steamframe:systemd_257_foss"),
        ("usr/share/dbus-1/system.d/org.freedesktop.login1.conf", False, "steamframe:systemd_257_foss"),
    )
    for rel, require_elf, src in key_checks:
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            if exact_extract_override is not None:
                continue
            raise BaseBuildError(f"Required pico4-runtime member missing after extraction: /{rel}")
        if require_elf:
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
        elif rel.endswith(".json"):
            try:
                icd_doc = json.loads(ent.data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise BaseBuildError(f"Invalid Vulkan ICD JSON at /{rel}: {exc}") from exc
            lib_path = str((icd_doc.get("ICD") or {}).get("library_path") or "")
            if "lvp" in lib_path.lower() or "freedreno" not in lib_path.lower():
                raise BaseBuildError(
                    f"Vulkan ICD /{rel} must reference native freedreno Turnip library, got {lib_path!r}"
                )
        verified_members[rel] = {
            "sha256": hashlib.sha256(ent.data).hexdigest(),
            "size_bytes": len(ent.data),
            "source": src,
        }

    return extracted, verified_members


def _find_dir_covering_packages(
    inputs_dirs: tuple[Path, ...],
    pkg_names: set[str],
    records_by_name: dict[str, _PackagePinRecord],
) -> Path | None:
    """Return the first inputs_dir containing every archive for ``pkg_names``, or None if split."""
    for d in inputs_dirs:
        if all(records_by_name[n].resolved_path.is_relative_to(d) for n in pkg_names):
            return d
    return None


def _extract_xr_base_entries_split(
    xr_base_manifest: Any,
    vm_manifest_mod: Any,
    vm_initramfs: Any,
    records_by_name: dict[str, _PackagePinRecord],
) -> list[Any]:
    """Extract verified base-only xr/driver entries when archives span multiple read-only inputs_dirs."""
    extracted: list[Any] = []
    for pkg in xr_base_manifest.packages:
        rec = records_by_name[pkg.name]
        extracted.extend(vm_initramfs.extract_allowlisted_entries(rec.resolved_path, pkg.extract_files))
    by_path = {ent.path: ent for ent in extracted}
    for rel, spec in sorted(xr_base_manifest.expected_member_digests.items()):
        ent = by_path.get(rel)
        if ent is None or not stat.S_ISREG(ent.mode):
            raise BaseBuildError(f"Expected xr/driver base member missing: /{rel}")
        actual_sha = hashlib.sha256(ent.data).hexdigest()
        if actual_sha != spec.sha256 or len(ent.data) != spec.size:
            raise BaseBuildError(f"xr/driver base member digest/size mismatch for /{rel}")
        if spec.require_aarch64_elf:
            vm_manifest_mod.validate_aarch64_elf_bytes(ent.data, rel)
    return extracted


def build_clean_base(
    inputs_dir: Path | Sequence[Path],
    out_dir: Path,
    *,
    profile: str = PROFILE_MINIMAL,
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH,
    systemd_manifest_path: Path | None = None,
    vm_manifest_path: Path | None = None,
    xr_driver_manifest_path: Path | None = None,
    xr_delta_manifest_path: Path | None = None,
    turnip_manifest_path: Path | None = None,
    audio_pins_path: Path | None = None,
    network_pins_path: Path | None = None,
    pico4_delta_manifest_path: Path | None = None,
    extra_extract_override: dict[str, tuple[str, ...]] | None = None,
    pico4_exact_extract_override: dict[str, tuple[str, ...]] | None = None,
    pico4_prefix_extract_override: dict[str, dict[str, tuple[str, ...]]] | None = None,
) -> dict[str, Any]:
    """Build a fresh, private (0700), test-free ARM64 SteamOS base tree outside the repo."""
    profile = _validate_profile(profile)
    sf_vm, _, _ = import_frico_steamframe()
    vm_manifest_mod, vm_initramfs = import_frico_vm()
    _, _, _, sys_vfs = import_frico_system()
    needs_xr = profile in (PROFILE_XR_EXTENDED, PROFILE_PICO4_RUNTIME)
    xr_smoke = import_frico_xr_driver() if needs_xr else None

    resolved_inputs_dirs = _normalize_inputs_dirs(inputs_dir)

    info = _load_manifests_and_resolve_pins(
        resolved_inputs_dirs,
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
    if info["errors"]:
        raise BaseBuildError(
            "Pinned input verification failed:\n  - " + "\n  - ".join(info["errors"])
        )

    sf_manifest = info["sf_manifest"]
    vm_manifest = info["vm_manifest"]
    xr_base_manifest = info["xr_base_manifest"]
    target_exact_paths = info["target_exact_paths"]
    target_prefixes = info["target_prefixes"]
    records_by_name = {r.name: r for r in info["verified_records"]}

    # 1. Core 19-package Frame systemd/bash/filesystem/coreutils via public systemd_vm helper.
    sf_pkg_names = {p.name for p in sf_manifest.packages}
    sf_dir = _find_dir_covering_packages(resolved_inputs_dirs, sf_pkg_names, records_by_name)
    if sf_dir is None:
        raise BaseBuildError(
            "All 19 Steam Frame systemd packages must reside in one inputs_dir for "
            "frico_steamframe.systemd_vm.verified_systemd_guest_entries"
        )
    try:
        sf_entries = sf_vm.verified_systemd_guest_entries(
            sf_manifest,
            sf_dir,
            include_smoke_units=False,
            include_test_machine_id=False,
        )
    except Exception as exc:
        raise BaseBuildError(f"Steam Frame systemd guest verification failed: {exc}") from exc

    staged: dict[str, _StagedEntry] = {}
    dropped_test_artifacts: list[dict[str, str]] = []

    for ent in sf_entries:
        norm = normalize_relpath(ent.path, context="systemd_vm entry")
        if norm in SYSTEMD_VM_TEST_ONLY_DROP_PATHS:
            dropped_test_artifacts.append(
                {
                    "path": "/" + norm,
                    "reason": (
                        "Test-only VM artifact emitted by systemd_vm.py; omitted (or replaced by "
                        "genuine upstream filesystem package content for /etc/nsswitch.conf)."
                    ),
                }
            )
            continue
        _merge_cpio_entry(
            staged,
            ent,
            source_label="steamframe:verified_systemd_guest_entries",
            sys_vfs=sys_vfs,
            target_exact_paths=target_exact_paths,
            target_prefixes=target_prefixes,
        )

    # 2. Clean upstream non-test expansion from the SAME 19 verified Frame archives.
    extra_map = (
        extra_extract_override if extra_extract_override is not None else CORE_CLEAN_EXTRA_EXTRACT
    )
    for src_label, ent in _extract_core_clean_expansions(
        sf_manifest, vm_initramfs, records_by_name, extra_map
    ):
        _merge_cpio_entry(
            staged,
            ent,
            source_label=src_label,
            sys_vfs=sys_vfs,
            target_exact_paths=target_exact_paths,
            target_prefixes=target_prefixes,
        )

    # 3. Real Holo Core OpenXR loader (1.1.53) + jsoncpp + libstdc++/libdl via vm/ helpers.
    vm_xr_entries, verified_openxr_members = _extract_vm_openxr_loader_entries(
        vm_manifest, vm_manifest_mod, vm_initramfs, records_by_name
    )
    for src_label, ent in vm_xr_entries:
        _merge_cpio_entry(
            staged,
            ent,
            source_label=src_label,
            sys_vfs=sys_vfs,
            target_exact_paths=target_exact_paths,
            target_prefixes=target_prefixes,
        )

    # 4. Optional extended XR library closure via frico_xr_driver.smoke.verified_driver_guest_entries.
    xr_extended_verified_members: dict[str, dict[str, Any]] = {}
    if needs_xr:
        assert xr_smoke is not None and xr_base_manifest is not None
        xr_pkg_names = {p.name for p in xr_base_manifest.packages}
        xr_dir = _find_dir_covering_packages(resolved_inputs_dirs, xr_pkg_names, records_by_name)
        try:
            if xr_dir is not None:
                drv_entries = xr_smoke.verified_driver_guest_entries(xr_base_manifest, xr_dir)
            else:
                drv_entries = _extract_xr_base_entries_split(
                    xr_base_manifest, vm_manifest_mod, vm_initramfs, records_by_name
                )
        except Exception as exc:
            raise BaseBuildError(
                f"xr/driver verified base library extraction failed: {exc}"
            ) from exc
        for ent in drv_entries:
            _merge_cpio_entry(
                staged,
                ent,
                source_label="xr_driver:verified_driver_guest_entries",
                sys_vfs=sys_vfs,
                target_exact_paths=target_exact_paths,
                target_prefixes=target_prefixes,
            )
        for rel, spec in sorted(xr_base_manifest.expected_member_digests.items()):
            xr_extended_verified_members[rel] = {
                "sha256": spec.sha256,
                "size_bytes": spec.size,
                "elf_build_id": spec.elf_build_id,
                "source": "xr_driver:monado_basalt_base_libs",
            }

    # 4b. Optional pico4-runtime native Turnip, audio, network/BT, D-Bus, calib3d, Python 3.13 & mount stack.
    pico4_runtime_verified_members: dict[str, dict[str, Any]] = {}
    if profile == PROFILE_PICO4_RUNTIME:
        p4_entries, pico4_runtime_verified_members = _extract_pico4_runtime_entries(
            info,
            vm_manifest_mod,
            vm_initramfs,
            records_by_name,
            exact_extract_override=pico4_exact_extract_override,
            prefix_extract_override=pico4_prefix_extract_override,
        )
        for src_label, ent in p4_entries:
            _merge_cpio_entry(
                staged,
                ent,
                source_label=src_label,
                sys_vfs=sys_vfs,
                target_exact_paths=target_exact_paths,
                target_prefixes=target_prefixes,
            )

        # Stage empty zero-byte /etc/machine-id mountpoint (mode 0444) per systemd machine-id(5)
        # so systemd can bind-mount a transient /run/machine-id on read-only roots without any
        # pre-populated/static/test ID. Never emitted in minimal or xr-extended profiles.
        if "etc/machine-id" in staged:
            raise BaseBuildError(
                "Refusing pre-existing /etc/machine-id from upstream package inside pico4-runtime"
            )
        check_clean_entry_policy(
            "etc/machine-id",
            "file",
            0o444,
            None,
            sys_vfs=sys_vfs,
            forbidden_target_paths=target_exact_paths,
            allow_empty_machine_id=True,
            size_bytes=0,
            sha256=EMPTY_FILE_SHA256,
        )
        staged["etc/machine-id"] = _StagedEntry(
            path="etc/machine-id",
            kind="file",
            mode=0o444,
            data=b"",
            size=0,
            sha256=EMPTY_FILE_SHA256,
            sources=["frico_system_base:systemd_ro_machine_id_mountpoint"],
        )
        pico4_runtime_verified_members["etc/machine-id"] = {
            "sha256": EMPTY_FILE_SHA256,
            "size_bytes": 0,
            "source": "frico_system_base:systemd_ro_machine_id_mountpoint",
        }

    # 5. Ensure canonical FHS directories & usr-merge compatibility symlinks (never overriding upstream).
    for dpath, dmode in BASE_FHS_DIRS:
        if dpath in staged:
            if staged[dpath].kind != "dir":
                raise BaseBuildError(
                    f"FHS directory /{dpath} collides with non-directory {staged[dpath].kind}"
                )
            if dmode != 0o755:
                staged[dpath].mode = dmode
            staged[dpath].add_source("frico_system_base:fhs_dir")
        else:
            staged[dpath] = _StagedEntry(
                path=dpath,
                kind="dir",
                mode=dmode,
                sources=["frico_system_base:fhs_dir"],
            )

    for sym_path, sym_target in COMPAT_SYMLINKS:
        if sym_path in staged:
            if staged[sym_path].kind != "symlink" or staged[sym_path].linkname != sym_target:
                raise BaseBuildError(
                    f"Compatibility symlink /{sym_path} -> {sym_target!r} conflicts with staged entry"
                )
            staged[sym_path].add_source("frico_system_base:usr_merge_compat")
        else:
            check_clean_entry_policy(
                sym_path,
                "symlink",
                0o777,
                sym_target,
                sys_vfs=sys_vfs,
                forbidden_target_paths=target_exact_paths,
            )
            staged[sym_path] = _StagedEntry(
                path=sym_path,
                kind="symlink",
                mode=0o777,
                linkname=sym_target,
                sources=["frico_system_base:usr_merge_compat"],
            )

    # Ensure every parent directory exists and never collides with a file or symlink.
    for path in list(staged.keys()):
        parts = path.split("/")
        for depth in range(1, len(parts)):
            parent = "/".join(parts[:depth])
            p_ent = staged.get(parent)
            if p_ent is None:
                staged[parent] = _StagedEntry(
                    path=parent,
                    kind="dir",
                    mode=0o755,
                    sources=["frico_system_base:implicit_parent"],
                )
            elif p_ent.kind != "dir":
                raise BaseBuildError(
                    f"Parent path collision: /{path} requires directory /{parent}, found {p_ent.kind}"
                )

    if len(staged) > MAX_BASE_ENTRIES:
        raise BaseBuildError(f"Base entry count {len(staged)} exceeds cap ({MAX_BASE_ENTRIES})")

    sorted_entries = sorted(
        staged.values(),
        key=lambda e: ({"dir": 0, "file": 1, "symlink": 2}[e.kind], e.path.count("/"), e.path),
    )

    # 6. Atomically create fresh private output root outside repo & materialize base/ confined.
    try:
        overlaps = [
            (d, "inputs_dir" if len(resolved_inputs_dirs) == 1 else f"inputs_dir[{idx}]")
            for idx, d in enumerate(resolved_inputs_dirs)
        ]
        root_fd, abs_out = create_private_fresh_dir(
            out_dir,
            label="output",
            forbidden_overlaps=overlaps,
        )
    except BaseSafetyError as exc:
        raise BaseBuildError(str(exc)) from exc

    created_root = True
    try:
        try:
            os.mkdir("base", 0o755, dir_fd=root_fd)
            dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            base_fd = os.open("base", dir_flags, dir_fd=root_fd)
            os.fchmod(base_fd, 0o755)
        except OSError as exc:
            raise BaseBuildError(f"Failed creating base/ subdirectory under {abs_out}: {exc}") from exc

        try:
            deferred_dir_modes: list[tuple[tuple[str, ...], int]] = []
            for ent in sorted_entries:
                parts = PurePosixPath(ent.path).parts
                if ent.kind == "dir":
                    d_fd, opened = open_or_mkdir_confined_dir(base_fd, parts, mode=0o755)
                    try:
                        # Defer restrictive modes (e.g. 0555 proc/sys, 0750 root) until children exist.
                        if ent.mode != 0o755:
                            deferred_dir_modes.append((parts, ent.mode))
                        else:
                            os.fchmod(d_fd, 0o755)
                    finally:
                        for fd in reversed(opened):
                            os.close(fd)
                elif ent.kind == "file":
                    parent_fd, opened = open_or_mkdir_confined_dir(base_fd, parts[:-1], mode=0o755)
                    try:
                        write_confined_new_file(
                            parent_fd,
                            parts[-1],
                            ent.data,
                            mode=ent.mode,
                            mtime=source_date_epoch,
                        )
                    finally:
                        for fd in reversed(opened):
                            os.close(fd)
                elif ent.kind == "symlink":
                    assert ent.linkname is not None
                    parent_fd, opened = open_or_mkdir_confined_dir(base_fd, parts[:-1], mode=0o755)
                    try:
                        os.symlink(ent.linkname, parts[-1], dir_fd=parent_fd)
                    finally:
                        for fd in reversed(opened):
                            os.close(fd)

            # Apply special directory permissions bottom-up (e.g., 0555 proc/sys, 1777 tmp, 0750 root).
            for parts, dmode in sorted(deferred_dir_modes, key=lambda item: -len(item[0])):
                d_fd, opened = open_or_mkdir_confined_dir(base_fd, parts, mode=0o755)
                try:
                    os.fchmod(d_fd, dmode)
                finally:
                    for fd in reversed(opened):
                        os.close(fd)
        finally:
            os.close(base_fd)

        # Build sorted provenance manifest (outside base/ so base/ stays a pure rootfs tree).
        files_count = sum(1 for e in sorted_entries if e.kind == "file")
        symlinks_count = sum(1 for e in sorted_entries if e.kind == "symlink")
        dirs_count = sum(1 for e in sorted_entries if e.kind == "dir")
        total_file_bytes = sum(len(e.data) for e in sorted_entries if e.kind == "file")
        tree_sha = _compute_base_tree_sha256(sorted_entries, profile=profile)

        dropped_test_artifacts.sort(key=lambda item: item["path"])
        version_choices = list(DELIBERATE_VERSION_CHOICES)
        if profile == PROFILE_PICO4_RUNTIME:
            version_choices.extend(PICO4_RUNTIME_VERSION_CHOICES)
        manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_system_base",
            **profile_metadata(profile),
            "is_shipped_default_manifests": info["is_shipped_default"],
            "source_date_epoch": source_date_epoch,
            "output_dir": str(abs_out),
            "base_dir": str(abs_out / "base"),
            "base_tree_sha256": tree_sha,
            "counts": {
                "packages": len(info["verified_records"]),
                "total_entries": len(sorted_entries),
                "directories": dirs_count,
                "regular_files": files_count,
                "symlinks": symlinks_count,
                "regular_file_bytes": total_file_bytes,
            },
            "packages": [r.to_dict() for r in info["verified_records"]],
            "verified_openxr_members": verified_openxr_members,
            "verified_xr_extended_members": xr_extended_verified_members,
            **(
                {"verified_pico4_runtime_members": pico4_runtime_verified_members}
                if profile == PROFILE_PICO4_RUNTIME
                else {}
            ),
            "deliberate_version_choices": version_choices,
            "excluded_test_artifacts": dropped_test_artifacts,
            "excluded_target_packages": info["excluded_target_pkgs"],
            "known_absent": known_absent_for_profile(profile),
            "entries": [
                e.to_manifest_record() for e in sorted(sorted_entries, key=lambda x: x.path)
            ],
            "boot_ready": False,
            "flashable_image": False,
            "host_binaries_executed": False,
        }
        raw_manifest = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").encode("utf-8")
        write_confined_new_file(root_fd, "manifest.json", raw_manifest, mode=0o600)
        manifest["manifest_path"] = str(abs_out / "manifest.json")
        manifest["manifest_sha256"] = hashlib.sha256(raw_manifest).hexdigest()
        created_root = False
        return manifest
    except BaseException:
        if created_root:
            shutil.rmtree(abs_out, ignore_errors=True)
        raise
    finally:
        os.close(root_fd)


def _read_json_nofollow(path: Path, label: str) -> tuple[dict[str, Any], str]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise BaseVerifyError(f"Cannot safely open {label} {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_JSON_READ_BYTES:
            raise BaseVerifyError(f"{label} is not a regular bounded JSON file: {path}")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(MAX_JSON_READ_BYTES + 1)
        if len(raw) > MAX_JSON_READ_BYTES:
            raise BaseVerifyError(f"{label} exceeded size limit: {path}")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise BaseVerifyError(f"{label} root must be a JSON object")
        return data, hashlib.sha256(raw).hexdigest()
    except (UnicodeDecodeError, json.JSONDecodeError, OSError) as exc:
        raise BaseVerifyError(f"Failed parsing {label} {path}: {exc}") from exc
    finally:
        os.close(fd)


def _is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_nonempty_str_list(val: Any) -> bool:
    return isinstance(val, list) and len(val) > 0 and all(_is_nonempty_str(x) for x in val)


def _is_valid_mode_str(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 4 and all(c in "01234567" for c in val)


def _validate_manifest_packages(
    raw_packages: Any,
    *,
    profile: str,
    is_shipped_default: bool,
    errors: list[str],
) -> tuple[int | None, bool, dict[str, Any] | None]:
    """Validate ``manifest['packages']`` schema and cross-check shipped repo pins when declared.

    Returns ``(package_count_or_none, shipped_provenance_checked)``.
    """
    if not isinstance(raw_packages, list) or not raw_packages:
        errors.append("Manifest 'packages' must be a non-empty list of package records")
        return None, False, None

    seen_names: set[str] = set()
    seen_filenames: set[str] = set()
    valid_by_name: dict[str, dict[str, Any]] = {}
    records_valid = True

    for idx, rec in enumerate(raw_packages):
        ctx = f"packages[{idx}]"
        if not isinstance(rec, dict):
            errors.append(f"Malformed {ctx}: expected object")
            records_valid = False
            continue
        name = rec.get("name")
        repo = rec.get("repo")
        version = rec.get("version")
        arch = rec.get("arch")
        filename = rec.get("filename")
        url = rec.get("url")
        size_bytes = rec.get("size_bytes")
        sha256 = rec.get("sha256")
        licenses = rec.get("licenses")
        manifest_sources = rec.get("manifest_sources")

        rec_ok = True
        if not _is_nonempty_str(name):
            errors.append(f"{ctx} missing non-empty string 'name'")
            rec_ok = False
        elif name in seen_names:
            errors.append(f"Duplicate package name in manifest: {name!r}")
            rec_ok = False
        else:
            seen_names.add(name)

        if not _is_nonempty_str(repo):
            errors.append(f"{ctx} missing non-empty string 'repo'")
            rec_ok = False
        if not _is_nonempty_str(version):
            errors.append(f"{ctx} missing non-empty string 'version'")
            rec_ok = False
        if arch not in ("aarch64", "any"):
            errors.append(f"{ctx} has unsupported arch {arch!r}")
            rec_ok = False
        if (
            not _is_nonempty_str(filename)
            or "/" in filename
            or "\\" in filename
            or "\x00" in filename
            or filename in (".", "..")
        ):
            errors.append(f"{ctx} has unsafe or missing 'filename': {filename!r}")
            rec_ok = False
        elif filename in seen_filenames:
            errors.append(f"Duplicate package filename in manifest: {filename!r}")
            rec_ok = False
        else:
            seen_filenames.add(filename)

        if not _is_nonempty_str(url):
            errors.append(f"{ctx} missing non-empty string 'url'")
            rec_ok = False
        if not _is_exact_int(size_bytes) or size_bytes <= 0:
            errors.append(f"{ctx} has invalid positive integer 'size_bytes': {size_bytes!r}")
            rec_ok = False
        if not _is_hex64(sha256):
            errors.append(f"{ctx} has invalid 64-hex lowercase 'sha256'")
            rec_ok = False
        if not _is_nonempty_str_list(licenses):
            errors.append(f"{ctx} must have a non-empty list of license strings")
            rec_ok = False
        if not _is_nonempty_str_list(manifest_sources):
            errors.append(f"{ctx} must have a non-empty list of manifest_sources strings")
            rec_ok = False

        if rec_ok:
            assert isinstance(name, str)
            valid_by_name[name] = rec
        else:
            records_valid = False

    shipped_checked = False
    if is_shipped_default and profile in SUPPORTED_PROFILES and records_valid:
        try:
            pinned_info = _load_manifest_pins_only(profile=profile)
        except Exception as exc:
            errors.append(f"Unable to load shipped repo manifests for provenance comparison: {exc}")
            return len(raw_packages), False, None

        shipped_checked = True
        expected_pins: dict[str, dict[str, Any]] = pinned_info["pins_by_name"]
        expected_names = set(expected_pins)
        actual_names = set(valid_by_name)
        missing_pkgs = sorted(expected_names - actual_names)
        extra_pkgs = sorted(actual_names - expected_names)
        if missing_pkgs:
            errors.append(
                f"Manifest missing shipped pinned package(s) for profile {profile!r}: "
                + ", ".join(missing_pkgs[:10])
            )
        if extra_pkgs:
            errors.append(
                f"Manifest lists unexpected package(s) not pinned for profile {profile!r}: "
                + ", ".join(extra_pkgs[:10])
            )
        for name in sorted(expected_names & actual_names):
            exp = expected_pins[name]
            act = valid_by_name[name]
            for field_name, exp_val in (
                ("repo", exp["repo"]),
                ("version", exp["version"]),
                ("arch", exp["arch"]),
                ("filename", exp["filename"]),
                ("size_bytes", exp["size"]),
                ("sha256", exp["sha256"]),
                ("licenses", list(exp["licenses"])),
                ("manifest_sources", list(exp["manifest_sources"])),
            ):
                if act.get(field_name) != exp_val:
                    errors.append(
                        f"Shipped pin mismatch for package {name!r} field {field_name!r}: "
                        f"manifest has {act.get(field_name)!r}, repo pin has {exp_val!r}"
                    )

    return len(raw_packages), shipped_checked, (pinned_info if shipped_checked else None)


def verify_clean_base(out_dir: Path) -> dict[str, Any]:
    """Strictly read-only verification of a materialized clean base directory and manifest.json.

    Checks local ``base/`` file bytes, modes, symlinks, cleanliness/confinement policy, and
    ``manifest.json`` structural and count consistency. When ``is_shipped_default_manifests``
    is true, also compares declared package provenance against the shipped repo manifests.
    This consistency check does not cryptographically authenticate upstream package origins.
    """
    _, _, sys_integrity, sys_vfs = import_frico_system()
    target_catalog, _ = import_frico_target()
    _, target_exact_paths, target_prefixes = _target_exclusion_sets(target_catalog)

    try:
        resolved_out = validate_existing_dir(out_dir, "base_output_dir")
    except BaseSafetyError as exc:
        raise BaseVerifyError(str(exc)) from exc

    errors: list[str] = []
    errors.extend(assert_private_dir_mode(resolved_out, "base_output_dir"))

    manifest_path = resolved_out / "manifest.json"
    base_dir = resolved_out / "base"
    manifest, manifest_sha = _read_json_nofollow(manifest_path, "manifest.json")

    schema_ver = manifest.get("schema_version")
    if not _is_exact_int(schema_ver) or schema_ver != 1:
        errors.append(f"Unsupported or invalid manifest schema_version: {schema_ver!r}")
    if manifest.get("generator") != "frico_system_base":
        errors.append(f"Unexpected manifest generator: {manifest.get('generator')!r}")

    if manifest.get("boot_ready") is not False:
        errors.append(f"Manifest must declare boot_ready=false, got {manifest.get('boot_ready')!r}")
    if manifest.get("flashable_image") is not False:
        errors.append(
            f"Manifest must declare flashable_image=false, got {manifest.get('flashable_image')!r}"
        )
    if manifest.get("host_binaries_executed") is not False:
        errors.append(
            "Manifest must declare host_binaries_executed=false, "
            f"got {manifest.get('host_binaries_executed')!r}"
        )

    raw_profile = manifest.get("profile")
    profile = raw_profile if isinstance(raw_profile, str) else ""
    if profile not in SUPPORTED_PROFILES:
        errors.append(f"Unsupported or non-string profile in manifest: {raw_profile!r}")
    else:
        meta = profile_metadata(profile)
        expected_xr_flag = meta["includes_xr_extended_libs"]
        actual_xr_flag = manifest.get("includes_xr_extended_libs")
        if not isinstance(actual_xr_flag, bool) or actual_xr_flag is not expected_xr_flag:
            errors.append(
                f"Manifest includes_xr_extended_libs={actual_xr_flag!r} does not match "
                f"profile {profile!r} (expected {expected_xr_flag!r})"
            )
        expected_p4_flag = bool(meta.get("includes_pico4_runtime_stack", False))
        if profile == PROFILE_PICO4_RUNTIME:
            actual_p4_flag = manifest.get("includes_pico4_runtime_stack")
            if not isinstance(actual_p4_flag, bool) or actual_p4_flag is not True:
                errors.append(
                    f"Manifest includes_pico4_runtime_stack={actual_p4_flag!r} must be True for "
                    f"profile {profile!r}"
                )
        elif "includes_pico4_runtime_stack" in manifest and manifest.get("includes_pico4_runtime_stack") is not False:
            errors.append(
                f"Manifest includes_pico4_runtime_stack={manifest.get('includes_pico4_runtime_stack')!r} "
                f"does not match profile {profile!r} (expected {expected_p4_flag!r})"
            )

    raw_shipped = manifest.get("is_shipped_default_manifests")
    if not isinstance(raw_shipped, bool):
        errors.append(
            f"Manifest is_shipped_default_manifests must be a boolean, got {raw_shipped!r}"
        )
        is_shipped_default = False
    else:
        is_shipped_default = raw_shipped

    src_epoch = manifest.get("source_date_epoch")
    if not _is_exact_int(src_epoch) or src_epoch < 0:
        errors.append(f"Manifest source_date_epoch must be a non-negative integer, got {src_epoch!r}")

    declared_tree_sha = manifest.get("base_tree_sha256")
    if not _is_hex64(declared_tree_sha):
        errors.append("Manifest base_tree_sha256 must be a 64-char lowercase hex SHA-256")

    for list_field in (
        "deliberate_version_choices",
        "excluded_test_artifacts",
        "excluded_target_packages",
        "known_absent",
    ):
        if not isinstance(manifest.get(list_field), list):
            errors.append(f"Manifest {list_field!r} must be a list")

    dict_fields = ["verified_openxr_members", "verified_xr_extended_members"]
    if profile == PROFILE_PICO4_RUNTIME:
        dict_fields.append("verified_pico4_runtime_members")
    for dict_field in dict_fields:
        if not isinstance(manifest.get(dict_field), dict):
            errors.append(f"Manifest {dict_field!r} must be an object")

    pkg_count, shipped_provenance_checked, shipped_pinned_info = _validate_manifest_packages(
        manifest.get("packages"),
        profile=profile,
        is_shipped_default=is_shipped_default,
        errors=errors,
    )
    if shipped_provenance_checked and shipped_pinned_info is not None:
        raw_excl = manifest.get("excluded_target_packages")
        if isinstance(raw_excl, list):
            actual_excl_names = sorted(
                item["name"]
                for item in raw_excl
                if isinstance(item, dict) and isinstance(item.get("name"), str)
            )
            expected_excl_names = sorted(
                item["name"] for item in shipped_pinned_info["excluded_target_pkgs"]
            )
            if len(actual_excl_names) != len(raw_excl) or actual_excl_names != expected_excl_names:
                errors.append(
                    f"Manifest excluded_target_packages mismatch for profile {profile!r}: "
                    f"manifest has {actual_excl_names!r}, expected {expected_excl_names!r}"
                )

    if os.path.islink(base_dir) or not base_dir.is_dir():
        raise BaseVerifyError(f"base/ directory missing, not a directory, or symlink: {base_dir}")

    # Validate manifest['entries'] strictly before iterating (never raise unhandled TypeError).
    raw_entries = manifest.get("entries")
    expected_entries: dict[str, dict[str, Any]] = {}
    entries_schema_ok = True
    if not isinstance(raw_entries, list) or not raw_entries:
        errors.append("Manifest 'entries' must be a non-empty list of entry records")
        entries_schema_ok = False
    else:
        for idx, rec in enumerate(raw_entries):
            if not isinstance(rec, dict):
                errors.append(f"Malformed manifest entries[{idx}]: expected object")
                entries_schema_ok = False
                continue
            raw_p = rec.get("path")
            if not isinstance(raw_p, str):
                errors.append(f"Malformed manifest entries[{idx}]: missing string 'path'")
                entries_schema_ok = False
                continue
            try:
                norm_p = normalize_relpath(raw_p, context=f"manifest entries[{idx}].path")
            except BaseSafetyError as exc:
                errors.append(str(exc))
                entries_schema_ok = False
                continue
            if norm_p != raw_p:
                errors.append(f"Non-canonical path in manifest entries[{idx}]: {raw_p!r}")
                entries_schema_ok = False
                continue
            if norm_p in expected_entries:
                errors.append(f"Duplicate entry path in manifest: /{norm_p}")
                entries_schema_ok = False
                continue
            rec_kind = rec.get("kind")
            if rec_kind not in ("dir", "file", "symlink"):
                errors.append(f"Invalid kind {rec_kind!r} in manifest entry /{norm_p}")
                entries_schema_ok = False
                continue
            if not _is_valid_mode_str(rec.get("mode")):
                errors.append(f"Invalid octal mode {rec.get('mode')!r} in manifest entry /{norm_p}")
                entries_schema_ok = False
                continue
            if not _is_nonempty_str_list(rec.get("sources")):
                errors.append(f"Manifest entry /{norm_p} must have non-empty 'sources' string list")
                entries_schema_ok = False
                continue
            if rec_kind == "file":
                if not _is_exact_int(rec.get("size_bytes")) or rec["size_bytes"] < 0:
                    errors.append(f"Manifest file entry /{norm_p} has invalid 'size_bytes'")
                    entries_schema_ok = False
                    continue
                if not _is_hex64(rec.get("sha256")):
                    errors.append(f"Manifest file entry /{norm_p} has invalid 'sha256'")
                    entries_schema_ok = False
                    continue
            elif rec_kind == "symlink":
                if not _is_nonempty_str(rec.get("linkname")):
                    errors.append(f"Manifest symlink entry /{norm_p} missing 'linkname'")
                    entries_schema_ok = False
                    continue
            expected_entries[norm_p] = rec

    observed_paths: set[str] = set()
    rebuilt_entries: list[_StagedEntry] = []
    observed_dirs = 0
    observed_files = 0
    observed_symlinks = 0
    observed_regular_bytes = 0
    walk_errors_before = len(errors)

    def _walk(cur: Path, rel_parts: list[str]) -> None:
        nonlocal observed_dirs, observed_files, observed_symlinks, observed_regular_bytes
        for dirent in sorted(os.scandir(cur), key=lambda d: d.name):
            if dirent.name in (".", ".."):
                continue
            child = Path(dirent.path)
            st = os.lstat(child)
            rel = "/".join(rel_parts + [dirent.name])
            observed_paths.add(rel)
            mode = stat.S_IMODE(st.st_mode)
            exp = expected_entries.get(rel)
            if exp is None:
                if entries_schema_ok:
                    errors.append(f"Unlisted entry in base/: /{rel}")
                if stat.S_ISDIR(st.st_mode):
                    _walk(child, rel_parts + [dirent.name])
                continue

            if stat.S_ISDIR(st.st_mode):
                kind = "dir"
                linkname = None
                sha = None
                size = 0
                observed_dirs += 1
            elif stat.S_ISLNK(st.st_mode):
                kind = "symlink"
                mode = 0o777
                linkname = os.readlink(child)
                sha = None
                size = 0
                observed_symlinks += 1
            elif stat.S_ISREG(st.st_mode):
                kind = "file"
                linkname = None
                try:
                    sha, size = sys_integrity.sha256_file_bounded(
                        child, max_bytes=MAX_BASE_FILE_BYTES, follow_symlinks=False
                    )
                except Exception as exc:
                    errors.append(f"Failed hashing /{rel}: {exc}")
                    continue
                observed_files += 1
                observed_regular_bytes += size
            else:
                errors.append(f"Forbidden special file node in base/: /{rel}")
                continue

            if _is_target_path(rel, target_exact_paths, target_prefixes):
                errors.append(f"Forbidden PICO target/ path found in base/: /{rel}")
            try:
                check_clean_entry_policy(
                    rel,
                    kind,
                    mode,
                    linkname,
                    sys_vfs=sys_vfs,
                    forbidden_target_paths=target_exact_paths,
                    allow_empty_machine_id=(profile == PROFILE_PICO4_RUNTIME),
                    size_bytes=size if kind == "file" else None,
                    sha256=sha if kind == "file" else None,
                )
            except BaseSafetyError as exc:
                errors.append(str(exc))

            if exp.get("kind") != kind:
                errors.append(f"Kind mismatch at /{rel}: expected {exp.get('kind')}, got {kind}")
            elif exp.get("mode") != f"{mode:04o}":
                errors.append(f"Mode mismatch at /{rel}: expected {exp.get('mode')}, got {mode:04o}")
            elif kind == "file":
                if exp.get("size_bytes") != size or exp.get("sha256") != sha:
                    errors.append(f"Digest/size mismatch at /{rel}")
            elif kind == "symlink":
                if exp.get("linkname") != linkname:
                    errors.append(
                        f"Symlink target mismatch at /{rel}: expected {exp.get('linkname')!r}, got {linkname!r}"
                    )

            # Record observed metadata without allocating file byte buffers in memory.
            rebuilt_entries.append(
                _StagedEntry(
                    path=rel,
                    kind=kind,
                    mode=mode,
                    size=size if kind == "file" else 0,
                    linkname=linkname,
                    sha256=sha,
                )
            )
            if kind == "dir":
                _walk(child, rel_parts + [dirent.name])

    _walk(base_dir, [])

    if entries_schema_ok:
        missing = sorted(set(expected_entries) - observed_paths)
        for rel in missing:
            errors.append(f"Missing manifest entry in base/: /{rel}")

    walk_ok = entries_schema_ok and len(errors) == walk_errors_before
    if walk_ok and profile in SUPPORTED_PROFILES and _is_hex64(declared_tree_sha):
        actual_tree_sha = _compute_base_tree_sha256(rebuilt_entries, profile=profile)
        if actual_tree_sha != declared_tree_sha:
            errors.append(
                f"base_tree_sha256 mismatch: expected {declared_tree_sha}, got {actual_tree_sha}"
            )

    # Validate manifest['counts'] against actual observed tree & package counts.
    raw_counts = manifest.get("counts")
    if not isinstance(raw_counts, dict):
        errors.append(f"Manifest 'counts' must be an object, got {type(raw_counts).__name__}")
    else:
        expected_counts: dict[str, int | None] = {
            "packages": pkg_count,
            "total_entries": len(observed_paths) if walk_ok else None,
            "directories": observed_dirs if walk_ok else None,
            "regular_files": observed_files if walk_ok else None,
            "symlinks": observed_symlinks if walk_ok else None,
            "regular_file_bytes": observed_regular_bytes if walk_ok else None,
        }
        for key, exp_val in expected_counts.items():
            act_val = raw_counts.get(key)
            if not _is_exact_int(act_val) or act_val < 0:
                errors.append(
                    f"Manifest counts[{key!r}] must be a non-negative integer, got {act_val!r}"
                )
            elif exp_val is not None and act_val != exp_val:
                errors.append(
                    f"Manifest counts[{key!r}] mismatch: manifest has {act_val}, observed {exp_val}"
                )

    return {
        "schema_version": 1,
        "verified": len(errors) == 0,
        "output_dir": str(resolved_out),
        "base_dir": str(base_dir),
        "profile": profile,
        "manifest_sha256": manifest_sha,
        "base_tree_sha256": declared_tree_sha if isinstance(declared_tree_sha, str) else None,
        "checked_entries": len(observed_paths),
        "shipped_provenance_checked": shipped_provenance_checked,
        "verification_scope": (
            "Verifies local base/ bytes, modes, symlinks, cleanliness policy, and manifest.json "
            "consistency (plus comparison against shipped repo pins when "
            "is_shipped_default_manifests=true). Consistency checks do not cryptographically "
            "authenticate upstream package origins."
        ),
        "errors": errors,
        "boot_ready": False,
        "flashable_image": False,
    }


def _scan_merged_tree(
    base_dir: Path,
    target_overlay_dir: Path | None,
    sys_vfs: Any,
) -> dict[str, dict[str, Any]]:
    """Build a read-only virtual view of ``base_dir`` merged with optional ``target_overlay_dir``."""
    merged: dict[str, dict[str, Any]] = {}

    def _ingest(root: Path, layer: str) -> None:
        def _walk(cur: Path, rel_parts: list[str]) -> None:
            for dirent in sorted(os.scandir(cur), key=lambda d: d.name):
                if dirent.name in (".", ".."):
                    continue
                child = Path(dirent.path)
                st = os.lstat(child)
                rel = "/".join(rel_parts + [dirent.name])
                if stat.S_ISDIR(st.st_mode):
                    merged[rel] = {"kind": "dir", "host_path": child, "layer": layer, "linkname": None}
                    _walk(child, rel_parts + [dirent.name])
                elif stat.S_ISLNK(st.st_mode):
                    linkname = os.readlink(child)
                    merged[rel] = {
                        "kind": "symlink",
                        "host_path": child,
                        "layer": layer,
                        "linkname": linkname,
                    }
                elif stat.S_ISREG(st.st_mode):
                    merged[rel] = {"kind": "file", "host_path": child, "layer": layer, "linkname": None}

        _walk(root, [])

    _ingest(base_dir, "base")
    if target_overlay_dir is not None:
        _ingest(target_overlay_dir, "target")
    return merged


def _resolve_in_merged(
    merged: dict[str, dict[str, Any]],
    rel_path: str,
    sys_vfs: Any,
    *,
    max_hops: int = 16,
) -> tuple[str | None, dict[str, Any] | None]:
    """Resolve ``rel_path`` (including usr-merge & relative/absolute symlinks) strictly inside ``merged``."""
    cur = rel_path.lstrip("/")
    for _ in range(max_hops):
        parts = [p for p in cur.split("/") if p and p != "."]
        if not parts:
            return None, None
        resolved_prefix = ""
        restarted = False
        for idx, seg in enumerate(parts):
            cand = f"{resolved_prefix}/{seg}" if resolved_prefix else seg
            ent = merged.get(cand)
            if ent is None:
                return None, None
            if ent["kind"] == "symlink":
                linkname = ent["linkname"]
                assert isinstance(linkname, str)
                try:
                    target_rel = sys_vfs.resolve_virtual_symlink(cand, linkname)
                except Exception:
                    return None, None
                rem = "/".join(parts[idx + 1 :])
                cur = f"{target_rel}/{rem}" if rem else target_rel
                restarted = True
                break
            resolved_prefix = cand
        if not restarted:
            return resolved_prefix, merged.get(resolved_prefix)
    return None, None


def _parse_shebang_interpreter(host_path: Path) -> tuple[str, list[str]] | None:
    try:
        with host_path.open("rb") as fh:
            first_line = fh.readline(256)
    except OSError:
        return None
    if not first_line.startswith(b"#!"):
        return None
    tokens = first_line[2:].decode("utf-8", errors="replace").strip().split()
    if not tokens:
        return None
    return tokens[0], tokens[1:]


def check_merged_viability(
    base_dir: Path,
    target_overlay_dir: Path | None = None,
) -> dict[str, Any]:
    """Offline read-only ELF DT_NEEDED, PT_INTERP, and script interpreter viability check."""
    _, sf_elf, _ = import_frico_steamframe()
    _, _, _, sys_vfs = import_frico_system()

    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_target = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except BaseSafetyError as exc:
        raise BaseVerifyError(str(exc)) from exc

    merged = _scan_merged_tree(resolved_base, resolved_target, sys_vfs)

    def _find_soname(soname: str) -> str | None:
        for sdir in _ELF_SEARCH_DIRS:
            res_path, ent = _resolve_in_merged(merged, f"{sdir}/{soname}", sys_vfs)
            if ent is not None and ent["kind"] == "file" and res_path is not None:
                return "/" + res_path
        return None

    elf_reports: list[dict[str, Any]] = []
    script_reports: list[dict[str, Any]] = []
    missing_sonames_map: dict[str, list[str]] = {}
    missing_interpreters_map: dict[str, list[str]] = {}

    for rel in sorted(merged):
        ent = merged[rel]
        if ent["kind"] != "file":
            continue
        host_p: Path = ent["host_path"]
        layer: str = ent["layer"]

        if sf_elf.is_elf_file(host_p):
            try:
                analysis = sf_elf.analyze_elf(host_p)
            except Exception as exc:
                elf_reports.append(
                    {
                        "path": "/" + rel,
                        "layer": layer,
                        "parse_error": str(exc),
                        "viable": False,
                    }
                )
                continue

            interp_ok = True
            resolved_interp: str | None = None
            if analysis.interp:
                res_i, i_ent = _resolve_in_merged(merged, analysis.interp, sys_vfs)
                if i_ent is not None and i_ent["kind"] == "file" and res_i is not None:
                    resolved_interp = "/" + res_i
                else:
                    interp_ok = False
                    missing_interpreters_map.setdefault(analysis.interp, []).append("/" + rel)

            resolved_libs: dict[str, str] = {}
            missing_libs: list[str] = []
            for lib in analysis.needed_libs:
                found = _find_soname(lib)
                if found is not None:
                    resolved_libs[lib] = found
                else:
                    missing_libs.append(lib)
                    missing_sonames_map.setdefault(lib, []).append("/" + rel)

            viable = bool(
                analysis.abi_verdict == "compatible"
                and analysis.page_4k_compatible
                and interp_ok
                and not missing_libs
            )
            elf_reports.append(
                {
                    "path": "/" + rel,
                    "layer": layer,
                    "machine": analysis.machine_name,
                    "abi_verdict": analysis.abi_verdict,
                    "max_glibc_version": analysis.max_glibc_version,
                    "interp": analysis.interp,
                    "resolved_interp": resolved_interp,
                    "interp_ok": interp_ok,
                    "needed_count": len(analysis.needed_libs),
                    "missing_dt_needed": missing_libs,
                    "viable": viable,
                }
            )
            continue

        shebang = _parse_shebang_interpreter(host_p)
        if shebang is not None:
            prog, args = shebang
            res_prog, prog_ent = _resolve_in_merged(merged, prog, sys_vfs)
            prog_ok = prog_ent is not None and prog_ent["kind"] == "file"
            effective_interp = prog
            resolved_effective = "/" + res_prog if (prog_ok and res_prog) else None

            if prog_ok and Path(prog).name == "env" and args:
                # Resolve `#!/usr/bin/env <tool>` against standard /usr/bin/<tool>.
                tool = next((a for a in args if not a.startswith("-")), None)
                if tool:
                    effective_interp = tool
                    res_tool, tool_ent = _resolve_in_merged(merged, f"usr/bin/{tool}", sys_vfs)
                    if tool_ent is not None and tool_ent["kind"] == "file" and res_tool:
                        resolved_effective = "/" + res_tool
                    else:
                        prog_ok = False
                        resolved_effective = None

            if not prog_ok:
                missing_interpreters_map.setdefault(effective_interp, []).append("/" + rel)

            script_reports.append(
                {
                    "path": "/" + rel,
                    "layer": layer,
                    "shebang": " ".join([prog, *args]),
                    "effective_interpreter": effective_interp,
                    "resolved_interpreter": resolved_effective,
                    "interpreter_present": prog_ok,
                }
            )

    def _layer_summary(layer_name: str) -> dict[str, Any]:
        l_elfs = [r for r in elf_reports if r["layer"] == layer_name]
        l_scripts = [r for r in script_reports if r["layer"] == layer_name]
        return {
            "elf_total": len(l_elfs),
            "elf_viable": sum(1 for r in l_elfs if r["viable"]),
            "elf_missing_deps": [
                {"path": r["path"], "missing_dt_needed": r.get("missing_dt_needed", [])}
                for r in l_elfs
                if not r["viable"]
            ],
            "script_total": len(l_scripts),
            "script_interpreter_present": sum(1 for r in l_scripts if r["interpreter_present"]),
            "script_missing_interpreter": [
                {"path": r["path"], "effective_interpreter": r["effective_interpreter"]}
                for r in l_scripts
                if not r["interpreter_present"]
            ],
        }

    return {
        "schema_version": 1,
        "base_dir": str(resolved_base),
        "target_overlay_dir": str(resolved_target) if resolved_target is not None else None,
        "base_summary": _layer_summary("base"),
        "target_summary": _layer_summary("target") if resolved_target is not None else None,
        "missing_sonames": {k: sorted(v) for k, v in sorted(missing_sonames_map.items())},
        "missing_interpreters": {k: sorted(v) for k, v in sorted(missing_interpreters_map.items())},
        "elf_details": elf_reports,
        "script_details": script_reports,
        "note": (
            "Static ELF DT_NEEDED, PT_INTERP, and script #! interpreter audit only. "
            "Satisfied static dependencies do not imply hardware boot readiness, kernel driver "
            "binding, daemon startup, or presence of Python modules/firmware/Vulkan ICDs."
        ),
        "boot_ready": False,
    }


def assemble_with_target_ext4(
    base_dir: Path,
    target_stage_dir: Path,
    output_ext4: Path,
    work_dir: Path,
    *,
    volume_label: str = "frico-clean-base",
    verify: bool = True,
    check_all_bytes: bool = True,
) -> dict[str, Any]:
    """Verify staged ``frico_target`` overlay and assemble + verify offline ext4 via ``frico_system``."""
    sys_asm, _, _, _ = import_frico_system()
    _, target_verifier = import_frico_target()

    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_target_stage = validate_existing_dir(target_stage_dir, "target_stage_dir")
        resolved_work = validate_existing_dir(work_dir, "work_dir")
    except BaseSafetyError as exc:
        raise BaseBuildError(str(exc)) from exc

    target_check = target_verifier.verify_staged_target(resolved_target_stage)
    if not target_check.get("verified"):
        raise BaseBuildError(
            "frico_target overlay verification failed before ext4 handoff: "
            + "; ".join(target_check.get("errors", []))
        )

    overlay_dir = resolved_target_stage / "overlay"
    cfg = sys_asm.AssemblyConfig(
        name="frico-clean-base-plus-pico4-target",
        description="Offline rootless ext4 assembly of clean ARM64 SteamOS base + verified curated PICO 4 target overlay (zero VM smoke artifacts).",
        completeness="partial_subset",
        layout="usr-merge",
        volume_label=volume_label,
        source_date_epoch=DEFAULT_SOURCE_DATE_EPOCH,
        license_policy="foss-only",
        require_aarch64_elf=True,
        allow_suid=False,
        ensure_runtime_dirs=True,
        embed_manifest=True,
        base_dir=sys_asm.DirectoryLayerSpec(
            path=resolved_base,
            layer_kind="base_dir",
            preserve_host_ownership=False,
            verify_manifest=False,
        ),
        overlays=[
            sys_asm.DirectoryLayerSpec(
                path=overlay_dir,
                layer_kind="overlay",
                preserve_host_ownership=False,
                verify_manifest=False,
            )
        ],
    )
    try:
        ext4_manifest = sys_asm.assemble_ext4(
            cfg,
            output_ext4,
            work_dir=resolved_work,
            verify=verify,
            check_all_bytes=check_all_bytes,
        )
    except Exception as exc:
        raise BaseBuildError(f"frico_system ext4 assembly failed: {exc}") from exc
    return {
        "schema_version": 1,
        "base_dir": str(resolved_base),
        "target_stage_dir": str(resolved_target_stage),
        "target_verification": {
            "verified": target_check["verified"],
            "overlay_tree_sha256": target_check.get("overlay_tree_sha256"),
            "checked_files": target_check.get("checked_files"),
        },
        "ext4_output_path": str(output_ext4),
        "ext4_manifest_path": ext4_manifest.get("manifest_path"),
        "image": ext4_manifest.get("image"),
        "entry_count": ext4_manifest.get("entry_count"),
        "overridden_paths": ext4_manifest.get("overridden_paths", []),
        "suid_paths": ext4_manifest.get("suid_paths", []),
        "elf_summary": ext4_manifest.get("elf_summary"),
        "verification": ext4_manifest.get("verification"),
        "boot_ready": False,
        "flashable_image": False,
    }


def verify_sandbox_binaries(
    base_dir: Path,
    *,
    target_overlay_dir: Path | None = None,
    timeout: int = 30,
    bwrap_bin: str = "bwrap",
    qemu_bin: str = "qemu-aarch64",
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> dict[str, Any]:
    """Check real ARM64 binary versions & ld.so linkage strictly inside closed bwrap + qemu-aarch64.

    Never starts daemons, services, or driver Init(). Uses ``bwrap --unshare-all --clearenv``
    with read-only ``/_emu/`` binds for host ``qemu-aarch64``, synthetic ``/dev``, empty
    tmpfs ``/home``/``/tmp``/``/run``, and zero host ``/usr``, ``/etc``, ``/mnt``, hardware, or sockets.
    """
    xr_smoke = import_frico_xr_driver()
    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_target = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except BaseSafetyError as exc:
        raise BaseVerifyError(str(exc)) from exc

    bwrap_path = shutil.which(bwrap_bin)
    qemu_found = shutil.which(qemu_bin)
    if not bwrap_path or not qemu_found:
        raise BaseVerifyError(
            f"Sandbox check requires both bwrap ({bwrap_path!r}) and qemu-aarch64 ({qemu_found!r})"
        )
    qemu_path = Path(qemu_found).resolve()
    interp, emu_libs = xr_smoke._resolve_qemu_host_libs(qemu_path)

    def _run_in_sandbox(
        root_dir: Path,
        target_argv: list[str],
        *,
        env_extra: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        usr_dir = root_dir / "usr"
        etc_dir = root_dir / "etc"
        cmd: list[str] = [
            bwrap_path,
            "--unshare-all",
            "--clearenv",
            "--die-with-parent",
            "--ro-bind",
            str(usr_dir),
            "/usr",
            "--ro-bind",
            str(etc_dir),
            "/etc",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/bin",
            "/sbin",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/home",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--ro-bind",
            str(qemu_path),
            "/_emu/qemu-aarch64",
            "--ro-bind",
            str(interp),
            f"/_emu/{interp.name}",
        ]
        for soname, host_lib in sorted(emu_libs.items()):
            cmd.extend(["--ro-bind", str(host_lib), f"/_emu/lib/{soname}"])
        cmd.extend(["--setenv", "PATH", "/usr/bin:/bin", "--setenv", "LC_ALL", "C"])
        for k, v in sorted((env_extra or {}).items()):
            cmd.extend(["--setenv", k, v])
        cmd.extend(
            [
                f"/_emu/{interp.name}",
                "--library-path",
                "/_emu/lib",
                "/_emu/qemu-aarch64",
                "-cpu",
                qemu_cpu,
                *target_argv,
            ]
        )
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return {
            "argv": target_argv,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }

    # If a target overlay is supplied, create a short-lived private merged read-only view in tmpfs.
    with tempfile.TemporaryDirectory(prefix="frico-base-sbx-") as tmp_str:
        os.chmod(tmp_str, 0o700)
        run_root = resolved_base
        if resolved_target is not None:
            merged_root = Path(tmp_str) / "merged"
            shutil.copytree(resolved_base, merged_root, symlinks=True)
            shutil.copytree(resolved_target, merged_root, symlinks=True, dirs_exist_ok=True)
            run_root = merged_root

        version_checks: dict[str, Any] = {}
        base_version_probes: list[tuple[str, list[str]]] = [
            ("bash", ["/usr/bin/bash", "--version"]),
            ("systemctl", ["/usr/bin/systemctl", "--version"]),
            ("uname", ["/usr/bin/uname", "--version"]),
            ("getconf_glibc", ["/usr/bin/getconf", "GNU_LIBC_VERSION"]),
        ]
        optional_version_probes: tuple[tuple[str, str, list[str]], ...] = (
            ("python3", "usr/bin/python3", ["/usr/bin/python3", "--version"]),
            ("pipewire", "usr/bin/pipewire", ["/usr/bin/pipewire", "--version"]),
            ("wireplumber", "usr/bin/wireplumber", ["/usr/bin/wireplumber", "--version"]),
            ("NetworkManager", "usr/bin/NetworkManager", ["/usr/bin/NetworkManager", "--version"]),
            ("dbus_daemon", "usr/bin/dbus-daemon", ["/usr/bin/dbus-daemon", "--version"]),
            ("dbus_broker", "usr/bin/dbus-broker", ["/usr/bin/dbus-broker", "--version"]),
            ("iwd", "usr/lib/iwd/iwd", ["/usr/lib/iwd/iwd", "--version"]),
            ("bluetoothd", "usr/lib/bluetooth/bluetoothd", ["/usr/lib/bluetooth/bluetoothd", "--version"]),
            ("mount", "usr/bin/mount", ["/usr/bin/mount", "--version"]),
            ("umount", "usr/bin/umount", ["/usr/bin/umount", "--version"]),
            ("env", "usr/bin/env", ["/usr/bin/env", "--version"]),
        )
        for label, rel_check, argv in optional_version_probes:
            if (run_root / rel_check).exists():
                base_version_probes.append((label, argv))
        for label, argv in base_version_probes:
            res = _run_in_sandbox(run_root, argv)
            first_line = res["stdout"].splitlines()[0] if res["stdout"] else ""
            version_checks[label] = {
                "ok": res["returncode"] == 0,
                "returncode": res["returncode"],
                "first_line": first_line,
                "stderr": res["stderr"],
            }

        ld_checks: dict[str, Any] = {}
        candidates = ["/usr/lib/libopenxr_loader.so.1.1.53", "/usr/lib/systemd/systemd"]
        for extra_base in (
            "/usr/lib/libvulkan_freedreno.so",
            "/usr/bin/pipewire",
            "/usr/bin/wireplumber",
            "/usr/bin/NetworkManager",
            "/usr/lib/iwd/iwd",
            "/usr/lib/bluetooth/bluetoothd",
            "/usr/bin/python3.13",
            "/usr/bin/mount",
            "/usr/bin/umount",
            "/usr/lib/spa-0.2/alsa/libspa-alsa.so",
        ):
            if (run_root / extra_base.lstrip("/")).exists():
                candidates.append(extra_base)
        if resolved_target is not None:
            for extra in (
                "/usr/lib/libopenxr_monado.so",
                "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                "/usr/bin/monado-service",
                "/usr/bin/monado-cli",
                "/usr/lib/libbasalt.so.2.0.1",
                "/usr/lib/overpressure-spa-alsa/libspa-alsa.so",
            ):
                if (run_root / extra.lstrip("/")).exists():
                    candidates.append(extra)

        for target_elf in candidates:
            res = _run_in_sandbox(
                run_root,
                ["/usr/lib/ld-linux-aarch64.so.1", "--list", target_elf],
                env_extra={"LD_WARN": "yes", "LD_BIND_NOW": "yes"},
            )
            parsed = xr_smoke.parse_ld_list_output(res["stdout"], res["stderr"])
            ld_checks[target_elf] = {
                "returncode": res["returncode"],
                "resolved_count": parsed["resolved_count"],
                "not_found": parsed["not_found"],
                "undefined_symbols": parsed["undefined_symbols"],
                "non_sysroot_paths": parsed["non_sysroot_paths"],
                "clean_bind_now": (
                    res["returncode"] == 0
                    and not parsed["not_found"]
                    and not parsed["undefined_symbols"]
                    and not parsed["non_sysroot_paths"]
                ),
            }

    return {
        "schema_version": 1,
        "isolation": f"bwrap --unshare-all --clearenv + ro /_emu qemu-aarch64 -cpu {qemu_cpu} + synthetic /dev",
        "qemu_cpu": qemu_cpu,
        "daemons_or_services_started": False,
        "version_checks": version_checks,
        "ld_bind_now_checks": ld_checks,
        "boot_ready": False,
    }
