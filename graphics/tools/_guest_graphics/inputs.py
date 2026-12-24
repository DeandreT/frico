# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Shipped manifest validation and explicitly authorized pinned archive intake."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import ExitStack, contextmanager
import importlib.util
import os
from pathlib import Path
import re
import stat
import sys
from typing import BinaryIO, Protocol, TypedDict, cast
from urllib.request import OpenerDirector

from .common import REPO_ROOT, reject_symlink_components

SHIPPED_MANIFESTS: dict[str, Path] = {
    "lavapipe": Path("graphics/manifests/holo_core_arm64_lavapipe.json"),
    "turnip": Path("graphics/manifests/steamframe_arm64_turnip.json"),
}

MAX_COMPRESSED_BYTES = 367_001_600  # 350 MiB total compressed intake cap

# Additional verified FOSS SPDX atoms used by Mesa/LLVM/ICU/X11/DBus packages
# beyond root tools/frico_dev.py's base set.
EXTRA_GRAPHICS_FOSS_LICENSES = frozenset(
    {
        "afl-2.1",
        "apache-2.0 with llvm-exception",
        "hpnd-sell-variant",
        "licenseref-unicode-3.0",
        "naist-2003",
        "sgi-b-2.0",
        "x11",
        "x11-distribute-modifications-variant",
    }
)

_SPDX_SPLIT_RE = re.compile(r"\s+(?:and|or)\s+", re.IGNORECASE)


class PinnedPackage(Protocol):
    """A vetted package returned by the root tool's PinnedInput constructor."""

    @property
    def filename(self) -> str: ...
    @property
    def url(self) -> str: ...
    @property
    def sha256(self) -> str: ...
    @property
    def expected_size(self) -> int: ...


class DevTools(Protocol):
    ALLOWED_FOSS_LICENSES: frozenset[str]
    ALLOWED_INITIAL_HOSTS: frozenset[str]
    ALLOWED_REDIRECT_HOSTS: frozenset[str]
    MAX_SINGLE_FILE_BYTES: int
    _FORBIDDEN_NAME_TOKENS: tuple[str, ...]
    _FORBIDDEN_LICENSE_TOKENS: tuple[str, ...]

    def PinnedInput(
        self,
        *,
        filename: str,
        url: str,
        sha256: str,
        expected_size: int,
        max_bytes: int,
        licenses: tuple[str, ...],
        role: str,
        source_manifest: str,
    ) -> PinnedPackage: ...
    def _load_fixed_json(
        self, repo_root: Path, rel_path: Path
    ) -> dict[str, object]: ...
    def _validate_basename(self, value: object, label: str) -> str: ...
    def _validate_sha256(self, value: object, label: str) -> str: ...
    def _validate_url(
        self,
        value: object,
        label: str,
        *,
        allowed_hosts: frozenset[str],
        allowed_schemes: frozenset[str],
    ) -> str: ...
    def _build_safe_opener(
        self, *, allowed_redirect_hosts: frozenset[str], allowed_schemes: frozenset[str]
    ) -> OpenerDirector: ...
    def _download_verified_item(
        self,
        item: PinnedPackage,
        dest_dir: Path,
        *,
        opener: OpenerDirector,
        timeout: float,
        remaining_total_budget: int,
    ) -> tuple[Path, int]: ...
    def _create_new_private_dest(
        self, dest: Path, repo_root: Path
    ) -> tuple[Path, list[Path]]: ...


class PackageFiles(TypedDict):
    filename: str
    license_file: str | None


class GuestManifest(TypedDict):
    icd_manifest_path: str
    icd_library_path: str
    expected_icd_api_version: str | None
    packages: list[PackageFiles]


LoadedProfiles = dict[str, tuple[GuestManifest, list[PinnedPackage]]]


def load_frico_dev_readonly(repo_root: Path) -> DevTools:
    """Read-only import of root tools/frico_dev.py without writing bytecode."""
    canonical_root = repo_root.resolve(strict=True)
    dev_path = canonical_root / "tools" / "frico_dev.py"
    if dev_path.is_symlink():
        raise RuntimeError(f"Refusing symlinked tools/frico_dev.py: {dev_path}")
    resolved = dev_path.resolve(strict=True)
    if not resolved.is_relative_to(canonical_root):
        raise RuntimeError(f"tools/frico_dev.py escaped repository root: {resolved}")

    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("_frico_dev_ro", resolved)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Failed loading spec for {resolved}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_frico_dev_ro"] = mod
        spec.loader.exec_module(mod)
        return cast("DevTools", mod)
    finally:
        sys.dont_write_bytecode = prev_dont_write


def _check_archive_metadata(path: Path, expected_size: int) -> None:
    """Keep the archive-specific refusals before the paired verifier reads data."""
    try:
        st = path.lstat()
    except OSError as exc:
        raise RuntimeError(f"Failed opening regular input file {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"Refusing symlinked input file: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"Input path is not a regular file: {path}")
    if st.st_size != expected_size:
        raise RuntimeError(
            f"Size mismatch for {path.name}: got {st.st_size}, expected {expected_size}"
        )


def validate_graphics_foss_license(
    frico_dev: DevTools,
    pkg_name: str,
    filename: str,
    raw_licenses: object,
    label: str,
) -> tuple[str, ...]:
    if not isinstance(raw_licenses, list) or not raw_licenses:
        raise RuntimeError(f"{label} is missing license list")
    allowed = frico_dev.ALLOWED_FOSS_LICENSES | EXTRA_GRAPHICS_FOSS_LICENSES
    lowered_ident = f"{pkg_name} {filename}".lower()
    for token in frico_dev._FORBIDDEN_NAME_TOKENS:
        if token in lowered_ident:
            raise RuntimeError(
                f"Refusing non-FOSS package name in {label}: {filename!r}"
            )
    out: list[str] = []
    for item in raw_licenses:
        if not isinstance(item, str) or not item.strip():
            raise RuntimeError(f"{label} contains empty/invalid license entry")
        lowered = item.strip().lower()
        for token in frico_dev._FORBIDDEN_LICENSE_TOKENS:
            if token in lowered:
                raise RuntimeError(f"Refusing forbidden license in {label}: {item!r}")
        atoms = [part.strip() for part in _SPDX_SPLIT_RE.split(lowered)]
        if not atoms or any(atom not in allowed for atom in atoms):
            raise RuntimeError(
                f"Refusing unrecognized license atom in {label}: {item!r}"
            )
        out.append(item.strip())
    return tuple(out)


def load_shipped_profile_manifest(
    frico_dev: DevTools,
    profile: str,
) -> tuple[GuestManifest, list[PinnedPackage]]:
    if profile not in SHIPPED_MANIFESTS:
        raise RuntimeError(f"Unsupported profile: {profile!r}")
    rel_path = SHIPPED_MANIFESTS[profile]
    data = frico_dev._load_fixed_json(REPO_ROOT, rel_path)
    max_bytes = data.get("max_compressed_bytes")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise RuntimeError(f"{rel_path}: invalid max_compressed_bytes")
    if max_bytes > MAX_COMPRESSED_BYTES:
        raise RuntimeError(
            f"{rel_path}: max_compressed_bytes exceeds 350 MiB policy cap"
        )

    pkgs = data.get("packages")
    if not isinstance(pkgs, list) or not pkgs:
        raise RuntimeError(f"{rel_path}: packages list is missing or empty")

    pinned_items: list[PinnedPackage] = []
    packages: list[PackageFiles] = []
    seen_files: set[str] = set()
    total_size = 0

    for idx, pkg in enumerate(pkgs):
        if not isinstance(pkg, dict):
            raise TypeError(f"{rel_path}.packages[{idx}] must be an object")
        label = f"{rel_path}.packages[{idx}]"
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            raise RuntimeError(f"{label}.name must be non-empty")
        arch = pkg.get("arch")
        if arch != "aarch64":
            raise RuntimeError(f"{label}.arch must be 'aarch64', got {arch!r}")
        fname = frico_dev._validate_basename(pkg.get("filename"), f"{label}.filename")
        if fname in seen_files:
            raise RuntimeError(f"{rel_path}: duplicate package filename {fname!r}")
        seen_files.add(fname)
        sha = frico_dev._validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        size = pkg.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise RuntimeError(f"{label}.size must be a positive integer")
        if size > frico_dev.MAX_SINGLE_FILE_BYTES:
            raise RuntimeError(
                f"{label}.size ({size}) exceeds single-file cap ({frico_dev.MAX_SINGLE_FILE_BYTES})"
            )
        url = frico_dev._validate_url(
            pkg.get("url"),
            f"{label}.url",
            allowed_hosts=frico_dev.ALLOWED_INITIAL_HOSTS,
            allowed_schemes=frozenset({"https"}),
        )
        licenses = validate_graphics_foss_license(
            frico_dev, name, fname, pkg.get("license"), label
        )
        license_file = pkg.get("license_file")
        packages.append(
            {
                "filename": fname,
                "license_file": license_file if isinstance(license_file, str) else None,
            }
        )
        total_size += size
        pinned_items.append(
            frico_dev.PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=size,
                max_bytes=size,
                licenses=licenses,
                role=f"graphics-{profile}",
                source_manifest=str(rel_path),
            )
        )

    if total_size > max_bytes:
        raise RuntimeError(
            f"{rel_path}: declared compressed total ({total_size} B) exceeds cap ({max_bytes} B)"
        )
    icd_manifest_path = data.get("icd_manifest_path")
    icd_library_path = data.get("icd_library_path")
    if not isinstance(icd_manifest_path, str) or not isinstance(icd_library_path, str):
        raise TypeError(f"{rel_path}: missing ICD manifest or library path")
    api_version = data.get("expected_icd_api_version")
    if profile == "turnip" and not isinstance(api_version, str):
        raise RuntimeError(f"{rel_path}: missing expected ICD API version")
    result: GuestManifest = {
        "icd_manifest_path": icd_manifest_path,
        "icd_library_path": icd_library_path,
        "expected_icd_api_version": api_version
        if isinstance(api_version, str)
        else None,
        "packages": packages,
    }
    return result, pinned_items


def deduplicate_plan(
    frico_dev: DevTools, profiles: list[str]
) -> tuple[LoadedProfiles, list[PinnedPackage], int]:
    """Load shipped manifests for `profiles` and deduplicate shared packages."""
    loaded: LoadedProfiles = {}
    unique_by_name: dict[str, PinnedPackage] = {}
    for prof in profiles:
        data, items = load_shipped_profile_manifest(frico_dev, prof)
        loaded[prof] = (data, items)
        for item in items:
            prev = unique_by_name.get(item.filename)
            if prev is not None:
                if (
                    prev.sha256 != item.sha256
                    or prev.expected_size != item.expected_size
                    or prev.url != item.url
                ):
                    raise RuntimeError(
                        f"Conflicting pin for shared package {item.filename} across profiles"
                    )
            else:
                unique_by_name[item.filename] = item

    plan = list(unique_by_name.values())
    total_bytes = sum(item.expected_size for item in plan)
    if total_bytes > MAX_COMPRESSED_BYTES:
        raise RuntimeError(
            f"Combined deduplicated intake ({total_bytes} B) exceeds 350 MiB cap ({MAX_COMPRESSED_BYTES} B)"
        )
    return loaded, plan, total_bytes


def fetch_pinned_plan(
    frico_dev: DevTools,
    plan: list[PinnedPackage],
    dest_dir: Path,
    *,
    timeout: float,
) -> int:
    """Download pinned FOSS archives into a brand-new private 0700 directory via frico_dev."""
    opener = frico_dev._build_safe_opener(
        allowed_redirect_hosts=frico_dev.ALLOWED_REDIRECT_HOSTS,
        allowed_schemes=frozenset({"https"}),
    )
    downloaded_files: list[Path] = []
    total_bytes = 0
    try:
        for idx, item in enumerate(plan, start=1):
            remaining = MAX_COMPRESSED_BYTES - total_bytes
            print(
                f"  [{idx}/{len(plan)}] Fetching {item.filename} "
                f"({item.expected_size / (1024 * 1024):.2f} MiB)...",
                flush=True,
            )
            final_path, actual_bytes = frico_dev._download_verified_item(
                item,
                dest_dir,
                opener=opener,
                timeout=timeout,
                remaining_total_budget=remaining,
            )
            downloaded_files.append(final_path)
            total_bytes += actual_bytes
    except Exception:
        for created in reversed(downloaded_files):
            try:
                os.unlink(created)
            except OSError:
                pass
        raise
    return total_bytes


def _checked_inputs_dir(inputs_dir: Path) -> Path:
    checked_dir = reject_symlink_components(inputs_dir, "--inputs-dir")
    if not checked_dir.exists():
        raise RuntimeError(f"Offline --inputs-dir does not exist: {checked_dir}")
    st = os.lstat(checked_dir)
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(
            f"Offline --inputs-dir is not a real directory: {checked_dir}"
        )
    return checked_dir


def _checked_archive_path(checked_dir: Path, item: PinnedPackage) -> Path:
    path = checked_dir / item.filename
    if not os.path.lexists(path):
        raise RuntimeError(
            f"Missing required pinned archive in --inputs-dir: {item.filename}\n"
            "Stage pinned inputs first with --fetch-only --dest <NEW_DIR> or run with --fetch-ephemeral."
        )
    _check_archive_metadata(path, item.expected_size)
    return path


@contextmanager
def _local_system_imports() -> Generator[None, None, None]:
    # Load the checkout's artifact boundary only for real offline verification.
    # The standalone runner also works from a foreign cwd with Python -I.
    system_src = REPO_ROOT / "system" / "src"
    sys.path.insert(0, str(system_src))
    try:
        spec = importlib.util.find_spec("frico_system")
        if spec is None or spec.origin != str(
            system_src / "frico_system" / "__init__.py"
        ):
            raise RuntimeError("Expected the checkout's local frico_system package.")
        yield
    finally:
        sys.path.pop(0)


def verify_offline_inputs(inputs_dir: Path, items: list[PinnedPackage]) -> int:
    """Strictly verify required archives in read-only `--inputs-dir` in plan order."""
    checked_dir = _checked_inputs_dir(inputs_dir)
    with _local_system_imports():
        from frico_system.integrity import FileCheck, IntegrityError, check_files

    total_bytes = 0
    for item in items:
        pkg_path = _checked_archive_path(checked_dir, item)
        match next(check_files([FileCheck(pkg_path, item.expected_size)])):
            case IntegrityError() as exc:
                raise RuntimeError(str(exc)) from None
            case actual_sha, actual_size:
                pass
        if actual_size != item.expected_size:
            raise RuntimeError(
                f"Size mismatch for {item.filename}: got {actual_size}, expected {item.expected_size}"
            )
        if actual_sha != item.sha256:
            raise RuntimeError(
                f"SHA-256 mismatch for {item.filename}: got {actual_sha}, expected {item.sha256}"
            )
        total_bytes += actual_size
    if total_bytes > MAX_COMPRESSED_BYTES:
        raise RuntimeError(
            f"Verified input total ({total_bytes} B) exceeds 350 MiB cap ({MAX_COMPRESSED_BYTES} B)"
        )
    return total_bytes


@contextmanager
def snapshot_offline_inputs(
    inputs_dir: Path, items: list[PinnedPackage], scratch: Path
) -> Generator[tuple[int, dict[str, BinaryIO]], None, None]:
    """Admit the full plan, then keep one verified archive stream per pin."""
    verified_bytes = verify_offline_inputs(inputs_dir, items)
    with _local_system_imports():
        from frico_system._file_integrity import (
            IntegrityError,
            verified_package_snapshot,
        )

    with ExitStack() as opened:
        archives: dict[str, BinaryIO] = {}
        for item in items:
            # Recheck the source policy before reopening. Only the paired
            # engine's verified snapshot will ever reach either tar pass.
            path = _checked_archive_path(_checked_inputs_dir(inputs_dir), item)
            try:
                archive, (_, actual_size) = opened.enter_context(
                    verified_package_snapshot(
                        path,
                        item.sha256,
                        max_bytes=item.expected_size,
                        directory=scratch,
                    )
                )
            except IntegrityError as exc:
                raise RuntimeError(str(exc)) from None
            if actual_size != item.expected_size:
                raise RuntimeError(
                    f"Size mismatch for {item.filename}: got {actual_size}, expected {item.expected_size}"
                )
            archives[item.filename] = archive
        yield verified_bytes, archives
