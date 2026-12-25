# SPDX-License-Identifier: MIT
"""High-level recipe loading, assembly orchestration, and manifest emission."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Any

from .contract import (
    DEFAULT_SOURCE_DATE_EPOCH,
    UNASSEMBLED_AND_UNVERIFIED,
    UPSTREAM_CONTRACT,
)
from .ext4 import (
    E2fsTools,
    Ext4Error,
    build_ext4_image,
    reject_symlink_ancestry,
    validate_output_file_target,
    verify_ext4_image,
)
from .integrity import (
    IntegrityError,
    load_pinned_lockfile,
    normalize_sha256,
    sha256_file_bounded,
    verify_file_sha256,
    verify_overlay_manifest,
)
from .vfs import ResourceLimits, VfsError, VirtualRootFS, normalize_virtual_path

MAX_RECIPE_BYTES = 2 * 1024 * 1024


class AssemblyError(RuntimeError):
    """Raised when recipe parsing, pin resolution, assembly, or verification fails."""


@dataclass
class LockfileSpec:
    path: Path
    sha256: str
    name: str = ""


@dataclass
class PackageSpec:
    path: Path
    sha256: str | None = None
    lockfile: str | None = None
    origin_url: str | None = None
    declared_license: str | None = None


@dataclass
class DirectoryLayerSpec:
    path: Path
    layer_kind: str = "overlay"  # "base_dir" or "overlay"
    target_prefix: str = ""
    preserve_host_ownership: bool = False
    default_uid: int = 0
    default_gid: int = 0
    verify_manifest: bool = False
    manifest_sha256: str | None = None
    allow_override: bool = True


@dataclass
class InjectFileSpec:
    src: Path
    dest: str
    mode: int | None = None
    uid: int = 0
    gid: int = 0
    sha256: str | None = None


@dataclass
class SymlinkSpec:
    path: str
    target: str
    uid: int = 0
    gid: int = 0
    allow_override: bool = True


@dataclass
class DirSpec:
    path: str
    mode: int = 0o755
    uid: int = 0
    gid: int = 0


@dataclass
class AssemblyConfig:
    name: str = "frico-custom-assembly"
    description: str = ""
    completeness: str = "partial_subset"
    layout: str = "usr-merge"
    volume_label: str = "frico-pico4-root"
    source_date_epoch: int = DEFAULT_SOURCE_DATE_EPOCH
    size_mib: int | None = None
    journal_mib: int | None = None
    license_policy: str = "foss-only"
    allowed_arches: frozenset[str] = frozenset({"aarch64", "any"})
    require_aarch64_elf: bool = False
    allow_suid: bool = False
    ensure_runtime_dirs: bool = True
    embed_manifest: bool = True
    backend: str = "auto"
    limits: ResourceLimits = field(default_factory=ResourceLimits)
    lockfiles: list[LockfileSpec] = field(default_factory=list)
    base_dir: DirectoryLayerSpec | None = None
    packages: list[PackageSpec] = field(default_factory=list)
    overlays: list[DirectoryLayerSpec] = field(default_factory=list)
    inject_files: list[InjectFileSpec] = field(default_factory=list)
    symlinks: list[SymlinkSpec] = field(default_factory=list)
    directories: list[DirSpec] = field(default_factory=list)


def _resolve_input_path(
    raw: str, *, base_search_dir: Path | None, recipe_dir: Path
) -> Path:
    p = Path(raw)
    if p.is_absolute():
        return p
    if base_search_dir is not None:
        cand = base_search_dir / p
        if os.path.lexists(cand):
            return cand
    return recipe_dir / p


def _parse_octal_mode(raw: object) -> int | None:
    if raw is None:
        return None
    if isinstance(raw, bool):
        raise AssemblyError(f"Invalid boolean mode value: {raw!r}")
    if isinstance(raw, int):
        return raw
    s = str(raw).strip()
    if not s:
        return None
    try:
        return int(s, 8)
    except ValueError as exc:
        raise AssemblyError(f"Invalid octal mode {raw!r}") from exc


def _require_list_field(data: dict[str, Any], key: str) -> list[Any]:
    val = data.get(key, [])
    if not isinstance(val, list):
        raise AssemblyError(f"Recipe '{key}' must be a list")
    return val


def _require_int_field(raw: object, label: str) -> int:
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise AssemblyError(f"Recipe field '{label}' must be an integer, got {raw!r}")
    return raw


def load_recipe(
    recipe_path: Path,
    *,
    pkg_dir: Path | None = None,
    lockfile_dir: Path | None = None,
) -> AssemblyConfig:
    """Load an offline declarative JSON assembly recipe."""
    if os.path.islink(recipe_path):
        raise AssemblyError(f"Refusing symlink recipe path: {recipe_path}")
    if not recipe_path.is_file():
        raise AssemblyError(f"Recipe file not found: {recipe_path}")
    if recipe_path.stat().st_size > MAX_RECIPE_BYTES:
        raise AssemblyError(
            f"Recipe file exceeds {MAX_RECIPE_BYTES} bytes: {recipe_path}"
        )

    try:
        data = json.loads(recipe_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise AssemblyError(f"Failed to parse recipe {recipe_path}: {exc}") from exc

    if not isinstance(data, dict):
        raise AssemblyError(f"Recipe root must be a JSON object: {recipe_path}")

    schema = data.get("schema_version")
    if type(schema) is not int or schema != 1:
        raise AssemblyError(
            f"Unsupported recipe schema_version={schema!r} (expected integer 1)"
        )

    recipe_dir = recipe_path.parent
    raw_limits = data.get("limits", {})
    if not isinstance(raw_limits, dict):
        raise AssemblyError("Recipe 'limits' must be an object")
    limits = ResourceLimits(
        max_compressed_pkg_bytes=_require_int_field(
            raw_limits.get("max_compressed_pkg_bytes", 256 * 1024 * 1024),
            "limits.max_compressed_pkg_bytes",
        ),
        max_uncompressed_bytes=_require_int_field(
            raw_limits.get("max_uncompressed_bytes", 512 * 1024 * 1024),
            "limits.max_uncompressed_bytes",
        ),
        max_file_bytes=_require_int_field(
            raw_limits.get("max_file_bytes", 128 * 1024 * 1024),
            "limits.max_file_bytes",
        ),
        max_entries=_require_int_field(
            raw_limits.get("max_entries", 100_000),
            "limits.max_entries",
        ),
        max_image_mib=_require_int_field(
            raw_limits.get("max_image_mib", 1024),
            "limits.max_image_mib",
        ),
    )

    lockfiles: list[LockfileSpec] = []
    for item in _require_list_field(data, "lockfiles"):
        if not isinstance(item, dict):
            raise AssemblyError("Each recipe lockfile entry must be an object")
        raw_path = str(item.get("filename") or item.get("path") or "")
        if not raw_path:
            raise AssemblyError("Lockfile entry missing 'filename' or 'path'")
        sha = normalize_sha256(
            str(item.get("sha256", "")), context=f"lockfile {raw_path}"
        )
        resolved = _resolve_input_path(
            raw_path, base_search_dir=lockfile_dir or pkg_dir, recipe_dir=recipe_dir
        )
        lockfiles.append(
            LockfileSpec(
                path=resolved,
                sha256=sha,
                name=str(item.get("name") or Path(raw_path).name),
            )
        )

    base_dir_spec: DirectoryLayerSpec | None = None
    if data.get("base_dir") is not None:
        bd = data["base_dir"]
        if isinstance(bd, str) and bd:
            base_dir_spec = DirectoryLayerSpec(
                path=_resolve_input_path(
                    bd, base_search_dir=pkg_dir, recipe_dir=recipe_dir
                ),
                layer_kind="base_dir",
            )
        elif isinstance(bd, dict) and isinstance(bd.get("path"), str) and bd["path"]:
            base_dir_spec = DirectoryLayerSpec(
                path=_resolve_input_path(
                    bd["path"], base_search_dir=pkg_dir, recipe_dir=recipe_dir
                ),
                layer_kind="base_dir",
                target_prefix=str(bd.get("target_prefix", "")),
                preserve_host_ownership=bool(bd.get("preserve_host_ownership", False)),
                default_uid=_require_int_field(
                    bd.get("default_uid", 0), "base_dir.default_uid"
                ),
                default_gid=_require_int_field(
                    bd.get("default_gid", 0), "base_dir.default_gid"
                ),
            )
        else:
            raise AssemblyError(
                "Recipe 'base_dir' must be a non-empty string path or object with 'path'"
            )

    packages: list[PackageSpec] = []
    for item in _require_list_field(data, "packages"):
        if not isinstance(item, dict):
            raise AssemblyError("Each recipe package entry must be an object")
        raw_pkg = str(item.get("filename") or item.get("path") or "")
        if not raw_pkg:
            raise AssemblyError("Package entry missing 'filename' or 'path'")
        resolved = _resolve_input_path(
            raw_pkg, base_search_dir=pkg_dir, recipe_dir=recipe_dir
        )
        sha_raw = item.get("sha256")
        sha_val = (
            normalize_sha256(str(sha_raw), context=f"package {raw_pkg}")
            if sha_raw
            else None
        )
        packages.append(
            PackageSpec(
                path=resolved,
                sha256=sha_val,
                lockfile=str(item["lockfile"]) if item.get("lockfile") else None,
                origin_url=str(item["origin_url"]) if item.get("origin_url") else None,
                declared_license=str(item["license"]) if item.get("license") else None,
            )
        )

    overlays: list[DirectoryLayerSpec] = []
    for item in _require_list_field(data, "overlays"):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("path"), str)
            or not item["path"]
        ):
            raise AssemblyError(
                "Each recipe overlay entry must be an object with non-empty string 'path'"
            )
        man_sha = item.get("manifest_sha256")
        overlays.append(
            DirectoryLayerSpec(
                path=_resolve_input_path(
                    item["path"], base_search_dir=pkg_dir, recipe_dir=recipe_dir
                ),
                layer_kind="overlay",
                target_prefix=str(item.get("target_prefix", "")),
                preserve_host_ownership=bool(
                    item.get("preserve_host_ownership", False)
                ),
                default_uid=_require_int_field(
                    item.get("default_uid", 0), "overlay.default_uid"
                ),
                default_gid=_require_int_field(
                    item.get("default_gid", 0), "overlay.default_gid"
                ),
                verify_manifest=bool(item.get("verify_manifest", False)),
                manifest_sha256=(
                    normalize_sha256(
                        str(man_sha), context=f"overlay {item['path']} manifest_sha256"
                    )
                    if man_sha
                    else None
                ),
            )
        )

    inject_files: list[InjectFileSpec] = []
    for item in _require_list_field(data, "inject_files"):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("src"), str)
            or not item["src"]
            or not isinstance(item.get("dest"), str)
            or not item["dest"]
        ):
            raise AssemblyError(
                "Each recipe inject_files entry requires non-empty strings 'src' and 'dest'"
            )
        sha_raw = item.get("sha256")
        inject_files.append(
            InjectFileSpec(
                src=_resolve_input_path(
                    item["src"], base_search_dir=pkg_dir, recipe_dir=recipe_dir
                ),
                dest=item["dest"],
                mode=_parse_octal_mode(item.get("mode")),
                uid=_require_int_field(item.get("uid", 0), "inject_files.uid"),
                gid=_require_int_field(item.get("gid", 0), "inject_files.gid"),
                sha256=normalize_sha256(str(sha_raw), context=f"inject {item['src']}")
                if sha_raw
                else None,
            )
        )

    symlinks: list[SymlinkSpec] = []
    for item in _require_list_field(data, "symlinks"):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("path"), str)
            or not item["path"]
            or not isinstance(item.get("target"), str)
            or not item["target"]
        ):
            raise AssemblyError(
                "Each recipe symlink entry requires non-empty strings 'path' and 'target'"
            )
        symlinks.append(
            SymlinkSpec(
                path=item["path"],
                target=item["target"],
                uid=_require_int_field(item.get("uid", 0), "symlinks.uid"),
                gid=_require_int_field(item.get("gid", 0), "symlinks.gid"),
            )
        )

    directories: list[DirSpec] = []
    for item in _require_list_field(data, "directories"):
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("path"), str)
            or not item["path"]
        ):
            raise AssemblyError(
                "Each recipe directory entry requires non-empty string 'path'"
            )
        directories.append(
            DirSpec(
                path=item["path"],
                mode=_parse_octal_mode(item.get("mode")) or 0o755,
                uid=_require_int_field(item.get("uid", 0), "directories.uid"),
                gid=_require_int_field(item.get("gid", 0), "directories.gid"),
            )
        )

    arches = data.get("allowed_arches", ["aarch64", "any"])
    if not isinstance(arches, list) or not all(isinstance(a, str) for a in arches):
        raise AssemblyError("Recipe 'allowed_arches' must be a list of strings")

    return AssemblyConfig(
        name=str(data.get("name", recipe_path.stem)),
        description=str(data.get("description", "")),
        completeness=str(data.get("completeness", "partial_subset")),
        layout=str(data.get("layout", "usr-merge")),
        volume_label=str(data.get("volume_label", "frico-pico4-root")),
        source_date_epoch=_require_int_field(
            data.get("source_date_epoch", DEFAULT_SOURCE_DATE_EPOCH),
            "source_date_epoch",
        ),
        size_mib=(
            _require_int_field(data["size_mib"], "size_mib")
            if data.get("size_mib") is not None
            else None
        ),
        journal_mib=(
            _require_int_field(data["journal_mib"], "journal_mib")
            if data.get("journal_mib") is not None
            else None
        ),
        license_policy=str(data.get("license_policy", "foss-only")),
        allowed_arches=frozenset(arches),
        require_aarch64_elf=bool(data.get("require_aarch64_elf", False)),
        allow_suid=bool(data.get("allow_suid", False)),
        ensure_runtime_dirs=bool(data.get("ensure_runtime_dirs", True)),
        embed_manifest=bool(data.get("embed_manifest", True)),
        limits=limits,
        lockfiles=lockfiles,
        base_dir=base_dir_spec,
        packages=packages,
        overlays=overlays,
        inject_files=inject_files,
        symlinks=symlinks,
        directories=directories,
    )


def _resolve_package_pins(
    config: AssemblyConfig,
) -> tuple[list[dict[str, Any]], list[tuple[PackageSpec, str, str]]]:
    """Load verified lockfiles and resolve an independent SHA-256 pin for every package."""
    lockfile_records: list[dict[str, Any]] = []
    loaded_locks: dict[str, dict[str, str]] = {}
    combined_lock_pins: dict[str, tuple[str, str]] = {}

    for lf in config.lockfiles:
        entries = load_pinned_lockfile(lf.path, lf.sha256)
        lock_key = lf.name or lf.path.name
        loaded_locks[lock_key] = entries
        lockfile_records.append(
            {
                "name": lock_key,
                "filename": lf.path.name,
                "sha256": lf.sha256,
                "entry_count": len(entries),
            }
        )
        for fname, digest in entries.items():
            prev = combined_lock_pins.get(fname)
            if prev is not None and prev[0] != digest:
                raise IntegrityError(
                    f"Conflicting lockfile pins for {fname!r} across {prev[1]!r} and {lock_key!r}"
                )
            combined_lock_pins[fname] = (digest, lock_key)

    resolved: list[tuple[PackageSpec, str, str]] = []
    for pkg in config.packages:
        fname = pkg.path.name
        lock_pin: str | None = None
        lock_src: str | None = None

        if pkg.lockfile is not None:
            if pkg.lockfile not in loaded_locks:
                raise IntegrityError(
                    f"Package {fname!r} references unknown lockfile {pkg.lockfile!r}"
                )
            lock_pin = loaded_locks[pkg.lockfile].get(fname)
            if lock_pin is None:
                raise IntegrityError(
                    f"Package {fname!r} not found in pinned lockfile {pkg.lockfile!r}"
                )
            lock_src = f"lockfile:{pkg.lockfile}"
        elif fname in combined_lock_pins:
            lock_pin, lname = combined_lock_pins[fname]
            lock_src = f"lockfile:{lname}"

        if pkg.sha256 is not None and lock_pin is not None:
            if pkg.sha256 != lock_pin:
                raise IntegrityError(
                    f"Inline SHA-256 pin disagrees with {lock_src} for {fname!r}: "
                    f"{pkg.sha256} != {lock_pin}"
                )
            resolved.append((pkg, pkg.sha256, f"inline+{lock_src}"))
        elif pkg.sha256 is not None:
            resolved.append((pkg, pkg.sha256, "inline"))
        elif lock_pin is not None and lock_src is not None:
            resolved.append((pkg, lock_pin, lock_src))
        else:
            raise IntegrityError(
                f"Package {fname!r} has no independent SHA-256 pin (provide inline sha256 or a pinned lockfile)"
            )

    return lockfile_records, resolved


def _paths_refer_to_same_target(a: Path, b: Path) -> bool:
    """Return True if two output paths resolve to the same target location."""
    if a == b:
        return True
    try:
        return (a.parent.resolve() / a.name) == (b.parent.resolve() / b.name)
    except OSError:
        return a.resolve(strict=False) == b.resolve(strict=False)


def _build_trust_and_license_scope(config: AssemblyConfig) -> dict[str, Any]:
    """Spell out what FOSS-only license checks actually cover vs operator-trusted inputs."""
    operator_trusted_kinds: list[str] = []
    if config.base_dir is not None and not (
        config.base_dir.verify_manifest or config.base_dir.manifest_sha256 is not None
    ):
        operator_trusted_kinds.append("base_dir")
    verified_overlays = sum(
        1
        for ov in config.overlays
        if ov.verify_manifest or ov.manifest_sha256 is not None
    )
    unverified_overlays = len(config.overlays) - verified_overlays
    if unverified_overlays > 0:
        operator_trusted_kinds.append("unverified_overlay")
    if config.inject_files:
        operator_trusted_kinds.append("inject_file")

    has_operator_trusted = bool(operator_trusted_kinds) or verified_overlays > 0
    if operator_trusted_kinds:
        guarantee = "none_for_operator_trusted_inputs"
        note = (
            f"License policy '{config.license_policy}' checks .PKGINFO metadata on Arch .pkg.tar.* "
            f"packages only ({len(config.packages)} package(s)). Operator-supplied local inputs "
            f"({', '.join(operator_trusted_kinds)}) are operator-trusted; their licenses and absence "
            "of proprietary/vendor files are not inspected or guaranteed."
        )
    elif verified_overlays > 0:
        guarantee = "pkginfo_metadata_and_overlay_integrity_only"
        note = (
            f"License policy '{config.license_policy}' checks .PKGINFO metadata on Arch .pkg.tar.* "
            f"packages ({len(config.packages)} package(s)). Verified overlays ({verified_overlays}) "
            "have file-list and SHA-256 integrity checked against manifest.json, not independent "
            "legal/license auditing of arbitrary content."
        )
    else:
        guarantee = (
            "pkginfo_metadata_checked_only"
            if config.license_policy == "foss-only"
            else "declared_pkginfo_only"
        )
        note = (
            f"License policy '{config.license_policy}' validates .PKGINFO package names and "
            "declared license tags on Arch .pkg.tar.* package inputs only; it is not an independent "
            "binary license audit."
        )

    return {
        "license_policy": config.license_policy,
        "license_policy_applies_to": "arch_packages_pkginfo_metadata_only",
        "arch_package_count": len(config.packages),
        "has_operator_trusted_inputs": has_operator_trusted,
        "operator_trusted_input_kinds": operator_trusted_kinds,
        "verified_overlay_count": verified_overlays,
        "unverified_overlay_count": unverified_overlays,
        "proprietary_exclusion_guarantee": guarantee,
        "note": note,
    }


def _check_directory_layer(spec: DirectoryLayerSpec) -> dict[str, Any]:
    """Validate a base_dir or overlay directory layer without mutating anything."""
    wants_manifest = bool(spec.verify_manifest or spec.manifest_sha256 is not None)
    trust_scope = (
        "manifest_verified_integrity_only"
        if wants_manifest
        else "operator_trusted_unverified"
    )
    rec: dict[str, Any] = {
        "path": str(spec.path),
        "layer_kind": spec.layer_kind,
        "target_prefix": "/" + spec.target_prefix.strip("/")
        if spec.target_prefix.strip("/")
        else "/",
        "verify_manifest": wants_manifest,
        "present": False,
        "valid": False,
        "manifest_verified": False if wants_manifest else None,
        "verified_file_count": None,
        "trust_scope": trust_scope,
        "error": None,
    }
    if spec.target_prefix:
        try:
            normalize_virtual_path(spec.target_prefix)
        except VfsError as exc:
            rec["error"] = f"Invalid target_prefix {spec.target_prefix!r}: {exc}"
            return rec

    if not os.path.lexists(spec.path):
        rec["error"] = f"Local {spec.layer_kind} directory does not exist: {spec.path}"
        return rec
    rec["present"] = True
    if os.path.islink(spec.path):
        rec["error"] = f"Refusing symlink {spec.layer_kind} directory: {spec.path}"
        return rec
    if not spec.path.is_dir():
        rec["error"] = f"Path is not a directory ({spec.layer_kind}): {spec.path}"
        return rec
    try:
        with os.scandir(spec.path) as it:
            next(it, None)
    except OSError as exc:
        rec["error"] = f"Directory is not readable ({spec.layer_kind}): {exc}"
        return rec

    if wants_manifest:
        try:
            info = verify_overlay_manifest(
                spec.path, expected_manifest_sha256=spec.manifest_sha256
            )
            rec["manifest_verified"] = True
            rec["manifest_sha256"] = info["manifest_sha256"]
            rec["verified_file_count"] = len(info["verified_files"])
            rec["valid"] = True
        except IntegrityError as exc:
            rec["error"] = str(exc)
            return rec
    else:
        rec["valid"] = True
    return rec


def _check_inject_file(
    spec: InjectFileSpec, *, limits: ResourceLimits
) -> dict[str, Any]:
    """Validate an explicit injected file input and its optional SHA-256 pin."""
    rec: dict[str, Any] = {
        "src": str(spec.src),
        "dest": spec.dest,
        "mode": f"{spec.mode:04o}" if spec.mode is not None else None,
        "expected_sha256": spec.sha256,
        "present": False,
        "valid": False,
        "pin_verified": False if spec.sha256 is not None else None,
        "trust_scope": "operator_trusted_file",
        "error": None,
    }
    try:
        norm_dest = normalize_virtual_path(spec.dest, max_len=limits.max_path_len)
        if not norm_dest:
            raise VfsError("Injected file destination cannot be '/'")
    except VfsError as exc:
        rec["error"] = str(exc)
        return rec

    if not os.path.lexists(spec.src):
        rec["error"] = f"Injected source file does not exist: {spec.src}"
        return rec
    rec["present"] = True
    try:
        if spec.sha256 is not None:
            verify_file_sha256(
                spec.src,
                spec.sha256,
                max_bytes=limits.max_file_bytes,
                label=f"injected file {spec.src.name}",
            )
            rec["pin_verified"] = True
        else:
            sha256_file_bounded(
                spec.src,
                max_bytes=limits.max_file_bytes,
                follow_symlinks=False,
            )
        rec["valid"] = True
    except IntegrityError as exc:
        rec["error"] = str(exc)
    return rec


def plan_assembly(config: AssemblyConfig) -> dict[str, Any]:
    """Dry-run validation of ALL input types, pins, and verified overlays without building an image."""
    if not (
        config.base_dir or config.packages or config.overlays or config.inject_files
    ):
        raise AssemblyError(
            "Assembly has no inputs (provide --recipe, --base-dir, --pkg-pin, --overlay-dir, or --inject-file)"
        )

    all_ready = True
    lockfile_records: list[dict[str, Any]] = []
    loaded_locks: dict[str, dict[str, str]] = {}
    combined_lock_pins: dict[str, tuple[str, str]] = {}
    failed_locks: dict[str, str] = {}

    for lf in config.lockfiles:
        lock_key = lf.name or lf.path.name
        present = os.path.lexists(lf.path)
        lf_rec: dict[str, Any] = {
            "name": lock_key,
            "filename": lf.path.name,
            "expected_sha256": lf.sha256,
            "present": present,
            "pin_verified": False,
            "entry_count": 0,
            "error": None,
        }
        if not present:
            lf_rec["error"] = f"Lockfile not found: {lf.path}"
            failed_locks[lock_key] = lf_rec["error"]
            all_ready = False
        else:
            try:
                entries = load_pinned_lockfile(lf.path, lf.sha256)
                loaded_locks[lock_key] = entries
                lf_rec["pin_verified"] = True
                lf_rec["entry_count"] = len(entries)
                for fname, digest in entries.items():
                    prev = combined_lock_pins.get(fname)
                    if prev is not None and prev[0] != digest:
                        raise IntegrityError(
                            f"Conflicting lockfile pins for {fname!r} across {prev[1]!r} and {lock_key!r}"
                        )
                    combined_lock_pins[fname] = (digest, lock_key)
            except IntegrityError as exc:
                lf_rec["error"] = str(exc)
                failed_locks[lock_key] = str(exc)
                all_ready = False
        lockfile_records.append(lf_rec)

    pkg_statuses: list[dict[str, Any]] = []
    for pkg in config.packages:
        fname = pkg.path.name
        lock_pin: str | None = None
        lock_src: str | None = None
        pin_sha: str | None = None
        pin_src: str = "unresolved"
        pin_err: str | None = None

        if pkg.lockfile is not None:
            if pkg.lockfile in loaded_locks:
                lock_pin = loaded_locks[pkg.lockfile].get(fname)
                if lock_pin is None:
                    raise IntegrityError(
                        f"Package {fname!r} not found in pinned lockfile {pkg.lockfile!r}"
                    )
                lock_src = f"lockfile:{pkg.lockfile}"
            elif pkg.lockfile in failed_locks:
                pin_err = f"Referenced lockfile {pkg.lockfile!r} failed validation: {failed_locks[pkg.lockfile]}"
            else:
                raise IntegrityError(
                    f"Package {fname!r} references unknown lockfile {pkg.lockfile!r}"
                )
        elif fname in combined_lock_pins:
            lock_pin, lname = combined_lock_pins[fname]
            lock_src = f"lockfile:{lname}"

        if pkg.sha256 is not None and lock_pin is not None:
            if pkg.sha256 != lock_pin:
                raise IntegrityError(
                    f"Inline SHA-256 pin disagrees with {lock_src} for {fname!r}: "
                    f"{pkg.sha256} != {lock_pin}"
                )
            pin_sha = pkg.sha256
            pin_src = f"inline+{lock_src}"
        elif pkg.sha256 is not None:
            pin_sha = pkg.sha256
            pin_src = "inline"
        elif lock_pin is not None and lock_src is not None:
            pin_sha = lock_pin
            pin_src = lock_src
        elif pin_err is not None:
            pass
        elif failed_locks:
            pin_err = "Cannot resolve lockfile pin because a lockfile failed validation"
        else:
            raise IntegrityError(
                f"Package {fname!r} has no independent SHA-256 pin (provide inline sha256 or a pinned lockfile)"
            )

        exists = os.path.lexists(pkg.path)
        verified = False
        error: str | None = pin_err
        if error is not None:
            all_ready = False
        elif exists and pin_sha is not None:
            try:
                verify_file_sha256(
                    pkg.path,
                    pin_sha,
                    max_bytes=config.limits.max_compressed_pkg_bytes,
                    label=f"package {pkg.path.name}",
                )
                verified = True
            except IntegrityError as exc:
                error = str(exc)
                all_ready = False
        else:
            error = f"Local package file not staged at {pkg.path}"
            all_ready = False

        pkg_statuses.append(
            {
                "filename": pkg.path.name,
                "expected_sha256": pin_sha,
                "pin_source": pin_src,
                "origin_url": pkg.origin_url,
                "declared_license": pkg.declared_license,
                "present": exists,
                "pin_verified": verified,
                "error": error,
            }
        )

    base_dir_status: dict[str, Any] | None = None
    if config.base_dir is not None:
        base_dir_status = _check_directory_layer(config.base_dir)
        if not base_dir_status["valid"]:
            all_ready = False

    overlay_statuses: list[dict[str, Any]] = []
    for ov in config.overlays:
        ov_st = _check_directory_layer(ov)
        if not ov_st["valid"]:
            all_ready = False
        overlay_statuses.append(ov_st)

    inject_statuses: list[dict[str, Any]] = []
    for inj in config.inject_files:
        inj_st = _check_inject_file(inj, limits=config.limits)
        if not inj_st["valid"]:
            all_ready = False
        inject_statuses.append(inj_st)

    return {
        "schema_version": 1,
        "name": config.name,
        "description": config.description,
        "completeness": config.completeness,
        "boot_ready": False,
        "layout": config.layout,
        "volume_label": config.volume_label,
        "license_policy": config.license_policy,
        "allowed_arches": sorted(config.allowed_arches),
        "trust_and_license_scope": _build_trust_and_license_scope(config),
        "all_inputs_ready": all_ready,
        "lockfiles": lockfile_records,
        "has_base_dir": config.base_dir is not None,
        "base_dir": base_dir_status,
        "packages": pkg_statuses,
        "overlay_count": len(config.overlays),
        "overlays": overlay_statuses,
        "inject_file_count": len(config.inject_files),
        "inject_files": inject_statuses,
        "unassembled_and_unverified": list(UNASSEMBLED_AND_UNVERIFIED),
    }


def _write_json_no_overwrite(path: Path, payload: dict[str, Any]) -> None:
    validate_output_file_target(path)
    raw = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb", closefd=False) as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fd)
    except BaseException:
        os.close(fd)
        path.unlink(missing_ok=True)
        raise
    os.close(fd)


def assemble_ext4(
    config: AssemblyConfig,
    output_path: Path,
    *,
    manifest_path: Path | None = None,
    work_dir: Path | None = None,
    verify: bool = True,
    check_all_bytes: bool = False,
    tools: E2fsTools | None = None,
) -> dict[str, Any]:
    """Assemble a verified, private, rootless ext4 rootfs image file from offline inputs."""
    if not (
        config.base_dir or config.packages or config.overlays or config.inject_files
    ):
        raise AssemblyError(
            "Assembly has no inputs (provide --recipe, --base-dir, --pkg-pin, --overlay-dir, or --inject-file)"
        )

    try:
        validate_output_file_target(output_path)
        actual_manifest_path = manifest_path or Path(
            str(output_path) + ".manifest.json"
        )
        if _paths_refer_to_same_target(output_path, actual_manifest_path):
            raise AssemblyError(
                f"Output image path and manifest path must be distinct: {output_path}"
            )
        validate_output_file_target(actual_manifest_path)
        if work_dir is not None:
            reject_symlink_ancestry(work_dir, label="work_dir")
        lockfile_records, resolved_pkgs = _resolve_package_pins(config)
    except (IntegrityError, Ext4Error) as exc:
        raise AssemblyError(str(exc)) from exc

    if work_dir is not None:
        work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch_root = Path(
            tempfile.mkdtemp(prefix="frico-sys-work-", dir=str(work_dir))
        )
    else:
        scratch_root = Path(tempfile.mkdtemp(prefix="frico-sys-work-"))
    os.chmod(scratch_root, 0o700)

    created_output = False
    try:
        vfs = VirtualRootFS(
            blob_dir=scratch_root / "blobs",
            layout=config.layout,
            source_date_epoch=config.source_date_epoch,
            limits=config.limits,
            allow_suid=config.allow_suid,
            license_policy=config.license_policy,
            allowed_arches=config.allowed_arches,
            ensure_runtime_dirs=config.ensure_runtime_dirs,
        )

        # Layer 0: Optional prepared local base rootfs directory
        if config.base_dir is not None:
            vfs.add_local_directory(
                config.base_dir.path,
                layer_kind="base_dir",
                target_prefix=config.base_dir.target_prefix,
                preserve_host_ownership=config.base_dir.preserve_host_ownership,
                default_uid=config.base_dir.default_uid,
                default_gid=config.base_dir.default_gid,
                verify_manifest=config.base_dir.verify_manifest,
                manifest_sha256=config.base_dir.manifest_sha256,
                allow_override=config.base_dir.allow_override,
            )

        # Layer 1..N: Independently pinned Arch/Holo/Overpressure FOSS packages
        for pkg, pin_sha, pin_src in resolved_pkgs:
            vfs.add_arch_package(
                pkg.path, pin_sha, pin_source=pin_src, allow_override=True
            )

        # Layer N+1..M: Frico overlay directories
        for ov in config.overlays:
            vfs.add_local_directory(
                ov.path,
                layer_kind="overlay",
                target_prefix=ov.target_prefix,
                preserve_host_ownership=ov.preserve_host_ownership,
                default_uid=ov.default_uid,
                default_gid=ov.default_gid,
                verify_manifest=ov.verify_manifest,
                manifest_sha256=ov.manifest_sha256,
                allow_override=ov.allow_override,
            )

        # Layer M+1..K: Explicit Frico injected binaries/configs
        for inj in config.inject_files:
            vfs.add_injected_file(
                inj.src,
                inj.dest,
                mode=inj.mode,
                uid=inj.uid,
                gid=inj.gid,
                expected_sha256=inj.sha256,
                layer_label="inject",
                allow_override=True,
            )

        # Declarative directories & symlinks
        for dspec in config.directories:
            vfs.add_directory(
                dspec.path,
                mode=dspec.mode,
                uid=dspec.uid,
                gid=dspec.gid,
                allow_override=True,
            )
        for sspec in config.symlinks:
            vfs.add_symlink(
                sspec.path,
                sspec.target,
                uid=sspec.uid,
                gid=sspec.gid,
                allow_override=sspec.allow_override,
            )

        elf_summary = vfs.collect_elf_summary()
        if config.require_aarch64_elf:
            if elf_summary["counts_by_arch"].get("aarch64", 0) < 1:
                raise AssemblyError(
                    "Assembly requires at least one verified aarch64 ELF binary, but none were found"
                )
            if elf_summary["foreign_arch_elfs"]:
                raise AssemblyError(
                    "Assembly contains non-aarch64 ELF binaries: "
                    + ", ".join(elf_summary["foreign_arch_elfs"][:10])
                )

        trust_scope = _build_trust_and_license_scope(config)

        if config.embed_manifest:
            embedded_info = {
                "schema_version": 1,
                "generator": "frico_system",
                "recipe_name": config.name,
                "completeness": config.completeness,
                "boot_ready": False,
                "flashable_image": False,
                "layout": config.layout,
                "license_policy": config.license_policy,
                "trust_and_license_scope": trust_scope,
                "source_date_epoch": config.source_date_epoch,
                "packages": [
                    {
                        "pkgname": p.pkgname,
                        "pkgver": p.pkgver,
                        "arch": p.arch,
                        "licenses": p.licenses,
                        "sha256": p.sha256,
                    }
                    for p in vfs.packages
                ],
                "elf_counts_by_arch": elf_summary["counts_by_arch"],
                "skipped_install_scripts": list(vfs.skipped_install_scripts),
                "unexecuted_alpm_hooks": list(vfs.unexecuted_alpm_hooks),
                "unassembled_and_unverified": list(UNASSEMBLED_AND_UNVERIFIED),
            }
            vfs.add_inline_bytes(
                "usr/share/frico/assembly-info.json",
                (json.dumps(embedded_info, indent=2) + "\n").encode("utf-8"),
                mode=0o644,
                uid=0,
                gid=0,
                source_layer="frico:assembly-info",
                allow_override=True,
            )

        vfs.finalize()

        # Recompute ELF summary after finalize (unchanged, keeps clean ordering)
        elf_summary = vfs.collect_elf_summary()

        image_info = build_ext4_image(
            vfs,
            output_path,
            scratch_root,
            label=config.volume_label,
            size_mib=config.size_mib,
            journal_mib=config.journal_mib,
            backend=config.backend,
            tools=tools,
        )
        created_output = True

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_system",
            "name": config.name,
            "description": config.description,
            "completeness": config.completeness,
            "boot_ready": False,
            "flashable_image": False,
            "layout": config.layout,
            "license_policy": config.license_policy,
            "allowed_arches": sorted(config.allowed_arches),
            "trust_and_license_scope": trust_scope,
            "upstream_contract_ref": {
                "overpressure_packages_tag": UPSTREAM_CONTRACT["overpressure_packages"][
                    "tag"
                ],
                "overpressure_packages_commit": UPSTREAM_CONTRACT[
                    "overpressure_packages"
                ]["commit"],
                "holo_core_snapshot": UPSTREAM_CONTRACT["holo_core_preview"][
                    "snapshot"
                ],
            },
            "image": image_info,
            "lockfiles": lockfile_records,
            "packages": [p.to_dict() for p in vfs.packages],
            "layers_applied": list(vfs.layers_applied),
            "elf_summary": elf_summary,
            "usr_merge_redirects": list(vfs.usr_merge_redirects),
            "usr_merge_symlink_adjustments": list(vfs.usr_merge_symlink_adjustments),
            "overridden_paths": list(vfs.overridden_paths),
            "skipped_install_scripts": list(vfs.skipped_install_scripts),
            "unexecuted_alpm_hooks": list(vfs.unexecuted_alpm_hooks),
            "suid_paths": list(vfs.suid_paths),
            "entry_count": len(vfs.entries),
            "entries": [e.manifest_record() for e in vfs.sorted_entries()],
            "unassembled_and_unverified": list(UNASSEMBLED_AND_UNVERIFIED),
        }

        verification: dict[str, Any] | None = None
        if verify:
            verification = verify_ext4_image(
                output_path,
                manifest=manifest,
                check_all_bytes=check_all_bytes,
                tools=tools,
            )
            manifest["verification"] = verification
            if not verification["verified"]:
                raise AssemblyError(
                    "Post-assembly read-only verification failed: "
                    + "; ".join(verification["errors"][:5])
                )

        _write_json_no_overwrite(actual_manifest_path, manifest)
        created_output = False
        manifest["manifest_path"] = str(actual_manifest_path)
        return manifest
    except BaseException as exc:
        if created_output:
            try:
                output_path.unlink(missing_ok=True)
            except OSError:
                pass
        if isinstance(exc, (IntegrityError, VfsError, Ext4Error)):
            raise AssemblyError(str(exc)) from exc
        raise
    finally:
        shutil.rmtree(scratch_root, ignore_errors=True)
