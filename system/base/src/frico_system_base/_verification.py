# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only output verification and shipped package provenance checks."""

from __future__ import annotations

from collections.abc import Iterator
import hashlib
import json
import os
from pathlib import Path
import stat
from typing import Any, TypeGuard

from ._base_contract import (
    MAX_BASE_FILE_BYTES,
    MAX_JSON_READ_BYTES,
    BaseBuildError,
    BaseVerifyError,
    _compute_base_tree_sha256,
    _is_target_path,
    _StagedEntry,
    _target_exclusion_sets,
)
from ._imports import import_frico_system, import_frico_target
from ._pins import _load_manifest_pins_only, _PinPlan
from .profiles import PROFILE_PICO4_RUNTIME, SUPPORTED_PROFILES, profile_metadata
from .safety import (
    BaseSafetyError,
    assert_private_dir_mode,
    check_clean_entry_policy,
    normalize_relpath,
    validate_existing_dir,
)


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


def _is_exact_int(val: object) -> TypeGuard[int]:
    return isinstance(val, int) and not isinstance(val, bool)


def _is_hex64(val: object) -> bool:
    return (
        isinstance(val, str)
        and len(val) == 64
        and all(c in "0123456789abcdef" for c in val)
    )


def _is_nonempty_str(val: object) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_nonempty_str_list(val: object) -> bool:
    return (
        isinstance(val, list) and len(val) > 0 and all(_is_nonempty_str(x) for x in val)
    )


def _is_valid_mode_str(val: object) -> bool:
    return isinstance(val, str) and len(val) == 4 and all(c in "01234567" for c in val)


def _validate_manifest_packages(
    raw_packages: object,
    *,
    profile: str,
    is_shipped_default: bool,
    errors: list[str],
) -> tuple[int | None, bool, _PinPlan | None]:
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
            errors.append(
                f"{ctx} has invalid positive integer 'size_bytes': {size_bytes!r}"
            )
            rec_ok = False
        if not _is_hex64(sha256):
            errors.append(f"{ctx} has invalid 64-hex lowercase 'sha256'")
            rec_ok = False
        if not _is_nonempty_str_list(licenses):
            errors.append(f"{ctx} must have a non-empty list of license strings")
            rec_ok = False
        if not _is_nonempty_str_list(manifest_sources):
            errors.append(
                f"{ctx} must have a non-empty list of manifest_sources strings"
            )
            rec_ok = False

        if rec_ok:
            assert isinstance(name, str)
            valid_by_name[name] = rec
        else:
            records_valid = False

    pinned_info: _PinPlan | None = None
    if is_shipped_default and profile in SUPPORTED_PROFILES and records_valid:
        try:
            pinned_info = _load_manifest_pins_only(profile=profile)
        # Missing or broken sibling provenance must fail verification.
        except Exception as exc:  # noqa: BLE001
            errors.append(
                f"Unable to load shipped repo manifests for provenance comparison: {exc}"
            )
            return len(raw_packages), False, None

        expected_pins = pinned_info["pins_by_name"]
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

    return len(raw_packages), pinned_info is not None, pinned_info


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
        errors.append(
            f"Manifest must declare boot_ready=false, got {manifest.get('boot_ready')!r}"
        )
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
        if (
            not isinstance(actual_xr_flag, bool)
            or actual_xr_flag is not expected_xr_flag
        ):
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
        elif (
            "includes_pico4_runtime_stack" in manifest
            and manifest.get("includes_pico4_runtime_stack") is not False
        ):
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
        errors.append(
            f"Manifest source_date_epoch must be a non-negative integer, got {src_epoch!r}"
        )

    declared_tree_sha = manifest.get("base_tree_sha256")
    if not _is_hex64(declared_tree_sha):
        errors.append(
            "Manifest base_tree_sha256 must be a 64-char lowercase hex SHA-256"
        )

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

    pkg_count, shipped_provenance_checked, shipped_pinned_info = (
        _validate_manifest_packages(
            manifest.get("packages"),
            profile=profile,
            is_shipped_default=is_shipped_default,
            errors=errors,
        )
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
            if (
                len(actual_excl_names) != len(raw_excl)
                or actual_excl_names != expected_excl_names
            ):
                errors.append(
                    f"Manifest excluded_target_packages mismatch for profile {profile!r}: "
                    f"manifest has {actual_excl_names!r}, expected {expected_excl_names!r}"
                )

    if os.path.islink(base_dir) or not base_dir.is_dir():
        raise BaseVerifyError(
            f"base/ directory missing, not a directory, or symlink: {base_dir}"
        )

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
                errors.append(
                    f"Malformed manifest entries[{idx}]: missing string 'path'"
                )
                entries_schema_ok = False
                continue
            try:
                norm_p = normalize_relpath(
                    raw_p, context=f"manifest entries[{idx}].path"
                )
            except BaseSafetyError as exc:
                errors.append(str(exc))
                entries_schema_ok = False
                continue
            if norm_p != raw_p:
                errors.append(
                    f"Non-canonical path in manifest entries[{idx}]: {raw_p!r}"
                )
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
                errors.append(
                    f"Invalid octal mode {rec.get('mode')!r} in manifest entry /{norm_p}"
                )
                entries_schema_ok = False
                continue
            if not _is_nonempty_str_list(rec.get("sources")):
                errors.append(
                    f"Manifest entry /{norm_p} must have non-empty 'sources' string list"
                )
                entries_schema_ok = False
                continue
            if rec_kind == "file":
                if not _is_exact_int(rec.get("size_bytes")) or rec["size_bytes"] < 0:
                    errors.append(
                        f"Manifest file entry /{norm_p} has invalid 'size_bytes'"
                    )
                    entries_schema_ok = False
                    continue
                if not _is_hex64(rec.get("sha256")):
                    errors.append(f"Manifest file entry /{norm_p} has invalid 'sha256'")
                    entries_schema_ok = False
                    continue
            elif rec_kind == "symlink" and not _is_nonempty_str(rec.get("linkname")):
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

    def _walk(cur: Path, rel_parts: list[str]) -> Iterator[tuple[Path, str, os.stat_result]]:
        for dirent in sorted(os.scandir(cur), key=lambda d: d.name):
            if dirent.name in (".", ".."):
                continue
            child = Path(dirent.path)
            st = os.lstat(child)
            rel = "/".join(rel_parts + [dirent.name])
            yield child, rel, st
            if stat.S_ISDIR(st.st_mode):
                yield from _walk(child, rel_parts + [dirent.name])

    for batch in sys_integrity.file_batches(_walk(base_dir, [])):
        checks = [
            sys_integrity.FileCheck(child, MAX_BASE_FILE_BYTES)
            for child, rel, st in batch
            if stat.S_ISREG(st.st_mode) and rel in expected_entries
        ]
        digests = dict(zip((check.path for check in checks), sys_integrity.check_files(checks), strict=True))
        for child, rel, st in batch:
            observed_paths.add(rel)
            mode = stat.S_IMODE(st.st_mode)
            exp = expected_entries.get(rel)
            if exp is None:
                if entries_schema_ok:
                    errors.append(f"Unlisted entry in base/: /{rel}")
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
                report = digests[child]
                if isinstance(report, sys_integrity.IntegrityError):
                    errors.append(f"Failed hashing /{rel}: {report}")
                    continue
                sha, size = report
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
                errors.append(
                    f"Kind mismatch at /{rel}: expected {exp.get('kind')}, got {kind}"
                )
            elif exp.get("mode") != f"{mode:04o}":
                errors.append(
                    f"Mode mismatch at /{rel}: expected {exp.get('mode')}, got {mode:04o}"
                )
            elif kind == "file":
                if exp.get("size_bytes") != size or exp.get("sha256") != sha:
                    errors.append(f"Digest/size mismatch at /{rel}")
            elif kind == "symlink" and exp.get("linkname") != linkname:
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

    if entries_schema_ok:
        missing = sorted(set(expected_entries) - observed_paths)
        for rel in missing:
            errors.append(f"Missing manifest entry in base/: /{rel}")

    walk_ok = entries_schema_ok and len(errors) == walk_errors_before
    if walk_ok and profile in SUPPORTED_PROFILES and _is_hex64(declared_tree_sha):
        try:
            actual_tree_sha = _compute_base_tree_sha256(rebuilt_entries, profile=profile)
        except BaseBuildError as exc:
            errors.append(str(exc))
        else:
            if actual_tree_sha != declared_tree_sha:
                errors.append(
                    f"base_tree_sha256 mismatch: expected {declared_tree_sha}, got {actual_tree_sha}"
                )

    # Validate manifest['counts'] against actual observed tree & package counts.
    raw_counts = manifest.get("counts")
    if not isinstance(raw_counts, dict):
        errors.append(
            f"Manifest 'counts' must be an object, got {type(raw_counts).__name__}"
        )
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
        "base_tree_sha256": declared_tree_sha
        if isinstance(declared_tree_sha, str)
        else None,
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
