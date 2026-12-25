# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline builder, verifier, base composer, ext4 handoff, and sandbox verifier for ``system/gamescope/``.

Stages an optional, self-contained ARM64 FOSS Gamescope (``--backend openvr``) + Xwayland +
SDL2-compat/SDL3 + XKB overlay layer outside the repository without modifying default builds,
existing clean bases, or bundling proprietary Valve/firmware artifacts.

Reuses sibling Frico APIs strictly read-only:
  - ``frico_system_base.describe_profile_inputs("pico4-runtime")`` for shared/reused pin metadata
  - ``frico_system_base.verify_clean_base`` for verifying shipped ``pico4-runtime`` bases before composition
  - ``frico_system_base.check_merged_viability`` for merged ELF ``DT_NEEDED`` / ``PT_INTERP`` auditing
  - ``frico_target.catalog`` & ``frico_target.verifier`` for target non-overlap & overlay checks
  - ``frico_system.assembler`` for rootless offline ext4 composition & readback verification
  - ``frico_xr_driver.smoke`` for host ``qemu-aarch64`` library binding inside closed ``bwrap``
  - ``frico_xr_session.inspector`` for offline SteamVR + Gamescope prerequisite verification
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from contextlib import ExitStack
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import tempfile
from typing import Any, BinaryIO

from . import _archives, _contracts, _inputs, _sandbox, _verification
from ._contracts import (
    _EXPECTED_COMPOSED_SCOPE_BOUNDARIES,
    _EXPECTED_LAYER_SCOPE_BOUNDARIES,
    COMPOSED_ARTIFACT_KIND,
    COMPOSED_MANIFEST_NAME,
    DEFAULT_QEMU_CPU,
    DEFAULT_SOURCE_DATE_EPOCH,
    MAX_ARCHIVE_FILE_BYTES,
    MAX_LAYER_ENTRIES,
    MAX_PKG_UNCOMPRESSED_BYTES,
    GamescopeBuildError,
    GamescopeVerifyError,
    PinCatalog,
    _LayerEntry,
    _ResolvedPin,
)
from ._handoff import source_entries, verify_composed_copy
from ._imports import (
    import_frico_system,
    import_frico_system_base,
    import_frico_target,
    import_frico_xr_driver,
    import_frico_xr_session,
)
from ._inputs import (
    _locate_archive,
    _normalize_inputs_dirs,
)
from ._sandbox import _parse_sandbox_rtld_now_probe, _run_verified_sandbox
from ._verification import (
    _compute_composed_base_tree_sha256,
    _compute_overlay_tree_sha256,
)
from .profile import (
    COMPATIBLE_BASE_PROFILE,
    DELTA_MANIFEST_RELPATH,
    GAMESCOPE_OPENVR_HELP_MARKERS,
    LAYER_NAME,
    REQUIRED_OVERLAY_PATHS,
    SANDBOX_RTLD_NOW_LIBS,
    TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256,
    TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
    TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256,
)
from .safety import (
    MAX_JSON_READ_BYTES,
    GamescopeSafetyError,
    copy_merge_no_clobber_confined,
    copy_stage_for_verification,
    create_confined_symlink,
    create_private_fresh_dir,
    detect_tree_conflicts,
    open_or_mkdir_confined_dir,
    scan_tree_structure,
    validate_existing_dir,
    write_confined_new_file,
)

# Compatibility names for the original builder module.
_KEY_GAMESCOPE_ELFS = _verification._KEY_GAMESCOPE_ELFS
_SANDBOX_RTLD_NOW_PY = _sandbox._SANDBOX_RTLD_NOW_PY
_SEARCH_SUBDIRS = _contracts._SEARCH_SUBDIRS
_default_delta_manifest_path = _inputs._default_delta_manifest_path
_is_exact_int = _contracts._is_exact_int
_is_hex64 = _contracts._is_hex64
_read_manifest_json = _inputs._read_manifest_json
_resolve_confined_regular_file = _verification._resolve_confined_regular_file
_stdlib_zstd = _archives.load_stdlib_zstd()
_thirdparty_zstd = _archives.load_thirdparty_zstd()
subprocess = _sandbox.subprocess


def _load_pin_catalog(
    *,
    delta_manifest_path: Path | None = None,
    enforce_base_disjoint: bool = True,
) -> PinCatalog:
    return _inputs._load_pin_catalog(
        delta_manifest_path=delta_manifest_path,
        enforce_base_disjoint=enforce_base_disjoint,
        default_manifest=_default_delta_manifest_path,
        read_manifest=_read_manifest_json,
        describe_base=lambda: import_frico_system_base().describe_profile_inputs(
            COMPATIBLE_BASE_PROFILE
        ),
    )


def _hash_regular_file_bounded(
    path: Path, max_bytes: int | None = None
) -> tuple[str, int]:
    return _inputs._hash_regular_file_bounded(
        path, MAX_ARCHIVE_FILE_BYTES if max_bytes is None else max_bytes
    )


def _hash_tree_as_composed_base(root_dir: Path) -> str:
    return _verification._hash_tree_as_composed_base(
        root_dir, _hash_regular_file_bounded
    )


def _verify_gamescope_runtime_artifacts(
    root_dir: Path,
    actual_struct: dict[str, dict[str, Any]],
    *,
    root_label: str,
    require_shipped_paths: bool,
    extra_required_so: Sequence[str] = (),
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    return _verification._verify_gamescope_runtime_artifacts(
        root_dir,
        actual_struct,
        import_session=import_frico_xr_session,
        max_file_bytes=MAX_ARCHIVE_FILE_BYTES,
        root_label=root_label,
        require_shipped_paths=require_shipped_paths,
        extra_required_so=extra_required_so,
    )


def verify_gamescope_layer(
    output_dir: Path,
    *,
    base_dir: Path | None = None,
    delta_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Verify a staged Gamescope overlay; require shipped provenance unless a fixture manifest is supplied."""
    return _verification.verify_gamescope_layer(
        output_dir,
        base_dir=base_dir,
        delta_manifest_path=delta_manifest_path,
        load_catalog=_load_pin_catalog,
        max_file_bytes=MAX_ARCHIVE_FILE_BYTES,
        verify_runtime=_verify_gamescope_runtime_artifacts,
        trusted_overlay_sha=TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256,
    )


def verify_composed_base(output_dir: Path) -> dict[str, Any]:
    """Verify a composed base read-only against the trusted shipped digests."""
    return _verification.verify_composed_base(
        output_dir,
        max_file_bytes=MAX_ARCHIVE_FILE_BYTES,
        verify_runtime=_verify_gamescope_runtime_artifacts,
        trusted_base_sha=TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256,
        trusted_overlay_sha=TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256,
        trusted_composed_sha=TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
    )


def describe_layer_inputs(*, delta_manifest_path: Path | None = None) -> dict[str, Any]:
    """Emit a strictly offline machine-readable pin plan for root workflow integration."""
    info = _load_pin_catalog(
        delta_manifest_path=delta_manifest_path,
        enforce_base_disjoint=(delta_manifest_path is None),
    )
    delta_pkgs = [p.to_dict() for p in info["delta_pins"]]
    reused_pkgs = [p.to_dict() for p in info["reused_pins"]]
    all_pkgs = [p.to_dict() for p in info["all_pins"]]
    return {
        "schema_version": 1,
        "generator": "frico_system_gamescope",
        "layer_name": LAYER_NAME,
        "compatible_base_profile": COMPATIBLE_BASE_PROFILE,
        "is_shipped_default_manifest": info["is_shipped_default"],
        "delta_manifest_relpath": (
            DELTA_MANIFEST_RELPATH if info["is_shipped_default"] else "custom-manifest"
        ),
        "reused_manifests": info["reused_manifests"],
        "lavapipe_excluded": True,
        "proprietary_excluded": True,
        "steamvr_excluded": True,
        "reused_package_count": len(reused_pkgs),
        "reused_packages": reused_pkgs,
        "delta_package_count": len(delta_pkgs),
        "delta_compressed_bytes": sum(p["size_bytes"] for p in delta_pkgs),
        "delta_packages": delta_pkgs,
        "package_count": len(all_pkgs),
        "all_packages": all_pkgs,
        "boot_ready": False,
        "flashable_image": False,
    }


def plan_gamescope_layer(
    inputs_dir: Path | Sequence[Path],
    *,
    base_dir: Path | None = None,
    delta_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Verify staged FOSS package inputs offline without writing output or modifying inputs."""
    dirs = _normalize_inputs_dirs(inputs_dir)
    if base_dir is not None:
        try:
            validate_existing_dir(base_dir, "base_dir", allow_inside_repo=False)
        except GamescopeSafetyError as exc:
            raise GamescopeBuildError(str(exc)) from exc

    info = _load_pin_catalog(
        delta_manifest_path=delta_manifest_path,
        enforce_base_disjoint=(delta_manifest_path is None),
    )

    verified: list[dict[str, Any]] = []
    missing: list[dict[str, Any]] = []
    mismatched: list[dict[str, Any]] = []
    errors: list[str] = []
    resolved_paths: dict[str, Path] = {}

    _, _, integrity, _ = import_frico_system()
    located = [(pin, _locate_archive(dirs, pin.filename)) for pin in info["all_pins"]]
    checks = (
        integrity.FileCheck(
            found, max_bytes=MAX_ARCHIVE_FILE_BYTES, reject_symlink_ancestry=True
        )
        for _, found in located
        if found is not None
    )
    # Observe both fields so planning can report the actual SHA and byte size even
    # when either differs from the independently loaded catalog pin.
    results = (
        result
        for batch in integrity.file_batches(checks)
        for result in integrity.check_files(batch)
    )
    for pin, found in located:
        if found is None:
            missing.append(
                {
                    "name": pin.name,
                    "role": pin.role,
                    "filename": pin.filename,
                    "repo": pin.repo,
                    "size_bytes": pin.size_bytes,
                    "sha256": pin.sha256,
                    "url": pin.url,
                }
            )
            errors.append(f"Missing pinned archive ({pin.role}): {pin.filename}")
            continue
        checked = next(results)
        if isinstance(checked, integrity.IntegrityError):
            mismatched.append(
                {"name": pin.name, "filename": pin.filename, "reason": str(checked)}
            )
            errors.append(f"Unreadable archive {pin.filename}: {checked}")
            continue
        got_sha, got_size = checked
        if got_size != pin.size_bytes or got_sha != pin.sha256:
            mismatched.append(
                {
                    "name": pin.name,
                    "filename": pin.filename,
                    "expected_size": pin.size_bytes,
                    "actual_size": got_size,
                    "expected_sha256": pin.sha256,
                    "actual_sha256": got_sha,
                }
            )
            errors.append(
                f"Digest/size mismatch for {pin.filename}: expected {pin.sha256} ({pin.size_bytes} B), "
                f"got {got_sha} ({got_size} B)"
            )
            continue
        verified.append(pin.to_dict())
        resolved_paths[pin.name] = found

    return {
        "schema_version": 1,
        "generator": "frico_system_gamescope",
        "layer_name": LAYER_NAME,
        "compatible_base_profile": COMPATIBLE_BASE_PROFILE,
        "is_shipped_default_manifest": info["is_shipped_default"],
        "ready": len(errors) == 0,
        "expected_package_count": len(info["all_pins"]),
        "verified_package_count": len(verified),
        "missing_package_count": len(missing),
        "mismatched_package_count": len(mismatched),
        "delta_package_count": len(info["delta_pins"]),
        "reused_package_count": len(info["reused_pins"]),
        "total_delta_compressed_bytes": sum(p.size_bytes for p in info["delta_pins"]),
        "missing_packages": missing,
        "mismatched_packages": mismatched,
        "packages": verified,
        "errors": errors,
        "boot_ready": False,
        "flashable_image": False,
        "_resolved_paths": resolved_paths,
        "_pin_catalog": info,
    }


def _target_catalog_exclusions() -> tuple[frozenset[str], tuple[str, ...]]:
    target_catalog, _ = import_frico_target()
    exact: set[str] = set()
    prefixes: set[str] = set()
    for sel in target_catalog.CURATED_PACKAGES:
        exact.update(sel.allow_exact)
        exact.update(sel.required_paths)
        prefixes.update(sel.allow_prefixes)
    return frozenset(exact), tuple(sorted(prefixes))


def _layer_entries_to_structure_map(
    all_entries: list[_LayerEntry],
) -> dict[str, dict[str, Any]]:
    return {
        e.path: {"kind": e.kind, "mode": e.mode, "size": e.size, "linkname": e.linkname}
        for e in all_entries
    }


def build_gamescope_layer(
    inputs_dir: Path | Sequence[Path],
    output_dir: Path,
    *,
    base_dir: Path | None = None,
    target_overlay_dir: Path | None = None,
    delta_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Materialize a verified, self-contained optional Gamescope+Xwayland overlay into a fresh 0700 dir.

    Preserves exact internal directory modes (``0755``) even under ``umask 077``, keeps the
    outer ``output_dir`` strictly ``0700``, never modifies ``inputs_dir`` / ``base_dir`` /
    ``target_overlay_dir``, and rejects leaf-vs-leaf, leaf-vs-directory, and ancestor-symlink
    conflicts against ``base_dir`` and ``target_overlay_dir``.
    """
    dirs = _normalize_inputs_dirs(inputs_dir)
    info = _load_pin_catalog(
        delta_manifest_path=delta_manifest_path,
        enforce_base_disjoint=(delta_manifest_path is None),
    )
    located: list[tuple[_ResolvedPin, Path]] = []
    errors: list[str] = []
    for pin in info["all_pins"]:
        found = _locate_archive(dirs, pin.filename)
        if found is None:
            errors.append(f"Missing pinned archive ({pin.role}): {pin.filename}")
        else:
            located.append((pin, found))
    if errors:
        raise GamescopeBuildError(
            "Cannot build Gamescope layer with incomplete/invalid inputs: "
            + "; ".join(errors[:10])
        )

    try:
        resolved_base = (
            validate_existing_dir(base_dir, "base_dir")
            if base_dir is not None
            else None
        )
        resolved_target = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    entries_by_path: dict[str, _LayerEntry] = {}
    _, _, integrity, _ = import_frico_system()
    # Admit every pinned package before any archive reaches a decoder. Each
    # compressed input is read once, straight into its private verified spool.
    with ExitStack() as stack:
        snapshots: list[tuple[_ResolvedPin, BinaryIO]] = []
        for pin, found in located:
            try:
                snapshot = stack.enter_context(
                    _archives._verified_archive_input(
                        found, pin, max_archive_bytes=MAX_ARCHIVE_FILE_BYTES
                    )
                )
            except (GamescopeBuildError, integrity.IntegrityError) as exc:
                raise GamescopeBuildError(
                    "Cannot build Gamescope layer with incomplete/invalid inputs: "
                    f"{pin.filename}: {exc}"
                ) from exc
            snapshots.append((pin, snapshot))
        for pin, snapshot in snapshots:
            _archives._extract_selected_entries(
                pin,
                _archives._decode_archive_tar_stream(
                    snapshot,
                    pin.filename,
                    max_uncompressed_bytes=MAX_PKG_UNCOMPRESSED_BYTES,
                    stdlib_zstd=_stdlib_zstd,
                    thirdparty_zstd=_thirdparty_zstd,
                ),
                entries_by_path,
                max_entries=MAX_LAYER_ENTRIES,
            )

    if info["is_shipped_default"]:
        missing_req = [p for p in REQUIRED_OVERLAY_PATHS if p not in entries_by_path]
        if missing_req:
            raise GamescopeBuildError(
                "Staged Gamescope overlay missing required paths: "
                + ", ".join(missing_req)
            )

    tgt_exact, tgt_prefixes = _target_catalog_exclusions()
    target_hits = sorted(
        p
        for p in entries_by_path
        if p in tgt_exact or any(p.startswith(pref) for pref in tgt_prefixes)
    )
    if target_hits:
        raise GamescopeBuildError(
            "Gamescope overlay overlaps frico_target curated paths: "
            + ", ".join(target_hits[:10])
        )

    # Collect implied parent directories deterministically and check intra-layer leaf-vs-dir conflicts
    dir_paths: set[str] = set()
    for rel in entries_by_path:
        cur = PurePosixPath(rel).parent
        while cur != PurePosixPath("."):
            dir_paths.add(cur.as_posix())
            cur = cur.parent
    intra_dir_leaf = sorted(dir_paths & set(entries_by_path))
    if intra_dir_leaf:
        raise GamescopeBuildError(
            "Intra-layer directory vs leaf conflict: " + ", ".join(intra_dir_leaf[:10])
        )

    dir_entries = [
        _LayerEntry(path=d, kind="dir", mode=0o755, source_pkg="frico-gamescope-layout")
        for d in sorted(dir_paths)
    ]
    leaf_entries = [entries_by_path[k] for k in sorted(entries_by_path)]
    all_entries = sorted([*dir_entries, *leaf_entries], key=lambda e: e.path)
    ov_struct = _layer_entries_to_structure_map(all_entries)

    # Full structural non-clobber checks (leaf-vs-leaf, leaf-vs-dir, dir-vs-leaf, ancestor symlink)
    if resolved_base is not None:
        try:
            base_struct = scan_tree_structure(resolved_base)
        except GamescopeSafetyError as exc:
            raise GamescopeBuildError(f"Unsafe base_dir: {exc}") from exc
        conflicts = detect_tree_conflicts(base_struct, ov_struct)
        if conflicts:
            raise GamescopeBuildError(
                "Refusing to clobber or conflict with existing clean base_dir: "
                + "; ".join(conflicts[:10])
            )

    if resolved_target is not None:
        try:
            tgt_struct = scan_tree_structure(resolved_target)
        except GamescopeSafetyError as exc:
            raise GamescopeBuildError(f"Unsafe target_overlay_dir: {exc}") from exc
        conflicts_t = detect_tree_conflicts(tgt_struct, ov_struct)
        if conflicts_t:
            raise GamescopeBuildError(
                "Refusing to clobber or conflict with existing target_overlay_dir: "
                + "; ".join(conflicts_t[:10])
            )

    tree_sha = _compute_overlay_tree_sha256(all_entries)

    overlaps: list[tuple[Path, str]] = [(d, "inputs_dir") for d in dirs]
    if resolved_base is not None:
        overlaps.append((resolved_base, "base_dir"))
    if resolved_target is not None:
        overlaps.append((resolved_target, "target_overlay_dir"))

    try:
        root_fd, out_abs = create_private_fresh_dir(
            output_dir, label="output_dir", forbidden_overlaps=overlaps
        )
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    try:
        try:
            os.mkdir("overlay", 0o755, dir_fd=root_fd)
            ov_fd = os.open(
                "overlay",
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=root_fd,
            )
            try:
                # Explicitly set newly created overlay/ root to 0755 regardless of process umask (e.g. 077).
                os.fchmod(ov_fd, 0o755)
                for d_ent in dir_entries:
                    _, opened = open_or_mkdir_confined_dir(
                        ov_fd, tuple(d_ent.path.split("/")), mode=0o755
                    )
                    for fd in reversed(opened):
                        os.close(fd)
                for ent in leaf_entries:
                    parts = ent.path.split("/")
                    parent_fd, opened = open_or_mkdir_confined_dir(
                        ov_fd, tuple(parts[:-1]), mode=0o755
                    )
                    try:
                        if ent.kind == "file":
                            write_confined_new_file(
                                parent_fd, parts[-1], ent.data, mode=ent.mode
                            )
                        elif ent.kind == "symlink":
                            assert ent.linkname is not None
                            create_confined_symlink(parent_fd, parts[-1], ent.linkname)
                    finally:
                        for fd in reversed(opened):
                            os.close(fd)
            finally:
                os.close(ov_fd)

            regular_files = [e for e in leaf_entries if e.kind == "file"]
            symlinks = [e for e in leaf_entries if e.kind == "symlink"]
            manifest_doc: dict[str, Any] = {
                "schema_version": 1,
                "generator": "frico_system_gamescope",
                "license": "MIT",
                "layer_name": LAYER_NAME,
                "compatible_base_profile": COMPATIBLE_BASE_PROFILE,
                "is_shipped_default_manifest": info["is_shipped_default"],
                "source_date_epoch": DEFAULT_SOURCE_DATE_EPOCH,
                "scope_boundaries": dict(_EXPECTED_LAYER_SCOPE_BOUNDARIES),
                "base_non_clobber_checked": resolved_base is not None,
                "counts": {
                    "total_entries": len(all_entries),
                    "directories": len(dir_entries),
                    "regular_files": len(regular_files),
                    "symlinks": len(symlinks),
                    "regular_file_bytes": sum(e.size for e in regular_files),
                    "delta_packages": len(info["delta_pins"]),
                    "reused_packages": len(info["reused_pins"]),
                },
                "overlay_tree_sha256": tree_sha,
                "packages": [p.to_dict() for p in info["all_pins"]],
                "entries": [e.to_manifest_record() for e in all_entries],
            }
            manifest_bytes = (json.dumps(manifest_doc, indent=2) + "\n").encode("utf-8")
            write_confined_new_file(
                root_fd, "manifest.json", manifest_bytes, mode=0o600
            )
        finally:
            os.close(root_fd)
    except Exception:
        shutil.rmtree(out_abs, ignore_errors=True)
        raise

    return {
        "schema_version": 1,
        "built": True,
        "layer_name": LAYER_NAME,
        "is_shipped_default_manifest": info["is_shipped_default"],
        "output_dir": str(out_abs),
        "overlay_dir": str(out_abs / "overlay"),
        "manifest_path": str(out_abs / "manifest.json"),
        "overlay_tree_sha256": tree_sha,
        "counts": manifest_doc["counts"],
        "base_non_clobber_checked": resolved_base is not None,
        "boot_ready": False,
        "flashable_image": False,
    }


def compose_base_with_gamescope(
    base_out_dir: Path,
    gamescope_out_dir: Path,
    output_dir: Path,
) -> dict[str, Any]:
    """Compose a verified shipped ``pico4-runtime`` clean base + verified shipped Gamescope layer.

    Produces a brand-new private (``0700``) ``output_dir`` containing:
      - ``base/``: merged rootfs usable directly by ``native-build --base-dir <OUT>/base``
        (zero overrides, zero ``/manifest.json`` inside ``base/``, exact modes preserved under ``umask 077``).
      - ``composed-manifest.json`` (mode ``0600``): distinct provenance manifest so the result
        is never conflated with an unmodified ``frico_system_base`` ``manifest.json``.

    Requires BOTH inputs to pass full shipped-provenance verification (custom fixtures are
    rejected in production composition), never modifies either input directory, and rejects
    all leaf-vs-leaf, leaf-vs-directory, and ancestor-symlink conflicts.
    """
    try:
        resolved_base_out = validate_existing_dir(base_out_dir, "base_out_dir")
        resolved_gs_out = validate_existing_dir(gamescope_out_dir, "gamescope_out_dir")
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    # 1. Require verified shipped pico4-runtime clean base via frico_system_base.verify_clean_base
    base_mod = import_frico_system_base()
    try:
        base_ver = base_mod.verify_clean_base(resolved_base_out)
    except Exception as exc:
        raise GamescopeBuildError(
            f"frico_system_base.verify_clean_base failed: {exc}"
        ) from exc
    if not base_ver.get("verified"):
        raise GamescopeBuildError(
            "Refusing unverified base_out_dir: "
            + "; ".join(base_ver.get("errors", [])[:10])
        )
    if base_ver.get("profile") != COMPATIBLE_BASE_PROFILE:
        raise GamescopeBuildError(
            f"compose-base requires verified {COMPATIBLE_BASE_PROFILE!r} clean base, "
            f"got profile={base_ver.get('profile')!r}"
        )
    if base_ver.get("shipped_provenance_checked") is not True:
        raise GamescopeBuildError(
            "Refusing non-shipped/custom clean base for production compose-base "
            "(shipped_provenance_checked must be True)"
        )

    base_root_dir = resolved_base_out / "base"
    if not base_root_dir.is_dir() or os.path.islink(base_root_dir):
        raise GamescopeBuildError("Verified base_out_dir missing base/ directory")

    # 2. Require verified shipped Gamescope layer with zero structural conflicts against base/
    try:
        gs_ver = verify_gamescope_layer(
            resolved_gs_out, base_dir=base_root_dir, delta_manifest_path=None
        )
    except GamescopeVerifyError as exc:
        raise GamescopeBuildError(str(exc)) from exc
    if (
        not gs_ver.get("verified")
        or gs_ver.get("shipped_provenance_checked") is not True
    ):
        raise GamescopeBuildError(
            "Refusing unverified or non-shipped gamescope_out_dir: "
            + "; ".join(gs_ver.get("errors", [])[:10])
        )
    if gs_ver.get("base_clobber_count", 0) != 0:
        raise GamescopeBuildError(
            "Refusing compose-base due to conflicts with clean base: "
            + "; ".join(gs_ver.get("base_conflicts", [])[:10])
        )

    try:
        base_entries = source_entries(resolved_base_out, base_ver)
        layer_entries = source_entries(resolved_gs_out, gs_ver)
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeBuildError(str(exc)) from exc

    gs_overlay_dir = resolved_gs_out / "overlay"
    overlaps = [
        (resolved_base_out, "base_out_dir"),
        (resolved_gs_out, "gamescope_out_dir"),
    ]
    try:
        root_fd, out_abs = create_private_fresh_dir(
            output_dir, label="output_dir", forbidden_overlaps=overlaps
        )
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    try:
        try:
            os.mkdir("base", 0o755, dir_fd=root_fd)
            dest_base_fd = os.open(
                "base",
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=root_fd,
            )
            try:
                os.fchmod(dest_base_fd, 0o755)
                base_struct, ov_struct = copy_merge_no_clobber_confined(
                    base_root_dir, gs_overlay_dir, dest_base_fd
                )
            finally:
                os.close(dest_base_fd)

            merged_records = verify_composed_copy(
                out_abs / "base", base_entries, layer_entries, base_struct, ov_struct
            )
            kind_counts = Counter(rec["kind"] for rec in merged_records)

            composed_sha = _compute_composed_base_tree_sha256(merged_records)
            composed_doc: dict[str, Any] = {
                "schema_version": 1,
                "generator": "frico_system_gamescope",
                "artifact_kind": COMPOSED_ARTIFACT_KIND,
                "license": "MIT",
                "source_date_epoch": DEFAULT_SOURCE_DATE_EPOCH,
                "scope_boundaries": dict(_EXPECTED_COMPOSED_SCOPE_BOUNDARIES),
                "source_base": {
                    "profile": COMPATIBLE_BASE_PROFILE,
                    "shipped_provenance_checked": True,
                    "manifest_sha256": base_ver["manifest_sha256"],
                    "base_tree_sha256": base_ver["base_tree_sha256"],
                    "checked_entries": base_ver["checked_entries"],
                },
                "source_gamescope": {
                    "layer_name": LAYER_NAME,
                    "shipped_provenance_checked": True,
                    "manifest_sha256": gs_ver["manifest_sha256"],
                    "overlay_tree_sha256": gs_ver["overlay_tree_sha256"],
                    "checked_entries": gs_ver["checked_entries"],
                },
                "counts": {
                    "total_entries": len(merged_records),
                    "directories": kind_counts["dir"],
                    "regular_files": kind_counts["file"],
                    "symlinks": kind_counts["symlink"],
                    "regular_file_bytes": sum(
                        rec["size_bytes"]
                        for rec in merged_records
                        if rec["kind"] == "file"
                    ),
                    "base_entries": len(base_struct),
                    "gamescope_entries": len(ov_struct),
                    "overridden_paths": 0,
                },
                "composed_base_tree_sha256": composed_sha,
                "entries": merged_records,
            }
            raw_manifest = (json.dumps(composed_doc, indent=2) + "\n").encode("utf-8")
            write_confined_new_file(
                root_fd, COMPOSED_MANIFEST_NAME, raw_manifest, mode=0o600
            )
        finally:
            os.close(root_fd)
    except Exception:
        shutil.rmtree(out_abs, ignore_errors=True)
        raise

    return {
        "schema_version": 1,
        "composed": True,
        "artifact_kind": COMPOSED_ARTIFACT_KIND,
        "output_dir": str(out_abs),
        "base_dir": str(out_abs / "base"),
        "manifest_path": str(out_abs / COMPOSED_MANIFEST_NAME),
        "composed_base_tree_sha256": composed_sha,
        "source_base_tree_sha256": base_ver["base_tree_sha256"],
        "source_gamescope_tree_sha256": gs_ver["overlay_tree_sha256"],
        "counts": composed_doc["counts"],
        "boot_ready": False,
        "flashable_image": False,
    }


def _create_temp_merged_dir(
    base_dir: Path, overlay_dir: Path, prefix: str
) -> tuple[tempfile.TemporaryDirectory[str], Path]:
    """Create a fresh private 0700 temp directory containing a confined no-follow merge."""
    td = tempfile.TemporaryDirectory(prefix=prefix)
    try:
        td_path = Path(td.name)
        os.chmod(td_path, 0o700)
        td_fd = os.open(
            td_path,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            os.mkdir("merged", 0o755, dir_fd=td_fd)
            m_fd = os.open(
                "merged",
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=td_fd,
            )
            try:
                os.fchmod(m_fd, 0o755)
                copy_merge_no_clobber_confined(base_dir, overlay_dir, m_fd)
            finally:
                os.close(m_fd)
        finally:
            os.close(td_fd)
        return td, td_path / "merged"
    except Exception:
        td.cleanup()
        raise


def check_composed_viability(
    base_dir: Path,
    gamescope_overlay_dir: Path,
    *,
    target_overlay_dir: Path | None = None,
) -> dict[str, Any]:
    """Audit merged ELF DT_NEEDED, PT_INTERP, and script #! viability via ``frico_system_base``."""
    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_gs = validate_existing_dir(
            gamescope_overlay_dir, "gamescope_overlay_dir"
        )
        resolved_tgt = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except GamescopeSafetyError as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    base_mod = import_frico_system_base()
    try:
        td, merged = _create_temp_merged_dir(
            resolved_base, resolved_gs, "frico-gs-viab-"
        )
    except GamescopeSafetyError as exc:
        raise GamescopeVerifyError(str(exc)) from exc
    with td:
        res = base_mod.check_merged_viability(merged, resolved_tgt)
    res["gamescope_layer_included"] = True
    return res


def inspect_composed_session(
    base_dir: Path,
    gamescope_overlay_dir: Path,
    target_stage_dir: Path,
    *,
    verify_target_manifest: bool = True,
    redact_paths: bool = True,
) -> dict[str, Any]:
    """Offline read-only ``xr/session`` audit of combined ``base + gamescope`` against ``frico_target``."""
    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_gs = validate_existing_dir(
            gamescope_overlay_dir, "gamescope_overlay_dir"
        )
        resolved_tgt = validate_existing_dir(target_stage_dir, "target_stage_dir")
    except GamescopeSafetyError as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    xrs = import_frico_xr_session()
    try:
        td, merged = _create_temp_merged_dir(
            resolved_base, resolved_gs, "frico-gs-xrs-"
        )
    except GamescopeSafetyError as exc:
        raise GamescopeVerifyError(str(exc)) from exc
    with td:
        try:
            return xrs.inspect_session_prerequisites(
                merged,
                resolved_tgt,
                verify_target_manifest=verify_target_manifest,
                redact_paths=redact_paths,
            )
        except xrs.SessionAuditError as exc:
            raise GamescopeVerifyError(str(exc)) from None


def compose_and_verify_ext4(
    base_dir: Path,
    gamescope_out_dir: Path,
    target_stage_dir: Path,
    output_ext4: Path,
    work_dir: Path,
    *,
    volume_label: str = "frico-pico4-gs",
    verify: bool = True,
    check_all_bytes: bool = True,
) -> dict[str, Any]:
    """Compose clean base + verified shipped Gamescope overlay + verified ``frico_target`` into rootless ext4."""
    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir")
        resolved_gs_out = validate_existing_dir(gamescope_out_dir, "gamescope_out_dir")
        resolved_target = validate_existing_dir(target_stage_dir, "target_stage_dir")
        resolved_work = validate_existing_dir(work_dir, "work_dir")
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    # Verify the copies assembly will ingest, rather than verifying the caller's
    # directories and letting assembly reopen them.
    with tempfile.TemporaryDirectory(prefix="frico-gs-ext4-") as temp:
        private = Path(temp)
        gs_stage = private / "gamescope"
        target_stage = private / "target"
        _, target_verifier = import_frico_target()
        try:
            copy_stage_for_verification(
                resolved_gs_out,
                gs_stage,
                "overlay",
                "manifest.json",
                manifest_limit=MAX_JSON_READ_BYTES,
            )
            copy_stage_for_verification(
                resolved_target,
                target_stage,
                "overlay",
                "manifest.json",
                manifest_limit=target_verifier.MAX_MANIFEST_BYTES,
            )
        except (GamescopeSafetyError, OSError) as exc:
            raise GamescopeBuildError(
                f"Cannot capture ext4 overlay inputs: {exc}"
            ) from exc
        return _assemble_verified_ext4(
            resolved_base,
            gs_stage,
            target_stage,
            output_ext4,
            resolved_work,
            volume_label=volume_label,
            verify=verify,
            check_all_bytes=check_all_bytes,
        )


def _assemble_verified_ext4(
    base: Path,
    gamescope: Path,
    target: Path,
    output_ext4: Path,
    work: Path,
    *,
    volume_label: str,
    verify: bool,
    check_all_bytes: bool,
) -> dict[str, Any]:
    gs_ver = verify_gamescope_layer(gamescope, base_dir=base, delta_manifest_path=None)
    if not gs_ver["verified"] or gs_ver.get("shipped_provenance_checked") is not True:
        raise GamescopeBuildError(
            "Gamescope layer failed shipped-provenance verification before ext4 assembly: "
            + "; ".join(gs_ver["errors"][:10])
        )

    _, target_verifier = import_frico_target()
    tgt_ver = target_verifier.verify_staged_target(target)
    if not tgt_ver.get("verified"):
        raise GamescopeBuildError(
            "frico_target stage failed verification: "
            + "; ".join(tgt_ver.get("errors", [])[:10])
        )

    try:
        gs_struct = scan_tree_structure(gamescope / "overlay")
        tgt_struct = scan_tree_structure(target / "overlay")
        conflicts_gt = detect_tree_conflicts(gs_struct, tgt_struct)
        if conflicts_gt:
            raise GamescopeBuildError(
                "Gamescope overlay conflicts with target overlay: "
                + "; ".join(conflicts_gt[:10])
            )
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    sys_assembler, _, _, _ = import_frico_system()
    cfg = sys_assembler.AssemblyConfig(
        name="frico-pico4-base-gamescope-target",
        description="Offline rootless ext4 composition of clean pico4-runtime base + optional Gamescope/Xwayland + frico_target.",
        completeness="partial_subset",
        layout="usr-merge",
        volume_label=volume_label,
        source_date_epoch=DEFAULT_SOURCE_DATE_EPOCH,
        license_policy="foss-only",
        require_aarch64_elf=True,
        allow_suid=False,
        ensure_runtime_dirs=True,
        embed_manifest=True,
        base_dir=sys_assembler.DirectoryLayerSpec(
            path=base,
            layer_kind="base_dir",
            preserve_host_ownership=False,
            verify_manifest=False,
        ),
        overlays=[
            sys_assembler.DirectoryLayerSpec(
                path=gamescope / "overlay",
                layer_kind="overlay",
                preserve_host_ownership=False,
                allow_override=False,
            ),
            sys_assembler.DirectoryLayerSpec(
                path=target / "overlay",
                layer_kind="overlay",
                preserve_host_ownership=False,
                allow_override=False,
            ),
        ],
    )
    try:
        ext4_manifest = sys_assembler.assemble_ext4(
            cfg,
            output_ext4,
            work_dir=work,
            verify=verify,
            check_all_bytes=check_all_bytes,
        )
    except Exception as exc:
        raise GamescopeBuildError(f"frico_system ext4 assembly failed: {exc}") from exc
    overridden = ext4_manifest.get("overridden_paths", [])
    suids = ext4_manifest.get("suid_paths", [])
    if overridden:
        raise GamescopeBuildError(
            f"Unexpected overridden paths during ext4 composition: {overridden[:10]}"
        )
    if suids:
        raise GamescopeBuildError(
            f"Unexpected SUID paths in composed ext4: {suids[:10]}"
        )
    return {
        "schema_version": 1,
        "gamescope_verified": True,
        "ext4_output_path": str(output_ext4),
        "ext4_manifest_path": ext4_manifest.get("manifest_path"),
        "image": ext4_manifest.get("image"),
        "entry_count": ext4_manifest.get("entry_count"),
        "overridden_paths": overridden,
        "suid_paths": suids,
        "elf_summary": ext4_manifest.get("elf_summary"),
        "verification": ext4_manifest.get("verification"),
        "boot_ready": False,
        "flashable_image": False,
    }


def verify_sandbox_execution(
    *,
    composed_base_dir: Path | None = None,
    base_out_dir: Path | None = None,
    gamescope_out_dir: Path | None = None,
    target_stage_dir: Path | None = None,
    timeout: int = 30,
    bwrap_bin: str = "bwrap",
    qemu_bin: str = "qemu-aarch64",
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> dict[str, Any]:
    """Run closed ``bwrap --unshare-all --clearenv`` + ``qemu-aarch64`` checks on VERIFIED shipped inputs only.

    Enforces source-controlled trusted shipped composition tree digest pins and early
    forbidden-path refusal (``os.path.lexists(... / 'usr/lib/dri')``) in BOTH modes
    BEFORE any host loader discovery (``_resolve_qemu_host_libs``) or subprocess executes.
    Never accepts custom/unpinned fixtures or caller-supplied digest overrides, and never
    launches a compositor, X server, or SteamVR.
    """
    with ExitStack() as cleanup:
        if composed_base_dir is not None:
            if base_out_dir is not None or gamescope_out_dir is not None:
                raise GamescopeVerifyError(
                    "Pass either composed_base_dir OR (base_out_dir + gamescope_out_dir), not both"
                )
            try:
                original = validate_existing_dir(composed_base_dir, "composed_base_dir")
                private = Path(
                    cleanup.enter_context(
                        tempfile.TemporaryDirectory(prefix="frico-gs-sbx-")
                    )
                )
                staged = private / "composed"
                copy_stage_for_verification(
                    original,
                    staged,
                    "base",
                    COMPOSED_MANIFEST_NAME,
                    manifest_limit=MAX_JSON_READ_BYTES,
                )
            except (GamescopeSafetyError, OSError) as exc:
                raise GamescopeVerifyError(
                    f"Cannot capture composed_base_dir: {exc}"
                ) from exc
            comp_ver = verify_composed_base(staged)
            if not comp_ver["verified"]:
                raise GamescopeVerifyError(
                    "Refusing sandbox execution on unverified composed_base_dir: "
                    + "; ".join(comp_ver["errors"][:10])
                )
            if (
                comp_ver.get("trusted_shipped_digest_matched") is not True
                or comp_ver.get("composed_base_tree_sha256")
                != TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256
            ):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution: composed_base_dir does not match trusted shipped composition digest pin"
                )
            merged = staged / "base"
            if os.path.lexists(merged / "usr/lib/dri"):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution: composed base contains forbidden /usr/lib/dri entry"
                )
        elif base_out_dir is not None and gamescope_out_dir is not None:
            base_mod = import_frico_system_base()
            base_ver = base_mod.verify_clean_base(base_out_dir)
            if (
                not base_ver.get("verified")
                or base_ver.get("profile") != COMPATIBLE_BASE_PROFILE
                or base_ver.get("shipped_provenance_checked") is not True
                or base_ver.get("base_tree_sha256")
                != TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256
            ):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution on unverified/unpinned base_out_dir: "
                    + "; ".join(base_ver.get("errors", [])[:10])
                )
            try:
                base_root = validate_existing_dir(base_out_dir, "base_out_dir") / "base"
            except GamescopeSafetyError as exc:
                raise GamescopeVerifyError(str(exc)) from exc
            if os.path.lexists(base_root / "usr/lib/dri"):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution: base_out_dir contains forbidden /usr/lib/dri entry"
                )

            gs_ver = verify_gamescope_layer(
                gamescope_out_dir, base_dir=base_root, delta_manifest_path=None
            )
            if (
                not gs_ver.get("verified")
                or gs_ver.get("shipped_provenance_checked") is not True
                or gs_ver.get("trusted_shipped_digest_matched") is not True
                or gs_ver.get("overlay_tree_sha256")
                != TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256
            ):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution on unverified/unpinned gamescope_out_dir: "
                    + "; ".join(gs_ver.get("errors", [])[:10])
                )
            try:
                gs_overlay = (
                    validate_existing_dir(gamescope_out_dir, "gamescope_out_dir")
                    / "overlay"
                )
            except GamescopeSafetyError as exc:
                raise GamescopeVerifyError(str(exc)) from exc
            if os.path.lexists(gs_overlay / "usr/lib/dri"):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution: gamescope_out_dir contains forbidden /usr/lib/dri entry"
                )

            try:
                td, merged = _create_temp_merged_dir(
                    base_root, gs_overlay, "frico-gs-sbx-"
                )
                cleanup.enter_context(td)
                if os.path.lexists(merged / "usr/lib/dri"):
                    raise GamescopeVerifyError(
                        "Refusing sandbox execution: merged tree contains forbidden /usr/lib/dri entry"
                    )
                merged_sha = _hash_tree_as_composed_base(merged)
            except (GamescopeSafetyError, GamescopeBuildError, OSError) as exc:
                raise GamescopeVerifyError(
                    f"Refusing sandbox execution: merged tree check failed ({exc})"
                ) from exc
            if merged_sha != TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256:
                raise GamescopeVerifyError(
                    f"Refusing sandbox execution: merged pair tree digest {merged_sha} does not match "
                    f"trusted shipped pin {TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256}"
                )
        else:
            raise GamescopeVerifyError(
                "verify_sandbox_execution requires verified inputs: either composed_base_dir OR both base_out_dir and gamescope_out_dir"
            )

        resolved_tgt: Path | None = None
        if target_stage_dir is not None:
            _, tgt_verifier = import_frico_target()
            try:
                original = validate_existing_dir(target_stage_dir, "target_stage_dir")
                private = Path(
                    cleanup.enter_context(
                        tempfile.TemporaryDirectory(prefix="frico-gs-tgt-")
                    )
                )
                resolved_tgt = private / "target"
                copy_stage_for_verification(
                    original,
                    resolved_tgt,
                    "overlay",
                    "manifest.json",
                    manifest_limit=tgt_verifier.MAX_MANIFEST_BYTES,
                )
            except (GamescopeSafetyError, OSError) as exc:
                raise GamescopeVerifyError(
                    f"Cannot capture target_stage_dir: {exc}"
                ) from exc
            tver = tgt_verifier.verify_staged_target(resolved_tgt)
            if not tver.get("verified"):
                raise GamescopeVerifyError(
                    "Refusing unverified target_stage_dir: "
                    + "; ".join(tver.get("errors", [])[:10])
                )

        return _run_verified_sandbox(
            merged,
            resolved_tgt,
            timeout=timeout,
            bwrap_bin=bwrap_bin,
            qemu_bin=qemu_bin,
            qemu_cpu=qemu_cpu,
            import_xr_driver=import_frico_xr_driver,
            import_xr_session=import_frico_xr_session,
            trusted_composed_sha=TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
            parse_rtld_probe=_parse_sandbox_rtld_now_probe,
            rtld_probe_source=_SANDBOX_RTLD_NOW_PY,
            rtld_libs=SANDBOX_RTLD_NOW_LIBS,
            openvr_markers=GAMESCOPE_OPENVR_HELP_MARKERS,
        )
