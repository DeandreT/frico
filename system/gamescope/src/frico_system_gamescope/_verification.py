# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Read-only Gamescope layer and composed-tree validation."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from contextlib import ExitStack
import hashlib
import os
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal, Protocol, cast

from ._contracts import (
    _EXPECTED_COMPOSED_SCOPE_BOUNDARIES,
    _EXPECTED_LAYER_SCOPE_BOUNDARIES,
    COMPOSED_ARTIFACT_KIND,
    COMPOSED_MANIFEST_NAME,
    MAX_ARCHIVE_FILE_BYTES,
    GamescopeBuildError,
    GamescopeVerifyError,
    PinCatalog,
    _is_exact_int,
    _is_hex64,
    _LayerEntry,
)
from ._imports import import_frico_system
from .profile import (
    COMPATIBLE_BASE_PROFILE,
    COMPOSED_FORBIDDEN_EXACT_PATHS,
    COMPOSED_FORBIDDEN_PREFIXES,
    FORBIDDEN_EXACT_PATHS,
    FORBIDDEN_EXTRACT_PREFIXES,
    LAYER_NAME,
    REQUIRED_COMPOSED_BASE_GLVND_PATHS,
    REQUIRED_OVERLAY_PATHS,
)
from .safety import (
    GamescopeSafetyError,
    _open_source_dir,
    _scan_tree,
    assert_private_dir_mode,
    detect_tree_conflicts,
    normalize_relpath,
    read_json_nofollow_strict,
    read_regular_file_bounded_nofollow,
    scan_tree_structure,
    validate_existing_dir,
    validate_symlink_target_confined,
)

if TYPE_CHECKING:
    from ._tree_verdict import TreeVerdict


class _LoadCatalog(Protocol):
    def __call__(
        self, *, delta_manifest_path: Path | None, enforce_base_disjoint: bool
    ) -> PinCatalog: ...


class _VerifyRuntime(Protocol):
    def __call__(
        self,
        root_dir: Path,
        actual_struct: dict[str, dict[str, Any]],
        *,
        root_label: str,
        require_shipped_paths: bool,
        extra_required_so: Sequence[str] = (),
    ) -> tuple[dict[str, dict[str, Any]], list[str]]: ...


_KEY_GAMESCOPE_ELFS = (
    ("usr/bin/gamescope", False, True, True),
    ("usr/bin/Xwayland", False, True, False),
    ("usr/bin/xkbcomp", False, True, False),
    ("usr/lib/libSDL2-2.0.so.0", True, False, False),
    ("usr/lib/libSDL3.so.0", True, False, False),
    ("usr/lib/libEGL.so.1", True, False, False),
    ("usr/lib/libGLESv2.so.2", True, False, False),
    ("usr/lib/libOpenGL.so.0", True, False, False),
    ("usr/lib/libwayland-egl.so.1", True, False, False),
    ("usr/lib/libxcb-glx.so.0", True, False, False),
    ("usr/lib/libsensors.so.5", True, False, False),
    ("usr/lib/libgbm.so.1", True, False, False),
    ("usr/lib/gbm/dri_gbm.so", True, False, False),
    ("usr/lib/libEGL_mesa.so.0", True, False, False),
    ("usr/lib/libGLX_mesa.so.0", True, False, False),
    ("usr/lib/libgallium-26.3.0-devel.so", True, False, False),
)


def _compute_overlay_tree_sha256(entries: list[_LayerEntry]) -> str:
    _, _, integrity, _ = import_frico_system()
    records = (
        integrity.TreeDigestEntry(
            ent.path, ent.kind, ent.mode, ent.size, ent.sha256, ent.linkname
        )
        for ent in entries
    )
    try:
        return cast(
            "str", integrity.canonical_tree_sha256("gamescope-overlay", records)
        )
    except integrity.IntegrityError as exc:
        raise GamescopeBuildError(
            f"Cannot compute overlay_tree_sha256: {exc}"
        ) from None


def _compute_composed_base_tree_sha256(entries: list[dict[str, Any]]) -> str:
    _, _, integrity, _ = import_frico_system()
    records = (
        integrity.TreeDigestEntry(
            rec["path"],
            rec["kind"],
            0o777 if rec["kind"] == "symlink" else int(rec["mode"], 8),
            rec.get("size_bytes", 0),
            rec.get("sha256"),
            rec.get("linkname"),
        )
        for rec in entries
    )
    try:
        return cast("str", integrity.canonical_tree_sha256("composed-base", records))
    except integrity.IntegrityError as exc:
        raise GamescopeBuildError(
            f"Cannot compute composed_base_tree_sha256: {exc}"
        ) from None


def _resolve_confined_regular_file(
    rel_path: str,
    actual_struct: dict[str, dict[str, Any]],
    root_label: str,
) -> tuple[str | None, dict[str, Any] | None, str | None]:
    """Resolve up to 8 confined symlinks inside ``actual_struct`` to a regular file."""
    cur_rel = rel_path
    for _ in range(8):
        meta = actual_struct.get(cur_rel)
        if meta is None or meta["kind"] != "symlink":
            break
        try:
            cur_rel = validate_symlink_target_confined(cur_rel, str(meta["linkname"]))
        except GamescopeSafetyError as exc:
            return None, None, f"/{rel_path}: unsafe symlink ({exc})"
    target_meta = actual_struct.get(cur_rel)
    if target_meta is None or target_meta["kind"] != "file":
        return (
            None,
            None,
            f"/{rel_path} does not resolve to a regular file inside {root_label}",
        )
    return cur_rel, target_meta, None


def _verify_gamescope_runtime_artifacts(
    root_dir: Path,
    actual_struct: dict[str, dict[str, Any]],
    *,
    import_session: Callable[[], Any],
    max_file_bytes: int,
    root_label: str,
    require_shipped_paths: bool,
    extra_required_so: Sequence[str] = (),
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Shared static verifier for REQUIRED_OVERLAY_PATHS, key ARM64 ELFs, and GLVND 50_mesa.json."""
    errors: list[str] = []
    elf_checks: dict[str, dict[str, Any]] = {}

    if require_shipped_paths:
        for req_rel in REQUIRED_OVERLAY_PATHS:
            if req_rel not in actual_struct:
                errors.append(
                    f"Missing required shipped path in {root_label}: /{req_rel}"
                )
            else:
                _, _, err = _resolve_confined_regular_file(
                    req_rel, actual_struct, root_label
                )
                if err is not None:
                    errors.append(err)

    xrs = import_session()
    elf_targets: list[tuple[str, bool, bool, bool, bool]] = [
        (rel, is_so, need_exec, need_openvr, require_shipped_paths)
        for rel, is_so, need_exec, need_openvr in _KEY_GAMESCOPE_ELFS
    ]
    for extra_rel in extra_required_so:
        elf_targets.append((extra_rel, True, False, False, True))

    for rel_bin, is_so, need_exec, need_openvr, required in elf_targets:
        if rel_bin not in actual_struct:
            if required:
                errors.append(
                    f"Missing required key binary/library in {root_label}: /{rel_bin}"
                )
            continue
        cur_rel, target_meta, resolve_err = _resolve_confined_regular_file(
            rel_bin, actual_struct, root_label
        )
        if resolve_err is not None or cur_rel is None or target_meta is None:
            errors.append(
                resolve_err or f"/{rel_bin} failed resolution inside {root_label}"
            )
            continue
        if need_exec and (target_meta["mode"] & 0o111) == 0:
            errors.append(f"/{rel_bin} lacks execute bits ({target_meta['mode']:04o})")
        try:
            raw = read_regular_file_bounded_nofollow(
                root_dir / cur_rel,
                f"/{cur_rel}",
                max_bytes=max_file_bytes,
            )
        except (GamescopeSafetyError, OSError) as exc:
            errors.append(f"/{rel_bin}: cannot read ELF safely ({exc})")
            continue
        info = xrs.inspect_elf64_aarch64_bytes(
            raw, expect_shared_object=is_so, parse_dynamic=True
        )
        elf_checks[f"/{rel_bin}"] = {
            "ok": info["ok"],
            "code": info["code"],
            "machine": info.get("machine"),
        }
        if not info["ok"]:
            errors.append(
                f"/{rel_bin}: ELF64 AArch64 check failed ({info['code']}: {info.get('detail')})"
            )
        elif need_openvr:
            markers = {
                m.decode("ascii"): (m in raw) for m in xrs.GAMESCOPE_OPENVR_MARKERS
            }
            elf_checks[f"/{rel_bin}"]["openvr_markers"] = markers
            if not all(markers.values()):
                errors.append(f"/{rel_bin}: missing OpenVR backend markers")

    egl_vendor_rel = "usr/share/glvnd/egl_vendor.d/50_mesa.json"
    egl_vendor_meta = actual_struct.get(egl_vendor_rel)
    if egl_vendor_meta is None:
        if require_shipped_paths:
            errors.append(
                f"Missing required GLVND EGL vendor manifest in {root_label}: /{egl_vendor_rel}"
            )
    elif egl_vendor_meta["kind"] != "file":
        errors.append(f"/{egl_vendor_rel} must be a regular file")
    else:
        try:
            egl_doc, _ = read_json_nofollow_strict(
                root_dir / egl_vendor_rel, "50_mesa.json"
            )
            icd_obj = egl_doc.get("ICD")
            lib_path = (
                icd_obj.get("library_path") if isinstance(icd_obj, dict) else None
            )
            if lib_path != "libEGL_mesa.so.0":
                errors.append(
                    f"/{egl_vendor_rel} ICD.library_path must equal 'libEGL_mesa.so.0', got {lib_path!r}"
                )
        except (GamescopeSafetyError, OSError) as exc:
            errors.append(f"Invalid /{egl_vendor_rel}: {exc}")

    return elf_checks, errors


def _scan_confined_root(
    root_abs: Path,
) -> tuple[tuple[int, int], dict[str, dict[str, Any]]]:
    with ExitStack() as stack:
        root_fd = _open_source_dir(stack, root_abs.parts)
        st = os.fstat(root_fd)
        return (st.st_dev, st.st_ino), _scan_tree(root_fd, check_links=True)


def _hash_tree_as_composed_base(
    root_dir: Path, max_file_bytes: int = MAX_ARCHIVE_FILE_BYTES
) -> str:
    """Compute the deterministic composed-base tree SHA-256 directly from a materialized rootfs."""
    return _compute_composed_base_tree_sha256(
        _composed_base_records(root_dir, max_file_bytes)
    )


def _composed_base_records(
    root_dir: Path, max_file_bytes: int = MAX_ARCHIVE_FILE_BYTES
) -> list[dict[str, Any]]:
    """Capture the exact records used for the canonical composed-base digest."""
    raw_root = str(root_dir)
    if (
        not raw_root
        or "\x00" in raw_root
        or "\n" in raw_root
        or "\r" in raw_root
        or ".." in root_dir.parts
    ):
        raise GamescopeSafetyError(f"Unsafe root directory path: {root_dir!r}")
    root_abs = root_dir.absolute()
    root_id, struct_map = _scan_confined_root(root_abs)
    ordered = sorted(struct_map.items())
    regular_files = [rel for rel, meta in ordered if meta["kind"] == "file"]
    digests: dict[str, tuple[str, int]] = {}
    if regular_files:
        _, _, integrity, _ = import_frico_system()
        for batch in integrity.file_batches(regular_files):
            checks = [
                integrity.FileCheck(
                    root_abs / rel,
                    max_bytes=max_file_bytes,
                    follow_symlinks=False,
                    reject_symlink_ancestry=True,
                )
                for rel in batch
            ]
            for rel, result in zip(batch, integrity.check_files(checks), strict=True):
                if isinstance(result, integrity.IntegrityError):
                    raise GamescopeBuildError(str(result))
                sha, sz = result
                if sz != struct_map[rel]["size"]:
                    raise GamescopeBuildError(
                        f"Merged tree file changed during hashing: /{rel}"
                    )
                digests[rel] = (sha, sz)
    records: list[dict[str, Any]] = []
    for rel, meta in ordered:
        kind = meta["kind"]
        rec: dict[str, Any] = {
            "path": rel,
            "kind": kind,
            "mode": f"{meta['mode']:04o}",
        }
        if kind == "symlink":
            rec["linkname"] = meta["linkname"]
        elif kind == "file":
            sha, sz = digests[rel]
            rec["size_bytes"] = sz
            rec["sha256"] = sha
        records.append(rec)
    if _scan_confined_root(root_abs) != (root_id, struct_map):
        raise GamescopeBuildError(
            f"Merged tree changed during verification: {root_dir}"
        )
    return records


def _materialized_file_digests(
    root_dir: Path,
    expected: dict[str, dict[str, Any]],
    actual_struct: dict[str, dict[str, Any]],
    max_file_bytes: int,
) -> dict[str, tuple[str, int] | str]:
    """Read only declared regular files through the paired artifact engine."""
    _, _, integrity, _ = import_frico_system()
    root_abs = root_dir.absolute()
    files = (
        rel
        for rel, rec in expected.items()
        if rec.get("kind") == "file"
        and rel in actual_struct
        and actual_struct[rel]["kind"] == "file"
    )
    digests: dict[str, tuple[str, int] | str] = {}
    for batch in integrity.file_batches(files):
        checks = [
            integrity.FileCheck(
                root_abs / rel,
                max_bytes=max_file_bytes,
                follow_symlinks=False,
                reject_symlink_ancestry=True,
            )
            for rel in batch
        ]
        for rel, result in zip(batch, integrity.check_files(checks), strict=True):
            digests[rel] = (
                str(result) if isinstance(result, integrity.IntegrityError) else result
            )
    return digests


def _materialized_tree(
    output: Path,
    manifest_sha: str,
    variant: Literal["layer", "composed"],
    max_file_bytes: int,
    indexed: dict[int, tuple[str, dict[str, Any]]],
    errors: list[str],
) -> TreeVerdict:
    _, _, integrity, _ = import_frico_system()
    from ._tree_verdict import TreeVerdict, verify_materialized_tree

    try:
        return verify_materialized_tree(
            output, manifest_sha, variant, max_file_bytes, indexed
        )
    except integrity.IntegrityError as exc:
        errors.append(str(exc))
        return TreeVerdict(None, {}, {}, [], [], None, None)


def verify_gamescope_layer(
    output_dir: Path,
    *,
    load_catalog: _LoadCatalog,
    max_file_bytes: int,
    verify_runtime: _VerifyRuntime,
    trusted_overlay_sha: str,
    base_dir: Path | None = None,
    delta_manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Verify a materialized Gamescope+Xwayland output directory strictly read-only.

    By default (``delta_manifest_path=None``), requires shipped canonical provenance
    (``is_shipped_default_manifest=True``, exact match of ``packages`` against the repo's
    canonical shipped pin catalog, ``REQUIRED_OVERLAY_PATHS``, and the source-controlled
    trusted shipped overlay tree digest pin). Pass an explicit ``delta_manifest_path`` to
    verify a custom static fixture (which must have ``is_shipped_default_manifest=False``).
    """
    try:
        out_abs = validate_existing_dir(output_dir, "output_dir")
        assert_private_dir_mode(out_abs, "output_dir")
        resolved_base = (
            validate_existing_dir(base_dir, "base_dir")
            if base_dir is not None
            else None
        )
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    mpath = out_abs / "manifest.json"
    ov_dir = out_abs / "overlay"
    if (
        not mpath.is_file()
        or os.path.islink(mpath)
        or not ov_dir.is_dir()
        or os.path.islink(ov_dir)
    ):
        raise GamescopeVerifyError(
            "output_dir must contain regular manifest.json and directory overlay/"
        )

    try:
        doc, manifest_raw = read_json_nofollow_strict(
            mpath, "manifest.json", require_mode=0o600
        )
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeVerifyError(str(exc)) from exc
    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()

    errors: list[str] = []
    if os.path.lexists(ov_dir / "usr/lib/dri"):
        errors.append("Forbidden path present in overlay/: /usr/lib/dri")

    # 1. Identity & schema verification
    if not _is_exact_int(doc.get("schema_version")) or doc.get("schema_version") != 1:
        errors.append(f"Invalid manifest schema_version: {doc.get('schema_version')!r}")
    if doc.get("generator") != "frico_system_gamescope":
        errors.append(f"Invalid manifest generator: {doc.get('generator')!r}")
    if doc.get("license") != "MIT":
        errors.append(f"Invalid manifest license: {doc.get('license')!r}")
    if doc.get("layer_name") != LAYER_NAME:
        errors.append(f"Invalid manifest layer_name: {doc.get('layer_name')!r}")
    if doc.get("compatible_base_profile") != COMPATIBLE_BASE_PROFILE:
        errors.append(
            f"Invalid compatible_base_profile: {doc.get('compatible_base_profile')!r}"
        )

    is_shipped_flag = doc.get("is_shipped_default_manifest")
    if type(is_shipped_flag) is not bool:
        errors.append(
            f"is_shipped_default_manifest must be boolean, got {is_shipped_flag!r}"
        )

    # 2. Safety & scope_boundaries verification (strict bool checks; no boot_ready=True etc.)
    raw_bounds = doc.get("scope_boundaries")
    if not isinstance(raw_bounds, dict):
        errors.append("manifest.json missing scope_boundaries object")
    else:
        for k, exp_bool in _EXPECTED_LAYER_SCOPE_BOUNDARIES.items():
            actual = raw_bounds.get(k)
            if type(actual) is not bool or actual is not exp_bool:
                errors.append(
                    f"scope_boundaries[{k!r}] must be {exp_bool!r}, got {actual!r}"
                )

    # 3. Provenance verification: shipped canonical catalog vs explicit custom manifest
    shipped_provenance_checked = False
    allowed_source_pkgs: set[str] = set()
    expected_delta_count: int | None = None
    expected_reused_count: int | None = None
    try:
        if delta_manifest_path is None:
            if is_shipped_flag is not True:
                errors.append(
                    "Manifest is not a shipped default Gamescope layer (is_shipped_default_manifest!=True); "
                    "pass explicit --manifest for custom fixtures"
                )
            catalog = load_catalog(delta_manifest_path=None, enforce_base_disjoint=True)
            shipped_provenance_checked = True
        else:
            if is_shipped_flag is not False:
                errors.append(
                    "Custom manifest verification rejects manifests claiming is_shipped_default_manifest=True"
                )
            catalog = load_catalog(
                delta_manifest_path=delta_manifest_path, enforce_base_disjoint=False
            )

        expected_pkgs = [p.to_dict() for p in catalog["all_pins"]]
        expected_delta_count = len(catalog["delta_pins"])
        expected_reused_count = len(catalog["reused_pins"])
        allowed_source_pkgs = {p.name for p in catalog["all_pins"]}

        raw_pkgs = doc.get("packages")
        if not isinstance(raw_pkgs, list) or not raw_pkgs:
            errors.append(
                "manifest.json 'packages' must be a non-empty list matching pinned catalog"
            )
        elif raw_pkgs != expected_pkgs:
            errors.append(
                f"manifest.json 'packages' does not match expected pinned catalog "
                f"(manifest has {len(raw_pkgs)} entries, catalog expects {len(expected_pkgs)})"
            )
    except GamescopeBuildError as exc:
        errors.append(
            f"Cannot load expected pin catalog for provenance verification: {exc}"
        )

    # 4. Walk overlay/ strictly read-only without following symlinks
    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise GamescopeVerifyError("manifest.json entries must be a list")
    if not raw_entries:
        errors.append("manifest.json entries must be non-empty")

    expected: dict[str, dict[str, Any]] = {}
    indexed: dict[int, tuple[str, dict[str, Any]]] = {}
    for idx, rec in enumerate(raw_entries):
        if not isinstance(rec, dict) or not isinstance(rec.get("path"), str):
            errors.append("Malformed entry record in manifest.json")
            continue
        try:
            rel = normalize_relpath(rec["path"])
        except GamescopeSafetyError as exc:
            errors.append(str(exc))
            continue
        if rel in expected:
            errors.append(f"Duplicate manifest entry: /{rel}")
            continue
        expected[rel] = rec
        indexed[idx] = (rel, rec)

    tree = _materialized_tree(
        out_abs, manifest_sha, "layer", max_file_bytes, indexed, errors
    )
    actual_struct = tree.structure
    if tree.root_mode is not None and tree.root_mode != 0o755:
        errors.insert(
            0, f"overlay/ directory must have mode 0755 (got {tree.root_mode:04o})"
        )
    if tree.scan_issue is not None:
        errors.append(tree.scan_issue)
    for extra in tree.extra:
        errors.append(f"Unexpected extra path in overlay/: /{extra}")
    for miss in tree.missing:
        errors.append(f"Missing expected path in overlay/: /{miss}")
    obs_dirs = 0
    obs_files = 0
    obs_symlinks = 0
    obs_file_bytes = 0

    for rel, rec in sorted(expected.items()):
        if (
            rel == "usr/lib/dri"
            or rel in FORBIDDEN_EXACT_PATHS
            or any(rel.startswith(pref) for pref in FORBIDDEN_EXTRACT_PREFIXES)
        ):
            errors.append(f"Forbidden path present in overlay/: /{rel}")
        if rel not in actual_struct:
            continue
        meta = actual_struct[rel]
        check = tree.checks[rel]
        kind = rec.get("kind")
        src_pkg = rec.get("source_pkg")
        if kind == "dir":
            if check.kind_mismatch:
                errors.append(f"/{rel}: expected directory, got {meta['kind']}")
                continue
            if src_pkg != "frico-gamescope-layout":
                errors.append(f"/{rel}: unexpected dir source_pkg {src_pkg!r}")
            mode = meta["mode"]
            if check.unsafe_mode:
                errors.append(f"/{rel}: SUID/SGID dir mode forbidden ({mode:04o})")
            if check.mode_mismatch:
                errors.append(
                    f"/{rel}: dir mode mismatch ({mode:04o} != {rec.get('mode')})"
                )
            obs_dirs += 1
        elif kind == "symlink":
            if check.kind_mismatch:
                errors.append(f"/{rel}: expected symlink, got {meta['kind']}")
                continue
            if allowed_source_pkgs and src_pkg not in allowed_source_pkgs:
                errors.append(f"/{rel}: unknown source_pkg {src_pkg!r}")
            tgt = meta["linkname"]
            if check.data_mismatch:
                errors.append(
                    f"/{rel}: symlink target mismatch ({tgt!r} != {rec.get('linkname')!r})"
                )
            obs_symlinks += 1
        elif kind == "file":
            if check.kind_mismatch:
                errors.append(f"/{rel}: expected regular file, got {meta['kind']}")
                continue
            if allowed_source_pkgs and src_pkg not in allowed_source_pkgs:
                errors.append(f"/{rel}: unknown source_pkg {src_pkg!r}")
            mode = meta["mode"]
            if check.unsafe_mode:
                errors.append(f"/{rel}: SUID/SGID mode forbidden ({mode:04o})")
            if check.mode_mismatch:
                errors.append(
                    f"/{rel}: mode mismatch ({mode:04o} != {rec.get('mode')})"
                )
            if check.read_issue is not None:
                errors.append(f"/{rel}: cannot hash/read file ({check.read_issue})")
                continue
            if check.data_mismatch:
                errors.append(f"/{rel}: digest/size mismatch")
            obs_files += 1
            obs_file_bytes += meta["size"]
        else:
            errors.append(f"/{rel}: unknown entry kind {kind!r}")

    computed_tree_sha = tree.digest
    trusted_shipped_digest_matched = False
    if computed_tree_sha is None and tree.root_mode is not None:
        errors.append(
            "Cannot compute overlay_tree_sha256: Invalid canonical tree metadata encoding"
        )
    if computed_tree_sha is not None:
        if computed_tree_sha != doc.get("overlay_tree_sha256"):
            errors.append("overlay_tree_sha256 mismatch")
        if delta_manifest_path is None:
            trusted_shipped_digest_matched = computed_tree_sha == trusted_overlay_sha
            if not trusted_shipped_digest_matched:
                errors.append(
                    f"overlay_tree_sha256 {computed_tree_sha} does not match trusted shipped pin "
                    f"{trusted_overlay_sha}"
                )

    # 5. Strict counts verification against observed overlay tree & package catalog
    raw_counts = doc.get("counts")
    if not isinstance(raw_counts, dict):
        errors.append("manifest.json missing counts object")
    else:
        expected_counts: dict[str, int | None] = {
            "total_entries": obs_dirs + obs_files + obs_symlinks,
            "directories": obs_dirs,
            "regular_files": obs_files,
            "symlinks": obs_symlinks,
            "regular_file_bytes": obs_file_bytes,
            "delta_packages": expected_delta_count,
            "reused_packages": expected_reused_count,
        }
        for k, exp_v in expected_counts.items():
            act_v = raw_counts.get(k)
            if not _is_exact_int(act_v) or act_v < 0:
                errors.append(
                    f"counts[{k!r}] must be a non-negative integer, got {act_v!r}"
                )
            elif exp_v is not None and act_v != exp_v:
                errors.append(
                    f"counts[{k!r}] mismatch: manifest has {act_v}, observed {exp_v}"
                )

    # 6. Shared static verification: REQUIRED_OVERLAY_PATHS, key ARM64 ELFs, and GLVND 50_mesa.json
    elf_checks, runtime_errors = verify_runtime(
        ov_dir,
        actual_struct,
        root_label="overlay/",
        require_shipped_paths=(is_shipped_flag is True or delta_manifest_path is None),
    )
    errors.extend(runtime_errors)

    # 7. Full structural conflict check against optional base_dir (leaf-vs-leaf, leaf-vs-dir, ancestor symlink)
    base_conflicts: list[str] = []
    if resolved_base is not None:
        try:
            base_struct = scan_tree_structure(resolved_base)
            base_conflicts = detect_tree_conflicts(base_struct, actual_struct)
            if base_conflicts:
                errors.append(
                    "Overlay conflicts with base_dir: " + "; ".join(base_conflicts[:10])
                )
        except (GamescopeSafetyError, OSError) as exc:
            errors.append(f"Unsafe base_dir during conflict check: {exc}")

    return {
        "schema_version": 1,
        "verified": len(errors) == 0,
        "layer_name": doc.get("layer_name"),
        "is_shipped_default_manifest": is_shipped_flag,
        "shipped_provenance_checked": shipped_provenance_checked
        and trusted_shipped_digest_matched
        and len(errors) == 0,
        "trusted_shipped_digest_matched": trusted_shipped_digest_matched,
        "manifest_sha256": manifest_sha,
        "checked_entries": len(expected),
        "overlay_tree_sha256": computed_tree_sha,
        "elf_checks": elf_checks,
        "base_clobber_count": len(base_conflicts),
        "base_conflicts": base_conflicts[:20],
        "errors": errors,
        "boot_ready": False,
        "flashable_image": False,
    }


def verify_composed_base(
    output_dir: Path,
    *,
    max_file_bytes: int,
    verify_runtime: _VerifyRuntime,
    trusted_base_sha: str,
    trusted_overlay_sha: str,
    trusted_composed_sha: str,
) -> dict[str, Any]:
    """Strictly read-only verification of a ``compose-base`` output directory.

    Verifies directory confinement, modes, schema, scope boundaries, origin provenance,
    exact entry bytes/digests/symlinks, merged layer/common-directory counts, required
    Gamescope/GLVND paths, forbidden paths, key ARM64 ELFs + ``50_mesa.json`` parity,
    and unconditionally enforces the source-controlled trusted shipped composition digest pins.
    """
    try:
        out_abs = validate_existing_dir(output_dir, "output_dir")
        assert_private_dir_mode(out_abs, "output_dir")
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    mpath = out_abs / COMPOSED_MANIFEST_NAME
    base_dir = out_abs / "base"
    if os.path.lexists(out_abs / "manifest.json"):
        raise GamescopeVerifyError(
            "Composed base directory unexpectedly contains manifest.json (must not conflate with clean-base)"
        )
    if (
        not mpath.is_file()
        or os.path.islink(mpath)
        or not base_dir.is_dir()
        or os.path.islink(base_dir)
    ):
        raise GamescopeVerifyError(
            f"output_dir must contain regular {COMPOSED_MANIFEST_NAME} and directory base/"
        )

    try:
        doc, manifest_raw = read_json_nofollow_strict(
            mpath, COMPOSED_MANIFEST_NAME, require_mode=0o600
        )
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()
    errors: list[str] = []
    if os.path.lexists(base_dir / "usr/lib/dri"):
        errors.append("Forbidden path present in base/: /usr/lib/dri")

    if not _is_exact_int(doc.get("schema_version")) or doc.get("schema_version") != 1:
        errors.append("Invalid composed manifest schema_version")
    if doc.get("generator") != "frico_system_gamescope":
        errors.append("Invalid composed manifest generator")
    if doc.get("artifact_kind") != COMPOSED_ARTIFACT_KIND:
        errors.append(f"Invalid artifact_kind: {doc.get('artifact_kind')!r}")
    if doc.get("license") != "MIT":
        errors.append("Invalid composed manifest license")

    raw_bounds = doc.get("scope_boundaries")
    if not isinstance(raw_bounds, dict):
        errors.append("Missing scope_boundaries object")
    else:
        for k, exp_bool in _EXPECTED_COMPOSED_SCOPE_BOUNDARIES.items():
            actual = raw_bounds.get(k)
            if type(actual) is not bool or actual is not exp_bool:
                errors.append(
                    f"scope_boundaries[{k!r}] must be {exp_bool!r}, got {actual!r}"
                )

    src_base = doc.get("source_base")
    src_gs = doc.get("source_gamescope")
    src_base_checked: int | None = None
    src_gs_checked: int | None = None
    if (
        not isinstance(src_base, dict)
        or src_base.get("profile") != COMPATIBLE_BASE_PROFILE
        or src_base.get("shipped_provenance_checked") is not True
        or not _is_hex64(src_base.get("base_tree_sha256"))
        or not _is_hex64(src_base.get("manifest_sha256"))
        or not _is_exact_int(src_base.get("checked_entries"))
        or src_base["checked_entries"] <= 0
    ):
        errors.append(
            "source_base provenance missing, invalid, or not verified shipped pico4-runtime"
        )
    else:
        src_base_checked = src_base["checked_entries"]
    if (
        not isinstance(src_gs, dict)
        or src_gs.get("layer_name") != LAYER_NAME
        or src_gs.get("shipped_provenance_checked") is not True
        or not _is_hex64(src_gs.get("overlay_tree_sha256"))
        or not _is_hex64(src_gs.get("manifest_sha256"))
        or not _is_exact_int(src_gs.get("checked_entries"))
        or src_gs["checked_entries"] <= 0
    ):
        errors.append(
            "source_gamescope provenance missing, invalid, or not verified shipped gamescope-xwayland"
        )
    else:
        src_gs_checked = src_gs["checked_entries"]

    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise GamescopeVerifyError("composed-manifest.json entries must be a list")
    if not raw_entries:
        errors.append("composed-manifest.json entries must be non-empty")

    expected: dict[str, dict[str, Any]] = {}
    indexed: dict[int, tuple[str, dict[str, Any]]] = {}
    for idx, rec in enumerate(raw_entries):
        if not isinstance(rec, dict) or not isinstance(rec.get("path"), str):
            errors.append("Malformed entry in composed-manifest.json")
            continue
        try:
            rel = normalize_relpath(rec["path"])
        except GamescopeSafetyError as exc:
            errors.append(f"Unsafe entry path in composed-manifest.json: {exc}")
            continue
        if rel in expected:
            errors.append(f"Duplicate entry /{rel}")
            continue
        expected[rel] = rec
        indexed[idx] = (rel, rec)

    tree = _materialized_tree(
        out_abs, manifest_sha, "composed", max_file_bytes, indexed, errors
    )
    actual_struct = tree.structure
    if tree.root_mode is not None and tree.root_mode != 0o755:
        errors.insert(
            0, f"base/ directory must have mode 0755 (got {tree.root_mode:04o})"
        )
    if tree.scan_issue is not None:
        errors.append(tree.scan_issue)

    if "manifest.json" in actual_struct or COMPOSED_MANIFEST_NAME in actual_struct:
        errors.append("base/ must not contain top-level manifest files")

    for extra in tree.extra:
        errors.append(f"Unexpected extra path in base/: /{extra}")
    for miss in tree.missing:
        errors.append(f"Missing expected path in base/: /{miss}")

    def _is_composed_forbidden(rel_path: str) -> bool:
        return rel_path in COMPOSED_FORBIDDEN_EXACT_PATHS or any(
            rel_path.startswith(pref) for pref in COMPOSED_FORBIDDEN_PREFIXES
        )

    for rel in sorted(actual_struct):
        if _is_composed_forbidden(rel):
            errors.append(f"Forbidden path present in base/: /{rel}")

    obs_dirs = 0
    obs_files = 0
    obs_symlinks = 0
    obs_bytes = 0
    obs_base_entries = 0
    obs_gs_entries = 0
    obs_base_dirs: set[str] = set()
    obs_gs_paths: set[str] = set()

    for rel, rec in sorted(expected.items()):
        layer_tag = rec.get("layer")
        if layer_tag == "gamescope" and (
            rel in FORBIDDEN_EXACT_PATHS
            or any(rel.startswith(pref) for pref in FORBIDDEN_EXTRACT_PREFIXES)
        ):
            errors.append(f"Forbidden gamescope-layer path in base/: /{rel}")
        if rel not in actual_struct:
            continue
        meta = actual_struct[rel]
        check = tree.checks[rel]
        kind = rec.get("kind")
        if layer_tag == "base":
            obs_base_entries += 1
            if meta["kind"] == "dir":
                obs_base_dirs.add(rel)
        elif layer_tag == "gamescope":
            obs_gs_entries += 1
            obs_gs_paths.add(rel)
        else:
            errors.append(f"/{rel}: invalid layer tag {layer_tag!r}")
        if check.kind_mismatch:
            errors.append(f"/{rel}: kind mismatch ({meta['kind']} != {kind})")
            continue
        mode = meta["mode"]
        if check.unsafe_mode:
            errors.append(f"/{rel}: SUID/SGID mode forbidden ({mode:04o})")
        if check.mode_mismatch:
            errors.append(f"/{rel}: mode mismatch ({mode:04o} != {rec.get('mode')})")
        if kind == "dir":
            obs_dirs += 1
        elif kind == "symlink":
            obs_symlinks += 1
            if check.data_mismatch:
                errors.append(f"/{rel}: symlink target mismatch")
        elif kind == "file":
            if check.read_issue is not None:
                errors.append(f"/{rel}: cannot hash/read file ({check.read_issue})")
                continue
            obs_files += 1
            obs_bytes += meta["size"]
            if check.data_mismatch:
                errors.append(f"/{rel}: digest/size mismatch")

    computed_sha = tree.digest
    if computed_sha is None and tree.root_mode is not None:
        errors.append(
            "Cannot compute composed_base_tree_sha256: Invalid canonical tree metadata encoding"
        )
    if computed_sha is not None and computed_sha != doc.get(
        "composed_base_tree_sha256"
    ):
        errors.append("composed_base_tree_sha256 mismatch")

    # Verify REQUIRED_OVERLAY_PATHS belong to the gamescope layer (prevent layer-tag forgery)
    for req_rel in REQUIRED_OVERLAY_PATHS:
        if req_rel in expected and expected[req_rel].get("layer") != "gamescope":
            errors.append(
                f"Required overlay path /{req_rel} must have layer='gamescope'"
            )

    # Shared static parity check: REQUIRED_OVERLAY_PATHS, key ARM64 ELFs (incl. base GLVND), and 50_mesa.json
    elf_checks, runtime_errors = verify_runtime(
        base_dir,
        actual_struct,
        root_label="base/",
        require_shipped_paths=True,
        extra_required_so=REQUIRED_COMPOSED_BASE_GLVND_PATHS,
    )
    errors.extend(runtime_errors)

    # Strict origin/layer counts verification respecting shared common directories between base and overlay
    obs_total = obs_dirs + obs_files + obs_symlinks
    if obs_base_entries <= 0:
        errors.append("Composed base must contain at least one base-layer entry")
    if obs_gs_entries <= 0:
        errors.append("Composed base must contain at least one gamescope-layer entry")

    gs_ancestors: set[str] = set()
    for rel in obs_gs_paths:
        parts = rel.split("/")
        for idx in range(1, len(parts)):
            gs_ancestors.add("/".join(parts[:idx]))
    shared_common_dirs = len(gs_ancestors & obs_base_dirs)

    raw_counts = doc.get("counts")
    if not isinstance(raw_counts, dict):
        errors.append("Missing counts object")
    else:
        exp_counts = {
            "total_entries": obs_total,
            "directories": obs_dirs,
            "regular_files": obs_files,
            "symlinks": obs_symlinks,
            "regular_file_bytes": obs_bytes,
            "base_entries": obs_base_entries,
            "gamescope_entries": obs_gs_entries + shared_common_dirs,
            "overridden_paths": 0,
        }
        for k, exp_v in exp_counts.items():
            act_v = raw_counts.get(k)
            if not _is_exact_int(act_v) or act_v != exp_v:
                errors.append(
                    f"counts[{k!r}] mismatch: manifest has {act_v!r}, observed {exp_v}"
                )
        if (
            src_base_checked is not None
            and raw_counts.get("base_entries") != src_base_checked
        ):
            errors.append(
                f"source_base.checked_entries ({src_base_checked}) != counts.base_entries ({raw_counts.get('base_entries')!r})"
            )
        if (
            src_gs_checked is not None
            and raw_counts.get("gamescope_entries") != src_gs_checked
        ):
            errors.append(
                f"source_gamescope.checked_entries ({src_gs_checked}) != counts.gamescope_entries ({raw_counts.get('gamescope_entries')!r})"
            )

    # Source-controlled trusted shipped composition digest policy (prevents metadata-only forged origin)
    trusted_digest_ok = (
        computed_sha == trusted_composed_sha
        and isinstance(src_base, dict)
        and src_base.get("base_tree_sha256") == trusted_base_sha
        and isinstance(src_gs, dict)
        and src_gs.get("overlay_tree_sha256") == trusted_overlay_sha
    )
    if computed_sha is not None and not trusted_digest_ok:
        errors.append(
            f"Composed base tree digest {computed_sha} (base={src_base.get('base_tree_sha256') if isinstance(src_base, dict) else None!r}, "
            f"gamescope={src_gs.get('overlay_tree_sha256') if isinstance(src_gs, dict) else None!r}) does not match trusted shipped composition pins"
        )

    return {
        "schema_version": 1,
        "verified": len(errors) == 0,
        "trusted_shipped_digest_matched": trusted_digest_ok,
        "artifact_kind": doc.get("artifact_kind"),
        "manifest_sha256": manifest_sha,
        "composed_base_tree_sha256": computed_sha,
        "checked_entries": len(expected),
        "elf_checks": elf_checks,
        "errors": errors,
        "boot_ready": False,
        "flashable_image": False,
    }
