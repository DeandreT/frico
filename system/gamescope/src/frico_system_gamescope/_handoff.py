# SPDX-License-Identifier: MIT
"""Carry accepted source manifests through Gamescope composition."""

from __future__ import annotations

from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
from typing import Any, Protocol

from ._contracts import (
    DEFAULT_SOURCE_DATE_EPOCH,
    MAX_ARCHIVE_FILE_BYTES,
    GamescopeBuildError,
    _is_hex64,
)
from ._imports import import_frico_system, import_frico_target
from ._verification import _materialized_file_digests, _scan_confined_root
from .safety import (
    MAX_JSON_READ_BYTES,
    GamescopeSafetyError,
    _open_source_dir,
    copy_stage_for_verification,
    detect_tree_conflicts,
    read_regular_file_bounded_nofollow,
    scan_tree_structure,
    validate_existing_dir,
)


class _VerifyLayer(Protocol):
    def __call__(
        self,
        output_dir: Path,
        *,
        base_dir: Path,
        delta_manifest_path: None,
    ) -> dict[str, Any]: ...


def source_entries(root: Path, verdict: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Reopen only bounded metadata and require the exact control bytes accepted earlier."""
    with ExitStack() as stack:
        fd = _open_source_dir(stack, root.absolute().parts)
        raw = read_regular_file_bounded_nofollow(
            Path("manifest.json"),
            "manifest.json",
            max_bytes=MAX_JSON_READ_BYTES,
            dir_fd=fd,
        )
    expected = verdict.get("manifest_sha256")
    if not _is_hex64(expected):
        raise GamescopeBuildError(f"Verified source manifest changed: {root}")
    import_frico_system()
    from frico_system import native_boundary

    try:
        _, matched = native_boundary.check_manifest_pin(raw, expected, allow_large=True)
    except native_boundary.ArtifactEngineUnavailable as exc:
        raise GamescopeBuildError(str(exc)) from exc
    if not matched:
        raise GamescopeBuildError(f"Verified source manifest changed: {root}")
    return {record["path"]: record for record in json.loads(raw)["entries"]}


def _check_structure(
    observed: dict[str, dict[str, Any]], expected: dict[str, dict[str, Any]], label: str
) -> None:
    different = observed.keys() ^ expected.keys()
    if different:
        raise GamescopeBuildError(
            f"{label} differs from verified source paths at /{min(different)}"
        )
    for rel, rec in expected.items():
        actual = observed[rel]
        if (
            actual["kind"] != rec["kind"]
            or (rec["kind"] == "symlink" and actual["linkname"] != rec["linkname"])
            or (rec["kind"] != "symlink" and f"{actual['mode']:04o}" != rec["mode"])
            or (rec["kind"] == "file" and actual["size"] != rec["size_bytes"])
        ):
            raise GamescopeBuildError(
                f"{label} differs from verified source metadata at /{rel}"
            )


def verify_composed_copy(
    merged: Path,
    base: dict[str, dict[str, Any]],
    layer: dict[str, dict[str, Any]],
    copied_base: dict[str, dict[str, Any]],
    copied_layer: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Check both source structures and compare the destination bytes to their original pins."""
    _check_structure(copied_base, base, "Clean base")
    _check_structure(copied_layer, layer, "Gamescope overlay")
    expected = layer | base  # No leaf collisions; the base owns any shared directory.
    merged_abs = merged.absolute()
    root_id, actual = _scan_confined_root(merged_abs)
    _check_structure(actual, expected, "Composed copy")
    digests = _materialized_file_digests(
        merged_abs, expected, actual, MAX_ARCHIVE_FILE_BYTES
    )
    if _scan_confined_root(merged_abs) != (root_id, actual):
        raise GamescopeBuildError(
            f"Composed copy changed during verification: {merged}"
        )

    records: list[dict[str, Any]] = []
    for rel, rec in sorted(expected.items()):
        kind = rec["kind"]
        out = {
            "path": rel,
            "kind": kind,
            "mode": f"{actual[rel]['mode']:04o}",
            "layer": "base" if rel in base else "gamescope",
        }
        if kind == "file":
            digest = digests[rel]
            if isinstance(digest, str):
                raise GamescopeBuildError(
                    f"Composed copy differs from verified source digest at /{rel}: {digest}"
                )
            if digest != (rec["sha256"], rec["size_bytes"]):
                raise GamescopeBuildError(
                    f"Composed copy differs from verified source digest at /{rel}"
                )
            out.update(sha256=rec["sha256"], size_bytes=rec["size_bytes"])
        elif kind == "symlink":
            out["linkname"] = rec["linkname"]
        records.append(out)
    return records


def compose_and_verify_ext4_handoff(
    base_dir: Path,
    gamescope_out_dir: Path,
    target_stage_dir: Path,
    output_ext4: Path,
    work_dir: Path,
    *,
    verify_layer: _VerifyLayer,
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
            verify_layer=verify_layer,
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
    verify_layer: _VerifyLayer,
    volume_label: str,
    verify: bool,
    check_all_bytes: bool,
) -> dict[str, Any]:
    gs_ver = verify_layer(gamescope, base_dir=base, delta_manifest_path=None)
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
