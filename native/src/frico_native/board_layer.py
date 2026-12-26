# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Deterministic standalone read-only PICO 4 board-layer ext4 exporter and verifier."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
from tempfile import TemporaryDirectory
from typing import Any

from ._board_layer_driver import materialize_driver, select_driver
from ._board_layer_ext4 import (
    BOARD_LAYER_LABEL,
    BOARD_LAYER_LAYOUT,
    BOARD_LAYER_OVERLAY_ROOT,
    MAX_BOARD_LAYER_FILE_BYTES,
    MAX_BOARD_LAYER_IMAGE_BYTES,
    BoardLayerEntry,
    assemble_board_layer_ext4,
    compute_board_layer_vfs_tree_sha256,
    verify_board_layer_ext4,
)
from ._board_layer_index import (
    ALLOWED_AUDIO_UNITS,
    ALLOWED_FEATURES,
    ALLOWED_TOP_DIRS,
    BOARD_LAYER_INDEX_HEADER,
    MAX_BOARD_LAYER_INDEX_BYTES,
    REQUIRED_AUDIO_UNITS,
    SHA256_RE,
    ParsedBoardLayerIndex,
    audio_dropin_map,
    format_board_layer_index,
    merge_overlay_entries,
    parse_board_layer_index,
    validate_feature_consistency,
    validate_rel_path,
    validate_symlink_target,
)
from ._bundle_files import (
    BundleBuildError,
    BundleVerifyError,
    _parse_json_object,
    read_pinned_manifest,
)
from ._bundle_verify import NativeManifestReceipt
from ._imports import (
    import_frico_system,
    import_frico_target,
)
from .builder import verify_native_bundle
from .pins import KERNEL_PIN, KernelPinSpec
from .safety import (
    PathSafetyError,
    _assert_non_overlapping,
    create_private_bundle_root,
    validate_existing_input_dir,
    validate_private_work_dir,
    write_confined_new_file,
)

BOARD_LAYER_SCHEMA = "frico.board_layer.v1"
BOARD_LAYER_SCHEMA_VERSION = 1
BOARD_LAYER_IMAGE = "board-layer.ext4"
BOARD_LAYER_INDEX = "board-layer.index"
BOARD_LAYER_MANIFEST = "board-layer.manifest.json"
BOARD_LAYER_FILES = frozenset(
    {BOARD_LAYER_IMAGE, BOARD_LAYER_INDEX, BOARD_LAYER_MANIFEST}
)
MAX_BOARD_LAYER_MANIFEST_BYTES = 2 * 1024 * 1024

_DIR_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
)
_FILE_OPEN_FLAGS = (
    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
)

_MANIFEST_KEYS: frozenset[str] = frozenset(
    {
        "schema",
        "schema_version",
        "generator",
        "license",
        "artifact_kind",
        "image_filename",
        "index_filename",
        "overlay_root",
        "layout",
        "source_date_epoch",
        "features",
        "audio_units",
        "image_sha256",
        "image_size_bytes",
        "filesystem_uuid",
        "volume_label",
        "hash_seed",
        "tree_sha256",
        "index_sha256",
        "index_size_bytes",
        "target_overlay_tree_sha256",
        "entry_counts",
        "boot_ready",
        "flashable_image",
        "services_activated",
        "metadata_is_not_authentication",
    }
)

__all__ = [
    "ALLOWED_AUDIO_UNITS",
    "ALLOWED_FEATURES",
    "ALLOWED_TOP_DIRS",
    "BOARD_LAYER_FILES",
    "BOARD_LAYER_IMAGE",
    "BOARD_LAYER_INDEX",
    "BOARD_LAYER_INDEX_HEADER",
    "BOARD_LAYER_LABEL",
    "BOARD_LAYER_LAYOUT",
    "BOARD_LAYER_MANIFEST",
    "BOARD_LAYER_OVERLAY_ROOT",
    "BOARD_LAYER_SCHEMA",
    "BOARD_LAYER_SCHEMA_VERSION",
    "MAX_BOARD_LAYER_IMAGE_BYTES",
    "MAX_BOARD_LAYER_INDEX_BYTES",
    "MAX_BOARD_LAYER_MANIFEST_BYTES",
    "REQUIRED_AUDIO_UNITS",
    "BoardLayerEntry",
    "ParsedBoardLayerIndex",
    "export_board_layer",
    "format_board_layer_index",
    "parse_board_layer_index",
    "verify_board_layer",
]


@dataclass(frozen=True, slots=True)
class _VerifiedBundleInventory:
    driver_source: tuple[str, int] | None
    features: tuple[str, ...]
    audio_units: tuple[str, ...]
    entries: tuple[BoardLayerEntry, ...]
    source_date_epoch: int
    target_overlay_tree_sha256: str
    index_bytes: bytes
    index_sha256: str
    tree_sha256: str
    filesystem_uuid: str
    hash_seed: str


def _stat_stamp(info: os.stat_result) -> tuple[int, int, int, int, int, int]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def _read_confined_regular_bytes(
    dir_fd: int,
    name: str,
    *,
    max_bytes: int,
    label: str,
    expected_stamp: tuple[int, int, int, int, int, int] | None = None,
) -> tuple[bytes, os.stat_result]:
    try:
        fd = os.open(name, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise BundleVerifyError(f"Cannot safely open {label}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleVerifyError(f"{label} is not a regular file")
        if st.st_nlink != 1:
            raise BundleVerifyError(
                f"{label} must not be hardlinked (nlink={st.st_nlink})"
            )
        if expected_stamp is not None and _stat_stamp(st) != expected_stamp:
            raise BundleVerifyError(f"{label} changed between stat and open")
        if st.st_size > max_bytes:
            raise BundleVerifyError(
                f"{label} exceeds size limit ({st.st_size} > {max_bytes})"
            )
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(max_bytes + 1)
        if len(raw) > max_bytes or len(raw) != st.st_size:
            raise BundleVerifyError(f"{label} changed size while reading")
        st_after = os.fstat(fd)
        if _stat_stamp(st_after) != _stat_stamp(st):
            raise BundleVerifyError(f"{label} changed while reading")
        return raw, st
    finally:
        os.close(fd)


def _hash_confined_regular_file(
    dir_fd: int,
    name: str,
    *,
    max_bytes: int,
    label: str,
    expected_stamp: tuple[int, int, int, int, int, int],
) -> tuple[str, int]:
    try:
        fd = os.open(name, _FILE_OPEN_FLAGS, dir_fd=dir_fd)
    except OSError as exc:
        raise BundleVerifyError(f"Cannot safely open {label}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise BundleVerifyError(f"{label} is not a regular file")
        if st.st_nlink != 1:
            raise BundleVerifyError(
                f"{label} must not be hardlinked (nlink={st.st_nlink})"
            )
        if _stat_stamp(st) != expected_stamp:
            raise BundleVerifyError(f"{label} changed between stat and open")
        if st.st_size > max_bytes:
            raise BundleVerifyError(
                f"{label} exceeds size limit ({st.st_size} > {max_bytes})"
            )
        hasher = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as fh:
            while chunk := fh.read(65536):
                total += len(chunk)
                if total > max_bytes:
                    raise BundleVerifyError(
                        f"{label} exceeded size limit while reading"
                    )
                hasher.update(chunk)
        st_after = os.fstat(fd)
        if total != st.st_size or _stat_stamp(st_after) != expected_stamp:
            raise BundleVerifyError(f"{label} changed while hashing")
        return hasher.hexdigest(), total
    finally:
        os.close(fd)


def _walk_confined_overlay_root(
    root_dir: Path,
    *,
    label: str,
    skip_top_regular: frozenset[str] = frozenset(),
) -> dict[str, BoardLayerEntry]:
    """Walk one overlay root with O_NOFOLLOW descriptors and verify file/dir invariants."""
    collected: dict[str, BoardLayerEntry] = {}

    def _walk(dir_fd: int, host_dir: Path, rel_parts: list[str]) -> None:
        try:
            with os.scandir(dir_fd) as it:
                names = sorted(item.name for item in it)
        except OSError as exc:
            raise BundleVerifyError(
                f"Cannot scan {label} directory {host_dir}: {exc}"
            ) from exc

        for name in names:
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                raise BundleVerifyError(
                    f"Cannot lstat {label} entry {name!r}: {exc}"
                ) from exc

            if not rel_parts and name in skip_top_regular:
                if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                    raise BundleVerifyError(
                        f"{label}/{name} must be a single-link regular file"
                    )
                continue

            child_parts = [*rel_parts, name]
            rel_path = "/".join(child_parts)
            child_host = host_dir / name
            mode = stat.S_IMODE(st.st_mode)

            if stat.S_ISDIR(st.st_mode):
                if mode & 0o7000:
                    raise BundleVerifyError(
                        f"{label}/{rel_path} has disallowed special mode bits ({mode:04o})"
                    )
                if mode != 0o755:
                    raise BundleVerifyError(
                        f"{label}/{rel_path} directory mode must be 0755, got {mode:04o}"
                    )
                validate_rel_path(rel_path, kind="dir")
                collected[rel_path] = BoardLayerEntry(
                    kind="dir",
                    mode=mode,
                    size=0,
                    digest_or_target="-",
                    rel_path=rel_path,
                )
                try:
                    child_fd = os.open(name, _DIR_OPEN_FLAGS, dir_fd=dir_fd)
                except OSError as exc:
                    raise BundleVerifyError(
                        f"Cannot safely open {label}/{rel_path}: {exc}"
                    ) from exc
                try:
                    if _stat_stamp(os.fstat(child_fd)) != _stat_stamp(st):
                        raise BundleVerifyError(
                            f"{label}/{rel_path} changed during directory traversal"
                        )
                    _walk(child_fd, child_host, child_parts)
                finally:
                    os.close(child_fd)
            elif stat.S_ISREG(st.st_mode):
                if st.st_nlink != 1:
                    raise BundleVerifyError(
                        f"{label}/{rel_path} has link count {st.st_nlink} (hardlinks forbidden)"
                    )
                if mode & 0o7000:
                    raise BundleVerifyError(
                        f"{label}/{rel_path} has disallowed special mode bits ({mode:04o})"
                    )
                validate_rel_path(rel_path, kind="file")
                digest, size = _hash_confined_regular_file(
                    dir_fd,
                    name,
                    max_bytes=MAX_BOARD_LAYER_FILE_BYTES,
                    label=f"{label}/{rel_path}",
                    expected_stamp=_stat_stamp(st),
                )
                collected[rel_path] = BoardLayerEntry(
                    kind="file",
                    mode=mode,
                    size=size,
                    digest_or_target=digest,
                    rel_path=rel_path,
                    host_path=child_host,
                )
            elif stat.S_ISLNK(st.st_mode):
                if st.st_nlink != 1:
                    raise BundleVerifyError(
                        f"{label}/{rel_path} symlink has link count {st.st_nlink}"
                    )
                validate_rel_path(rel_path, kind="symlink")
                try:
                    target = os.readlink(name, dir_fd=dir_fd)
                except OSError as exc:
                    raise BundleVerifyError(
                        f"Cannot readlink {label}/{rel_path}: {exc}"
                    ) from exc
                validate_symlink_target(rel_path, target)
                collected[rel_path] = BoardLayerEntry(
                    kind="symlink",
                    mode=0o777,
                    size=0,
                    digest_or_target=target,
                    rel_path=rel_path,
                    host_path=child_host,
                )
            else:
                raise BundleVerifyError(
                    f"{label}/{rel_path} is a disallowed special file"
                )

    try:
        root_fd = os.open(root_dir, _DIR_OPEN_FLAGS)
    except OSError as exc:
        raise BundleVerifyError(
            f"Cannot safely open {label} ({root_dir}): {exc}"
        ) from exc
    try:
        _walk(root_fd, root_dir, [])
    finally:
        os.close(root_fd)
    return collected


def _implied_parent_dirs(leaf_paths: set[str]) -> set[str]:
    dirs: set[str] = set()
    for rel in leaf_paths:
        parts = rel.split("/")
        for idx in range(1, len(parts)):
            dirs.add("/".join(parts[:idx]))
    return dirs


def _verify_exact_overlay_records(
    observed: dict[str, BoardLayerEntry],
    expected_records: list[dict[str, Any]],
    *,
    label: str,
) -> None:
    expected_leaves: dict[str, dict[str, Any]] = {}
    for rec in expected_records:
        rel = str(rec["relative_path"])
        if rel in expected_leaves:
            raise BundleVerifyError(f"{label} manifest has duplicate path /{rel}")
        expected_leaves[rel] = rec

    observed_dirs = {rel for rel, ent in observed.items() if ent.kind == "dir"}
    observed_leaves = {rel: ent for rel, ent in observed.items() if ent.kind != "dir"}

    expected_dirs = _implied_parent_dirs(set(expected_leaves))
    if observed_dirs != expected_dirs:
        extra_d = sorted(observed_dirs - expected_dirs)
        missing_d = sorted(expected_dirs - observed_dirs)
        raise BundleVerifyError(
            f"{label} directories do not match manifest: extra={extra_d}, missing={missing_d}"
        )
    if set(observed_leaves) != set(expected_leaves):
        extra_f = sorted(set(observed_leaves) - set(expected_leaves))
        missing_f = sorted(set(expected_leaves) - set(observed_leaves))
        raise BundleVerifyError(
            f"{label} entries do not match manifest: extra={extra_f}, missing={missing_f}"
        )

    for rel, ent in observed_leaves.items():
        rec = expected_leaves[rel]
        exp_kind = str(rec.get("kind", "file"))
        exp_mode = int(str(rec["mode"]), 8)
        if ent.kind != exp_kind or ent.mode != exp_mode:
            raise BundleVerifyError(
                f"{label}/{rel} kind/mode mismatch ({ent.kind} {ent.mode_octal} vs {exp_kind} {rec['mode']})"
            )
        if ent.kind == "file":
            if ent.digest_or_target != rec.get("sha256") or ent.size != rec.get(
                "size_bytes"
            ):
                raise BundleVerifyError(
                    f"{label}/{rel} digest/size mismatch against manifest"
                )
        elif ent.digest_or_target != rec.get("linkname"):
            raise BundleVerifyError(
                f"{label}/{rel} symlink target mismatch against manifest"
            )


def _read_confined_file_by_rel(
    root_dir: Path,
    rel_path: str,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    parts = rel_path.split("/")
    open_fds: list[int] = []
    try:
        cur_fd = os.open(root_dir, _DIR_OPEN_FLAGS)
        open_fds.append(cur_fd)
        for comp in parts[:-1]:
            nxt = os.open(comp, _DIR_OPEN_FLAGS, dir_fd=cur_fd)
            open_fds.append(nxt)
            cur_fd = nxt
        raw, _ = _read_confined_regular_bytes(
            cur_fd, parts[-1], max_bytes=max_bytes, label=label
        )
        return raw
    except OSError as exc:
        raise BundleVerifyError(f"Cannot safely read {label}: {exc}") from exc
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def _verify_helper_elf(raw: bytes, *, path: str, helper: str) -> None:
    from frico_system.native_boundary import (
        ArtifactEngineUnavailable,
        StaticElfRefusal,
        verify_static_aarch64_elf,
    )

    try:
        verify_static_aarch64_elf("exec_2m", raw)
    except StaticElfRefusal as exc:
        raise BundleVerifyError(
            f"Bundle target/overlay/{path} failed static AArch64 {helper} ELF pin verification"
        ) from exc
    except ArtifactEngineUnavailable as exc:
        raise BundleVerifyError(
            f"Cannot verify static AArch64 {helper} ELF: {exc}"
        ) from exc


def _enforce_current_production_helpers(
    target_dir: Path,
    target_manifest: dict[str, Any],
    target_entries: dict[str, BoardLayerEntry],
    *,
    include_standalone: bool,
) -> None:
    """Reject missing, legacy, historical, or unknown DSP/standalone helpers."""
    from frico_target import dsp_helper_asset, standalone_session

    if target_manifest.get("profile") != "default":
        raise BundleVerifyError(
            f"Board layer requires the full 'default' target profile, got {target_manifest.get('profile')!r}"
        )
    if target_manifest.get("include_dsp_runtime_helper") is not True:
        raise BundleVerifyError(
            "Bundle target/ omits the required current static ARM64 DSP runtime helper"
        )
    dsp_pin = dsp_helper_asset.DSP_RUNTIME_ELF
    dsp_meta = target_manifest.get("dsp_runtime_helper")
    if not isinstance(dsp_meta, dict) or dsp_meta.get("sha256") != dsp_pin.sha256:
        raise BundleVerifyError(
            "Bundle target/manifest.json DSP runtime helper does not match the current production pin"
        )
    dsp_rel = dsp_helper_asset.DSP_RUNTIME_HELPER_REL
    dsp_entry = target_entries.get(dsp_rel)
    if (
        dsp_entry is None
        or dsp_entry.kind != "file"
        or dsp_entry.mode != dsp_helper_asset.DSP_RUNTIME_HELPER_MODE
        or dsp_entry.size != dsp_pin.size
        or dsp_entry.digest_or_target != dsp_pin.sha256
    ):
        raise BundleVerifyError(
            f"Bundle target/overlay/{dsp_rel} does not match the current production DSP ELF pin "
            "(historical, legacy, missing, or unknown helper refused)"
        )
    dsp_raw = _read_confined_file_by_rel(
        target_dir / "overlay",
        dsp_rel,
        max_bytes=dsp_pin.size,
        label=f"target/overlay/{dsp_rel}",
    )
    if (
        len(dsp_raw) != dsp_pin.size
        or hashlib.sha256(dsp_raw).hexdigest() != dsp_pin.sha256
    ):
        raise BundleVerifyError(
            f"Bundle target/overlay/{dsp_rel} failed static AArch64 DSP ELF pin verification"
        )
    _verify_helper_elf(dsp_raw, path=dsp_rel, helper="DSP")

    ss_helper_rel = standalone_session.STANDALONE_HELPER_REL
    client_rel = standalone_session.IDENTITY_REL
    ss_unit_rel = standalone_session.STANDALONE_UNIT_REL
    if not include_standalone:
        if standalone_session.STANDALONE_SESSION_PATHS.intersection(target_entries):
            raise BundleVerifyError(
                "Bundle target/overlay contains standalone session files without standalone_session declared"
            )
        return

    ss_pin = standalone_session.STANDALONE_RUST
    unit_pin = standalone_session.STANDALONE_UNIT
    ss_entry = target_entries.get(ss_helper_rel)
    if (
        ss_entry is None
        or ss_entry.kind != "file"
        or ss_entry.mode != 0o755
        or ss_entry.size != ss_pin.size
        or ss_entry.digest_or_target != ss_pin.sha256
    ):
        raise BundleVerifyError(
            f"Bundle target/overlay/{ss_helper_rel} does not match the current production standalone ELF pin "
            "(historical, legacy, missing, or unknown helper refused)"
        )
    ss_raw = _read_confined_file_by_rel(
        target_dir / "overlay",
        ss_helper_rel,
        max_bytes=ss_pin.size,
        label=f"target/overlay/{ss_helper_rel}",
    )
    if (
        len(ss_raw) != ss_pin.size
        or hashlib.sha256(ss_raw).hexdigest() != ss_pin.sha256
    ):
        raise BundleVerifyError(
            f"Bundle target/overlay/{ss_helper_rel} failed static AArch64 standalone ELF pin verification"
        )
    _verify_helper_elf(ss_raw, path=ss_helper_rel, helper="standalone")

    client = target_entries.get(client_rel)
    pin = standalone_session.IDENTITY_CLIENT
    if (
        client is None
        or client.kind != "file"
        or client.mode != 0o755
        or client.size != pin.size
        or client.digest_or_target != pin.sha256
    ):
        raise BundleVerifyError("Expected current standalone identity client pin")
    raw_client = _read_confined_file_by_rel(
        target_dir / "overlay",
        client_rel,
        max_bytes=pin.size,
        label=f"target/overlay/{client_rel}",
    )
    if (
        len(raw_client) != pin.size
        or hashlib.sha256(raw_client).hexdigest() != pin.sha256
    ):
        raise BundleVerifyError("Standalone identity client digest/size mismatch")

    unit_entry = target_entries.get(ss_unit_rel)
    if (
        unit_entry is None
        or unit_entry.kind != "file"
        or unit_entry.mode != 0o644
        or unit_entry.size != unit_pin.size
        or unit_entry.digest_or_target != unit_pin.sha256
    ):
        raise BundleVerifyError(
            f"Bundle target/overlay/{ss_unit_rel} does not match the current production unit pin"
        )
    unit_raw = _read_confined_file_by_rel(
        target_dir / "overlay",
        ss_unit_rel,
        max_bytes=unit_pin.size,
        label=f"target/overlay/{ss_unit_rel}",
    )
    try:
        unit_text = unit_raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BundleVerifyError(
            f"Bundle target/overlay/{ss_unit_rel} is not valid UTF-8"
        ) from exc
    if (
        len(unit_raw) != unit_pin.size
        or hashlib.sha256(unit_raw).hexdigest() != unit_pin.sha256
    ):
        raise BundleVerifyError(
            f"Bundle target/overlay/{ss_unit_rel} digest/size mismatch against current unit pin"
        )
    unit_errors = standalone_session.validate_standalone_unit_content(unit_text)
    if unit_errors:
        raise BundleVerifyError("; ".join(unit_errors))


def _load_verified_bundle_inventory(
    bundle_dir: Path,
    *,
    validate_xr: bool,
    kernel_pin_spec: KernelPinSpec,
    verify_integration_pins: bool,
    pico_only: bool | ParsedBoardLayerIndex,
) -> _VerifiedBundleInventory:
    """Verify the native bundle against production pins and collect its exact overlay entries."""
    receipt = NativeManifestReceipt()
    verification = verify_native_bundle(
        bundle_dir,
        validate_xr=validate_xr,
        kernel_pin_spec=kernel_pin_spec,
        verify_integration_pins=verify_integration_pins,
        _manifest_receipt=receipt,
    )
    if not verification.get("verified") or receipt.bundle is None:
        errs = verification.get("errors") or ["native bundle verification failed"]
        raise BundleVerifyError(
            "Refusing board-layer operation on invalid or unverified native bundle: "
            + "; ".join(errs[:5])
        )
    bundle_manifest = receipt.bundle

    target_dir = bundle_dir / "target"
    target_pinned = read_pinned_manifest(
        target_dir / "manifest.json",
        "target/manifest.json",
        bundle_manifest["target"]["manifest_sha256"],
    )
    if not target_pinned.matched:
        raise BundleVerifyError(
            "target/manifest.json SHA-256 does not match verified bundle manifest.json"
        )
    target_manifest = target_pinned.document
    target_overlay_tree_sha256 = str(bundle_manifest["target"]["overlay_tree_sha256"])
    if target_manifest.get("overlay_tree_sha256") != target_overlay_tree_sha256:
        raise BundleVerifyError(
            "target/manifest.json overlay_tree_sha256 does not match bundle manifest.json"
        )
    source_date_epoch = target_manifest.get("source_date_epoch")
    if type(source_date_epoch) is not int or source_date_epoch < 0:
        raise BundleVerifyError(
            f"target/manifest.json has invalid source_date_epoch: {source_date_epoch!r}"
        )

    include_standalone = bundle_manifest["standalone_session"] is not None
    if target_manifest.get("include_standalone_session") is not include_standalone:
        raise BundleVerifyError(
            "target/manifest.json include_standalone_session disagrees with bundle manifest.json"
        )

    target_staged = target_manifest.get("staged_files")
    if not isinstance(target_staged, list) or not target_staged:
        raise BundleVerifyError("target/manifest.json missing staged_files list")

    target_entries = _walk_confined_overlay_root(
        target_dir / "overlay", label="target/overlay"
    )
    _verify_exact_overlay_records(target_entries, target_staged, label="target/overlay")

    _, target_stager, _ = import_frico_target()
    recomputed_records = []
    for rel in sorted(r for r, e in target_entries.items() if e.kind != "dir"):
        ent = target_entries[rel]
        rec: dict[str, Any] = {
            "relative_path": rel,
            "kind": ent.kind,
            "mode": ent.mode_octal,
            "size_bytes": ent.vfs_size,
        }
        if ent.kind == "file":
            rec["sha256"] = ent.digest_or_target
        else:
            rec["linkname"] = ent.digest_or_target
        recomputed_records.append(rec)
    if (
        target_stager.compute_overlay_tree_sha256(recomputed_records)
        != target_overlay_tree_sha256
    ):
        raise BundleVerifyError(
            "Recomputed target/overlay tree SHA-256 does not match bundle manifest.json"
        )

    _enforce_current_production_helpers(
        target_dir,
        target_manifest,
        target_entries,
        include_standalone=include_standalone,
    )

    features: list[str] = []
    audio_units: list[str] = []
    overlay_sets: list[tuple[str, dict[str, BoardLayerEntry]]] = [
        ("target/overlay", target_entries)
    ]

    if include_standalone:
        features.append("standalone")

    if bundle_manifest["manager_profile"] is not None:
        if receipt.manager is None:
            raise BundleVerifyError("Verified manager-profile manifest receipt missing")
        mgr_entries = _walk_confined_overlay_root(
            bundle_dir / "manager-profile" / "overlay",
            label="manager-profile/overlay",
        )
        mgr_staged = receipt.manager.get("staged_files")
        if not isinstance(mgr_staged, list) or len(mgr_staged) != 1:
            raise BundleVerifyError(
                "manager-profile/manifest.json staged_files invalid"
            )
        _verify_exact_overlay_records(
            mgr_entries, mgr_staged, label="manager-profile/overlay"
        )
        overlay_sets.append(("manager-profile/overlay", mgr_entries))
        features.append("manager")

    if bundle_manifest["wifi_overlay"] is not None:
        if receipt.wifi_raw is None:
            raise BundleVerifyError("Verified wifi-overlay manifest receipt missing")
        wifi_manifest = _parse_json_object(
            receipt.wifi_raw,
            bundle_dir / "wifi-overlay" / "manifest.json",
            "wifi-overlay/manifest.json",
        )
        wifi_entries = _walk_confined_overlay_root(
            bundle_dir / "wifi-overlay" / "overlay",
            label="wifi-overlay/overlay",
        )
        wifi_staged = wifi_manifest.get("staged_files")
        if not isinstance(wifi_staged, list) or len(wifi_staged) != 1:
            raise BundleVerifyError("wifi-overlay/manifest.json staged_files invalid")
        _verify_exact_overlay_records(
            wifi_entries, wifi_staged, label="wifi-overlay/overlay"
        )
        overlay_sets.append(("wifi-overlay/overlay", wifi_entries))
        features.append("wifi")

    if bundle_manifest["audio_overlay"] is not None:
        audio_dir = bundle_dir / "audio-overlay"
        audio_pinned = read_pinned_manifest(
            audio_dir / "manifest.json",
            "audio-overlay/manifest.json",
            bundle_manifest["audio_overlay"]["manifest_sha256"],
        )
        if not audio_pinned.matched:
            raise BundleVerifyError(
                "audio-overlay/manifest.json SHA-256 does not match bundle manifest.json"
            )
        audio_manifest = audio_pinned.document
        audio_staged = audio_manifest.get("staged_files")
        if not isinstance(audio_staged, list) or not audio_staged:
            raise BundleVerifyError("audio-overlay/manifest.json staged_files invalid")
        audio_entries = _walk_confined_overlay_root(
            audio_dir,
            label="audio-overlay",
            skip_top_regular=frozenset({"manifest.json"}),
        )
        _verify_exact_overlay_records(
            audio_entries, audio_staged, label="audio-overlay"
        )
        _, dropin_to_unit = audio_dropin_map()
        audio_units = sorted(
            dropin_to_unit[rel] for rel in audio_entries if rel in dropin_to_unit
        )
        overlay_sets.append(("audio-overlay", audio_entries))
        features.append("audio")

    driver_source = select_driver(
        target_entries, verification, bundle_manifest, pico_only
    )
    sorted_features = tuple(sorted(features))
    sorted_audio_units = tuple(sorted(audio_units))
    merged_entries = merge_overlay_entries(overlay_sets)
    validate_feature_consistency(sorted_features, sorted_audio_units, merged_entries)

    index_bytes = format_board_layer_index(
        sorted_features, sorted_audio_units, merged_entries
    )
    index_sha256 = hashlib.sha256(index_bytes).hexdigest()
    tree_sha256, fs_uuid, hash_seed = compute_board_layer_vfs_tree_sha256(
        merged_entries,
        source_date_epoch=source_date_epoch,
    )
    return _VerifiedBundleInventory(
        driver_source=driver_source,
        features=sorted_features,
        audio_units=sorted_audio_units,
        entries=merged_entries,
        source_date_epoch=source_date_epoch,
        target_overlay_tree_sha256=target_overlay_tree_sha256,
        index_bytes=index_bytes,
        index_sha256=index_sha256,
        tree_sha256=tree_sha256,
        filesystem_uuid=fs_uuid,
        hash_seed=hash_seed,
    )


def _build_deterministic_manifest(
    inventory: _VerifiedBundleInventory,
    *,
    image_sha256: str,
    image_size_bytes: int,
) -> dict[str, Any]:
    dir_count = sum(1 for e in inventory.entries if e.kind == "dir")
    file_count = sum(1 for e in inventory.entries if e.kind == "file")
    symlink_count = sum(1 for e in inventory.entries if e.kind == "symlink")
    return {
        "schema": BOARD_LAYER_SCHEMA,
        "schema_version": BOARD_LAYER_SCHEMA_VERSION,
        "generator": "frico_native",
        "license": "MIT",
        "artifact_kind": "standalone_read_only_board_layer_ext4",
        "image_filename": BOARD_LAYER_IMAGE,
        "index_filename": BOARD_LAYER_INDEX,
        "overlay_root": BOARD_LAYER_OVERLAY_ROOT,
        "layout": BOARD_LAYER_LAYOUT,
        "source_date_epoch": inventory.source_date_epoch,
        "features": list(inventory.features),
        "audio_units": list(inventory.audio_units),
        "image_sha256": image_sha256,
        "image_size_bytes": image_size_bytes,
        "filesystem_uuid": inventory.filesystem_uuid,
        "volume_label": BOARD_LAYER_LABEL,
        "hash_seed": inventory.hash_seed,
        "tree_sha256": inventory.tree_sha256,
        "index_sha256": inventory.index_sha256,
        "index_size_bytes": len(inventory.index_bytes),
        "target_overlay_tree_sha256": inventory.target_overlay_tree_sha256,
        "entry_counts": {
            "directories": dir_count,
            "files": file_count,
            "symlinks": symlink_count,
            "total": len(inventory.entries),
        },
        "boot_ready": False,
        "flashable_image": False,
        "services_activated": False,
        "metadata_is_not_authentication": True,
    }


def _validate_manifest_document(
    document: dict[str, Any],
    expected: dict[str, Any],
) -> None:
    if set(document.keys()) != _MANIFEST_KEYS:
        extra = sorted(set(document.keys()) - _MANIFEST_KEYS)
        missing = sorted(_MANIFEST_KEYS - set(document.keys()))
        raise BundleVerifyError(
            f"board-layer.manifest.json key mismatch: extra={extra}, missing={missing}"
        )
    for key, exp_val in expected.items():
        act_val = document.get(key)
        if type(act_val) is not type(exp_val) or act_val != exp_val:
            raise BundleVerifyError(
                f"board-layer.manifest.json.{key} mismatch: got {act_val!r}, expected {exp_val!r}"
            )


def _check_export_dir_files(
    export_dir: Path,
) -> tuple[os.stat_result, dict[str, os.stat_result], bytes, bytes]:
    try:
        dir_fd = os.open(export_dir, _DIR_OPEN_FLAGS)
    except OSError as exc:
        raise BundleVerifyError(
            f"Cannot safely open board-layer export dir ({export_dir}): {exc}"
        ) from exc
    try:
        dir_st = os.fstat(dir_fd)
        dir_mode = stat.S_IMODE(dir_st.st_mode)
        if dir_mode not in (0o700, 0o500):
            raise BundleVerifyError(
                f"board-layer export dir must be private mode 0700 or 0500, got {dir_mode:04o}"
            )
        observed: dict[str, os.stat_result] = {}
        with os.scandir(dir_fd) as it:
            for item in it:
                st = os.lstat(item.name, dir_fd=dir_fd)
                if not stat.S_ISREG(st.st_mode):
                    raise BundleVerifyError(
                        f"Non-regular entry in board-layer export dir: {item.name}"
                    )
                if st.st_nlink != 1:
                    raise BundleVerifyError(
                        f"Hardlinked entry in board-layer export dir: {item.name}"
                    )
                fmode = stat.S_IMODE(st.st_mode)
                if fmode not in (0o600, 0o400):
                    raise BundleVerifyError(
                        f"board-layer file {item.name} must be private mode 0600 or 0400, got {fmode:04o}"
                    )
                observed[item.name] = st
        if set(observed.keys()) != BOARD_LAYER_FILES:
            extra = sorted(set(observed.keys()) - BOARD_LAYER_FILES)
            missing = sorted(BOARD_LAYER_FILES - set(observed.keys()))
            raise BundleVerifyError(
                f"board-layer export dir file set mismatch: extra={extra}, missing={missing}"
            )
        manifest_raw, _ = _read_confined_regular_bytes(
            dir_fd,
            BOARD_LAYER_MANIFEST,
            max_bytes=MAX_BOARD_LAYER_MANIFEST_BYTES,
            label=BOARD_LAYER_MANIFEST,
            expected_stamp=_stat_stamp(observed[BOARD_LAYER_MANIFEST]),
        )
        index_raw, _ = _read_confined_regular_bytes(
            dir_fd,
            BOARD_LAYER_INDEX,
            max_bytes=MAX_BOARD_LAYER_INDEX_BYTES,
            label=BOARD_LAYER_INDEX,
            expected_stamp=_stat_stamp(observed[BOARD_LAYER_INDEX]),
        )
        return dir_st, observed, manifest_raw, index_raw
    finally:
        os.close(dir_fd)


def verify_board_layer(
    export_dir: Path,
    *,
    bundle: Path,
    expected_manifest_sha256: str | None = None,
    expected_image_sha256: str | None = None,
    pico_only: bool | None = None,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    verify_integration_pins: bool = True,
) -> dict[str, Any]:
    """Require the requested driver. With no request, only a pinned manifest can select it."""
    _, _, sys_integrity, _ = import_frico_system()
    from frico_system.native_boundary import check_manifest_pin

    bundle_abs = validate_existing_input_dir(bundle, "bundle")
    export_abs = validate_existing_input_dir(export_dir, "board-layer export dir")
    _assert_non_overlapping(export_abs, "board-layer export dir", bundle_abs, "bundle")

    dir_st, observed_files, manifest_raw, index_raw = _check_export_dir_files(
        export_abs
    )

    if expected_manifest_sha256 is not None:
        try:
            manifest_sha256, matched = check_manifest_pin(
                manifest_raw, expected_manifest_sha256
            )
        except Exception as exc:
            raise BundleVerifyError(
                f"Invalid expected_manifest_sha256 pin: {exc}"
            ) from exc
        if not matched:
            raise BundleVerifyError(
                f"board-layer.manifest.json SHA-256 mismatch: expected {expected_manifest_sha256}, "
                f"got {manifest_sha256}"
            )
    else:
        manifest_sha256 = hashlib.sha256(manifest_raw).hexdigest()

    manifest_doc = _parse_json_object(
        manifest_raw,
        export_abs / BOARD_LAYER_MANIFEST,
        BOARD_LAYER_MANIFEST,
    )
    parsed = parse_board_layer_index(index_raw)

    inventory = _load_verified_bundle_inventory(
        bundle_abs,
        pico_only=(
            parsed
            if pico_only is None and expected_manifest_sha256 is not None
            else bool(pico_only)
        ),
        validate_xr=validate_xr,
        kernel_pin_spec=kernel_pin_spec,
        verify_integration_pins=verify_integration_pins,
    )

    if index_raw != inventory.index_bytes:
        raise BundleVerifyError(
            "board-layer.index does not match the independently derived verified bundle inventory"
        )

    man_image_sha = manifest_doc.get("image_sha256")
    man_image_size = manifest_doc.get("image_size_bytes")
    if not isinstance(man_image_sha, str) or not SHA256_RE.fullmatch(man_image_sha):
        raise BundleVerifyError(
            "board-layer.manifest.json.image_sha256 must be a lowercase SHA-256 hex digest"
        )
    if (
        type(man_image_size) is not int
        or man_image_size <= 0
        or man_image_size > MAX_BOARD_LAYER_IMAGE_BYTES
        or man_image_size % 4096 != 0
    ):
        raise BundleVerifyError(
            "board-layer.manifest.json.image_size_bytes must be a positive 4 KiB multiple <= 128 MiB"
        )

    if expected_image_sha256 is not None:
        try:
            norm_img_pin = sys_integrity.normalize_sha256(
                expected_image_sha256, context="expected_image_sha256"
            )
        except Exception as exc:
            raise BundleVerifyError(str(exc)) from exc
        if man_image_sha != norm_img_pin:
            raise BundleVerifyError(
                f"board-layer.ext4 SHA-256 pin mismatch: manifest has {man_image_sha}, "
                f"expected {norm_img_pin}"
            )

    expected_manifest = _build_deterministic_manifest(
        inventory,
        image_sha256=man_image_sha,
        image_size_bytes=man_image_size,
    )
    _validate_manifest_document(manifest_doc, expected_manifest)

    actual_img_sha, actual_img_size = verify_board_layer_ext4(
        export_abs / BOARD_LAYER_IMAGE,
        inventory.entries,
        expected_image_sha256=man_image_sha,
        expected_image_size_bytes=man_image_size,
        expected_filesystem_uuid=inventory.filesystem_uuid,
        expected_hash_seed=inventory.hash_seed,
        source_date_epoch=inventory.source_date_epoch,
    )
    if actual_img_sha != man_image_sha or actual_img_size != man_image_size:
        raise BundleVerifyError("board-layer.ext4 identity changed during verification")

    try:
        if _stat_stamp(os.lstat(export_abs)) != _stat_stamp(dir_st):
            raise BundleVerifyError(
                "board-layer export dir changed during verification"
            )
        if _stat_stamp(os.lstat(export_abs / BOARD_LAYER_IMAGE)) != _stat_stamp(
            observed_files[BOARD_LAYER_IMAGE]
        ):
            raise BundleVerifyError("board-layer.ext4 changed during verification")
    except OSError as exc:
        raise BundleVerifyError(
            f"Cannot re-stat board-layer export dir after verification: {exc}"
        ) from exc

    checked = dict(expected_manifest)
    checked["entry_counts"] = dict(expected_manifest["entry_counts"])
    checked["features"] = list(expected_manifest["features"])
    checked["audio_units"] = list(expected_manifest["audio_units"])
    checked["manifest_sha256"] = manifest_sha256
    return checked


def export_board_layer(
    bundle_dir: Path,
    out_dir: Path,
    *,
    work_dir: Path | None = None,
    pico_only: bool = False,
    validate_xr: bool = True,
    kernel_pin_spec: KernelPinSpec = KERNEL_PIN,
    verify_integration_pins: bool = True,
) -> dict[str, Any]:
    """Export a deterministic standalone read-only ext4 board layer from a verified bundle."""
    bundle_abs = validate_existing_input_dir(bundle_dir, "bundle")
    forbidden_for_out: list[tuple[Path, str]] = [(bundle_abs, "bundle")]
    work_abs: Path | None = None
    if work_dir is not None:
        work_abs = validate_private_work_dir(
            work_dir, forbidden_overlaps=((bundle_abs, "bundle"),)
        )
        forbidden_for_out.append((work_abs, "work_dir"))

    inventory = _load_verified_bundle_inventory(
        bundle_abs,
        pico_only=pico_only,
        validate_xr=validate_xr,
        kernel_pin_spec=kernel_pin_spec,
        verify_integration_pins=verify_integration_pins,
    )

    root_fd, out_abs = create_private_bundle_root(
        out_dir, forbidden_overlaps=forbidden_for_out
    )
    if work_abs is not None:
        work_abs.mkdir(parents=True, exist_ok=True, mode=0o700)

    try:
        try:
            with TemporaryDirectory(
                prefix="frico-board-layer-",
                dir=str(work_abs) if work_abs is not None else None,
            ) as tmp_str:
                scratch_path = Path(tmp_str)
                os.chmod(scratch_path, 0o700)
                entries = materialize_driver(
                    inventory.entries, inventory.driver_source, bundle_abs, scratch_path
                )
                image_info = assemble_board_layer_ext4(
                    entries,
                    out_abs / BOARD_LAYER_IMAGE,
                    scratch_dir=scratch_path,
                    source_date_epoch=inventory.source_date_epoch,
                )

            if (
                image_info.get("tree_sha256") != inventory.tree_sha256
                or image_info.get("filesystem_uuid") != inventory.filesystem_uuid
                or image_info.get("hash_seed") != inventory.hash_seed
            ):
                raise BundleBuildError(
                    "Assembled board-layer.ext4 tree identity diverged from verified bundle inventory"
                )
            image_sha256 = str(image_info["image_sha256"])
            image_size_bytes = int(image_info["image_size_bytes"])

            manifest_doc = _build_deterministic_manifest(
                inventory,
                image_sha256=image_sha256,
                image_size_bytes=image_size_bytes,
            )
            manifest_bytes = (
                json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n"
            ).encode()
            if len(manifest_bytes) > MAX_BOARD_LAYER_MANIFEST_BYTES:
                raise BundleBuildError(
                    f"board-layer.manifest.json exceeds size cap ({len(manifest_bytes)} bytes)"
                )
            manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()

            write_confined_new_file(
                root_fd, BOARD_LAYER_INDEX, inventory.index_bytes, mode=0o600
            )
            write_confined_new_file(
                root_fd, BOARD_LAYER_MANIFEST, manifest_bytes, mode=0o600
            )
        finally:
            os.close(root_fd)

        return verify_board_layer(
            out_abs,
            bundle=bundle_abs,
            pico_only=pico_only,
            expected_manifest_sha256=manifest_sha256,
            expected_image_sha256=image_sha256,
            validate_xr=validate_xr,
            kernel_pin_spec=kernel_pin_spec,
            verify_integration_pins=verify_integration_pins,
        )
    except (BundleBuildError, BundleVerifyError, PathSafetyError):
        shutil.rmtree(out_abs, ignore_errors=True)
        raise
    except BaseException:
        shutil.rmtree(out_abs, ignore_errors=True)
        raise
