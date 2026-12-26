# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Static identity and manifest validation for allowed native guest assets."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import importlib
import sys
from types import ModuleType
from typing import Any, Literal

from ._native_boot_contract import (
    DSP_HELPER_REL,
    IDENTITY_REL,
    STANDALONE_HELPER_REL,
    STANDALONE_LIBEXEC_DIR,
    STANDALONE_UNIT_REL,
    NativeBootError,
    _repo_root,
)


def _import_frico_target_standalone_session() -> ModuleType:
    target_src = _repo_root() / "target" / "src"
    if not (target_src / "frico_target" / "standalone_session.py").is_file():
        raise NativeBootError(
            f"Sibling target/ standalone_session.py not found under {target_src}"
        )
    src_str = str(target_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_target.standalone_session")
    except Exception as exc:
        raise NativeBootError(
            f"Failed importing frico_target.standalone_session: {exc}"
        ) from exc


def _import_frico_target_dsp_helper_asset() -> ModuleType:
    target_src = _repo_root() / "target" / "src"
    if not (target_src / "frico_target" / "dsp_helper_asset.py").is_file():
        raise NativeBootError(
            f"Sibling target/ dsp_helper_asset.py not found under {target_src}"
        )
    src_str = str(target_src)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_target.dsp_helper_asset")
    except Exception as exc:
        raise NativeBootError(
            f"Failed importing frico_target.dsp_helper_asset: {exc}"
        ) from exc


def _parse_mode_octal(raw: object) -> int | None:
    if type(raw) is int:
        if raw < 0:
            return None
        return raw & 0o7777
    if isinstance(raw, str):
        s = raw.strip()
        if s and not s.startswith(("+", "-")):
            try:
                return int(s, 8) & 0o7777
            except ValueError:
                return None
    return None


StandaloneKind = Literal["legacy-python", "rust-elf"]


@dataclass(frozen=True, slots=True)
class NativeGuestAssets:
    standalone: StandaloneKind | None
    dsp: bool


def resolve_dsp_helper_identity(
    load_asset: Callable[[], ModuleType], claimed_sha256: object
) -> tuple[str, int, int]:
    """Select a repository-pinned identity without reading a local build artifact."""
    asset = load_asset()
    if getattr(asset, "DSP_RUNTIME_HELPER_REL", None) != DSP_HELPER_REL:
        raise NativeBootError(
            "frico_target.dsp_helper_asset path mismatch: "
            f"got {getattr(asset, 'DSP_RUNTIME_HELPER_REL', None)!r}, expected {DSP_HELPER_REL!r}"
        )
    exp_mode = getattr(asset, "DSP_RUNTIME_HELPER_MODE", None)
    if type(exp_mode) is not int or exp_mode != 0o755:
        raise NativeBootError(
            f"frico_target.dsp_helper_asset mode mismatch: got {exp_mode!r}, expected 0755"
        )
    try:
        identity = asset.dsp_helper_identity(claimed_sha256)
    except Exception as exc:
        raise NativeBootError(
            f"Failed loading trusted frico_target DSP helper identity: {exc}"
        ) from exc
    if identity is None:
        raise NativeBootError(
            f"Native ext4 /{DSP_HELPER_REL} SHA-256 does not match an independent DSP helper pin"
        )
    digest: object = identity.sha256
    size: object = identity.size
    if type(digest) is not str or type(size) is not int:
        raise NativeBootError("Invalid trusted frico_target DSP helper identity types")
    return digest, size, 0o755


def _verify_manifest_regular_asset(
    rec: dict[str, Any],
    *,
    rel: str,
    exp_sha: str,
    exp_size: int,
    exp_mode: int,
    source_label: str,
    errors: list[str],
) -> bool:
    if rec.get("kind") != "file":
        errors.append(
            f"Native ext4 /{rel} must be a regular file, got {rec.get('kind')!r}"
        )
        return False
    ok = True
    if _parse_mode_octal(rec.get("mode")) != exp_mode:
        errors.append(
            f"Native ext4 /{rel} mode mismatch: got {rec.get('mode')!r}, expected {exp_mode:04o}"
        )
        ok = False
    for owner_key in ("uid", "gid"):
        if owner_key in rec and (
            type(rec[owner_key]) is not int or rec[owner_key] != 0
        ):
            errors.append(
                f"Native ext4 /{rel} must have {owner_key}=0, got {rec[owner_key]!r}"
            )
            ok = False
    if rec.get("sha256") != exp_sha:
        errors.append(
            f"Native ext4 /{rel} SHA-256 does not match verified {source_label} "
            f"(got {rec.get('sha256')!r}, expected {exp_sha!r})"
        )
        ok = False
    size_keys = [k for k in ("size", "size_bytes") if k in rec]
    if not size_keys:
        errors.append(f"Native ext4 /{rel} missing size metadata (expected {exp_size})")
        ok = False
    else:
        for sk in size_keys:
            raw_sz = rec[sk]
            if type(raw_sz) is not int or raw_sz != exp_size:
                errors.append(
                    f"Native ext4 /{rel} {sk} mismatch: got {raw_sz!r}, expected {exp_size}"
                )
                ok = False
    return ok


def verify_native_guest_assets(
    by_path: dict[str, dict[str, Any]],
    errors: list[str],
    *,
    expected_dsp_helper_asset: Callable[[object], tuple[str, int, int]],
) -> NativeGuestAssets:
    """Validate the standalone pair and independent, manual-only DSP helper."""
    # The shared 0755 directory permits the standalone pair, the manual DSP helper, or both.
    libexec_entries = sorted(
        rel
        for rel in by_path
        if rel == STANDALONE_LIBEXEC_DIR or rel.startswith(STANDALONE_LIBEXEC_DIR + "/")
    )
    has_helper = STANDALONE_HELPER_REL in by_path
    has_unit = STANDALONE_UNIT_REL in by_path
    has_dsp_helper = DSP_HELPER_REL in by_path
    standalone: StandaloneKind | None = None
    has_verified_dsp_helper = False

    if libexec_entries or has_unit:
        unknown_libexec = [
            rel
            for rel in libexec_entries
            if rel
            not in (
                STANDALONE_LIBEXEC_DIR,
                STANDALONE_HELPER_REL,
                DSP_HELPER_REL,
                IDENTITY_REL,
            )
        ]
        for bad_rel in unknown_libexec:
            errors.append(
                f"Native ext4 contains unauthorized/test entry under /{STANDALONE_LIBEXEC_DIR}: /{bad_rel}"
            )

        if libexec_entries and not has_helper and not has_unit and not has_dsp_helper:
            errors.append(
                f"Native ext4 contains unexpected /{STANDALONE_LIBEXEC_DIR} without verified helper asset"
            )

        dir_ok = True
        if has_helper or has_dsp_helper:
            dir_rec = by_path.get(STANDALONE_LIBEXEC_DIR)
            if dir_rec is None:
                errors.append(
                    f"Native ext4 missing required 0755 dir entry /{STANDALONE_LIBEXEC_DIR}"
                )
                dir_ok = False
            else:
                dir_mode = _parse_mode_octal(dir_rec.get("mode"))
                if dir_rec.get("kind") != "dir" or dir_mode != 0o755:
                    errors.append(
                        f"Native ext4 /{STANDALONE_LIBEXEC_DIR} must be a 0755 dir, "
                        f"got kind={dir_rec.get('kind')!r} mode={dir_rec.get('mode')!r}"
                    )
                    dir_ok = False
                for owner_key in ("uid", "gid"):
                    if owner_key in dir_rec and (
                        type(dir_rec[owner_key]) is not int or dir_rec[owner_key] != 0
                    ):
                        errors.append(
                            f"Native ext4 /{STANDALONE_LIBEXEC_DIR} must have {owner_key}=0, "
                            f"got {dir_rec[owner_key]!r}"
                        )
                        dir_ok = False

        if has_helper != has_unit or (IDENTITY_REL in by_path and not has_helper):
            errors.append(
                "Native ext4 contains unpaired standalone session file (both "
                f"/{STANDALONE_HELPER_REL} and /{STANDALONE_UNIT_REL} must be present together)"
            )
        elif has_helper and has_unit:
            standalone_ok = dir_ok
            helper_kind: StandaloneKind = "legacy-python"
            asset = _import_frico_target_standalone_session()
            needs_client = by_path[STANDALONE_HELPER_REL].get("sha256") in (
                asset.STANDALONE_RUST.sha256,
                asset.PREVIOUS_IDENTITY_SUPERVISOR.sha256,
            )
            if needs_client != (
                by_path[STANDALONE_UNIT_REL].get("sha256")
                == asset.STANDALONE_UNIT.sha256
            ) or needs_client != (IDENTITY_REL in by_path):
                errors.append(
                    "Native ext4 mismatched standalone supervisor, unit and identity client"
                )
                standalone_ok = False
            for rel_s, exp_mode in (
                (STANDALONE_HELPER_REL, 0o755),
                (STANDALONE_UNIT_REL, 0o644),
                *(((IDENTITY_REL, 0o755),) if IDENTITY_REL in by_path else ()),
            ):
                record = by_path[rel_s]
                identity = asset.standalone_asset_identity(
                    rel_s,
                    record.get("sha256"),
                    record.get("size", record.get("size_bytes")),
                )
                if identity is None:
                    errors.append(
                        f"Native ext4 /{rel_s} SHA-256 or size does not match an independent standalone pin"
                    )
                    standalone_ok = False
                    continue
                if rel_s == STANDALONE_HELPER_REL and identity.elf_arch == "aarch64":
                    helper_kind = "rust-elf"
                if not _verify_manifest_regular_asset(
                    record,
                    rel=rel_s,
                    exp_sha=identity.sha256,
                    exp_size=identity.size,
                    exp_mode=exp_mode,
                    source_label="frico_target standalone_session",
                    errors=errors,
                ):
                    standalone_ok = False
            if standalone_ok and not unknown_libexec:
                standalone = helper_kind

        if has_dsp_helper:
            dsp_ok = dir_ok
            try:
                exp_d_sha, exp_d_size, exp_d_mode = expected_dsp_helper_asset(
                    by_path[DSP_HELPER_REL].get("sha256")
                )
            except NativeBootError as exc:
                errors.append(str(exc))
                dsp_ok = False
            else:
                if not _verify_manifest_regular_asset(
                    by_path[DSP_HELPER_REL],
                    rel=DSP_HELPER_REL,
                    exp_sha=exp_d_sha,
                    exp_size=exp_d_size,
                    exp_mode=exp_d_mode,
                    source_label="frico_target dsp_helper_asset",
                    errors=errors,
                ):
                    dsp_ok = False
            if dsp_ok and not unknown_libexec:
                has_verified_dsp_helper = True

    return NativeGuestAssets(standalone, has_verified_dsp_helper)
