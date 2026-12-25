# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Confined PICO 4 target overlay stager reusing ``frico_system`` and ``xr/`` validators.

Reads locally cached, independently SHA-256-pinned Arch ``.pkg.tar.zst`` packages
strictly through ``frico_system.vfs.VirtualRootFS`` (never extracting untrusted
tar members onto the host and never executing ``.INSTALL`` scripts or binaries),
applies Frico's per-package curated allowlist and fail-closed safety policy, and
materializes a plain, fresh private overlay tree ready for ``frico_system assemble``.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tempfile
from typing import Any

from ._imports import import_frico_system, import_xr_contract_validator
from .catalog import (
    FIRMWARE_PREREQUISITES,
    NATIVE_SESSION_CONDITIONS,
    OMITTED_UPSTREAM_PACKAGES,
    PERSIST_PREREQUISITES,
    UPSTREAM_PIN,
    PackageSelection,
    resolve_package_selection,
)
from .dsp_helper_asset import (
    DSP_RUNTIME_ELF,
    DSP_RUNTIME_HELPER_MODE,
    DSP_RUNTIME_HELPER_MODE_STR,
    DSP_RUNTIME_HELPER_REL,
    DSP_RUNTIME_REQUIRED_FILES,
    DSP_RUNTIME_REQUIRED_PACKAGES,
    DspHelperAssetError,
    build_dsp_runtime_helper_metadata,
    load_trusted_dsp_runtime_payload,
)
from .safety import (
    SafetyPolicyError,
    check_entry_mode_and_kind,
    check_path_safety,
    sanitize_staged_mode,
    scan_file_content_safety,
)
from .standalone_session import (
    STANDALONE_HELPER_REL,
    STANDALONE_REQUIRED_PACKAGES,
    STANDALONE_REQUIRED_POWER_FILES,
    STANDALONE_RUST,
    STANDALONE_UNIT_REL,
    StandaloneAssetError,
    load_trusted_standalone_helper,
    render_standalone_user_unit,
)

# Relative paths inside <OUT>/overlay/ checked by xr/bridge/validate_steamvr_contract.py
XR_CONTRACT_FILES: dict[str, str] = {
    "openvrpaths": "usr/share/pico4/openvrpaths.vrpath",
    "vrsettings": "usr/share/pico4/steamvr.vrsettings",
    "profile": "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
    "bindings": "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json",
    "remapping": "usr/share/pico4/frame-controller-remapping.json",
}

IN_OVERLAY_MANIFEST_REL = "usr/share/frico/pico4-target-manifest.json"
DEFAULT_MAX_COMPRESSED_PKG_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
DEFAULT_MAX_FILE_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_ENTRIES = 20_000


class StageError(RuntimeError):
    """Raised when PICO 4 target overlay planning, staging, or validation fails."""


def _validate_no_symlink_ancestors_and_open_parent(out_dir: Path) -> tuple[int, str, Path]:
    """Walk every ancestor top-down with O_NOFOLLOW and return (parent_fd, leaf_name, abs_path)."""
    if not str(out_dir).strip():
        raise StageError("Output path must not be empty")
    if ".." in out_dir.parts:
        raise StageError(f"Refusing output path containing '..': {out_dir}")
    abs_path = Path(os.path.abspath(out_dir))
    if abs_path == Path("/"):
        raise StageError("Refusing filesystem root '/' as output directory")

    parent_parts = abs_path.parent.parts
    leaf = abs_path.name
    if not leaf or leaf in (".", ".."):
        raise StageError(f"Invalid output directory leaf name: {leaf!r}")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        cur_fd = os.open("/", dir_flags)
    except OSError as exc:
        raise StageError(f"Cannot open '/': {exc}") from exc

    open_fds = [cur_fd]
    try:
        for part in parent_parts[1:]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise StageError(
                    f"Output ancestor component {part!r} in {abs_path} is missing, not a directory, or a symlink: {exc}"
                ) from exc
            open_fds.append(next_fd)
            cur_fd = next_fd
        # Hand off cur_fd to caller; close all earlier ancestors
        open_fds.pop()
        return cur_fd, leaf, abs_path
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def create_confined_fresh_root(out_dir: Path) -> tuple[int, Path]:
    """Create a fresh, non-existent, mode-0700 private directory with O_NOFOLLOW confinement."""
    parent_fd, leaf, abs_path = _validate_no_symlink_ancestors_and_open_parent(out_dir)
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        try:
            os.mkdir(leaf, 0o700, dir_fd=parent_fd)
        except FileExistsError as exc:
            raise StageError(
                f"Output directory already exists (refusing to overwrite): {abs_path}"
            ) from exc
        except OSError as exc:
            raise StageError(f"Cannot create fresh output directory {abs_path}: {exc}") from exc

        try:
            root_fd = os.open(leaf, dir_flags, dir_fd=parent_fd)
        except OSError as exc:
            raise StageError(f"Cannot safely open created directory {abs_path}: {exc}") from exc

        st = os.fstat(root_fd)
        if not stat.S_ISDIR(st.st_mode):
            os.close(root_fd)
            raise StageError(f"Created path is not a directory: {abs_path}")
        os.fchmod(root_fd, 0o700)
        return root_fd, abs_path
    finally:
        os.close(parent_fd)


def _open_or_mkdir_rel_dir(
    root_fd: int,
    dir_parts: tuple[str, ...],
    *,
    mode: int = 0o755,
    created_dirs: set[str] | None = None,
) -> tuple[int, list[int]]:
    """Descend/create relative directory components under ``root_fd`` using O_NOFOLLOW."""
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    cur_fd = root_fd
    opened: list[int] = []
    rel_acc: list[str] = []
    try:
        for part in dir_parts:
            if not part or part in (".", "..") or "/" in part or "\x00" in part:
                raise StageError(f"Unsafe directory segment {part!r}")
            rel_acc.append(part)
            try:
                os.mkdir(part, mode, dir_fd=cur_fd)
                if created_dirs is not None:
                    created_dirs.add("/".join(rel_acc))
            except FileExistsError:
                pass
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise StageError(
                    f"Refusing symlink or non-directory component {'/'.join(rel_acc)!r}: {exc}"
                ) from exc
            os.fchmod(next_fd, mode)
            opened.append(next_fd)
            cur_fd = next_fd
        return cur_fd, opened
    except BaseException:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def _write_confined_file_bytes(
    root_fd: int,
    rel_path: str,
    data: bytes,
    *,
    mode: int,
    mtime: int,
    created_dirs: set[str] | None = None,
) -> None:
    parts = PurePosixPath(rel_path).parts
    if not parts or parts[0] == "/" or any(p in ("", ".", "..") for p in parts):
        raise StageError(f"Unsafe relative path: {rel_path!r}")
    parent_fd, opened = _open_or_mkdir_rel_dir(
        root_fd, parts[:-1], mode=0o755, created_dirs=created_dirs
    )
    try:
        leaf = parts[-1]
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(leaf, flags, mode, dir_fd=parent_fd)
        except OSError as exc:
            raise StageError(f"Cannot safely create staged file {rel_path}: {exc}") from exc
        try:
            with os.fdopen(fd, "wb", closefd=False) as fh:
                fh.write(data)
            os.fchmod(fd, mode)
            os.utime(fd, (mtime, mtime))
        finally:
            os.close(fd)
    finally:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass


def _copy_confined_blob(
    root_fd: int,
    rel_path: str,
    blob_path: Path,
    *,
    mode: int,
    mtime: int,
    expected_sha256: str,
    expected_size: int,
    created_dirs: set[str] | None = None,
) -> None:
    parts = PurePosixPath(rel_path).parts
    if not parts or parts[0] == "/" or any(p in ("", ".", "..") for p in parts):
        raise StageError(f"Unsafe relative path: {rel_path!r}")
    parent_fd, opened = _open_or_mkdir_rel_dir(
        root_fd, parts[:-1], mode=0o755, created_dirs=created_dirs
    )
    try:
        leaf = parts[-1]
        in_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        out_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        src_fd = os.open(blob_path, in_flags)
        try:
            dst_fd = os.open(leaf, out_flags, mode, dir_fd=parent_fd)
            try:
                hasher = hashlib.sha256()
                total = 0
                with os.fdopen(src_fd, "rb", closefd=False) as src_fh, os.fdopen(
                    dst_fd, "wb", closefd=False
                ) as dst_fh:
                    while True:
                        chunk = src_fh.read(65536)
                        if not chunk:
                            break
                        total += len(chunk)
                        hasher.update(chunk)
                        dst_fh.write(chunk)
                if total != expected_size or hasher.hexdigest() != expected_sha256:
                    raise StageError(
                        f"Integrity mismatch while materializing /{rel_path}: "
                        f"expected {expected_size} bytes ({expected_sha256}), "
                        f"wrote {total} bytes ({hasher.hexdigest()})"
                    )
                os.fchmod(dst_fd, mode)
                os.utime(dst_fd, (mtime, mtime))
            finally:
                os.close(dst_fd)
        finally:
            os.close(src_fd)
    finally:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass


def _create_confined_symlink(
    root_fd: int,
    rel_path: str,
    target: str,
    *,
    mtime: int,
    created_dirs: set[str] | None = None,
) -> None:
    if not target or "\x00" in target:
        raise StageError(f"Unsafe symlink target for /{rel_path}: {target!r}")
    parts = PurePosixPath(rel_path).parts
    if not parts or parts[0] == "/" or any(p in ("", ".", "..") for p in parts):
        raise StageError(f"Unsafe relative symlink path: {rel_path!r}")
    parent_fd, opened = _open_or_mkdir_rel_dir(
        root_fd, parts[:-1], mode=0o755, created_dirs=created_dirs
    )
    try:
        leaf = parts[-1]
        try:
            os.symlink(target, leaf, dir_fd=parent_fd)
        except OSError as exc:
            raise StageError(f"Cannot safely create symlink /{rel_path} -> {target}: {exc}") from exc
        try:
            os.utime(leaf, (mtime, mtime), dir_fd=parent_fd, follow_symlinks=False)
        except (NotImplementedError, OSError):
            pass
    finally:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass


def _clamp_dir_mtimes(overlay_root: Path, dir_rel_paths: set[str], mtime: int) -> None:
    """Apply deterministic mtime bottom-up to created directories without following symlinks."""
    for rel in sorted(dir_rel_paths, key=lambda p: p.count("/"), reverse=True):
        target = overlay_root / rel
        if not os.path.islink(target) and target.is_dir():
            os.utime(target, (mtime, mtime))
    os.utime(overlay_root, (mtime, mtime))


def compute_overlay_tree_sha256(staged_files: list[dict[str, Any]]) -> str:
    """Compute a deterministic digest across all staged overlay entries."""
    hasher = hashlib.sha256()
    for item in sorted(staged_files, key=lambda r: r["relative_path"]):
        payload = item.get("sha256") if item["kind"] == "file" else item.get("linkname", "")
        line = f"{item['relative_path']}\t{item['kind']}\t{item['mode']}\t{payload}\n"
        hasher.update(line.encode("utf-8"))
    return hasher.hexdigest()


def validate_staged_xr_contract(overlay_dir: Path) -> dict[str, Any]:
    """Run ``xr/bridge/validate_steamvr_contract.py`` read-only on staged OpenVR/SteamVR payloads.

    Uses ``validate_staged_root(overlay_dir)`` directly when both ``pico4-monado`` and
    ``pico4-session`` artifacts are staged; otherwise checks whichever individual contract
    files are present in a partial custom package subset.
    """
    present: dict[str, Path] = {}
    for key, rel in XR_CONTRACT_FILES.items():
        cand = overlay_dir / rel
        if os.path.lexists(cand) and not os.path.islink(cand) and cand.is_file():
            present[key] = cand

    has_monado = (overlay_dir / "usr/share/steamvr-monado/driver.vrdrivermanifest").is_file()
    has_session = "openvrpaths" in present or "vrsettings" in present

    if not present and not has_monado:
        return {
            "checked": False,
            "passed": True,
            "mode": "none",
            "validator": "xr/bridge/validate_steamvr_contract.py",
            "checked_files": {},
            "errors": [],
            "note": "No OpenVR/SteamVR contract artifacts present in selected profile.",
        }

    validator = import_xr_contract_validator()

    if has_monado and has_session and hasattr(validator, "validate_staged_root"):
        errors, notes = validator.validate_staged_root(overlay_dir)
        return {
            "checked": True,
            "passed": len(errors) == 0,
            "mode": "validate_staged_root",
            "validator": "xr/bridge/validate_steamvr_contract.py",
            "checked_files": {k: "/" + XR_CONTRACT_FILES[k] for k in sorted(present)},
            "notes": notes,
            "errors": errors,
        }

    errors: list[str] = []

    def _load_json(path: Path) -> dict[str, Any]:
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(path, flags)
        try:
            with os.fdopen(fd, "rb", closefd=False) as fh:
                return json.loads(fh.read(2 * 1024 * 1024).decode("utf-8"))
        finally:
            os.close(fd)

    profile_doc: dict[str, Any] | None = None
    if "openvrpaths" in present:
        errors.extend(validator.validate_openvrpaths(_load_json(present["openvrpaths"])))
    if "vrsettings" in present:
        errors.extend(validator.validate_steamvr_settings(_load_json(present["vrsettings"])))
    if "profile" in present:
        profile_doc = _load_json(present["profile"])
        errors.extend(validator.validate_controller_profile(profile_doc))
    if "bindings" in present:
        if profile_doc is None:
            errors.append("pico4_vrcompositor_bindings.json staged without pico4_controller_profile.json")
        else:
            errors.extend(validator.validate_bindings(profile_doc, _load_json(present["bindings"])))
    if "remapping" in present:
        if profile_doc is None:
            errors.append("frame-controller-remapping.json staged without pico4_controller_profile.json")
        else:
            errors.extend(validator.validate_remapping(profile_doc, _load_json(present["remapping"])))

    return {
        "checked": True,
        "passed": len(errors) == 0,
        "mode": "partial_files",
        "validator": "xr/bridge/validate_steamvr_contract.py",
        "checked_files": {k: "/" + XR_CONTRACT_FILES[k] for k in sorted(present)},
        "errors": errors,
    }


def _verify_optional_sha256sums(
    sha256sums_path: Path | None,
    selections: list[PackageSelection],
    *,
    expected_sha256sums_sha256: str | None = None,
) -> dict[str, Any] | None:
    if sha256sums_path is None:
        return None
    _, sys_integrity, _ = import_frico_system()
    expected = expected_sha256sums_sha256 or UPSTREAM_PIN["sha256sums_sha256"]
    lock_pins = sys_integrity.load_pinned_lockfile(sha256sums_path, expected)

    for sel in selections:
        lock_sha = lock_pins.get(sel.filename)
        if lock_sha is None:
            raise StageError(
                f"Verified SHA256SUMS ({sha256sums_path.name}) does not list curated package {sel.filename!r}"
            )
        if lock_sha != sel.sha256:
            raise StageError(
                f"SHA-256 disagreement between catalog pin and SHA256SUMS for {sel.filename!r}: "
                f"{sel.sha256} != {lock_sha}"
            )
    return {
        "path": str(sha256sums_path),
        "sha256": expected,
        "entry_count": len(lock_pins),
        "verified": True,
    }


def plan_target_staging(
    *,
    pkg_dir: Path | None = None,
    sha256sums_path: Path | None = None,
    profile: str = "default",
    package_names: list[str] | None = None,
    include_standalone_session: bool = False,
    selections_override: list[PackageSelection] | None = None,
    expected_sha256sums_sha256: str | None = None,
) -> dict[str, Any]:
    """Inspect curated package pins and check local readiness without writing any files."""
    _, sys_integrity, _ = import_frico_system()
    selections = (
        list(selections_override)
        if selections_override is not None
        else resolve_package_selection(
            profile=profile,
            package_names=package_names,
            include_standalone_session=include_standalone_session,
        )
    )

    sha256sums_status = _verify_optional_sha256sums(
        sha256sums_path, selections, expected_sha256sums_sha256=expected_sha256sums_sha256
    )

    pkg_statuses: list[dict[str, Any]] = []
    all_ready = True
    for sel in selections:
        rec = sel.to_dict()
        if pkg_dir is not None:
            cand = pkg_dir / sel.filename
            exists = os.path.lexists(cand)
            verified = False
            error: str | None = None
            if exists:
                try:
                    sys_integrity.verify_file_sha256(
                        cand,
                        sel.sha256,
                        max_bytes=DEFAULT_MAX_COMPRESSED_PKG_BYTES,
                        label=f"package {sel.filename}",
                    )
                    verified = True
                except Exception as exc:
                    error = str(exc)
                    all_ready = False
            else:
                error = f"Not staged locally at {cand}"
                all_ready = False
            rec["present"] = exists
            rec["pin_verified"] = verified
            rec["error"] = error
        else:
            rec["present"] = None
            rec["pin_verified"] = None
            rec["error"] = None
            all_ready = False
        pkg_statuses.append(rec)

    effective_profile = (
        "custom" if (selections_override is not None or package_names) else profile
    )

    return {
        "schema_version": 1,
        "generator": "frico_target",
        "license": "MIT",
        "profile": effective_profile,
        "include_dsp_runtime_helper": effective_profile == "default",
        "upstream_pin": dict(UPSTREAM_PIN),
        "sha256sums": sha256sums_status,
        "pkg_dir": str(pkg_dir) if pkg_dir is not None else None,
        "all_inputs_ready": all_ready if pkg_dir is not None else None,
        "selected_packages": pkg_statuses,
        "omitted_upstream_packages": list(OMITTED_UPSTREAM_PACKAGES),
    }


def _classify_omission_reason(sel: PackageSelection, rel_path: str) -> str:
    """Return a concise explanation for why ``rel_path`` was omitted from ``sel``."""
    safety_errs = check_path_safety(rel_path)
    if safety_errs:
        return safety_errs[0]
    prefixed = "/" + rel_path
    if prefixed in sel.omitted_rationale:
        return sel.omitted_rationale[prefixed]
    return f"Not in curated allowlist for {sel.pkgname}"


def stage_pico4_target(
    pkg_dir: Path,
    out_dir: Path,
    *,
    sha256sums_path: Path | None = None,
    profile: str = "default",
    package_names: list[str] | None = None,
    work_dir: Path | None = None,
    validate_xr: bool = True,
    include_standalone_session: bool = False,
    selections_override: list[PackageSelection] | None = None,
    expected_sha256sums_sha256: str | None = None,
    dsp_runtime_path: Path | None = None,
) -> dict[str, Any]:
    """Stage curated, license-cleared PICO 4 adaptation files into a fresh private directory.

    Layout created inside ``out_dir`` (mode 0700):
      - ``<out_dir>/overlay/`` (mode 0755 inside the private 0700 root): plain rootfs-layout
        overlay tree suitable for ``frico_system assemble --overlay-dir <out_dir>/overlay``
        (no rootfs-polluting top-level metadata files; contains
        ``usr/share/frico/pico4-target-manifest.json``).
      - ``<out_dir>/manifest.json`` (mode 0600): complete staging manifest, SHA-256
        digests, license attribution, omitted paths, and XR contract verification result.

    When ``include_standalone_session=True`` (explicit offline opt-in only), also stages
    Frico's MIT-licensed unprivileged standalone Monado (Basalt 6DoF) preflight helper
    and disabled-by-default systemd user unit. Default staging (``False``) omits them.
    """
    _, sys_integrity, sys_vfs = import_frico_system()

    if os.path.islink(pkg_dir) or not pkg_dir.is_dir():
        raise StageError(f"Package directory must be an existing non-symlink directory: {pkg_dir}")

    selections = (
        list(selections_override)
        if selections_override is not None
        else resolve_package_selection(
            profile=profile,
            package_names=package_names,
            include_standalone_session=include_standalone_session,
        )
    )
    effective_profile = (
        "custom" if (selections_override is not None or package_names) else profile
    )
    include_dsp_runtime_helper = effective_profile == "default"

    standalone_helper: bytes | None = None
    if include_standalone_session:
        selected_names = {sel.pkgname for sel in selections}
        missing_for_session = sorted(STANDALONE_REQUIRED_PACKAGES - selected_names)
        if missing_for_session:
            raise StageError(
                "Opt-in standalone Monado (Basalt) session requires packages "
                f"{sorted(STANDALONE_REQUIRED_PACKAGES)}; missing: {missing_for_session}"
            )
        try:
            standalone_helper = load_trusted_standalone_helper()
        except StandaloneAssetError as exc:
            raise StageError(str(exc)) from exc

    dsp_helper_bytes: bytes | None = None
    dsp_helper_sha256: str | None = None
    if include_dsp_runtime_helper:
        missing_for_dsp = sorted(DSP_RUNTIME_REQUIRED_PACKAGES - {sel.pkgname for sel in selections})
        if missing_for_dsp:
            raise StageError(
                "Default profile DSP runtime helper requires packages "
                f"{sorted(DSP_RUNTIME_REQUIRED_PACKAGES)}; missing: {missing_for_dsp}"
            )
    if include_dsp_runtime_helper or include_standalone_session:
        # Both pins are required for new standalone stages; DSP still installs on default only.
        try:
            dsp_helper_bytes, dsp_helper_sha256 = load_trusted_dsp_runtime_payload(
                dsp_runtime_path
            )
        except DspHelperAssetError as exc:
            raise StageError(str(exc)) from exc
    if include_dsp_runtime_helper:
        assert dsp_helper_bytes is not None
        dsp_p_errs = check_path_safety(DSP_RUNTIME_HELPER_REL, allow_dsp_runtime_helper=True)
        if dsp_p_errs:
            raise SafetyPolicyError("; ".join(dsp_p_errs))
        dsp_c_errs = scan_file_content_safety(
            DSP_RUNTIME_HELPER_REL, dsp_helper_bytes, allow_dsp_runtime_helper=True
        )
        if dsp_c_errs:
            raise SafetyPolicyError("; ".join(dsp_c_errs))

    sha256sums_record = _verify_optional_sha256sums(
        sha256sums_path, selections, expected_sha256sums_sha256=expected_sha256sums_sha256
    )

    # Pre-verify every selected local archive before creating out_dir.
    for sel in selections:
        pkg_path = pkg_dir / sel.filename
        if not os.path.lexists(pkg_path):
            raise StageError(f"Required pinned package missing in {pkg_dir}: {sel.filename}")
        try:
            sys_integrity.verify_file_sha256(
                pkg_path,
                sel.sha256,
                max_bytes=DEFAULT_MAX_COMPRESSED_PKG_BYTES,
                label=f"package {sel.filename}",
            )
        except Exception as exc:
            raise StageError(str(exc)) from exc

    # Prepare private scratch directory for VirtualRootFS content-addressed blobs.
    if work_dir is not None:
        if os.path.islink(work_dir):
            raise StageError(f"Refusing symlink work_dir: {work_dir}")
        work_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        scratch_root = Path(tempfile.mkdtemp(prefix="frico-target-work-", dir=str(work_dir)))
    else:
        scratch_root = Path(tempfile.mkdtemp(prefix="frico-target-work-"))
    os.chmod(scratch_root, 0o700)

    root_fd: int | None = None
    out_abs: Path | None = None
    epoch = int(UPSTREAM_PIN["source_date_epoch"])

    try:
        limits = sys_vfs.ResourceLimits(
            max_compressed_pkg_bytes=DEFAULT_MAX_COMPRESSED_PKG_BYTES,
            max_uncompressed_bytes=DEFAULT_MAX_UNCOMPRESSED_BYTES,
            max_file_bytes=DEFAULT_MAX_FILE_BYTES,
            max_entries=DEFAULT_MAX_ENTRIES,
        )
        blob_dir = scratch_root / "blobs"
        blob_dir.mkdir(mode=0o700)

        # Ingest each verified package independently through frico_system.vfs.VirtualRootFS.
        staged_candidates: dict[str, dict[str, Any]] = {}
        pkg_records: list[dict[str, Any]] = []
        omitted_entries: list[dict[str, str]] = []
        skipped_install_scripts: list[str] = []
        unexecuted_alpm_hooks: list[str] = []
        elf_counts: dict[str, int] = {}

        for sel in selections:
            pkg_path = pkg_dir / sel.filename
            vfs = sys_vfs.VirtualRootFS(
                blob_dir=blob_dir,
                layout="usr-merge",
                source_date_epoch=epoch,
                limits=limits,
                allow_suid=False,
                license_policy="foss-only",
                allowed_arches=frozenset({"aarch64", "any"}),
                ensure_runtime_dirs=False,
            )
            pin_src = "catalog+SHA256SUMS" if sha256sums_record else "catalog"
            try:
                rec = vfs.add_arch_package(
                    pkg_path,
                    sel.sha256,
                    pin_source=pin_src,
                    allow_override=False,
                )
            except Exception as exc:
                raise StageError(f"Failed confined ingestion of {sel.filename}: {exc}") from exc

            if rec.pkgname != sel.pkgname:
                raise StageError(
                    f"Package {sel.filename} declares .PKGINFO pkgname={rec.pkgname!r}, expected {sel.pkgname!r}"
                )
            skipped_install_scripts.extend(vfs.skipped_install_scripts)
            unexecuted_alpm_hooks.extend(vfs.unexecuted_alpm_hooks)

            pkg_staged_paths: set[str] = set()
            pkg_omitted_count = 0

            for rel_path in sorted(vfs.entries):
                entry = vfs.entries[rel_path]
                if entry.kind == "dir":
                    continue  # Directories are materialized implicitly for staged files/symlinks

                if not sel.is_path_allowed(rel_path):
                    pkg_omitted_count += 1
                    omitted_entries.append(
                        {
                            "package": sel.pkgname,
                            "path": "/" + rel_path,
                            "kind": entry.kind,
                            "reason": _classify_omission_reason(sel, rel_path),
                        }
                    )
                    continue

                # Defense-in-depth safety check on every allowlisted candidate
                path_violations = check_path_safety(rel_path)
                if path_violations:
                    raise SafetyPolicyError("; ".join(path_violations))

                # Resolve hardlinks cleanly to their verified target blob
                eff_kind = entry.kind
                eff_mode = entry.mode
                eff_size = entry.size
                eff_sha = entry.sha256
                eff_blob = entry.content_path
                eff_linkname = entry.linkname
                eff_elf = entry.elf_info

                if eff_kind == "hardlink":
                    if not entry.linkname or entry.linkname not in vfs.entries:
                        raise StageError(
                            f"Unresolved hardlink /{rel_path} -> {entry.linkname!r} in {sel.filename}"
                        )
                    tgt = vfs.entries[entry.linkname]
                    if tgt.kind != "file" or tgt.content_path is None or tgt.sha256 is None:
                        raise StageError(
                            f"Hardlink /{rel_path} does not target a regular file in {sel.filename}"
                        )
                    eff_kind = "file"
                    eff_mode = tgt.mode
                    eff_size = tgt.size
                    eff_sha = tgt.sha256
                    eff_blob = tgt.content_path
                    eff_linkname = None
                    eff_elf = tgt.elf_info

                mode_violations = check_entry_mode_and_kind(rel_path, eff_kind, eff_mode)
                if mode_violations:
                    raise SafetyPolicyError("; ".join(mode_violations))

                clean_mode = sanitize_staged_mode(eff_kind, eff_mode)

                if eff_kind == "file":
                    if eff_blob is None or eff_sha is None:
                        raise StageError(f"Missing backing blob for /{rel_path} in {sel.filename}")
                    # Enforce aarch64-only ELFs in the staged PICO 4 overlay
                    if eff_elf is not None:
                        arch = str(eff_elf.get("arch", "unknown"))
                        if arch != "aarch64":
                            raise SafetyPolicyError(
                                f"/{rel_path} is a non-aarch64 ELF ({arch}); only aarch64 ELFs are allowed"
                            )
                        elf_counts[arch] = elf_counts.get(arch, 0) + 1

                    # Run content safety scanner on non-binary payloads (bounded read)
                    if eff_size <= 2 * 1024 * 1024:
                        in_fd = os.open(eff_blob, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                        try:
                            with os.fdopen(in_fd, "rb", closefd=False) as bf:
                                raw_data = bf.read(eff_size + 1)
                        finally:
                            os.close(in_fd)
                        content_violations = scan_file_content_safety(rel_path, raw_data)
                        if content_violations:
                            raise SafetyPolicyError("; ".join(content_violations))
                elif eff_kind == "symlink":
                    if not eff_linkname:
                        raise StageError(f"Empty symlink target on /{rel_path} in {sel.filename}")
                    # Re-verify symlink target stays confined inside virtual rootfs
                    sys_vfs.resolve_virtual_symlink(rel_path, eff_linkname)

                if rel_path in staged_candidates:
                    prev_pkg = staged_candidates[rel_path]["source_package"]
                    raise StageError(
                        f"Cross-package path collision at /{rel_path}: {prev_pkg!r} vs {sel.pkgname!r}"
                    )

                staged_candidates[rel_path] = {
                    "relative_path": rel_path,
                    "kind": eff_kind,
                    "mode": clean_mode,
                    "size_bytes": eff_size,
                    "sha256": eff_sha,
                    "linkname": eff_linkname,
                    "blob_path": eff_blob,
                    "source_package": sel.pkgname,
                    "source_filename": sel.filename,
                    "license": ", ".join(rec.licenses),
                    "elf_arch": eff_elf.get("arch") if eff_elf else None,
                }
                pkg_staged_paths.add(rel_path)

            missing_required = [p for p in sel.required_paths if p not in pkg_staged_paths]
            if missing_required:
                raise StageError(
                    f"Package {sel.filename} missing required curated paths: "
                    + ", ".join("/" + p for p in missing_required)
                )

            pkg_meta: dict[str, Any] = {
                "pkgname": rec.pkgname,
                "pkgver": rec.pkgver,
                "filename": sel.filename,
                "sha256": rec.sha256,
                "pin_source": pin_src,
                "arch": rec.arch,
                "licenses": rec.licenses,
                "subsystem": sel.subsystem,
                "repo_layer": sel.repo_layer,
                "staged_entry_count": len(pkg_staged_paths),
                "omitted_entry_count": pkg_omitted_count,
                "has_install_script": rec.has_install_script,
                "alpm_hooks_skipped": rec.alpm_hooks,
            }
            if sel.source_tarball is not None:
                pkg_meta["copyleft_source"] = {
                    "filename": sel.source_tarball,
                    "sha256": sel.source_tarball_sha256,
                    "url": sel.source_tarball_url,
                }
            pkg_records.append(pkg_meta)

        # Create fresh private 0700 output root and mode-0755 overlay/ subdirectory
        # (fchmod ensures public traversal inside the private 0700 root even under umask 077).
        root_fd, out_abs = create_confined_fresh_root(out_dir)
        os.mkdir("overlay", 0o755, dir_fd=root_fd)
        overlay_fd = os.open(
            "overlay",
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
            dir_fd=root_fd,
        )
        os.fchmod(overlay_fd, 0o755)
        created_dirs: set[str] = set()
        staged_file_records: list[dict[str, Any]] = []

        try:
            for rel_path in sorted(staged_candidates):
                cand = staged_candidates[rel_path]
                if cand["kind"] == "file":
                    _copy_confined_blob(
                        overlay_fd,
                        rel_path,
                        cand["blob_path"],
                        mode=cand["mode"],
                        mtime=epoch,
                        expected_sha256=cand["sha256"],
                        expected_size=cand["size_bytes"],
                        created_dirs=created_dirs,
                    )
                    staged_file_records.append(
                        {
                            "relative_path": rel_path,
                            "kind": "file",
                            "mode": f"{cand['mode']:04o}",
                            "size_bytes": cand["size_bytes"],
                            "sha256": cand["sha256"],
                            "source_package": cand["source_package"],
                            "license": cand["license"],
                            "elf_arch": cand["elf_arch"],
                        }
                    )
                elif cand["kind"] == "symlink":
                    _create_confined_symlink(
                        overlay_fd,
                        rel_path,
                        cand["linkname"],
                        mtime=epoch,
                        created_dirs=created_dirs,
                    )
                    staged_file_records.append(
                        {
                            "relative_path": rel_path,
                            "kind": "symlink",
                            "mode": "0777",
                            "size_bytes": len(cand["linkname"].encode("utf-8")),
                            "linkname": cand["linkname"],
                            "source_package": cand["source_package"],
                            "license": cand["license"],
                            "elf_arch": None,
                        }
                    )

            # Manual, disabled-by-default MIT DSP/SLPI/ADSP helper for complete default PICO 4 overlays
            if include_dsp_runtime_helper:
                assert dsp_helper_bytes is not None and dsp_helper_sha256 is not None
                staged_by_rel = {r["relative_path"]: r for r in staged_file_records}
                for req_rel, req_mode, req_pkg in DSP_RUNTIME_REQUIRED_FILES:
                    rec = staged_by_rel.get(req_rel)
                    if (
                        rec is None
                        or rec.get("kind") != "file"
                        or rec.get("mode") != req_mode
                        or rec.get("source_package") != req_pkg
                    ):
                        raise StageError(
                            f"Default profile DSP runtime helper requires mode-{req_mode} /{req_rel} staged from {req_pkg}"
                        )
                if DSP_RUNTIME_HELPER_REL in staged_by_rel:
                    raise SafetyPolicyError(
                        f"/{DSP_RUNTIME_HELPER_REL} collided with an upstream package entry"
                    )
                _write_confined_file_bytes(
                    overlay_fd,
                    DSP_RUNTIME_HELPER_REL,
                    dsp_helper_bytes,
                    mode=DSP_RUNTIME_HELPER_MODE,
                    mtime=epoch,
                    created_dirs=created_dirs,
                )
                staged_file_records.append(
                    {
                        "relative_path": DSP_RUNTIME_HELPER_REL,
                        "kind": "file",
                        "mode": DSP_RUNTIME_HELPER_MODE_STR,
                        "size_bytes": len(dsp_helper_bytes),
                        "sha256": dsp_helper_sha256,
                        "source_package": "frico_target",
                        "license": "MIT",
                        "elf_arch": DSP_RUNTIME_ELF.elf_arch,
                    }
                )
                elf_counts["aarch64"] = elf_counts.get("aarch64", 0) + 1

            # Opt-in MIT standalone open Monado (Basalt) user session assets (disabled by default)
            if standalone_helper is not None:
                staged_by_rel = {r["relative_path"]: r for r in staged_file_records}
                for req_pwr in STANDALONE_REQUIRED_POWER_FILES:
                    rec = staged_by_rel.get(req_pwr)
                    if (
                        rec is None
                        or rec.get("kind") != "file"
                        or rec.get("mode") != "0755"
                        or rec.get("source_package") != "pico4-power"
                    ):
                        raise StageError(
                            f"Opt-in standalone session requires executable /{req_pwr} staged from pico4-power"
                        )

                standalone_assets: tuple[tuple[str, bytes, int], ...] = (
                    (STANDALONE_HELPER_REL, standalone_helper, 0o755),
                    (STANDALONE_UNIT_REL, render_standalone_user_unit().encode("utf-8"), 0o644),
                )
                for rel_path, raw_bytes, file_mode in standalone_assets:
                    p_errs = check_path_safety(rel_path, allow_opt_in_standalone_session=True)
                    if p_errs:
                        raise SafetyPolicyError("; ".join(p_errs))
                    c_errs = scan_file_content_safety(
                        rel_path, raw_bytes, allow_opt_in_standalone_session=True
                    )
                    if c_errs:
                        raise SafetyPolicyError("; ".join(c_errs))
                    _write_confined_file_bytes(
                        overlay_fd,
                        rel_path,
                        raw_bytes,
                        mode=file_mode,
                        mtime=epoch,
                        created_dirs=created_dirs,
                    )
                    staged_file_records.append(
                        {
                            "relative_path": rel_path,
                            "kind": "file",
                            "mode": f"{file_mode:04o}",
                            "size_bytes": len(raw_bytes),
                            "sha256": hashlib.sha256(raw_bytes).hexdigest(),
                            "source_package": "frico_target",
                            "license": "MIT",
                            "elf_arch": (
                                STANDALONE_RUST.elf_arch
                                if rel_path == STANDALONE_HELPER_REL
                                else None
                            ),
                        }
                    )
                elf_counts["aarch64"] = elf_counts.get("aarch64", 0) + 1

            # Write concise MIT provenance file inside overlay at /usr/share/frico/pico4-target-manifest.json
            in_overlay_payload: dict[str, Any] = {
                "schema_version": 1,
                "generator": "frico_target",
                "frico_license": "MIT",
                "target_device": UPSTREAM_PIN["target_hardware"]["device"],
                "dt_compatible": UPSTREAM_PIN["target_hardware"]["dt_compatible"],
                "boot_ready": False,
                "flashable_image": False,
                "upstream_pin": {
                    "repository": UPSTREAM_PIN["repository"],
                    "tag": UPSTREAM_PIN["tag"],
                    "commit": UPSTREAM_PIN["commit"],
                    "sha256sums_sha256": UPSTREAM_PIN["sha256sums_sha256"],
                },
                "packages": pkg_records,
                "notice": (
                    "Curated license-cleared FOSS PICO 4 adaptation overlay staged by Frico. "
                    "Contains no proprietary firmware, Steam Client/SteamVR, authentication, "
                    "autologin, credentials, permission grants, or auto-started privileged services."
                ),
            }
            if include_dsp_runtime_helper:
                assert dsp_helper_sha256 is not None
                in_overlay_payload["dsp_runtime_helper"] = build_dsp_runtime_helper_metadata(
                    dsp_helper_sha256
                )
            if include_standalone_session:
                in_overlay_payload["standalone_session"] = {
                    "opt_in": True,
                    "enabled_by_default": False,
                    "slam_backend": "basalt",
                    "helper": "/" + STANDALONE_HELPER_REL,
                    "user_unit": "/" + STANDALONE_UNIT_REL,
                }
            in_overlay_bytes = (json.dumps(in_overlay_payload, indent=2, sort_keys=True) + "\n").encode(
                "utf-8"
            )
            _write_confined_file_bytes(
                overlay_fd,
                IN_OVERLAY_MANIFEST_REL,
                in_overlay_bytes,
                mode=0o644,
                mtime=epoch,
                created_dirs=created_dirs,
            )
            staged_file_records.append(
                {
                    "relative_path": IN_OVERLAY_MANIFEST_REL,
                    "kind": "file",
                    "mode": "0644",
                    "size_bytes": len(in_overlay_bytes),
                    "sha256": hashlib.sha256(in_overlay_bytes).hexdigest(),
                    "source_package": "frico_target",
                    "license": "MIT",
                    "elf_arch": None,
                }
            )
            staged_file_records.sort(key=lambda r: r["relative_path"])
        finally:
            os.close(overlay_fd)

        overlay_path = out_abs / "overlay"
        _clamp_dir_mtimes(overlay_path, created_dirs, epoch)

        # Validate OpenVR/SteamVR contract files using sibling xr/ validator when present
        xr_validation = (
            validate_staged_xr_contract(overlay_path)
            if validate_xr
            else {
                "checked": False,
                "passed": True,
                "validator": "xr/bridge/validate_steamvr_contract.py",
                "checked_files": {},
                "errors": [],
                "note": "Validation skipped by caller.",
            }
        )
        if validate_xr and not xr_validation["passed"]:
            raise StageError(
                "Staged OpenVR/SteamVR contract validation failed: "
                + "; ".join(xr_validation["errors"])
            )

        tree_sha256 = compute_overlay_tree_sha256(staged_file_records)

        manifest: dict[str, Any] = {
            "schema_version": 1,
            "generator": "frico_target",
            "frico_license": "MIT",
            "profile": effective_profile,
            "include_standalone_session": bool(include_standalone_session),
            "include_dsp_runtime_helper": bool(include_dsp_runtime_helper),
            **(
                {"dsp_runtime_helper": build_dsp_runtime_helper_metadata(dsp_helper_sha256)}
                if include_dsp_runtime_helper and dsp_helper_sha256 is not None
                else {}
            ),
            "boot_ready": False,
            "flashable_image": False,
            "output_dir": str(out_abs),
            "overlay_dir": str(overlay_path),
            "overlay_tree_sha256": tree_sha256,
            "source_date_epoch": epoch,
            "system_handoff_interface": {
                "consumer": "frico_system (system/src/frico_system)",
                "overlay_arg": str(overlay_path),
                "target_prefix": "",
                "layout": "usr-merge",
                "example_command": (
                    f"PYTHONPATH=system/src python3 -m frico_system assemble "
                    f"--base-dir <OWNER_ARM64_BASE> --overlay-dir {overlay_path} "
                    f"--output <PRIVATE_OUTPUT_EXT4>"
                ),
            },
            "upstream_pin": dict(UPSTREAM_PIN),
            "sha256sums": sha256sums_record,
            "packages": pkg_records,
            "elf_summary": {
                "counts_by_arch": elf_counts,
                "foreign_arch_elfs": [],
            },
            "staged_entry_count": len(staged_file_records),
            "omitted_entry_count": len(omitted_entries),
            "staged_files": staged_file_records,
            "omitted_entries": omitted_entries,
            "omitted_upstream_packages": list(OMITTED_UPSTREAM_PACKAGES),
            "skipped_install_scripts": skipped_install_scripts,
            "unexecuted_alpm_hooks": unexecuted_alpm_hooks,
            "xr_contract_validation": xr_validation,
            "owner_prerequisites": {
                "firmware": list(FIRMWARE_PREREQUISITES),
                "persist": list(PERSIST_PREREQUISITES),
                "native_session_conditions": list(NATIVE_SESSION_CONDITIONS),
            },
        }

        manifest_bytes = (json.dumps(manifest, indent=2) + "\n").encode("utf-8")
        _write_confined_file_bytes(
            root_fd,
            "manifest.json",
            manifest_bytes,
            mode=0o600,
            mtime=epoch,
        )
        return manifest
    except BaseException:
        if root_fd is not None:
            try:
                os.close(root_fd)
            except OSError:
                pass
            root_fd = None
        if out_abs is not None and out_abs.exists():
            shutil.rmtree(out_abs, ignore_errors=True)
        raise
    finally:
        if root_fd is not None:
            try:
                os.close(root_fd)
            except OSError:
                pass
        shutil.rmtree(scratch_root, ignore_errors=True)
