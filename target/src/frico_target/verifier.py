# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Strictly read-only verifier for a staged PICO 4 target overlay directory.

Validates internal manifest schema coherence, embedded provenance consistency,
declared profile completeness, directory/file permissions (including public
0755 traversal inside the private 0700 root), safety policy compliance, and
OpenVR/SteamVR contract integrity without ever following symlinks or executing
staged code.

Distinguishes self-supplied manifest consistency from upstream release
authenticity: verifying an already-staged directory proves that ``overlay/``
matches its manifest and passes safety/profile/XR checks, NOT cryptographic
origin authenticity of individual unpacked bytes unless re-staged from
independently verified ``.pkg.tar.zst`` archives and ``SHA256SUMS`` (or matched
against an independently trusted tree/manifest SHA-256 pin).
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from ._imports import import_frico_system
from .catalog import CURATED_BY_NAME, PROFILES, UPSTREAM_PIN
from .dsp_helper_asset import (
    DSP_RUNTIME_HELPER_MODE_STR,
    DSP_RUNTIME_HELPER_REL,
    DSP_RUNTIME_REQUIRED_FILES,
    DSP_RUNTIME_REQUIRED_PACKAGES,
    DspHelperAssetError,
    load_trusted_dsp_runtime_payload,
)
from .safety import (
    check_entry_mode_and_kind,
    check_overlay_dir_mode,
    check_path_safety,
    scan_file_content_safety,
)
from .stager import (
    IN_OVERLAY_MANIFEST_REL,
    compute_overlay_tree_sha256,
    validate_staged_xr_contract,
)
from .standalone_session import (
    STANDALONE_HELPER_REL,
    STANDALONE_REQUIRED_PACKAGES,
    STANDALONE_REQUIRED_POWER_FILES,
    STANDALONE_SESSION_PATHS,
    STANDALONE_UNIT_REL,
)

MAX_MANIFEST_BYTES = 8 * 1024 * 1024
MAX_STAGED_FILE_BYTES = 64 * 1024 * 1024
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_MODE_RE = re.compile(r"^[0-7]{4}$")
_VALID_PROFILES = frozenset(set(PROFILES) | {"custom"})
_VALID_FILE_MODES = frozenset({"0644", "0755"})

_AUTHENTICITY_NOTE_SELF = (
    "Matching a self-supplied manifest.json proves internal overlay/manifest coherence, "
    "safety policy compliance, profile completeness, and XR contract consistency; it does "
    "NOT independently prove upstream release authenticity of unpacked bytes without "
    "re-staging from SHA-256-verified .pkg.tar.zst archives + SHA256SUMS or matching an "
    "independently trusted manifest/tree SHA-256 pin."
)
_AUTHENTICITY_NOTE_PINNED = (
    "Overlay matched a caller-supplied expected SHA-256 pin plus schema, safety, profile, "
    "and XR checks; upstream binary origin still rests on the pin's provenance (staging "
    "from verified .pkg.tar.zst archives + SHA256SUMS)."
)


class VerifyError(ValueError):
    """Raised when a staged target directory cannot be safely opened for verification."""


def _is_strict_int(val: Any) -> bool:
    return type(val) is int


def _is_nonempty_str(val: Any) -> bool:
    return isinstance(val, str) and bool(val.strip())


def _is_sha256(val: Any) -> bool:
    return isinstance(val, str) and bool(_SHA256_RE.match(val))


def _is_canonical_rel_path(val: Any) -> bool:
    if not isinstance(val, str) or not val or val.startswith("/") or val.endswith("/") or "\x00" in val:
        return False
    parts = val.split("/")
    return not any(p in ("", ".", "..") for p in parts)


def _read_bytes_from_fd_bounded(
    fd: int,
    label: str,
    max_bytes: int,
) -> tuple[bytes | None, str | None]:
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, f"not a regular file: {label}"
        if st.st_size > max_bytes:
            return None, f"{label} exceeds size limit ({st.st_size} > {max_bytes} bytes)"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, f"{label} exceeded size limit while reading"
            chunks.append(chunk)
        return b"".join(chunks), None
    except OSError as exc:
        return None, f"cannot read {label}: {exc}"


def _read_json_confined_from_dir_fd(
    root_fd: int,
    rel_path: str,
    max_bytes: int,
) -> tuple[Any | None, str | None]:
    """Read a JSON regular file strictly beneath ``root_fd`` without following any symlinks."""
    if not _is_canonical_rel_path(rel_path):
        return None, f"non-canonical relative path: {rel_path!r}"
    parts = rel_path.split("/")
    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)

    opened_fds: list[int] = []
    cur_fd = root_fd
    try:
        for seg in parts[:-1]:
            try:
                nxt_fd = os.open(seg, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                return None, f"refused or missing intermediate directory {seg!r} for /{rel_path}: {exc}"
            opened_fds.append(nxt_fd)
            cur_fd = nxt_fd

        try:
            leaf_fd = os.open(parts[-1], file_flags, dir_fd=cur_fd)
        except OSError as exc:
            return None, f"missing, non-regular, or symlinked file /{rel_path}: {exc}"
        opened_fds.append(leaf_fd)
        raw, err = _read_bytes_from_fd_bounded(leaf_fd, f"/{rel_path}", max_bytes)
        if err is not None or raw is None:
            return None, err
    finally:
        for fd in reversed(opened_fds):
            os.close(fd)

    try:
        return json.loads(raw.decode("utf-8")), None
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, f"invalid UTF-8/JSON in /{rel_path}: {exc}"


def _hash_and_read_from_dir_fd(
    parent_fd: int,
    name: str,
    *,
    max_bytes: int,
    capture_limit: int,
) -> tuple[str, int, bytes | None, int]:
    """Open regular file ``name`` in ``parent_fd`` without following symlinks and hash it."""
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(name, file_flags, dir_fd=parent_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"{name!r} is not a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{name!r} exceeds size limit ({st.st_size} > {max_bytes} bytes)")
        h = hashlib.sha256()
        total = 0
        captured: list[bytes] | None = [] if st.st_size <= capture_limit else None
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"{name!r} exceeded size limit while reading")
            h.update(chunk)
            if captured is not None:
                if total <= capture_limit:
                    captured.append(chunk)
                else:
                    captured = None
        return h.hexdigest(), total, (b"".join(captured) if captured is not None else None), st.st_mode
    finally:
        os.close(fd)


def _validate_dsp_helper_metadata(
    meta: Any,
    label: str,
    *,
    expected_sha256: str | None = None,
) -> list[str]:
    if not isinstance(meta, dict):
        return [f"{label}: dsp_runtime_helper must be an object"]
    errs: list[str] = []
    if meta.get("manual_only") is not True:
        errs.append(f"{label}: dsp_runtime_helper.manual_only must be true")
    if meta.get("enabled_by_default") is not False:
        errs.append(f"{label}: dsp_runtime_helper.enabled_by_default must be false")
    if meta.get("services_activated") is not False:
        errs.append(f"{label}: dsp_runtime_helper.services_activated must be false")
    if meta.get("helper") != "/" + DSP_RUNTIME_HELPER_REL:
        errs.append(f"{label}: dsp_runtime_helper.helper must be '/{DSP_RUNTIME_HELPER_REL}'")
    if meta.get("mode") != DSP_RUNTIME_HELPER_MODE_STR:
        errs.append(f"{label}: dsp_runtime_helper.mode must be {DSP_RUNTIME_HELPER_MODE_STR!r}")
    sha = meta.get("sha256")
    if not _is_sha256(sha):
        errs.append(f"{label}: dsp_runtime_helper.sha256 must be 64 lowercase hex chars")
    elif expected_sha256 is not None and sha != expected_sha256:
        errs.append(
            f"{label}: dsp_runtime_helper.sha256 mismatch ({sha} != {expected_sha256})"
        )
    return errs


def _validate_manifest_schema(
    manifest: Any,
    *,
    sys_contract: Any,
) -> tuple[
    list[str],
    str | None,
    bool,
    bool,
    dict[str, dict[str, Any]],
    dict[str, dict[str, Any]],
    list[dict[str, Any]],
]:
    """Validate outer manifest.json strictly without unhandled KeyError/AttributeError/TypeError."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["manifest.json: root JSON value must be an object"], None, False, False, {}, {}, []

    if manifest.get("schema_version") != 1 or not _is_strict_int(manifest.get("schema_version")):
        errors.append(
            f"manifest.json: schema_version must be integer 1, got {manifest.get('schema_version')!r}"
        )
    if manifest.get("generator") != "frico_target":
        errors.append(
            f"manifest.json: generator must be 'frico_target', got {manifest.get('generator')!r}"
        )
    if manifest.get("frico_license") != "MIT":
        errors.append(
            f"manifest.json: frico_license must be 'MIT', got {manifest.get('frico_license')!r}"
        )
    if manifest.get("boot_ready") is not False:
        errors.append(f"manifest.json: boot_ready must be false, got {manifest.get('boot_ready')!r}")
    if manifest.get("flashable_image") is not False:
        errors.append(
            f"manifest.json: flashable_image must be false, got {manifest.get('flashable_image')!r}"
        )

    profile = manifest.get("profile")
    if not isinstance(profile, str) or profile not in _VALID_PROFILES:
        errors.append(
            f"manifest.json: profile must be one of {sorted(_VALID_PROFILES)}, got {profile!r}"
        )
        profile = None

    raw_inc_session = manifest.get("include_standalone_session", False)
    if not isinstance(raw_inc_session, bool):
        errors.append(
            f"manifest.json: include_standalone_session must be boolean, got {raw_inc_session!r}"
        )
        include_standalone_session = False
    else:
        include_standalone_session = raw_inc_session

    has_dsp_flag = "include_dsp_runtime_helper" in manifest
    has_dsp_meta = "dsp_runtime_helper" in manifest
    if has_dsp_flag:
        raw_inc_dsp = manifest.get("include_dsp_runtime_helper")
        if not isinstance(raw_inc_dsp, bool):
            errors.append(
                f"manifest.json: include_dsp_runtime_helper must be boolean, got {raw_inc_dsp!r}"
            )
            include_dsp_runtime_helper = False
        else:
            include_dsp_runtime_helper = raw_inc_dsp
            if profile == "default" and raw_inc_dsp is False:
                errors.append(
                    "manifest.json: profile 'default' explicitly declares include_dsp_runtime_helper=false "
                    "(omitted key is permitted only for genuine legacy pre-helper stages)"
                )
    else:
        include_dsp_runtime_helper = False

    if include_dsp_runtime_helper and profile != "default":
        errors.append(
            f"manifest.json: include_dsp_runtime_helper=true is only permitted for profile 'default', got {profile!r}"
        )

    # Upstream pin validation
    upin = manifest.get("upstream_pin")
    if not isinstance(upin, dict):
        errors.append("manifest.json: upstream_pin must be an object")
    else:
        for key in ("repository", "tag", "commit"):
            if not _is_nonempty_str(upin.get(key)):
                errors.append(f"manifest.json: upstream_pin.{key} must be a non-empty string")
        if not _is_sha256(upin.get("sha256sums_sha256")):
            errors.append("manifest.json: upstream_pin.sha256sums_sha256 must be 64 lowercase hex chars")
        if profile in PROFILES:
            for key in ("repository", "tag", "commit", "sha256sums_sha256"):
                if upin.get(key) != UPSTREAM_PIN[key]:
                    errors.append(
                        f"manifest.json: declared profile {profile!r} upstream_pin.{key}="
                        f"{upin.get(key)!r} does not match pinned {UPSTREAM_PIN[key]!r}"
                    )

    # Packages list validation
    raw_pkgs = manifest.get("packages")
    declared_pkgs: dict[str, dict[str, Any]] = {}
    if not isinstance(raw_pkgs, list) or not raw_pkgs:
        errors.append("manifest.json: packages must be a non-empty list")
    else:
        for idx, pkg in enumerate(raw_pkgs):
            if not isinstance(pkg, dict):
                errors.append(f"manifest.json: packages[{idx}] must be an object")
                continue
            pkgname = pkg.get("pkgname")
            pkgver = pkg.get("pkgver")
            filename = pkg.get("filename")
            sha256 = pkg.get("sha256")
            arch = pkg.get("arch")
            licenses = pkg.get("licenses")
            staged_cnt = pkg.get("staged_entry_count")

            if not _is_nonempty_str(pkgname):
                errors.append(f"manifest.json: packages[{idx}].pkgname must be a non-empty string")
                continue
            if pkgname in declared_pkgs:
                errors.append(f"manifest.json: duplicate package record {pkgname!r}")
                continue
            if not _is_nonempty_str(pkgver):
                errors.append(f"manifest.json: package {pkgname!r} missing valid pkgver")
            if not _is_nonempty_str(filename) or "/" in str(filename) or "\\" in str(filename):
                errors.append(f"manifest.json: package {pkgname!r} has invalid filename {filename!r}")
            if not _is_sha256(sha256):
                errors.append(f"manifest.json: package {pkgname!r} has invalid sha256 {sha256!r}")
            if arch not in ("aarch64", "any"):
                errors.append(f"manifest.json: package {pkgname!r} has disallowed arch {arch!r}")
            if not isinstance(licenses, list) or not licenses or not all(_is_nonempty_str(x) for x in licenses):
                errors.append(f"manifest.json: package {pkgname!r} must declare non-empty licenses list")
            else:
                lic_viols = sys_contract.validate_package_license_policy(
                    pkgname, licenses, policy="foss-only"
                )
                for v in lic_viols:
                    errors.append(f"manifest.json: {v}")
            if not _is_strict_int(staged_cnt) or staged_cnt < 1:
                errors.append(
                    f"manifest.json: package {pkgname!r} staged_entry_count must be integer >= 1, got {staged_cnt!r}"
                )
            declared_pkgs[pkgname] = pkg

    # Staged files validation
    raw_staged = manifest.get("staged_files")
    expected_by_path: dict[str, dict[str, Any]] = {}
    valid_staged_records: list[dict[str, Any]] = []
    allowed_frico_paths = {IN_OVERLAY_MANIFEST_REL} | (
        set(STANDALONE_SESSION_PATHS) if include_standalone_session else set()
    )
    if include_dsp_runtime_helper and profile == "default":
        allowed_frico_paths.add(DSP_RUNTIME_HELPER_REL)

    if not isinstance(raw_staged, list) or not raw_staged:
        errors.append("manifest.json: staged_files must be a non-empty list")
    else:
        prev_rel: str | None = None
        for idx, item in enumerate(raw_staged):
            if not isinstance(item, dict):
                errors.append(f"manifest.json: staged_files[{idx}] must be an object, got {type(item).__name__}")
                continue
            rel = item.get("relative_path")
            kind = item.get("kind")
            mode = item.get("mode")
            size_bytes = item.get("size_bytes")
            src_pkg = item.get("source_package")
            lic = item.get("license")

            if not _is_canonical_rel_path(rel):
                errors.append(f"manifest.json: staged_files[{idx}].relative_path is not canonical: {rel!r}")
                continue
            if rel in expected_by_path:
                errors.append(f"manifest.json: duplicate staged_files entry /{rel}")
                continue
            if prev_rel is not None and rel < prev_rel:
                errors.append(f"manifest.json: staged_files is not canonically sorted near /{rel}")
            prev_rel = rel

            entry_ok = True
            if kind not in ("file", "symlink"):
                errors.append(f"manifest.json: /{rel} has invalid kind {kind!r} (expected 'file' or 'symlink')")
                entry_ok = False
            if not isinstance(mode, str) or not _MODE_RE.match(mode):
                errors.append(f"manifest.json: /{rel} has invalid octal mode {mode!r}")
                entry_ok = False
            elif kind == "symlink" and mode != "0777":
                errors.append(f"manifest.json: symlink /{rel} must declare mode '0777', got {mode!r}")
                entry_ok = False
            elif kind == "file" and mode not in _VALID_FILE_MODES:
                errors.append(
                    f"manifest.json: regular file /{rel} must declare mode in {sorted(_VALID_FILE_MODES)}, got {mode!r}"
                )
                entry_ok = False

            if not _is_strict_int(size_bytes) or size_bytes < 0:
                errors.append(f"manifest.json: /{rel} size_bytes must be non-negative integer, got {size_bytes!r}")
                entry_ok = False

            if not _is_nonempty_str(src_pkg):
                errors.append(f"manifest.json: /{rel} missing valid source_package")
                entry_ok = False
            elif src_pkg == "frico_target":
                if rel not in allowed_frico_paths:
                    errors.append(
                        f"manifest.json: /{rel} declares source_package='frico_target' outside permitted Frico paths"
                    )
                    entry_ok = False
                if lic != "MIT":
                    errors.append(f"manifest.json: Frico file /{rel} must declare license 'MIT', got {lic!r}")
                    entry_ok = False
            elif src_pkg not in declared_pkgs:
                errors.append(
                    f"manifest.json: /{rel} references undeclared source_package {src_pkg!r}"
                )
                entry_ok = False

            if not _is_nonempty_str(lic):
                errors.append(f"manifest.json: /{rel} missing valid license string")
                entry_ok = False

            if kind == "file":
                if not _is_sha256(item.get("sha256")):
                    errors.append(f"manifest.json: file /{rel} missing valid 64-hex sha256")
                    entry_ok = False
                if item.get("linkname") is not None:
                    errors.append(f"manifest.json: regular file /{rel} must not declare linkname")
                    entry_ok = False
            elif kind == "symlink":
                linkname = item.get("linkname")
                if not isinstance(linkname, str) or not linkname or "\x00" in linkname:
                    errors.append(f"manifest.json: symlink /{rel} missing valid linkname")
                    entry_ok = False
                if item.get("sha256") is not None:
                    errors.append(f"manifest.json: symlink /{rel} must not declare sha256")
                    entry_ok = False

            expected_by_path[rel] = item
            if entry_ok:
                valid_staged_records.append(item)

    # Staged entry count coherence
    declared_count = manifest.get("staged_entry_count")
    if not _is_strict_int(declared_count) or declared_count < 1:
        errors.append(f"manifest.json: staged_entry_count must be integer >= 1, got {declared_count!r}")
    elif isinstance(raw_staged, list) and declared_count != len(raw_staged):
        errors.append(
            f"manifest.json: staged_entry_count ({declared_count}) != len(staged_files) ({len(raw_staged)})"
        )

    # Per-package staged counts coherence
    counts_by_pkg: dict[str, int] = {}
    for rec in valid_staged_records:
        sp = rec["source_package"]
        counts_by_pkg[sp] = counts_by_pkg.get(sp, 0) + 1
    for pkgname, pkg in declared_pkgs.items():
        actual_pkg_cnt = counts_by_pkg.get(pkgname, 0)
        exp_pkg_cnt = pkg.get("staged_entry_count")
        if _is_strict_int(exp_pkg_cnt) and actual_pkg_cnt != exp_pkg_cnt:
            errors.append(
                f"manifest.json: package {pkgname!r} declares staged_entry_count={exp_pkg_cnt}, "
                f"but staged_files has {actual_pkg_cnt} entries for it"
            )

    # Declared profile completeness & curated pin verification
    if profile in PROFILES:
        expected_pkg_names = set(PROFILES[profile])
        if include_standalone_session:
            expected_pkg_names |= set(STANDALONE_REQUIRED_PACKAGES)
        actual_pkg_names = set(declared_pkgs)
        if actual_pkg_names != expected_pkg_names:
            missing_p = sorted(expected_pkg_names - actual_pkg_names)
            extra_p = sorted(actual_pkg_names - expected_pkg_names)
            if missing_p:
                errors.append(f"manifest.json: profile {profile!r} missing required packages: {missing_p}")
            if extra_p:
                errors.append(f"manifest.json: profile {profile!r} has unexpected packages: {extra_p}")

        for pkgname in sorted(expected_pkg_names & actual_pkg_names):
            cur = CURATED_BY_NAME[pkgname]
            rec = declared_pkgs[pkgname]
            if rec.get("filename") != cur.filename:
                errors.append(
                    f"manifest.json: package {pkgname!r} filename {rec.get('filename')!r} != pinned {cur.filename!r}"
                )
            if rec.get("sha256") != cur.sha256:
                errors.append(
                    f"manifest.json: package {pkgname!r} sha256 {rec.get('sha256')!r} != pinned {cur.sha256!r}"
                )
            if rec.get("arch") != cur.arch:
                errors.append(
                    f"manifest.json: package {pkgname!r} arch {rec.get('arch')!r} != pinned {cur.arch!r}"
                )
            for req_rel in cur.required_paths:
                if req_rel not in expected_by_path:
                    errors.append(
                        f"manifest.json: profile {profile!r} missing required path /{req_rel} from {pkgname}"
                    )
            for rel, item in expected_by_path.items():
                if item.get("source_package") == pkgname and not cur.is_path_allowed(rel):
                    errors.append(
                        f"manifest.json: /{rel} from {pkgname!r} is outside its curated allowlist"
                    )
    elif profile == "custom":
        # For custom profiles referencing pinned curated packages, still verify required_paths
        for pkgname, rec in declared_pkgs.items():
            cur = CURATED_BY_NAME.get(pkgname)
            if cur is not None and rec.get("sha256") == cur.sha256:
                for req_rel in cur.required_paths:
                    if req_rel not in expected_by_path:
                        errors.append(
                            f"manifest.json: curated package {pkgname!r} missing required path /{req_rel}"
                        )

    # Embedded provenance entry must be declared
    if IN_OVERLAY_MANIFEST_REL not in expected_by_path:
        errors.append(
            f"manifest.json: required embedded provenance /{IN_OVERLAY_MANIFEST_REL} missing from staged_files"
        )

    # Opt-in standalone session consistency
    if include_standalone_session:
        missing_sess_pkgs = sorted(STANDALONE_REQUIRED_PACKAGES - set(declared_pkgs))
        if missing_sess_pkgs:
            errors.append(
                f"manifest.json: include_standalone_session=true requires packages {missing_sess_pkgs}"
            )
        for req_pwr in STANDALONE_REQUIRED_POWER_FILES:
            p_item = expected_by_path.get(req_pwr)
            if p_item is None:
                errors.append(
                    f"manifest.json: include_standalone_session=true requires /{req_pwr} from pico4-power"
                )
            elif (
                p_item.get("kind") != "file"
                or p_item.get("mode") != "0755"
                or p_item.get("source_package") != "pico4-power"
            ):
                errors.append(
                    f"manifest.json: standalone session power helper /{req_pwr} must be a 0755 regular file from 'pico4-power'"
                )
        for req_rel, req_mode in ((STANDALONE_HELPER_REL, "0755"), (STANDALONE_UNIT_REL, "0644")):
            item = expected_by_path.get(req_rel)
            if item is None:
                errors.append(
                    f"manifest.json: include_standalone_session=true requires /{req_rel} in staged_files"
                )
            elif item.get("mode") != req_mode or item.get("source_package") != "frico_target":
                errors.append(
                    f"manifest.json: standalone session asset /{req_rel} must have mode={req_mode} and source_package='frico_target'"
                )
    else:
        for rel in sorted(STANDALONE_SESSION_PATHS):
            if rel in expected_by_path:
                errors.append(
                    f"manifest.json: /{rel} staged while include_standalone_session is false"
                )

    # Manual DSP runtime helper consistency (distinguishes legacy stages that never claimed a helper)
    if include_dsp_runtime_helper:
        missing_dsp_pkgs = sorted(DSP_RUNTIME_REQUIRED_PACKAGES - set(declared_pkgs))
        if missing_dsp_pkgs:
            errors.append(
                f"manifest.json: include_dsp_runtime_helper=true requires packages {missing_dsp_pkgs}"
            )
        for req_rel, req_mode, req_pkg in DSP_RUNTIME_REQUIRED_FILES:
            d_item = expected_by_path.get(req_rel)
            if d_item is None:
                errors.append(
                    f"manifest.json: include_dsp_runtime_helper=true requires /{req_rel} from {req_pkg}"
                )
            elif (
                d_item.get("kind") != "file"
                or d_item.get("mode") != req_mode
                or d_item.get("source_package") != req_pkg
            ):
                errors.append(
                    f"manifest.json: DSP prerequisite /{req_rel} must be a {req_mode} regular file from {req_pkg!r}"
                )
        dsp_item = expected_by_path.get(DSP_RUNTIME_HELPER_REL)
        if dsp_item is None:
            errors.append(
                f"manifest.json: include_dsp_runtime_helper=true requires /{DSP_RUNTIME_HELPER_REL} in staged_files"
            )
        else:
            if (
                dsp_item.get("kind") != "file"
                or dsp_item.get("mode") != DSP_RUNTIME_HELPER_MODE_STR
                or dsp_item.get("source_package") != "frico_target"
                or dsp_item.get("license") != "MIT"
                or dsp_item.get("elf_arch") is not None
            ):
                errors.append(
                    f"manifest.json: /{DSP_RUNTIME_HELPER_REL} must be a {DSP_RUNTIME_HELPER_MODE_STR} MIT non-ELF regular file from 'frico_target'"
                )
        if not has_dsp_meta:
            errors.append("manifest.json: missing dsp_runtime_helper metadata while include_dsp_runtime_helper=true")
        else:
            errors.extend(
                _validate_dsp_helper_metadata(
                    manifest.get("dsp_runtime_helper"),
                    "manifest.json",
                    expected_sha256=(
                        dsp_item.get("sha256")
                        if isinstance(dsp_item, dict) and _is_sha256(dsp_item.get("sha256"))
                        else None
                    ),
                )
            )
    else:
        if has_dsp_meta:
            errors.append(
                "manifest.json: unexpected dsp_runtime_helper metadata while include_dsp_runtime_helper is false/absent"
            )
        if DSP_RUNTIME_HELPER_REL in expected_by_path:
            errors.append(
                f"manifest.json: /{DSP_RUNTIME_HELPER_REL} staged while include_dsp_runtime_helper is false/absent"
            )

    return (
        errors,
        profile,
        include_standalone_session,
        include_dsp_runtime_helper,
        declared_pkgs,
        expected_by_path,
        valid_staged_records,
    )


def _verify_embedded_provenance(
    overlay_fd: int,
    manifest: dict[str, Any],
    declared_pkgs: dict[str, dict[str, Any]],
    *,
    include_standalone_session: bool,
    include_dsp_runtime_helper: bool = False,
    expected_dsp_sha256: str | None = None,
) -> list[str]:
    """Verify overlay/usr/share/frico/pico4-target-manifest.json coheres with outer manifest.json.

    Strictly traverses from ``overlay_fd`` using ``O_DIRECTORY | O_NOFOLLOW`` at every
    intermediate path component so symlinked parent directories can never redirect reads.
    """
    emb, err = _read_json_confined_from_dir_fd(overlay_fd, IN_OVERLAY_MANIFEST_REL, MAX_MANIFEST_BYTES)
    if err is not None:
        return [f"embedded provenance /{IN_OVERLAY_MANIFEST_REL}: {err}"]
    if not isinstance(emb, dict):
        return [f"embedded provenance /{IN_OVERLAY_MANIFEST_REL}: root JSON must be an object"]

    errors: list[str] = []
    if emb.get("schema_version") != 1 or not _is_strict_int(emb.get("schema_version")):
        errors.append(f"embedded provenance: schema_version must be 1, got {emb.get('schema_version')!r}")
    if emb.get("generator") != "frico_target":
        errors.append(f"embedded provenance: generator must be 'frico_target', got {emb.get('generator')!r}")
    if emb.get("frico_license") != "MIT":
        errors.append(f"embedded provenance: frico_license must be 'MIT', got {emb.get('frico_license')!r}")
    if emb.get("boot_ready") is not False or emb.get("flashable_image") is not False:
        errors.append("embedded provenance: boot_ready and flashable_image must both be false")

    outer_pin = manifest.get("upstream_pin")
    emb_pin = emb.get("upstream_pin")
    if not isinstance(emb_pin, dict):
        errors.append("embedded provenance: upstream_pin must be an object")
    elif isinstance(outer_pin, dict):
        for key in ("repository", "tag", "commit", "sha256sums_sha256"):
            if emb_pin.get(key) != outer_pin.get(key):
                errors.append(
                    f"embedded provenance: upstream_pin.{key} mismatch "
                    f"({emb_pin.get(key)!r} != {outer_pin.get(key)!r})"
                )

    emb_pkgs = emb.get("packages")
    if not isinstance(emb_pkgs, list) or not emb_pkgs:
        errors.append("embedded provenance: packages must be a non-empty list")
    else:
        emb_tuples: set[tuple[Any, Any, Any, Any]] = set()
        for idx, p in enumerate(emb_pkgs):
            if not isinstance(p, dict):
                errors.append(f"embedded provenance: packages[{idx}] must be an object")
                continue
            emb_tuples.add((p.get("pkgname"), p.get("pkgver"), p.get("filename"), p.get("sha256")))
        outer_tuples = {
            (p.get("pkgname"), p.get("pkgver"), p.get("filename"), p.get("sha256"))
            for p in declared_pkgs.values()
        }
        if emb_tuples != outer_tuples:
            errors.append(
                "embedded provenance: package records do not match outer manifest.json packages"
            )

    if include_standalone_session:
        ss = emb.get("standalone_session")
        if not isinstance(ss, dict):
            errors.append("embedded provenance: missing standalone_session metadata for opt-in stage")
        else:
            if ss.get("enabled_by_default") is not False or ss.get("slam_backend") != "basalt":
                errors.append("embedded provenance: invalid standalone_session metadata")
    elif "standalone_session" in emb:
        errors.append(
            "embedded provenance: unexpected standalone_session metadata while include_standalone_session=false"
        )

    if include_dsp_runtime_helper:
        outer_dsp = manifest.get("dsp_runtime_helper")
        outer_dsp_sha = outer_dsp.get("sha256") if isinstance(outer_dsp, dict) else None
        exp_sha = expected_dsp_sha256 or (outer_dsp_sha if _is_sha256(outer_dsp_sha) else None)
        if "dsp_runtime_helper" not in emb:
            errors.append("embedded provenance: missing dsp_runtime_helper metadata for claimed stage")
        else:
            errors.extend(
                _validate_dsp_helper_metadata(
                    emb.get("dsp_runtime_helper"),
                    "embedded provenance",
                    expected_sha256=exp_sha,
                )
            )
            if (
                _is_sha256(outer_dsp_sha)
                and isinstance(emb.get("dsp_runtime_helper"), dict)
                and emb["dsp_runtime_helper"].get("sha256") != outer_dsp_sha
            ):
                errors.append(
                    "embedded provenance: dsp_runtime_helper.sha256 does not match outer manifest.json"
                )
    elif "dsp_runtime_helper" in emb:
        errors.append(
            "embedded provenance: unexpected dsp_runtime_helper metadata while include_dsp_runtime_helper is false/absent"
        )

    return errors


def verify_staged_target(
    stage_dir: Path,
    *,
    validate_xr: bool = True,
    expected_manifest_sha256: str | None = None,
    expected_tree_sha256: str | None = None,
) -> dict[str, Any]:
    """Verify a staged ``frico_target`` output directory strictly read-only.

    Checks:
      1. ``stage_dir`` is a non-symlink directory with private mode ``0700`` (no group/other bits).
      2. ``overlay/`` and every subdirectory inside it has mode ``0755`` so unprivileged
         guest apps can traverse paths once assembled into ext4 (even when staged under umask 077).
      3. ``manifest.json`` conforms strictly to the coherent ``frico_target`` schema: valid
         ``schema_version``, ``generator``, ``profile``, ``upstream_pin``, non-empty ``packages``
         and ``staged_files``, typed canonical entries, count coherence, and declared profile
         package/required-file completeness.
      4. Embedded ``overlay/usr/share/frico/pico4-target-manifest.json`` matches outer ``manifest.json``.
      5. Exact 1:1 entry set between ``overlay/`` and ``manifest.json`` (zero missing/unexpected files),
         with exact size, SHA-256, safe POSIX mode, symlink confinement, and safety content scan.
      6. Re-runs ``xr/bridge/validate_steamvr_contract.py`` if OpenVR/SteamVR artifacts are present.
    """
    sys_contract, sys_integrity, sys_vfs = import_frico_system()
    errors: list[str] = []

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        stage_fd = os.open(stage_dir, dir_flags)
    except OSError as exc:
        raise VerifyError(f"Staged target path is missing, not a directory, or a symlink: {stage_dir} ({exc})") from exc

    overlay_fd: int | None = None
    try:
        root_st = os.fstat(stage_fd)
        if not stat.S_ISDIR(root_st.st_mode):
            raise VerifyError(f"Staged target path is not a directory: {stage_dir}")
        if stat.S_IMODE(root_st.st_mode) & 0o077:
            errors.append(
                f"Staged root directory is not private (mode {stat.S_IMODE(root_st.st_mode):04o}; expected 0700)"
            )

        manifest_path = stage_dir / "manifest.json"
        overlay_dir = stage_dir / "overlay"

        try:
            manifest_sha, _, manifest_raw, _ = _hash_and_read_from_dir_fd(
                stage_fd,
                "manifest.json",
                max_bytes=MAX_MANIFEST_BYTES,
                capture_limit=MAX_MANIFEST_BYTES,
            )
        except (OSError, ValueError) as exc:
            raise VerifyError(f"Missing or invalid manifest.json in {stage_dir}: {exc}") from exc

        try:
            overlay_fd = os.open("overlay", dir_flags, dir_fd=stage_fd)
        except OSError as exc:
            raise VerifyError(f"Missing or invalid overlay/ directory in {stage_dir}: {exc}") from exc

        # Verify overlay/ root itself has 0755 traversal mode inside the private 0700 stage root
        overlay_st = os.fstat(overlay_fd)
        errors.extend(check_overlay_dir_mode("", overlay_st.st_mode))

        pin_supplied = expected_manifest_sha256 is not None or expected_tree_sha256 is not None
        pin_matched = True
        if expected_manifest_sha256 is not None:
            exp_m = expected_manifest_sha256.strip().lower()
            if not _is_sha256(exp_m):
                errors.append(f"Invalid expected_manifest_sha256: {expected_manifest_sha256!r}")
                pin_matched = False
            elif manifest_sha != exp_m:
                errors.append(
                    f"manifest.json SHA-256 mismatch against expected pin: expected {exp_m}, got {manifest_sha}"
                )
                pin_matched = False

        if manifest_raw is None:
            raise VerifyError(f"Cannot read {manifest_path}: exceeds size limit")
        try:
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise VerifyError(f"Cannot parse {manifest_path}: invalid UTF-8/JSON: {exc}") from exc

        (
            schema_errors,
            profile,
            include_standalone_session,
            include_dsp_runtime_helper,
            declared_pkgs,
            expected_by_path,
            valid_staged_records,
        ) = _validate_manifest_schema(manifest, sys_contract=sys_contract)
        errors.extend(schema_errors)

        allow_dsp_helper = include_dsp_runtime_helper and profile == "default"
        trusted_dsp_bytes: bytes | None = None
        trusted_dsp_sha256: str | None = None
        if include_dsp_runtime_helper:
            try:
                trusted_dsp_bytes, trusted_dsp_sha256 = load_trusted_dsp_runtime_payload()
            except DspHelperAssetError as exc:
                errors.append(f"Cannot verify claimed /{DSP_RUNTIME_HELPER_REL}: {exc}")
            else:
                exp_dsp = expected_by_path.get(DSP_RUNTIME_HELPER_REL)
                if exp_dsp is not None:
                    if exp_dsp.get("sha256") != trusted_dsp_sha256:
                        errors.append(
                            f"manifest.json: /{DSP_RUNTIME_HELPER_REL} sha256 does not match trusted project copy"
                        )
                    if exp_dsp.get("size_bytes") != len(trusted_dsp_bytes):
                        errors.append(
                            f"manifest.json: /{DSP_RUNTIME_HELPER_REL} size_bytes does not match trusted project copy"
                        )
                if isinstance(manifest, dict) and isinstance(manifest.get("dsp_runtime_helper"), dict):
                    if manifest["dsp_runtime_helper"].get("sha256") != trusted_dsp_sha256:
                        errors.append(
                            "manifest.json: dsp_runtime_helper.sha256 does not match trusted project copy"
                        )

        # Walk overlay/ strictly via dir_fd + O_DIRECTORY|O_NOFOLLOW (never dereferencing symlinks)
        observed_paths: set[str] = set()
        verified_regular_files: set[str] = set()
        has_unexpected_symlink = False
        checked_files = 0
        checked_symlinks = 0
        checked_dirs = 1  # includes overlay/ itself

        def _walk(cur_fd: int, rel_parts: list[str]) -> None:
            nonlocal checked_files, checked_symlinks, checked_dirs, has_unexpected_symlink
            for name in sorted(os.listdir(cur_fd)):
                st = os.stat(name, dir_fd=cur_fd, follow_symlinks=False)
                child_rel_parts = rel_parts + [name]
                child_rel = "/".join(child_rel_parts)

                if stat.S_ISDIR(st.st_mode):
                    try:
                        sub_fd = os.open(name, dir_flags, dir_fd=cur_fd)
                    except OSError as exc:
                        errors.append(f"Refused directory /{child_rel}: {exc}")
                        has_unexpected_symlink = True
                        continue
                    try:
                        sub_st = os.fstat(sub_fd)
                        checked_dirs += 1
                        errors.extend(check_overlay_dir_mode(child_rel, sub_st.st_mode))
                        _walk(sub_fd, child_rel_parts)
                    finally:
                        os.close(sub_fd)
                    continue

                observed_paths.add(child_rel)
                errors.extend(
                    check_path_safety(
                        child_rel,
                        allow_opt_in_standalone_session=include_standalone_session,
                        allow_dsp_runtime_helper=allow_dsp_helper,
                    )
                )

                exp = expected_by_path.get(child_rel)
                if exp is None:
                    if stat.S_ISLNK(st.st_mode):
                        has_unexpected_symlink = True
                    errors.append(f"Unexpected unstaged/untracked entry in overlay/: /{child_rel}")
                    continue

                if stat.S_ISLNK(st.st_mode):
                    checked_symlinks += 1
                    if exp.get("kind") != "symlink":
                        has_unexpected_symlink = True
                        errors.append(f"Kind mismatch at /{child_rel}: expected {exp.get('kind')!r}, found symlink")
                        continue
                    target = os.readlink(name, dir_fd=cur_fd)
                    if target != exp.get("linkname"):
                        errors.append(
                            f"Symlink target mismatch at /{child_rel}: expected {exp.get('linkname')!r}, got {target!r}"
                        )
                    try:
                        sys_vfs.resolve_virtual_symlink(child_rel, target)
                    except Exception as exc:
                        has_unexpected_symlink = True
                        errors.append(f"Escaping symlink at /{child_rel} -> {target!r}: {exc}")
                elif stat.S_ISREG(st.st_mode):
                    checked_files += 1
                    if exp.get("kind") != "file":
                        errors.append(f"Kind mismatch at /{child_rel}: expected {exp.get('kind')!r}, found file")
                        continue
                    try:
                        actual_sha, actual_size, raw, f_mode = _hash_and_read_from_dir_fd(
                            cur_fd,
                            name,
                            max_bytes=MAX_STAGED_FILE_BYTES,
                            capture_limit=2 * 1024 * 1024,
                        )
                    except Exception as exc:
                        errors.append(f"Cannot read/hash /{child_rel}: {exc}")
                        continue
                    verified_regular_files.add(child_rel)
                    errors.extend(check_entry_mode_and_kind(child_rel, "file", f_mode))
                    actual_mode = f"{stat.S_IMODE(f_mode):04o}"
                    if actual_mode != exp.get("mode"):
                        errors.append(
                            f"Mode mismatch at /{child_rel}: expected {exp.get('mode')!r}, got {actual_mode!r}"
                        )
                    if actual_sha != exp.get("sha256"):
                        errors.append(
                            f"SHA-256 mismatch at /{child_rel}: expected {exp.get('sha256')!r}, got {actual_sha}"
                        )
                    if actual_size != exp.get("size_bytes"):
                        errors.append(
                            f"Size mismatch at /{child_rel}: expected {exp.get('size_bytes')!r}, got {actual_size}"
                        )
                    if raw is not None:
                        errors.extend(
                            scan_file_content_safety(
                                child_rel,
                                raw,
                                allow_opt_in_standalone_session=include_standalone_session,
                                allow_dsp_runtime_helper=allow_dsp_helper,
                            )
                        )
                    if child_rel == DSP_RUNTIME_HELPER_REL and allow_dsp_helper:
                        if actual_mode != DSP_RUNTIME_HELPER_MODE_STR:
                            errors.append(
                                f"Role mode mismatch at /{DSP_RUNTIME_HELPER_REL}: "
                                f"expected {DSP_RUNTIME_HELPER_MODE_STR}, got {actual_mode}"
                            )
                        if trusted_dsp_bytes is not None and trusted_dsp_sha256 is not None:
                            if (
                                raw is None
                                or raw != trusted_dsp_bytes
                                or actual_sha != trusted_dsp_sha256
                                or actual_size != len(trusted_dsp_bytes)
                            ):
                                errors.append(
                                    f"Content mismatch at /{DSP_RUNTIME_HELPER_REL}: "
                                    "staged bytes do not match trusted project copy"
                                )
                else:
                    errors.append(f"Forbidden special file type in overlay/: /{child_rel}")

        _walk(overlay_fd, [])

        if checked_files < 1:
            errors.append("overlay/ contains zero regular files (empty staged overlay is invalid)")

        missing = sorted(set(expected_by_path) - observed_paths)
        for rel in missing:
            errors.append(f"Manifest entry missing from overlay/: /{rel}")

        if include_dsp_runtime_helper and DSP_RUNTIME_HELPER_REL not in verified_regular_files:
            errors.append(
                f"Claimed /{DSP_RUNTIME_HELPER_REL}: not encountered as a real regular file during verified no-follow walk"
            )

        # Cross-check embedded provenance ONLY if its real regular file was encountered in the verified walk
        if isinstance(manifest, dict):
            if IN_OVERLAY_MANIFEST_REL not in verified_regular_files:
                errors.append(
                    f"embedded provenance /{IN_OVERLAY_MANIFEST_REL}: not encountered as a real regular file during verified no-follow walk"
                )
            else:
                errors.extend(
                    _verify_embedded_provenance(
                        overlay_fd,
                        manifest,
                        declared_pkgs,
                        include_standalone_session=include_standalone_session,
                        include_dsp_runtime_helper=include_dsp_runtime_helper,
                        expected_dsp_sha256=trusted_dsp_sha256,
                    )
                )

        # Recompute overlay_tree_sha256 strictly over schema-valid records (never raises KeyError)
        recomputed_tree_sha: str | None = None
        manifest_tree_sha = manifest.get("overlay_tree_sha256") if isinstance(manifest, dict) else None
        if not _is_sha256(manifest_tree_sha):
            errors.append(
                f"manifest.json: overlay_tree_sha256 must be 64 lowercase hex chars, got {manifest_tree_sha!r}"
            )
        if valid_staged_records and len(valid_staged_records) == len(expected_by_path):
            recomputed_tree_sha = compute_overlay_tree_sha256(valid_staged_records)
            if _is_sha256(manifest_tree_sha) and manifest_tree_sha != recomputed_tree_sha:
                errors.append(
                    f"overlay_tree_sha256 mismatch: manifest={manifest_tree_sha}, recomputed={recomputed_tree_sha}"
                )
        elif expected_by_path:
            errors.append("Cannot compute canonical overlay_tree_sha256 because staged_files contains malformed records")

        if expected_tree_sha256 is not None:
            exp_t = expected_tree_sha256.strip().lower()
            if not _is_sha256(exp_t):
                errors.append(f"Invalid expected_tree_sha256: {expected_tree_sha256!r}")
                pin_matched = False
            elif recomputed_tree_sha != exp_t:
                errors.append(
                    f"overlay_tree_sha256 mismatch against expected pin: expected {exp_t}, got {recomputed_tree_sha!r}"
                )
                pin_matched = False

        if not validate_xr:
            xr_result = {"checked": False, "passed": True, "errors": []}
        elif has_unexpected_symlink:
            xr_result = {
                "checked": False,
                "passed": False,
                "errors": ["skipped XR contract validation because overlay/ contains unexpected or escaping symlinks"],
            }
            errors.extend(f"XR contract: {e}" for e in xr_result["errors"])
        else:
            xr_result = validate_staged_xr_contract(overlay_dir)
            if not xr_result["passed"]:
                errors.extend(f"XR contract: {e}" for e in xr_result["errors"])
    finally:
        if overlay_fd is not None:
            os.close(overlay_fd)
        os.close(stage_fd)

    scope = "pinned_manifest_and_policy" if (pin_supplied and pin_matched) else "self_supplied_manifest_and_policy"
    note = _AUTHENTICITY_NOTE_PINNED if (pin_supplied and pin_matched) else _AUTHENTICITY_NOTE_SELF

    return {
        "schema_version": 1,
        "verified": len(errors) == 0,
        "verification_scope": scope,
        "proves_release_authenticity": False,
        "authenticity_note": note,
        "profile": profile,
        "include_standalone_session": include_standalone_session,
        "include_dsp_runtime_helper": include_dsp_runtime_helper,
        "stage_dir": str(stage_dir),
        "overlay_dir": str(overlay_dir),
        "manifest_sha256": manifest_sha,
        "overlay_tree_sha256": recomputed_tree_sha,
        "checked_dirs": checked_dirs,
        "checked_files": checked_files,
        "checked_symlinks": checked_symlinks,
        "xr_contract_validation": xr_result,
        "errors": errors,
    }
