# SPDX-License-Identifier: MIT
"""Typed bridge and confined reads for the target's caller-local content policies."""

from __future__ import annotations

from collections import deque
from collections.abc import Sequence
from contextlib import ExitStack
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from typing import Any

from ._imports import import_xr_contract_validator
from .dsp_helper_asset import (
    DSP_RUNTIME_HELPER_REL,
    MAX_DSP_RUNTIME_HELPER_BYTES,
    dsp_helper_identity,
    is_static_aarch64_dsp_elf,
)
from .safety import scan_file_content_safety
from .standalone_session import STANDALONE_SESSION_PATHS

# Relative paths inside <OUT>/overlay/ checked by xr/bridge/validate_steamvr_contract.py
XR_CONTRACT_FILES: dict[str, str] = {
    "openvrpaths": "usr/share/pico4/openvrpaths.vrpath",
    "vrsettings": "usr/share/pico4/steamvr.vrsettings",
    "profile": "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
    "bindings": "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json",
    "remapping": "usr/share/pico4/frame-controller-remapping.json",
}
IN_OVERLAY_MANIFEST_REL = "usr/share/frico/pico4-target-manifest.json"
MAX_MANIFEST_BYTES = 8 * 1024 * 1024
_XR_DRIVER_MANIFEST = "usr/share/steamvr-monado/driver.vrdrivermanifest"
_XR_FULL_READS = (
    "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
    "usr/lib/libopenxr_monado.so",
    "usr/share/openxr/1/openxr_monado.json",
    "usr/share/steamvr-monado/resources/rendermodels",
    "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json",
    "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
    "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
    "usr/lib/libbasalt.so.2.0.1",
    "usr/share/pico4-basalt/pico4-vio.json",
)

_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_DIGEST = re.compile(r"[0-9a-f]{64}")
_OUTPUT_LIMIT = 8 * 1024 * 1024
_REFUSALS = {
    "STAGED_TREE_REFUSED": "Staged overlay tree changed or was refused",
    "TARGET_MANIFEST": "Staged tree could not use the exact manifest.json bytes",
    "TARGET_DIRECTORY_MODE": "Staged overlay directory mode must be 0755",
    "TARGET_UNEXPECTED_ENTRY": "Unexpected unstaged/untracked entry in overlay/",
    "TARGET_LIMIT": "Staged overlay exceeded a tree depth, entry, or byte limit",
}
_ENTRY_REFUSALS = {
    "TARGET_INVALID_ENTRY": "Invalid staged-tree record or escaping symlink at /{}",
    "TARGET_MISSING_ENTRY": "Manifest entry missing from overlay/: /{}",
    "TARGET_ENTRY_KIND": "Kind mismatch or forbidden special file type at /{}",
    "TARGET_ENTRY_MODE": "Mode mismatch at /{}",
    "TARGET_LINK": "Symlink target mismatch at /{}",
    "TARGET_READ": "Cannot read/hash /{} within the staged file size limit",
}

FileStamp = tuple[int, ...]


@dataclass(frozen=True)
class OverlayFile:
    index: int
    stamp: FileStamp
    wrong_sha256: str | None


@dataclass(frozen=True)
class OverlayReport:
    tree_sha256: str
    directories: int
    symlinks: int
    overlay_stamp: FileStamp
    files: list[OverlayFile]
    tree_pin_matched: bool | None = None


class StagedTreeRefusal(ValueError):
    """The paired engine refused the manifest or physical overlay."""


def file_stamp(info: os.stat_result) -> FileStamp:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_size,
        *divmod(info.st_mtime_ns, 1_000_000_000),
        *divmod(info.st_ctime_ns, 1_000_000_000),
    )


def read_confined_regular(
    root_fd: int, path: str, limit: int, stamp: FileStamp | None = None
) -> bytes:
    """Read an exact listed inode for content inspection, without hashing it again."""
    parts = path.split("/")
    if any(part in ("", ".", "..") or "\x00" in part for part in parts):
        raise ValueError(f"non-canonical relative path: {path!r}")
    with ExitStack() as stack:
        parent = root_fd
        for part in parts[:-1]:
            try:
                parent = os.open(part, _DIR_FLAGS, dir_fd=parent)
            except OSError as exc:
                raise OSError(
                    f"refused or missing intermediate directory {part!r} for /{path}: {exc}"
                ) from exc
            stack.callback(os.close, parent)
        leaf = os.open(parts[-1], os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        stack.callback(os.close, leaf)
        info = os.fstat(leaf)
        before = file_stamp(info)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"not a regular file: /{path}")
        if stamp is not None and before != stamp:
            raise ValueError(f"/{path} changed after staged-tree verification")
        if info.st_size > limit:
            raise ValueError(
                f"/{path} exceeds size limit ({info.st_size} > {limit} bytes)"
            )
        with open(f"/proc/self/fd/{leaf}", "rb") as handle:
            raw = handle.read(info.st_size + 1)
        if (
            len(raw) != info.st_size
            or before != file_stamp(os.fstat(leaf))
            or before
            != file_stamp(os.stat(parts[-1], dir_fd=parent, follow_symlinks=False))
        ):
            raise ValueError(f"/{path} changed while reading")
        return raw


def verify_target_tree(
    stage: Path,
    manifest_sha256: str,
    paths: Sequence[str],
    file_indexes: Sequence[int],
    file_limit: tuple[int, int] | None,
    *,
    expected_tree_sha256: str | None = None,
) -> OverlayReport:
    from frico_system.native_boundary import (
        ArtifactEngineUnavailable,
        _response,
        _run_request,
    )

    root = os.fsencode(stage.absolute())
    if len(root) > 4096:
        raise StagedTreeRefusal("Staged target path exceeds the tree path limit")
    request: dict[str, object] = {
        "operation": "verify_staged_tree",
        "policy": "target_overlay",
        "root_hex": root.hex(),
        "manifest_sha256": manifest_sha256,
        "file_limit": file_limit,
    }
    if expected_tree_sha256 is not None:
        request["expected_tree_sha256"] = expected_tree_sha256
    payload = json.dumps(request, separators=(",", ":")).encode("ascii")
    code, output = _run_request(payload, output_limit=_OUTPUT_LIMIT)
    ok, body = _response(code, output, output_limit=_OUTPUT_LIMIT)
    if not ok:
        match body:
            case {"code": str(reason), **extra} if not extra and reason in _REFUSALS:
                raise StagedTreeRefusal(_REFUSALS[reason])
            case {"code": str(reason), "index": int(index), **extra} if (
                not extra
                and reason in _ENTRY_REFUSALS
                and type(index) is int
                and 0 <= index < len(paths)
            ):
                raise StagedTreeRefusal(_ENTRY_REFUSALS[reason].format(paths[index]))
    else:
        match body:
            case {
                "canonical_tree_sha256": str(digest),
                "checked_dirs": int(dirs),
                "checked_symlinks": int(links),
                "overlay_stamp": list(root_stamp),
                "files": list(files),
                **extra,
            } if (
                _DIGEST.fullmatch(digest)
                and type(dirs) is int
                and 1 <= dirs <= 32_769
                and type(links) is int
                and links == len(paths) - len(file_indexes)
                and len(files) == len(file_indexes)
            ):
                if expected_tree_sha256 is None:
                    if extra:
                        raise ArtifactEngineUnavailable()
                    tree_pin_matched = None
                else:
                    match extra:
                        case {"tree_pin_matched": bool(matched), **fields} if (
                            not fields
                        ):
                            tree_pin_matched = matched
                        case _:
                            raise ArtifactEngineUnavailable()
                records: list[OverlayFile] = []
                for entry, expected_index in zip(files, file_indexes, strict=True):
                    match entry:
                        case {
                            "index": int(index),
                            "stamp": list(stamp),
                            "wrong_sha256": wrong,
                            **fields,
                        } if (
                            not fields
                            and type(index) is int
                            and index == expected_index
                            and (
                                wrong is None
                                or (isinstance(wrong, str) and _DIGEST.fullmatch(wrong))
                            )
                        ):
                            records.append(
                                OverlayFile(index, _decode_stamp(stamp), wrong)
                            )
                        case _:
                            raise ArtifactEngineUnavailable()
                return OverlayReport(
                    digest,
                    dirs,
                    links,
                    _decode_stamp(root_stamp),
                    records,
                    tree_pin_matched,
                )
    raise ArtifactEngineUnavailable()


def _decode_stamp(stamp: list[object]) -> FileStamp:
    from frico_system.native_boundary import ArtifactEngineUnavailable

    if len(stamp) != 8:
        raise ArtifactEngineUnavailable()
    numbers: list[int] = []
    for part in stamp:
        if type(part) is not int or not -(1 << 63) <= part < (1 << 64):
            raise ArtifactEngineUnavailable()
        numbers.append(part)
    return tuple(numbers)


def compute_overlay_tree_sha256(staged_files: list[dict[str, Any]]) -> str:
    """Compute a deterministic digest across all staged overlay entries."""
    hasher = hashlib.sha256()
    for item in sorted(staged_files, key=lambda r: r["relative_path"]):
        payload = (
            item.get("sha256") if item["kind"] == "file" else item.get("linkname", "")
        )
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

    has_monado = (overlay_dir / _XR_DRIVER_MANIFEST).is_file()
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
        errors.extend(
            validator.validate_openvrpaths(_load_json(present["openvrpaths"]))
        )
    if "vrsettings" in present:
        errors.extend(
            validator.validate_steamvr_settings(_load_json(present["vrsettings"]))
        )
    if "profile" in present:
        profile_doc = _load_json(present["profile"])
        errors.extend(validator.validate_controller_profile(profile_doc))
    if "bindings" in present:
        if profile_doc is None:
            errors.append(
                "pico4_vrcompositor_bindings.json staged without pico4_controller_profile.json"
            )
        else:
            errors.extend(
                validator.validate_bindings(
                    profile_doc, _load_json(present["bindings"])
                )
            )
    if "remapping" in present:
        if profile_doc is None:
            errors.append(
                "frame-controller-remapping.json staged without pico4_controller_profile.json"
            )
        else:
            errors.extend(
                validator.validate_remapping(
                    profile_doc, _load_json(present["remapping"])
                )
            )

    return {
        "checked": True,
        "passed": len(errors) == 0,
        "mode": "partial_files",
        "validator": "xr/bridge/validate_steamvr_contract.py",
        "checked_files": {k: "/" + XR_CONTRACT_FILES[k] for k in sorted(present)},
        "errors": errors,
    }


def _inspect_overlay_files(
    overlay_fd: int,
    report: OverlayReport,
    records: list[dict[str, Any]],
    errors: list[str],
    *,
    allow_standalone: bool,
    allow_dsp: bool,
) -> bytes | None:
    """Apply target content policy to confined reopens, using Rust's file observations."""
    embedded = None
    for file in report.files:
        record = records[file.index]
        rel = record["relative_path"]
        size = file.stamp[3]
        if file.wrong_sha256 is not None:
            errors.append(
                f"SHA-256 mismatch at /{rel}: expected {record['sha256']!r}, got {file.wrong_sha256}"
            )
        if size != record["size_bytes"]:
            errors.append(
                f"Size mismatch at /{rel}: expected {record['size_bytes']!r}, got {size}"
            )
        limit = 2 * 1024 * 1024
        if rel == DSP_RUNTIME_HELPER_REL:
            limit = MAX_DSP_RUNTIME_HELPER_BYTES
        elif rel == IN_OVERLAY_MANIFEST_REL:
            limit = MAX_MANIFEST_BYTES
        if size > limit:
            if rel in STANDALONE_SESSION_PATHS or rel == IN_OVERLAY_MANIFEST_REL:
                errors.append(f"Cannot capture bounded policy input /{rel}")
            continue
        try:
            raw = read_confined_regular(overlay_fd, rel, limit, file.stamp)
        except (OSError, ValueError) as exc:
            errors.append(f"Cannot read policy input /{rel}: {exc}")
            continue
        if rel == IN_OVERLAY_MANIFEST_REL:
            embedded = raw
        errors.extend(
            scan_file_content_safety(
                rel,
                raw,
                allow_opt_in_standalone_session=allow_standalone,
                allow_dsp_runtime_helper=allow_dsp,
            )
        )
        if rel == DSP_RUNTIME_HELPER_REL and allow_dsp:
            identity = dsp_helper_identity(record["sha256"])
            if (
                identity is None
                or file.wrong_sha256 is not None
                or size != identity.size
            ):
                errors.append(
                    f"Content mismatch at /{rel}: staged bytes do not match an independent pin"
                )
            elif identity.elf_arch is not None and not is_static_aarch64_dsp_elf(raw):
                errors.append(f"Invalid static AArch64 ELF at /{rel}")
    return embedded


def _xr_symlink_safe(
    records: list[dict[str, Any]],
) -> bool:
    """An XR host-path read may follow a relative contained alias, never a virtual absolute one."""
    symlinks = {
        record["relative_path"]: record["linkname"]
        for record in records
        if record["kind"] == "symlink"
    }
    files = {record["relative_path"] for record in records if record["kind"] == "file"}

    def resolve(rel: str, *, readlink_only: bool = False) -> str | None:
        pending = deque(rel.split("/"))
        resolved: list[str] = []
        remaining_links = 40
        while pending:
            part = pending.popleft()
            if part in ("", "."):
                continue
            if part == "..":
                if not resolved:
                    return None
                resolved.pop()
                continue
            path = "/".join((*resolved, part))
            target = symlinks.get(path)
            if target is None or (not pending and readlink_only):
                resolved.append(part)
                continue
            if target.startswith("/") or remaining_links == 0:
                return None
            remaining_links -= 1
            pending.extendleft(reversed(target.split("/")))
        return "/".join(resolved)

    probes = {
        key: resolve(rel, readlink_only=True) for key, rel in XR_CONTRACT_FILES.items()
    }
    driver = resolve(_XR_DRIVER_MANIFEST)
    if driver is None or any(path is None for path in probes.values()):
        return False
    if driver not in files or not any(
        probes[key] in files for key in ("openvrpaths", "vrsettings")
    ):
        return True
    return all(resolve(path) is not None for path in _XR_FULL_READS) and all(
        resolve(path, readlink_only=True) is not None
        for path in (
            "etc/openxr/1/active_runtime.json",
            "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
        )
    )
