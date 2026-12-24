# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline pin catalog resolution and confined input reads."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import hashlib
import os
from pathlib import Path
import stat
from typing import Any

from ._contracts import (
    _SEARCH_SUBDIRS,
    GamescopeBuildError,
    PinCatalog,
    _is_exact_int,
    _is_hex64,
    _ResolvedPin,
)
from ._imports import repo_root
from .profile import (
    COMPATIBLE_BASE_PROFILE,
    DELTA_MANIFEST_RELPATH,
    FORBIDDEN_PACKAGE_NAMES,
)
from .safety import (
    GamescopeSafetyError,
    normalize_relpath,
    read_json_nofollow_strict,
    validate_existing_dir,
)


def _default_delta_manifest_path() -> Path:
    return repo_root() / DELTA_MANIFEST_RELPATH


def _read_manifest_json(
    path: Path, label: str, *, require_mode: int | None = None
) -> tuple[dict[str, Any], bytes]:
    try:
        return read_json_nofollow_strict(path, label, require_mode=require_mode)
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc


def _normalize_inputs_dirs(inputs_dir: Path | Sequence[Path]) -> tuple[Path, ...]:
    if isinstance(inputs_dir, (str, os.PathLike)):
        raw_list = [Path(inputs_dir)]
    else:
        raw_list = [Path(p) for p in inputs_dir]
    if not raw_list:
        raise GamescopeBuildError("At least one --inputs-dir must be provided")
    out: list[Path] = []
    for p in raw_list:
        try:
            validated = validate_existing_dir(p, "inputs_dir", allow_inside_repo=False)
        except GamescopeSafetyError as exc:
            raise GamescopeBuildError(str(exc)) from exc
        if validated not in out:
            out.append(validated)
    return tuple(out)


def _load_pin_catalog(
    *,
    describe_base: Callable[[], dict[str, Any]],
    default_manifest: Callable[[], Path],
    read_manifest: Callable[[Path, str], tuple[dict[str, Any], bytes]],
    delta_manifest_path: Path | None = None,
    enforce_base_disjoint: bool = True,
) -> PinCatalog:
    """Load the delta manifest and resolve reused pins from ``frico_system_base`` read-only."""
    mpath = (
        delta_manifest_path if delta_manifest_path is not None else default_manifest()
    )
    is_shipped_default = delta_manifest_path is None
    doc, _ = read_manifest(mpath, "gamescope delta manifest")

    if not _is_exact_int(doc.get("schema_version")) or doc.get("schema_version") != 1:
        raise GamescopeBuildError(
            f"Unsupported schema_version: {doc.get('schema_version')!r}"
        )

    base_info = describe_base()
    base_pkgs_by_name: dict[str, dict[str, Any]] = {
        p["name"]: p for p in base_info["all_packages"]
    }

    delta_pins: list[_ResolvedPin] = []
    seen_delta: set[str] = set()
    for raw in doc.get("packages", []):
        name = str(raw["name"])
        if name in FORBIDDEN_PACKAGE_NAMES or name.startswith("pico4-"):
            raise GamescopeBuildError(
                f"Forbidden package in gamescope delta manifest: {name!r}"
            )
        if name in seen_delta:
            raise GamescopeBuildError(f"Duplicate delta package pin: {name!r}")
        if enforce_base_disjoint and name in base_pkgs_by_name:
            raise GamescopeBuildError(
                f"Delta package {name!r} duplicates a package already pinned by "
                f"frico_system_base {COMPATIBLE_BASE_PROFILE!r}; reference it under reused_archive_extracts instead."
            )
        seen_delta.add(name)
        sha = str(raw["sha256"]).lower()
        size_b = int(raw["size_bytes"])
        if not _is_hex64(sha) or size_b <= 0:
            raise GamescopeBuildError(
                f"Invalid sha256/size_bytes for delta package {name!r}"
            )
        delta_pins.append(
            _ResolvedPin(
                name=name,
                role="delta",
                repo=str(raw["repo"]),
                version=str(raw["version"]),
                arch=str(raw["arch"]),
                filename=str(raw["filename"]),
                url=str(raw["url"]),
                size_bytes=size_b,
                sha256=sha,
                licenses=tuple(str(x) for x in raw.get("licenses", ())),
                manifest_source=DELTA_MANIFEST_RELPATH
                if is_shipped_default
                else "custom-manifest",
                purpose=str(raw.get("purpose", "")),
            )
        )

    reused_pins: list[_ResolvedPin] = []
    seen_reused: set[str] = set()
    for raw in doc.get("reused_archive_extracts", []):
        name = str(raw["name"])
        if name in FORBIDDEN_PACKAGE_NAMES or name in seen_reused:
            raise GamescopeBuildError(f"Invalid or duplicate reused package: {name!r}")
        seen_reused.add(name)
        extract_files = tuple(
            normalize_relpath(str(f)) for f in raw.get("extract_files", ())
        )
        if not extract_files:
            raise GamescopeBuildError(
                f"Reused package {name!r} missing extract_files allowlist"
            )
        if name in base_pkgs_by_name:
            bp = base_pkgs_by_name[name]
            reused_pins.append(
                _ResolvedPin(
                    name=name,
                    role="reused_from_base",
                    repo=str(bp["repo"]),
                    version=str(bp["version"]),
                    arch=str(bp["arch"]),
                    filename=str(bp["filename"]),
                    url=str(bp["url"]),
                    size_bytes=int(bp["size_bytes"]),
                    sha256=str(bp["sha256"]).lower(),
                    licenses=tuple(str(x) for x in bp.get("licenses", ())),
                    manifest_source=str(
                        raw.get("source_manifest") or bp["manifest_sources"][0]
                    ),
                    purpose=str(raw.get("purpose", "")),
                    extract_files=extract_files,
                )
            )
        else:
            if not all(k in raw for k in ("filename", "sha256", "size_bytes")):
                raise GamescopeBuildError(
                    f"Reused package {name!r} not found in frico_system_base {COMPATIBLE_BASE_PROFILE!r}"
                )
            reused_pins.append(
                _ResolvedPin(
                    name=name,
                    role="reused_from_base",
                    repo=str(raw.get("repo", "custom-test")),
                    version=str(raw.get("version", "0")),
                    arch=str(raw.get("arch", "aarch64")),
                    filename=str(raw["filename"]),
                    url=str(raw.get("url", "")),
                    size_bytes=int(raw["size_bytes"]),
                    sha256=str(raw["sha256"]).lower(),
                    licenses=tuple(str(x) for x in raw.get("licenses", ("MIT",))),
                    manifest_source=str(raw.get("source_manifest", "custom-manifest")),
                    purpose=str(raw.get("purpose", "")),
                    extract_files=extract_files,
                )
            )

    delta_pins.sort(key=lambda p: p.name)
    reused_pins.sort(key=lambda p: p.name)
    reused_manifests = [
        {
            "role": role,
            "repo_relpath": str(meta["path"]),
            "fetch_inputs_flag": str(meta.get("fetch_inputs_flag", "")),
            "purpose": str(meta.get("role", "")),
        }
        for role, meta in sorted(doc.get("reused_manifests", {}).items())
    ]
    return {
        "manifest_doc": doc,
        "manifest_path": mpath,
        "is_shipped_default": is_shipped_default,
        "reused_manifests": reused_manifests,
        "reused_pins": reused_pins,
        "delta_pins": delta_pins,
        "all_pins": sorted([*reused_pins, *delta_pins], key=lambda p: p.name),
    }


def _locate_archive(inputs_dirs: tuple[Path, ...], filename: str) -> Path | None:
    for root in inputs_dirs:
        for sub in _SEARCH_SUBDIRS:
            cand = (root / sub / filename) if sub else (root / filename)
            try:
                st = os.lstat(cand)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode) and not stat.S_ISLNK(st.st_mode):
                return cand
    return None


def _hash_regular_file_bounded(path: Path, max_bytes: int) -> tuple[str, int]:
    limit = max_bytes
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise GamescopeBuildError(f"Cannot open {path.name}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GamescopeBuildError(f"Input is not a regular file: {path.name}")
        if st.st_size > limit:
            raise GamescopeBuildError(
                f"File {path.name} exceeds bounded size limit ({st.st_size} > {limit})"
            )
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise GamescopeBuildError(
                    f"File {path.name} grew past bounded size limit"
                )
            hasher.update(chunk)
        return hasher.hexdigest(), total
    except GamescopeBuildError:
        raise
    except OSError as exc:
        raise GamescopeBuildError(f"Cannot read {path.name}: {exc}") from exc
    finally:
        os.close(fd)
