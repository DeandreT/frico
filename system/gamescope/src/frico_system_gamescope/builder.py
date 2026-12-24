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

from collections.abc import Sequence
from dataclasses import dataclass
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import tarfile
import tempfile
from typing import Any

try:
    from compression import zstd as _stdlib_zstd  # type: ignore[import-not-found]
except ImportError:
    _stdlib_zstd = None

try:
    import zstandard as _thirdparty_zstd  # type: ignore[import-not-found]
except ImportError:
    _thirdparty_zstd = None

from ._imports import (
    import_frico_system,
    import_frico_system_base,
    import_frico_target,
    import_frico_xr_driver,
    import_frico_xr_session,
    repo_root,
)
from .profile import (
    COMPATIBLE_BASE_PROFILE,
    COMPOSED_FORBIDDEN_EXACT_PATHS,
    COMPOSED_FORBIDDEN_PREFIXES,
    DELTA_MANIFEST_RELPATH,
    FORBIDDEN_EXACT_PATHS,
    FORBIDDEN_EXTRACT_PREFIXES,
    FORBIDDEN_PACKAGE_NAMES,
    GAMESCOPE_OPENVR_HELP_MARKERS,
    LAYER_NAME,
    REQUIRED_COMPOSED_BASE_GLVND_PATHS,
    REQUIRED_OVERLAY_PATHS,
    SANDBOX_RTLD_NOW_LIBS,
    TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256,
    TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
    TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256,
    should_extract_delta_member,
)
from .safety import (
    GamescopeSafetyError,
    assert_private_dir_mode,
    copy_merge_no_clobber_confined,
    create_confined_symlink,
    create_private_fresh_dir,
    detect_tree_conflicts,
    normalize_relpath,
    open_or_mkdir_confined_dir,
    read_json_nofollow_strict,
    read_regular_file_bounded_nofollow,
    scan_tree_structure,
    validate_existing_dir,
    validate_symlink_target_confined,
    write_confined_new_file,
)

MAX_ARCHIVE_FILE_BYTES = 64 * 1024 * 1024
MAX_PKG_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
MAX_LAYER_ENTRIES = 15_000
DEFAULT_SOURCE_DATE_EPOCH = 1796973319  # overpressure/packages 2026.12.6 reproducible timestamp
DEFAULT_QEMU_CPU = "cortex-a76"

COMPOSED_MANIFEST_NAME = "composed-manifest.json"
COMPOSED_ARTIFACT_KIND = "composed_pico4_runtime_plus_gamescope_base"

_SEARCH_SUBDIRS: tuple[str, ...] = ("", "holo", "packages", "overpressure", "staged-delta", "core", "extra")

_EXPECTED_LAYER_SCOPE_BOUNDARIES: dict[str, bool] = {
    "optional_layer_only": True,
    "default_build_modified": False,
    "base_dir_modified": False,
    "lavapipe_included": False,
    "proprietary_or_eula_artifacts": False,
    "steamvr_or_steam_client_included": False,
    "firmware_or_keys_included": False,
    "boot_ready": False,
    "flashable_image": False,
}

_EXPECTED_COMPOSED_SCOPE_BOUNDARIES: dict[str, bool] = {
    "composed_layer": True,
    "original_base_modified": False,
    "original_gamescope_modified": False,
    "lavapipe_included": False,
    "proprietary_or_eula_artifacts": False,
    "steamvr_or_steam_client_included": False,
    "firmware_or_keys_included": False,
    "boot_ready": False,
    "flashable_image": False,
}


class GamescopeBuildError(RuntimeError):
    """Raised when planning, validating, or staging the optional Gamescope layer fails."""


class GamescopeVerifyError(ValueError):
    """Raised when verifying an existing staged Gamescope layer, composed base, or sandbox run fails."""


@dataclass
class _LayerEntry:
    path: str
    kind: str  # "dir", "file", "symlink"
    mode: int
    data: bytes = b""
    size: int = 0
    linkname: str | None = None
    sha256: str | None = None
    source_pkg: str = ""

    def to_manifest_record(self) -> dict[str, Any]:
        rec: dict[str, Any] = {
            "path": self.path,
            "kind": self.kind,
            "mode": f"{self.mode:04o}",
            "source_pkg": self.source_pkg,
        }
        if self.kind == "file":
            rec["size_bytes"] = self.size
            rec["sha256"] = self.sha256
        elif self.kind == "symlink":
            rec["linkname"] = self.linkname
        return rec


@dataclass(frozen=True)
class _ResolvedPin:
    name: str
    role: str  # "delta" or "reused_from_base"
    repo: str
    version: str
    arch: str
    filename: str
    url: str
    size_bytes: int
    sha256: str
    licenses: tuple[str, ...]
    manifest_source: str
    purpose: str
    extract_files: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "name": self.name,
            "role": self.role,
            "repo": self.repo,
            "version": self.version,
            "arch": self.arch,
            "filename": self.filename,
            "url": self.url,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "licenses": list(self.licenses),
            "manifest_source": self.manifest_source,
            "purpose": self.purpose,
        }
        if self.extract_files:
            d["extract_files"] = list(self.extract_files)
        return d


def _is_exact_int(val: Any) -> bool:
    return type(val) is int


def _is_hex64(val: Any) -> bool:
    return isinstance(val, str) and len(val) == 64 and all(c in "0123456789abcdef" for c in val)


def _default_delta_manifest_path() -> Path:
    return repo_root() / DELTA_MANIFEST_RELPATH


def _read_manifest_json(path: Path, label: str, *, require_mode: int | None = None) -> tuple[dict[str, Any], bytes]:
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
    delta_manifest_path: Path | None = None,
    enforce_base_disjoint: bool = True,
) -> dict[str, Any]:
    """Load the delta manifest and resolve reused pins from ``frico_system_base`` read-only."""
    mpath = delta_manifest_path if delta_manifest_path is not None else _default_delta_manifest_path()
    is_shipped_default = delta_manifest_path is None
    doc, _ = _read_manifest_json(mpath, "gamescope delta manifest")

    if not _is_exact_int(doc.get("schema_version")) or doc.get("schema_version") != 1:
        raise GamescopeBuildError(f"Unsupported schema_version: {doc.get('schema_version')!r}")

    base_mod = import_frico_system_base()
    base_info = base_mod.describe_profile_inputs(COMPATIBLE_BASE_PROFILE)
    base_pkgs_by_name: dict[str, dict[str, Any]] = {
        p["name"]: p for p in base_info["all_packages"]
    }

    delta_pins: list[_ResolvedPin] = []
    seen_delta: set[str] = set()
    for raw in doc.get("packages", []):
        name = str(raw["name"])
        if name in FORBIDDEN_PACKAGE_NAMES or name.startswith("pico4-"):
            raise GamescopeBuildError(f"Forbidden package in gamescope delta manifest: {name!r}")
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
            raise GamescopeBuildError(f"Invalid sha256/size_bytes for delta package {name!r}")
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
                manifest_source=DELTA_MANIFEST_RELPATH if is_shipped_default else "custom-manifest",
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
        extract_files = tuple(normalize_relpath(str(f)) for f in raw.get("extract_files", ()))
        if not extract_files:
            raise GamescopeBuildError(f"Reused package {name!r} missing extract_files allowlist")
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
                    manifest_source=str(raw.get("source_manifest") or bp["manifest_sources"][0]),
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


def _hash_regular_file_bounded(path: Path, max_bytes: int | None = None) -> tuple[str, int]:
    limit = MAX_ARCHIVE_FILE_BYTES if max_bytes is None else max_bytes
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
            raise GamescopeBuildError(f"File {path.name} exceeds bounded size limit ({st.st_size} > {limit})")
        hasher = hashlib.sha256()
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise GamescopeBuildError(f"File {path.name} grew past bounded size limit")
            hasher.update(chunk)
        return hasher.hexdigest(), total
    except GamescopeBuildError:
        raise
    except OSError as exc:
        raise GamescopeBuildError(f"Cannot read {path.name}: {exc}") from exc
    finally:
        os.close(fd)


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

    for pin in info["all_pins"]:
        found = _locate_archive(dirs, pin.filename)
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
        try:
            got_sha, got_size = _hash_regular_file_bounded(found)
        except (GamescopeBuildError, OSError) as exc:
            mismatched.append({"name": pin.name, "filename": pin.filename, "reason": str(exc)})
            errors.append(f"Unreadable archive {pin.filename}: {exc}")
            continue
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


def _read_verified_archive_tar_stream(pkg_path: Path, expected_sha: str, expected_size: int) -> bytes:
    """Read, SHA-256 verify, and decompress an archive strictly into bounded memory."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(pkg_path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GamescopeBuildError(f"Archive is not a regular file: {pkg_path.name}")
        chunks: list[bytes] = []
        total = 0
        while True:
            c = os.read(fd, 65536)
            if not c:
                break
            total += len(c)
            if total > MAX_ARCHIVE_FILE_BYTES:
                raise GamescopeBuildError(f"Archive {pkg_path.name} exceeds compressed read cap")
            chunks.append(c)
        raw = b"".join(chunks)
    finally:
        os.close(fd)

    actual_sha = hashlib.sha256(raw).hexdigest()
    if len(raw) != expected_size or actual_sha != expected_sha:
        raise GamescopeBuildError(
            f"TOCTOU digest/size mismatch on {pkg_path.name}: expected {expected_sha} ({expected_size} B), "
            f"got {actual_sha} ({len(raw)} B)"
        )

    name = pkg_path.name
    if name.endswith((".zst", ".zstd")):
        if _stdlib_zstd is not None:
            out = _stdlib_zstd.decompress(raw)
        elif _thirdparty_zstd is not None:
            dctx = _thirdparty_zstd.ZstdDecompressor()
            with dctx.stream_reader(io.BytesIO(raw)) as rdr:
                parts: list[bytes] = []
                acc = 0
                while True:
                    blk = rdr.read(65536)
                    if not blk:
                        break
                    acc += len(blk)
                    if acc > MAX_PKG_UNCOMPRESSED_BYTES:
                        raise GamescopeBuildError(f"{pkg_path.name} exceeds uncompressed limit")
                    parts.append(blk)
                out = b"".join(parts)
        else:
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise GamescopeBuildError("Cannot decompress .zst archive: no zstd module or binary available")
            proc = subprocess.run(
                [zstd_bin, "-dc", "--no-progress"],
                input=raw,
                capture_output=True,
                check=False,
            )
            if proc.returncode != 0:
                raise GamescopeBuildError(f"zstd failed on {pkg_path.name}: {proc.stderr.decode(errors='replace')}")
            out = proc.stdout
        if len(out) > MAX_PKG_UNCOMPRESSED_BYTES:
            raise GamescopeBuildError(f"{pkg_path.name} exceeds uncompressed limit ({len(out)} B)")
        return out
    return raw


def _extract_selected_entries(
    pin: _ResolvedPin,
    pkg_path: Path,
    entries_by_path: dict[str, _LayerEntry],
) -> None:
    """Extract allowlisted clean entries from a verified archive into ``entries_by_path``."""
    tar_bytes = _read_verified_archive_tar_stream(pkg_path, pin.sha256, pin.size_bytes)
    exact_allow = set(pin.extract_files) if pin.role == "reused_from_base" else None
    found_exact: set[str] = set()

    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
        for member in tf.getmembers():
            raw_name = member.name.lstrip("./")
            if not raw_name or raw_name.startswith("."):
                continue
            rel = normalize_relpath(raw_name)
            if member.isdir():
                continue

            if exact_allow is not None:
                if rel not in exact_allow:
                    continue
                found_exact.add(rel)
            else:
                if not should_extract_delta_member(pin.name, rel):
                    continue

            if rel in FORBIDDEN_EXACT_PATHS or any(rel.startswith(pref) for pref in FORBIDDEN_EXTRACT_PREFIXES):
                raise GamescopeBuildError(f"Forbidden path {rel!r} matched in {pin.name}")

            mode = stat.S_IMODE(member.mode)
            if mode & 0o6000:
                raise GamescopeBuildError(f"Refusing SUID/SGID archive member /{rel} ({mode:04o}) in {pin.name}")

            if member.issym():
                validate_symlink_target_confined(rel, member.linkname)
                ent = _LayerEntry(
                    path=rel,
                    kind="symlink",
                    mode=0o777,
                    linkname=member.linkname,
                    source_pkg=pin.name,
                )
            elif member.isreg():
                fh = tf.extractfile(member)
                if fh is None:
                    raise GamescopeBuildError(f"Unable to read regular member /{rel} from {pin.name}")
                data = fh.read()
                clean_mode = 0o755 if (mode & 0o111) else 0o644
                ent = _LayerEntry(
                    path=rel,
                    kind="file",
                    mode=clean_mode,
                    data=data,
                    size=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                    source_pkg=pin.name,
                )
            else:
                raise GamescopeBuildError(f"Refusing non-regular/non-symlink member /{rel} in {pin.name}")

            prev = entries_by_path.get(rel)
            if prev is not None:
                same = (
                    prev.kind == ent.kind
                    and prev.mode == ent.mode
                    and prev.sha256 == ent.sha256
                    and prev.linkname == ent.linkname
                )
                if not same:
                    raise GamescopeBuildError(
                        f"Intra-layer path collision at /{rel} between {prev.source_pkg!r} and {pin.name!r}"
                    )
                continue

            if len(entries_by_path) >= MAX_LAYER_ENTRIES:
                raise GamescopeBuildError(f"Layer entry count exceeded cap ({MAX_LAYER_ENTRIES})")
            entries_by_path[rel] = ent

    if exact_allow is not None:
        missing_members = sorted(exact_allow - found_exact)
        if missing_members:
            raise GamescopeBuildError(
                f"Reused archive {pin.filename} missing expected members: {', '.join(missing_members)}"
            )


def _target_catalog_exclusions() -> tuple[frozenset[str], tuple[str, ...]]:
    target_catalog, _ = import_frico_target()
    exact: set[str] = set()
    prefixes: set[str] = set()
    for sel in target_catalog.CURATED_PACKAGES:
        exact.update(sel.allow_exact)
        exact.update(sel.required_paths)
        prefixes.update(sel.allow_prefixes)
    return frozenset(exact), tuple(sorted(prefixes))


def _compute_overlay_tree_sha256(entries: list[_LayerEntry]) -> str:
    hasher = hashlib.sha256()
    hasher.update(f"frico-gamescope-overlay-v1\n{LAYER_NAME}\n".encode("utf-8"))
    for ent in sorted(entries, key=lambda e: e.path):
        if ent.kind == "file":
            line = f"F {ent.mode:04o} {ent.size} {ent.sha256} {ent.path}\n"
        elif ent.kind == "symlink":
            line = f"L 0777 {ent.path} -> {ent.linkname}\n"
        else:
            line = f"D {ent.mode:04o} {ent.path}\n"
        hasher.update(line.encode("utf-8"))
    return hasher.hexdigest()


def _compute_composed_base_tree_sha256(entries: list[dict[str, Any]]) -> str:
    hasher = hashlib.sha256()
    hasher.update(f"frico-composed-base-v1\n{COMPATIBLE_BASE_PROFILE}+{LAYER_NAME}\n".encode("utf-8"))
    for rec in sorted(entries, key=lambda r: r["path"]):
        kind = rec["kind"]
        if kind == "file":
            line = f"F {rec['mode']} {rec['size_bytes']} {rec['sha256']} {rec['path']}\n"
        elif kind == "symlink":
            line = f"L 0777 {rec['path']} -> {rec['linkname']}\n"
        else:
            line = f"D {rec['mode']} {rec['path']}\n"
        hasher.update(line.encode("utf-8"))
    return hasher.hexdigest()


def _layer_entries_to_structure_map(all_entries: list[_LayerEntry]) -> dict[str, dict[str, Any]]:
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
    plan = plan_gamescope_layer(
        inputs_dir,
        base_dir=base_dir,
        delta_manifest_path=delta_manifest_path,
    )
    if not plan["ready"]:
        raise GamescopeBuildError(
            "Cannot build Gamescope layer with incomplete/invalid inputs: " + "; ".join(plan["errors"][:10])
        )

    try:
        resolved_base = validate_existing_dir(base_dir, "base_dir") if base_dir is not None else None
        resolved_target = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    dirs = _normalize_inputs_dirs(inputs_dir)
    info = plan["_pin_catalog"]
    resolved_paths: dict[str, Path] = plan["_resolved_paths"]

    entries_by_path: dict[str, _LayerEntry] = {}
    for pin in info["all_pins"]:
        _extract_selected_entries(pin, resolved_paths[pin.name], entries_by_path)

    if info["is_shipped_default"]:
        missing_req = [p for p in REQUIRED_OVERLAY_PATHS if p not in entries_by_path]
        if missing_req:
            raise GamescopeBuildError(
                "Staged Gamescope overlay missing required paths: " + ", ".join(missing_req)
            )

    tgt_exact, tgt_prefixes = _target_catalog_exclusions()
    target_hits = sorted(
        p for p in entries_by_path if p in tgt_exact or any(p.startswith(pref) for pref in tgt_prefixes)
    )
    if target_hits:
        raise GamescopeBuildError(
            "Gamescope overlay overlaps frico_target curated paths: " + ", ".join(target_hits[:10])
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
                "Refusing to clobber or conflict with existing clean base_dir: " + "; ".join(conflicts[:10])
            )

    if resolved_target is not None:
        try:
            tgt_struct = scan_tree_structure(resolved_target)
        except GamescopeSafetyError as exc:
            raise GamescopeBuildError(f"Unsafe target_overlay_dir: {exc}") from exc
        conflicts_t = detect_tree_conflicts(tgt_struct, ov_struct)
        if conflicts_t:
            raise GamescopeBuildError(
                "Refusing to clobber or conflict with existing target_overlay_dir: " + "; ".join(conflicts_t[:10])
            )

    tree_sha = _compute_overlay_tree_sha256(all_entries)

    overlaps: list[tuple[Path, str]] = [(d, "inputs_dir") for d in dirs]
    if resolved_base is not None:
        overlaps.append((resolved_base, "base_dir"))
    if resolved_target is not None:
        overlaps.append((resolved_target, "target_overlay_dir"))

    try:
        root_fd, out_abs = create_private_fresh_dir(output_dir, label="output_dir", forbidden_overlaps=overlaps)
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    try:
        try:
            os.mkdir("overlay", 0o755, dir_fd=root_fd)
            ov_fd = os.open(
                "overlay",
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=root_fd,
            )
            try:
                # Explicitly set newly created overlay/ root to 0755 regardless of process umask (e.g. 077).
                os.fchmod(ov_fd, 0o755)
                for d_ent in dir_entries:
                    _, opened = open_or_mkdir_confined_dir(ov_fd, tuple(d_ent.path.split("/")), mode=0o755)
                    for fd in reversed(opened):
                        os.close(fd)
                for ent in leaf_entries:
                    parts = ent.path.split("/")
                    parent_fd, opened = open_or_mkdir_confined_dir(ov_fd, tuple(parts[:-1]), mode=0o755)
                    try:
                        if ent.kind == "file":
                            write_confined_new_file(parent_fd, parts[-1], ent.data, mode=ent.mode)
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
            write_confined_new_file(root_fd, "manifest.json", manifest_bytes, mode=0o600)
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


_KEY_GAMESCOPE_ELFS: tuple[tuple[str, bool, bool, bool], ...] = (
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
        return None, None, f"/{rel_path} does not resolve to a regular file inside {root_label}"
    return cur_rel, target_meta, None


def _verify_gamescope_runtime_artifacts(
    root_dir: Path,
    actual_struct: dict[str, dict[str, Any]],
    *,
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
                errors.append(f"Missing required shipped path in {root_label}: /{req_rel}")
            else:
                _, _, err = _resolve_confined_regular_file(req_rel, actual_struct, root_label)
                if err is not None:
                    errors.append(err)

    xrs = import_frico_xr_session()
    elf_targets: list[tuple[str, bool, bool, bool, bool]] = [
        (rel, is_so, need_exec, need_openvr, require_shipped_paths)
        for rel, is_so, need_exec, need_openvr in _KEY_GAMESCOPE_ELFS
    ]
    for extra_rel in extra_required_so:
        elf_targets.append((extra_rel, True, False, False, True))

    for rel_bin, is_so, need_exec, need_openvr, required in elf_targets:
        if rel_bin not in actual_struct:
            if required:
                errors.append(f"Missing required key binary/library in {root_label}: /{rel_bin}")
            continue
        cur_rel, target_meta, resolve_err = _resolve_confined_regular_file(rel_bin, actual_struct, root_label)
        if resolve_err is not None or cur_rel is None or target_meta is None:
            errors.append(resolve_err or f"/{rel_bin} failed resolution inside {root_label}")
            continue
        if need_exec and (target_meta["mode"] & 0o111) == 0:
            errors.append(f"/{rel_bin} lacks execute bits ({target_meta['mode']:04o})")
        try:
            raw = read_regular_file_bounded_nofollow(
                root_dir / cur_rel,
                f"/{cur_rel}",
                max_bytes=MAX_ARCHIVE_FILE_BYTES,
            )
        except (GamescopeSafetyError, OSError) as exc:
            errors.append(f"/{rel_bin}: cannot read ELF safely ({exc})")
            continue
        info = xrs.inspect_elf64_aarch64_bytes(raw, expect_shared_object=is_so, parse_dynamic=True)
        elf_checks[f"/{rel_bin}"] = {
            "ok": info["ok"],
            "code": info["code"],
            "machine": info.get("machine"),
        }
        if not info["ok"]:
            errors.append(f"/{rel_bin}: ELF64 AArch64 check failed ({info['code']}: {info.get('detail')})")
        elif need_openvr:
            markers = {m.decode("ascii"): (m in raw) for m in xrs.GAMESCOPE_OPENVR_MARKERS}
            elf_checks[f"/{rel_bin}"]["openvr_markers"] = markers
            if not all(markers.values()):
                errors.append(f"/{rel_bin}: missing OpenVR backend markers")

    egl_vendor_rel = "usr/share/glvnd/egl_vendor.d/50_mesa.json"
    egl_vendor_meta = actual_struct.get(egl_vendor_rel)
    if egl_vendor_meta is None:
        if require_shipped_paths:
            errors.append(f"Missing required GLVND EGL vendor manifest in {root_label}: /{egl_vendor_rel}")
    elif egl_vendor_meta["kind"] != "file":
        errors.append(f"/{egl_vendor_rel} must be a regular file")
    else:
        try:
            egl_doc, _ = read_json_nofollow_strict(root_dir / egl_vendor_rel, "50_mesa.json")
            icd_obj = egl_doc.get("ICD")
            lib_path = icd_obj.get("library_path") if isinstance(icd_obj, dict) else None
            if lib_path != "libEGL_mesa.so.0":
                errors.append(
                    f"/{egl_vendor_rel} ICD.library_path must equal 'libEGL_mesa.so.0', got {lib_path!r}"
                )
        except (GamescopeSafetyError, OSError) as exc:
            errors.append(f"Invalid /{egl_vendor_rel}: {exc}")

    return elf_checks, errors


def _hash_tree_as_composed_base(root_dir: Path) -> str:
    """Compute the deterministic composed-base tree SHA-256 directly from a materialized rootfs."""
    struct_map = scan_tree_structure(root_dir)
    records: list[dict[str, Any]] = []
    for rel, meta in sorted(struct_map.items()):
        kind = meta["kind"]
        rec: dict[str, Any] = {"path": rel, "kind": kind, "mode": f"{meta['mode']:04o}"}
        if kind == "symlink":
            rec["linkname"] = meta["linkname"]
        elif kind == "file":
            sha, sz = _hash_regular_file_bounded(root_dir / rel)
            rec["size_bytes"] = sz
            rec["sha256"] = sha
        records.append(rec)
    return _compute_composed_base_tree_sha256(records)


def verify_gamescope_layer(
    output_dir: Path,
    *,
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
        resolved_base = validate_existing_dir(base_dir, "base_dir") if base_dir is not None else None
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    mpath = out_abs / "manifest.json"
    ov_dir = out_abs / "overlay"
    if not mpath.is_file() or os.path.islink(mpath) or not ov_dir.is_dir() or os.path.islink(ov_dir):
        raise GamescopeVerifyError("output_dir must contain regular manifest.json and directory overlay/")

    try:
        doc, manifest_raw = read_json_nofollow_strict(mpath, "manifest.json", require_mode=0o600)
        ov_mode = stat.S_IMODE(os.lstat(ov_dir).st_mode)
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeVerifyError(str(exc)) from exc
    manifest_sha = hashlib.sha256(manifest_raw).hexdigest()

    errors: list[str] = []
    if ov_mode != 0o755:
        errors.append(f"overlay/ directory must have mode 0755 (got {ov_mode:04o})")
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
        errors.append(f"Invalid compatible_base_profile: {doc.get('compatible_base_profile')!r}")

    is_shipped_flag = doc.get("is_shipped_default_manifest")
    if type(is_shipped_flag) is not bool:
        errors.append(f"is_shipped_default_manifest must be boolean, got {is_shipped_flag!r}")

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
            catalog = _load_pin_catalog(delta_manifest_path=None, enforce_base_disjoint=True)
            shipped_provenance_checked = True
        else:
            if is_shipped_flag is not False:
                errors.append(
                    "Custom manifest verification rejects manifests claiming is_shipped_default_manifest=True"
                )
            catalog = _load_pin_catalog(delta_manifest_path=delta_manifest_path, enforce_base_disjoint=False)

        expected_pkgs = [p.to_dict() for p in catalog["all_pins"]]
        expected_delta_count = len(catalog["delta_pins"])
        expected_reused_count = len(catalog["reused_pins"])
        allowed_source_pkgs = {p.name for p in catalog["all_pins"]}

        raw_pkgs = doc.get("packages")
        if not isinstance(raw_pkgs, list) or not raw_pkgs:
            errors.append("manifest.json 'packages' must be a non-empty list matching pinned catalog")
        elif raw_pkgs != expected_pkgs:
            errors.append(
                f"manifest.json 'packages' does not match expected pinned catalog "
                f"(manifest has {len(raw_pkgs)} entries, catalog expects {len(expected_pkgs)})"
            )
    except GamescopeBuildError as exc:
        errors.append(f"Cannot load expected pin catalog for provenance verification: {exc}")

    # 4. Walk overlay/ strictly read-only without following symlinks
    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise GamescopeVerifyError("manifest.json entries must be a list")
    if not raw_entries:
        errors.append("manifest.json entries must be non-empty")

    expected: dict[str, dict[str, Any]] = {}
    for rec in raw_entries:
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

    try:
        actual_struct = scan_tree_structure(ov_dir)
    except (GamescopeSafetyError, OSError) as exc:
        errors.append(str(exc))
        actual_struct = {}

    actual_paths = set(actual_struct)
    for extra in sorted(actual_paths - set(expected)):
        errors.append(f"Unexpected extra path in overlay/: /{extra}")
    for miss in sorted(set(expected) - actual_paths):
        errors.append(f"Missing expected path in overlay/: /{miss}")

    rebuilt_entries: list[_LayerEntry] = []
    obs_dirs = 0
    obs_files = 0
    obs_symlinks = 0
    obs_file_bytes = 0

    for rel, rec in sorted(expected.items()):
        if rel == "usr/lib/dri" or rel in FORBIDDEN_EXACT_PATHS or any(rel.startswith(pref) for pref in FORBIDDEN_EXTRACT_PREFIXES):
            errors.append(f"Forbidden path present in overlay/: /{rel}")
        if rel not in actual_struct:
            continue
        meta = actual_struct[rel]
        kind = rec.get("kind")
        src_pkg = rec.get("source_pkg")
        if kind == "dir":
            if meta["kind"] != "dir":
                errors.append(f"/{rel}: expected directory, got {meta['kind']}")
                continue
            if src_pkg != "frico-gamescope-layout":
                errors.append(f"/{rel}: unexpected dir source_pkg {src_pkg!r}")
            mode = meta["mode"]
            if mode & 0o6000:
                errors.append(f"/{rel}: SUID/SGID dir mode forbidden ({mode:04o})")
            if f"{mode:04o}" != rec.get("mode"):
                errors.append(f"/{rel}: dir mode mismatch ({mode:04o} != {rec.get('mode')})")
            obs_dirs += 1
            rebuilt_entries.append(_LayerEntry(path=rel, kind="dir", mode=mode))
        elif kind == "symlink":
            if meta["kind"] != "symlink":
                errors.append(f"/{rel}: expected symlink, got {meta['kind']}")
                continue
            if allowed_source_pkgs and src_pkg not in allowed_source_pkgs:
                errors.append(f"/{rel}: unknown source_pkg {src_pkg!r}")
            tgt = meta["linkname"]
            try:
                validate_symlink_target_confined(rel, str(tgt))
            except GamescopeSafetyError as exc:
                errors.append(str(exc))
            if tgt != rec.get("linkname"):
                errors.append(f"/{rel}: symlink target mismatch ({tgt!r} != {rec.get('linkname')!r})")
            obs_symlinks += 1
            rebuilt_entries.append(_LayerEntry(path=rel, kind="symlink", mode=0o777, linkname=tgt))
        elif kind == "file":
            if meta["kind"] != "file":
                errors.append(f"/{rel}: expected regular file, got {meta['kind']}")
                continue
            if allowed_source_pkgs and src_pkg not in allowed_source_pkgs:
                errors.append(f"/{rel}: unknown source_pkg {src_pkg!r}")
            mode = meta["mode"]
            if mode & 0o6000:
                errors.append(f"/{rel}: SUID/SGID mode forbidden ({mode:04o})")
            if f"{mode:04o}" != rec.get("mode"):
                errors.append(f"/{rel}: mode mismatch ({mode:04o} != {rec.get('mode')})")
            try:
                sha, sz = _hash_regular_file_bounded(ov_dir / rel)
            except (GamescopeBuildError, GamescopeSafetyError, OSError) as exc:
                errors.append(f"/{rel}: cannot hash/read file ({exc})")
                continue
            if sz != rec.get("size_bytes") or sha != rec.get("sha256"):
                errors.append(f"/{rel}: digest/size mismatch")
            obs_files += 1
            obs_file_bytes += sz
            rebuilt_entries.append(_LayerEntry(path=rel, kind="file", mode=mode, size=sz, sha256=sha))
        else:
            errors.append(f"/{rel}: unknown entry kind {kind!r}")

    computed_tree_sha = _compute_overlay_tree_sha256(rebuilt_entries)
    if computed_tree_sha != doc.get("overlay_tree_sha256"):
        errors.append("overlay_tree_sha256 mismatch")

    trusted_shipped_digest_matched = False
    if delta_manifest_path is None:
        trusted_shipped_digest_matched = computed_tree_sha == TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256
        if not trusted_shipped_digest_matched:
            errors.append(
                f"overlay_tree_sha256 {computed_tree_sha} does not match trusted shipped pin "
                f"{TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256}"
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
                errors.append(f"counts[{k!r}] must be a non-negative integer, got {act_v!r}")
            elif exp_v is not None and act_v != exp_v:
                errors.append(f"counts[{k!r}] mismatch: manifest has {act_v}, observed {exp_v}")

    # 6. Shared static verification: REQUIRED_OVERLAY_PATHS, key ARM64 ELFs, and GLVND 50_mesa.json
    elf_checks, runtime_errors = _verify_gamescope_runtime_artifacts(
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
        "shipped_provenance_checked": shipped_provenance_checked and trusted_shipped_digest_matched and len(errors) == 0,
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
        raise GamescopeBuildError(f"frico_system_base.verify_clean_base failed: {exc}") from exc
    if not base_ver.get("verified"):
        raise GamescopeBuildError(
            "Refusing unverified base_out_dir: " + "; ".join(base_ver.get("errors", [])[:10])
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
        gs_ver = verify_gamescope_layer(resolved_gs_out, base_dir=base_root_dir, delta_manifest_path=None)
    except GamescopeVerifyError as exc:
        raise GamescopeBuildError(str(exc)) from exc
    if not gs_ver.get("verified") or gs_ver.get("shipped_provenance_checked") is not True:
        raise GamescopeBuildError(
            "Refusing unverified or non-shipped gamescope_out_dir: "
            + "; ".join(gs_ver.get("errors", [])[:10])
        )
    if gs_ver.get("base_clobber_count", 0) != 0:
        raise GamescopeBuildError(
            "Refusing compose-base due to conflicts with clean base: "
            + "; ".join(gs_ver.get("base_conflicts", [])[:10])
        )

    gs_overlay_dir = resolved_gs_out / "overlay"
    overlaps = [(resolved_base_out, "base_out_dir"), (resolved_gs_out, "gamescope_out_dir")]
    try:
        root_fd, out_abs = create_private_fresh_dir(output_dir, label="output_dir", forbidden_overlaps=overlaps)
    except GamescopeSafetyError as exc:
        raise GamescopeBuildError(str(exc)) from exc

    try:
        try:
            os.mkdir("base", 0o755, dir_fd=root_fd)
            dest_base_fd = os.open(
                "base",
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=root_fd,
            )
            try:
                os.fchmod(dest_base_fd, 0o755)
                base_struct, ov_struct = copy_merge_no_clobber_confined(
                    base_root_dir, gs_overlay_dir, dest_base_fd
                )
            finally:
                os.close(dest_base_fd)

            # Build deterministic manifest records directly from materialized base/ (verifying bytes)
            merged_base_path = out_abs / "base"
            merged_records: list[dict[str, Any]] = []
            dirs_cnt = 0
            files_cnt = 0
            symlinks_cnt = 0
            file_bytes = 0
            all_paths = sorted(set(base_struct) | set(ov_struct))
            for rel in all_paths:
                if rel in ov_struct and (rel not in base_struct or ov_struct[rel]["kind"] != "dir"):
                    layer_tag = "gamescope"
                    meta = ov_struct[rel]
                else:
                    layer_tag = "base"
                    meta = base_struct[rel]
                rec: dict[str, Any] = {
                    "path": rel,
                    "kind": meta["kind"],
                    "mode": f"{meta['mode']:04o}",
                    "layer": layer_tag,
                }
                if meta["kind"] == "dir":
                    dirs_cnt += 1
                elif meta["kind"] == "symlink":
                    symlinks_cnt += 1
                    rec["linkname"] = meta["linkname"]
                elif meta["kind"] == "file":
                    sha, sz = _hash_regular_file_bounded(merged_base_path / rel)
                    files_cnt += 1
                    file_bytes += sz
                    rec["size_bytes"] = sz
                    rec["sha256"] = sha
                merged_records.append(rec)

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
                    "directories": dirs_cnt,
                    "regular_files": files_cnt,
                    "symlinks": symlinks_cnt,
                    "regular_file_bytes": file_bytes,
                    "base_entries": len(base_struct),
                    "gamescope_entries": len(ov_struct),
                    "overridden_paths": 0,
                },
                "composed_base_tree_sha256": composed_sha,
                "entries": merged_records,
            }
            raw_manifest = (json.dumps(composed_doc, indent=2) + "\n").encode("utf-8")
            write_confined_new_file(root_fd, COMPOSED_MANIFEST_NAME, raw_manifest, mode=0o600)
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


def verify_composed_base(output_dir: Path) -> dict[str, Any]:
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
    if not mpath.is_file() or os.path.islink(mpath) or not base_dir.is_dir() or os.path.islink(base_dir):
        raise GamescopeVerifyError(
            f"output_dir must contain regular {COMPOSED_MANIFEST_NAME} and directory base/"
        )

    try:
        doc, manifest_raw = read_json_nofollow_strict(mpath, COMPOSED_MANIFEST_NAME, require_mode=0o600)
        base_mode = stat.S_IMODE(os.lstat(base_dir).st_mode)
    except (GamescopeSafetyError, OSError) as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    errors: list[str] = []
    if base_mode != 0o755:
        errors.append(f"base/ directory must have mode 0755 (got {base_mode:04o})")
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
                errors.append(f"scope_boundaries[{k!r}] must be {exp_bool!r}, got {actual!r}")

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
        errors.append("source_base provenance missing, invalid, or not verified shipped pico4-runtime")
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
        errors.append("source_gamescope provenance missing, invalid, or not verified shipped gamescope-xwayland")
    else:
        src_gs_checked = src_gs["checked_entries"]

    raw_entries = doc.get("entries")
    if not isinstance(raw_entries, list):
        raise GamescopeVerifyError("composed-manifest.json entries must be a list")
    if not raw_entries:
        errors.append("composed-manifest.json entries must be non-empty")

    expected: dict[str, dict[str, Any]] = {}
    for rec in raw_entries:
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

    try:
        actual_struct = scan_tree_structure(base_dir)
    except (GamescopeSafetyError, OSError) as exc:
        errors.append(str(exc))
        actual_struct = {}

    if "manifest.json" in actual_struct or COMPOSED_MANIFEST_NAME in actual_struct:
        errors.append("base/ must not contain top-level manifest files")

    actual_paths = set(actual_struct)
    for extra in sorted(actual_paths - set(expected)):
        errors.append(f"Unexpected extra path in base/: /{extra}")
    for miss in sorted(set(expected) - actual_paths):
        errors.append(f"Missing expected path in base/: /{miss}")

    def _is_composed_forbidden(rel_path: str) -> bool:
        return rel_path in COMPOSED_FORBIDDEN_EXACT_PATHS or any(
            rel_path.startswith(pref) for pref in COMPOSED_FORBIDDEN_PREFIXES
        )

    for rel in sorted(actual_paths):
        if _is_composed_forbidden(rel):
            errors.append(f"Forbidden path present in base/: /{rel}")

    rebuilt_records: list[dict[str, Any]] = []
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
        if layer_tag == "gamescope":
            if rel in FORBIDDEN_EXACT_PATHS or any(rel.startswith(pref) for pref in FORBIDDEN_EXTRACT_PREFIXES):
                errors.append(f"Forbidden gamescope-layer path in base/: /{rel}")
        if rel not in actual_struct:
            continue
        meta = actual_struct[rel]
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
        if kind != meta["kind"]:
            errors.append(f"/{rel}: kind mismatch ({meta['kind']} != {kind})")
            continue
        mode = meta["mode"]
        if mode & 0o6000:
            errors.append(f"/{rel}: SUID/SGID mode forbidden ({mode:04o})")
        if kind != "symlink" and f"{mode:04o}" != rec.get("mode"):
            errors.append(f"/{rel}: mode mismatch ({mode:04o} != {rec.get('mode')})")
        r_out: dict[str, Any] = {"path": rel, "kind": kind, "mode": f"{mode:04o}"}
        if kind == "dir":
            obs_dirs += 1
        elif kind == "symlink":
            obs_symlinks += 1
            try:
                validate_symlink_target_confined(rel, str(meta["linkname"]))
            except GamescopeSafetyError as exc:
                errors.append(str(exc))
            if meta["linkname"] != rec.get("linkname"):
                errors.append(f"/{rel}: symlink target mismatch")
            r_out["linkname"] = meta["linkname"]
        elif kind == "file":
            try:
                sha, sz = _hash_regular_file_bounded(base_dir / rel)
            except (GamescopeBuildError, GamescopeSafetyError, OSError) as exc:
                errors.append(f"/{rel}: cannot hash/read file ({exc})")
                continue
            obs_files += 1
            obs_bytes += sz
            if sz != rec.get("size_bytes") or sha != rec.get("sha256"):
                errors.append(f"/{rel}: digest/size mismatch")
            r_out["size_bytes"] = sz
            r_out["sha256"] = sha
        rebuilt_records.append(r_out)

    computed_sha = _compute_composed_base_tree_sha256(rebuilt_records)
    if computed_sha != doc.get("composed_base_tree_sha256"):
        errors.append("composed_base_tree_sha256 mismatch")

    # Verify REQUIRED_OVERLAY_PATHS belong to the gamescope layer (prevent layer-tag forgery)
    for req_rel in REQUIRED_OVERLAY_PATHS:
        if req_rel in expected and expected[req_rel].get("layer") != "gamescope":
            errors.append(f"Required overlay path /{req_rel} must have layer='gamescope'")

    # Shared static parity check: REQUIRED_OVERLAY_PATHS, key ARM64 ELFs (incl. base GLVND), and 50_mesa.json
    elf_checks, runtime_errors = _verify_gamescope_runtime_artifacts(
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
                errors.append(f"counts[{k!r}] mismatch: manifest has {act_v!r}, observed {exp_v}")
        if src_base_checked is not None and raw_counts.get("base_entries") != src_base_checked:
            errors.append(
                f"source_base.checked_entries ({src_base_checked}) != counts.base_entries ({raw_counts.get('base_entries')!r})"
            )
        if src_gs_checked is not None and raw_counts.get("gamescope_entries") != src_gs_checked:
            errors.append(
                f"source_gamescope.checked_entries ({src_gs_checked}) != counts.gamescope_entries ({raw_counts.get('gamescope_entries')!r})"
            )

    # Source-controlled trusted shipped composition digest policy (prevents metadata-only forged origin)
    trusted_digest_ok = (
        computed_sha == TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256
        and isinstance(src_base, dict)
        and src_base.get("base_tree_sha256") == TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256
        and isinstance(src_gs, dict)
        and src_gs.get("overlay_tree_sha256") == TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256
    )
    if not trusted_digest_ok:
        errors.append(
            f"Composed base tree digest {computed_sha} (base={src_base.get('base_tree_sha256') if isinstance(src_base, dict) else None!r}, "
            f"gamescope={src_gs.get('overlay_tree_sha256') if isinstance(src_gs, dict) else None!r}) does not match trusted shipped composition pins"
        )

    return {
        "schema_version": 1,
        "verified": len(errors) == 0,
        "trusted_shipped_digest_matched": trusted_digest_ok,
        "artifact_kind": doc.get("artifact_kind"),
        "manifest_sha256": hashlib.sha256(manifest_raw).hexdigest(),
        "composed_base_tree_sha256": computed_sha,
        "checked_entries": len(expected),
        "elf_checks": elf_checks,
        "errors": errors,
        "boot_ready": False,
        "flashable_image": False,
    }


def _create_temp_merged_dir(base_dir: Path, overlay_dir: Path, prefix: str) -> tuple[tempfile.TemporaryDirectory[str], Path]:
    """Create a fresh private 0700 temp directory containing a confined no-follow merge."""
    td = tempfile.TemporaryDirectory(prefix=prefix)
    try:
        td_path = Path(td.name)
        os.chmod(td_path, 0o700)
        td_fd = os.open(td_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
        try:
            os.mkdir("merged", 0o755, dir_fd=td_fd)
            m_fd = os.open(
                "merged",
                os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0),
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
        resolved_gs = validate_existing_dir(gamescope_overlay_dir, "gamescope_overlay_dir")
        resolved_tgt = (
            validate_existing_dir(target_overlay_dir, "target_overlay_dir")
            if target_overlay_dir is not None
            else None
        )
    except GamescopeSafetyError as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    base_mod = import_frico_system_base()
    try:
        td, merged = _create_temp_merged_dir(resolved_base, resolved_gs, "frico-gs-viab-")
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
        resolved_gs = validate_existing_dir(gamescope_overlay_dir, "gamescope_overlay_dir")
        resolved_tgt = validate_existing_dir(target_stage_dir, "target_stage_dir")
    except GamescopeSafetyError as exc:
        raise GamescopeVerifyError(str(exc)) from exc

    xrs = import_frico_xr_session()
    try:
        td, merged = _create_temp_merged_dir(resolved_base, resolved_gs, "frico-gs-xrs-")
    except GamescopeSafetyError as exc:
        raise GamescopeVerifyError(str(exc)) from exc
    with td:
        return xrs.inspect_session_prerequisites(
            merged,
            resolved_tgt,
            verify_target_manifest=verify_target_manifest,
            redact_paths=redact_paths,
        )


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

    gs_ver = verify_gamescope_layer(resolved_gs_out, base_dir=resolved_base, delta_manifest_path=None)
    if not gs_ver["verified"] or gs_ver.get("shipped_provenance_checked") is not True:
        raise GamescopeBuildError(
            "Gamescope layer failed shipped-provenance verification before ext4 assembly: "
            + "; ".join(gs_ver["errors"][:10])
        )

    _, target_verifier = import_frico_target()
    tgt_ver = target_verifier.verify_staged_target(resolved_target)
    if not tgt_ver.get("verified"):
        raise GamescopeBuildError(
            "frico_target stage failed verification: " + "; ".join(tgt_ver.get("errors", [])[:10])
        )

    try:
        gs_struct = scan_tree_structure(resolved_gs_out / "overlay")
        tgt_struct = scan_tree_structure(resolved_target / "overlay")
        conflicts_gt = detect_tree_conflicts(gs_struct, tgt_struct)
        if conflicts_gt:
            raise GamescopeBuildError(
                "Gamescope overlay conflicts with target overlay: " + "; ".join(conflicts_gt[:10])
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
            path=resolved_base,
            layer_kind="base_dir",
            preserve_host_ownership=False,
            verify_manifest=False,
        ),
        overlays=[
            sys_assembler.DirectoryLayerSpec(
                path=resolved_gs_out / "overlay",
                layer_kind="overlay",
                preserve_host_ownership=False,
                verify_manifest=False,
            ),
            sys_assembler.DirectoryLayerSpec(
                path=resolved_target / "overlay",
                layer_kind="overlay",
                preserve_host_ownership=False,
                verify_manifest=False,
            ),
        ],
    )
    try:
        ext4_manifest = sys_assembler.assemble_ext4(
            cfg,
            output_ext4,
            work_dir=resolved_work,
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
        raise GamescopeBuildError(f"Unexpected SUID paths in composed ext4: {suids[:10]}")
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


_SANDBOX_RTLD_NOW_PY = (
    "import ctypes, json, os, sys\n"
    "libc = ctypes.CDLL('libc.so.6')\n"
    "libc.dlopen.argtypes = [ctypes.c_char_p, ctypes.c_int]\n"
    "libc.dlopen.restype = ctypes.c_void_p\n"
    "libc.dlerror.argtypes = []\n"
    "libc.dlerror.restype = ctypes.c_char_p\n"
    "libc.dlclose.argtypes = [ctypes.c_void_p]\n"
    "libc.dlclose.restype = ctypes.c_int\n"
    "flags = getattr(os, 'RTLD_NOW', 2) | getattr(os, 'RTLD_LOCAL', 0)\n"
    "out = {}\n"
    "for lib in sys.argv[1:]:\n"
    "    libc.dlerror()\n"
    "    h = libc.dlopen(lib.encode('utf-8'), flags)\n"
    "    if h:\n"
    "        libc.dlclose(h)\n"
    "        out[lib] = {'ok': True, 'error': None}\n"
    "    else:\n"
    "        err = libc.dlerror()\n"
    "        out[lib] = {'ok': False, 'error': err.decode('utf-8', 'replace') if err else 'dlopen failed'}\n"
    "print(json.dumps(out, sort_keys=True))\n"
    "sys.exit(0 if all(v['ok'] for v in out.values()) else 1)\n"
)


def _parse_sandbox_rtld_now_probe(
    probe: dict[str, Any],
    expected_libs: Sequence[str],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Validate structured JSON output from the confined ARM64 dlopen(RTLD_NOW) probe."""
    errs: list[str] = []
    parsed: dict[str, dict[str, Any]] = {}
    stdout = str(probe.get("stdout") or "").strip()
    if not stdout:
        detail = str(probe.get("stderr") or "").strip()
        errs.append(f"dlopen_rtld_now produced empty stdout (rc={probe.get('returncode')}): {detail[:200]}")
        return parsed, errs
    try:
        raw = json.loads(stdout)
    except json.JSONDecodeError as exc:
        errs.append(f"dlopen_rtld_now emitted invalid JSON (rc={probe.get('returncode')}): {exc}")
        return parsed, errs
    if not isinstance(raw, dict):
        errs.append("dlopen_rtld_now payload must be a JSON object")
        return parsed, errs

    for lib in expected_libs:
        rec = raw.get(lib)
        if not isinstance(rec, dict) or type(rec.get("ok")) is not bool:
            parsed[lib] = {"ok": False, "error": "missing probe result"}
            errs.append(f"dlopen(RTLD_NOW) missing result for {lib}")
            continue
        ok_flag = rec["ok"]
        err_msg = rec.get("error")
        parsed[lib] = {"ok": ok_flag, "error": str(err_msg) if err_msg is not None else None}
        if not ok_flag:
            errs.append(f"dlopen(RTLD_NOW) failed for {lib}: {err_msg or 'unknown error'}")
    if probe.get("returncode") != 0 and not errs:
        errs.append(f"dlopen_rtld_now exited with rc={probe.get('returncode')}")
    return parsed, errs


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
    td: tempfile.TemporaryDirectory[str] | None = None
    try:
        if composed_base_dir is not None:
            if base_out_dir is not None or gamescope_out_dir is not None:
                raise GamescopeVerifyError("Pass either composed_base_dir OR (base_out_dir + gamescope_out_dir), not both")
            comp_ver = verify_composed_base(composed_base_dir)
            if not comp_ver["verified"]:
                raise GamescopeVerifyError(
                    "Refusing sandbox execution on unverified composed_base_dir: "
                    + "; ".join(comp_ver["errors"][:10])
                )
            if (
                comp_ver.get("trusted_shipped_digest_matched") is not True
                or comp_ver.get("composed_base_tree_sha256") != TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256
            ):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution: composed_base_dir does not match trusted shipped composition digest pin"
                )
            try:
                merged = validate_existing_dir(composed_base_dir, "composed_base_dir") / "base"
            except GamescopeSafetyError as exc:
                raise GamescopeVerifyError(str(exc)) from exc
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
                or base_ver.get("base_tree_sha256") != TRUSTED_SHIPPED_CLEAN_BASE_TREE_SHA256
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

            gs_ver = verify_gamescope_layer(gamescope_out_dir, base_dir=base_root, delta_manifest_path=None)
            if (
                not gs_ver.get("verified")
                or gs_ver.get("shipped_provenance_checked") is not True
                or gs_ver.get("trusted_shipped_digest_matched") is not True
                or gs_ver.get("overlay_tree_sha256") != TRUSTED_SHIPPED_GAMESCOPE_OVERLAY_TREE_SHA256
            ):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution on unverified/unpinned gamescope_out_dir: "
                    + "; ".join(gs_ver.get("errors", [])[:10])
                )
            try:
                gs_overlay = validate_existing_dir(gamescope_out_dir, "gamescope_out_dir") / "overlay"
            except GamescopeSafetyError as exc:
                raise GamescopeVerifyError(str(exc)) from exc
            if os.path.lexists(gs_overlay / "usr/lib/dri"):
                raise GamescopeVerifyError(
                    "Refusing sandbox execution: gamescope_out_dir contains forbidden /usr/lib/dri entry"
                )

            try:
                td, merged = _create_temp_merged_dir(base_root, gs_overlay, "frico-gs-sbx-")
                if os.path.lexists(merged / "usr/lib/dri"):
                    raise GamescopeVerifyError(
                        "Refusing sandbox execution: merged tree contains forbidden /usr/lib/dri entry"
                    )
                merged_sha = _hash_tree_as_composed_base(merged)
            except (GamescopeSafetyError, GamescopeBuildError, OSError) as exc:
                raise GamescopeVerifyError(f"Refusing sandbox execution: merged tree check failed ({exc})") from exc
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
            try:
                resolved_tgt = validate_existing_dir(target_stage_dir, "target_stage_dir")
            except GamescopeSafetyError as exc:
                raise GamescopeVerifyError(str(exc)) from exc
            _, tgt_verifier = import_frico_target()
            tver = tgt_verifier.verify_staged_target(resolved_tgt)
            if not tver.get("verified"):
                raise GamescopeVerifyError(
                    "Refusing unverified target_stage_dir: " + "; ".join(tver.get("errors", [])[:10])
                )

        # Only AFTER full content, forbidden-path, and trusted shipped digest verification may
        # host loader discovery or any subprocess execute.
        xr_smoke = import_frico_xr_driver()
        bwrap_path = shutil.which(bwrap_bin)
        qemu_found = shutil.which(qemu_bin)
        if not bwrap_path or not qemu_found:
            raise GamescopeVerifyError(
                f"Closed sandbox verification requires bwrap ({bwrap_path!r}) and qemu-aarch64 ({qemu_found!r})"
            )
        qemu_path = Path(qemu_found).resolve()
        interp, emu_libs = xr_smoke._resolve_qemu_host_libs(qemu_path)

        def _run_closed(root_dir: Path, target_argv: list[str]) -> dict[str, Any]:
            cmd: list[str] = [
                bwrap_path,
                "--unshare-all",
                "--clearenv",
                "--die-with-parent",
                "--ro-bind",
                str(root_dir / "usr"),
                "/usr",
                "--ro-bind",
                str(root_dir / "etc"),
                "/etc",
                "--symlink",
                "usr/lib",
                "/lib",
                "--symlink",
                "usr/lib",
                "/lib64",
                "--symlink",
                "usr/bin",
                "/bin",
                "--symlink",
                "usr/bin",
                "/sbin",
                "--tmpfs",
                "/tmp",
                "--tmpfs",
                "/run",
                "--tmpfs",
                "/home",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--ro-bind",
                str(qemu_path),
                "/_emu/qemu-aarch64",
                "--ro-bind",
                str(interp),
                f"/_emu/{interp.name}",
            ]
            for soname, host_lib in sorted(emu_libs.items()):
                cmd.extend(["--ro-bind", str(host_lib), f"/_emu/lib/{soname}"])
            cmd.extend(
                [
                    "--setenv",
                    "PATH",
                    "/usr/bin:/bin",
                    "--setenv",
                    "LC_ALL",
                    "C",
                    f"/_emu/{interp.name}",
                    "--library-path",
                    "/_emu/lib",
                    "/_emu/qemu-aarch64",
                    "-cpu",
                    qemu_cpu,
                    *target_argv,
                ]
            )
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
            return {
                "argv": target_argv,
                "returncode": proc.returncode,
                "stdout": proc.stdout.strip(),
                "stderr": proc.stderr.strip(),
            }

        probes = {
            "ld_list_gamescope": _run_closed(merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/bin/gamescope"]),
            "gamescope_version": _run_closed(merged, ["/usr/bin/gamescope", "--version"]),
            "gamescope_help": _run_closed(merged, ["/usr/bin/gamescope", "--help"]),
            "ld_list_xwayland": _run_closed(merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/bin/Xwayland"]),
            "xwayland_version": _run_closed(merged, ["/usr/bin/Xwayland", "-version"]),
            "ld_list_xkbcomp": _run_closed(merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/bin/xkbcomp"]),
            "xkbcomp_version": _run_closed(merged, ["/usr/bin/xkbcomp", "-version"]),
            "ld_list_libgallium": _run_closed(
                merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/libgallium-26.3.0-devel.so"]
            ),
            "ld_list_dri_gbm": _run_closed(
                merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/gbm/dri_gbm.so"]
            ),
            "ld_list_libEGL_mesa": _run_closed(
                merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/libEGL_mesa.so.0"]
            ),
            "ld_list_libGLX_mesa": _run_closed(
                merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/libGLX_mesa.so.0"]
            ),
            "dlopen_rtld_now": _run_closed(
                merged, ["/usr/bin/python3", "-I", "-S", "-c", _SANDBOX_RTLD_NOW_PY, *SANDBOX_RTLD_NOW_LIBS]
            ),
        }

        errors: list[str] = []
        ld_list_keys = (
            "ld_list_gamescope",
            "ld_list_xwayland",
            "ld_list_xkbcomp",
            "ld_list_libgallium",
            "ld_list_dri_gbm",
            "ld_list_libEGL_mesa",
            "ld_list_libGLX_mesa",
        )
        for pname, pres in probes.items():
            if pname == "dlopen_rtld_now":
                continue
            if pres["returncode"] != 0:
                errors.append(f"{pname} exited with rc={pres['returncode']}")
            if pname.startswith("ld_list_") and "not found" in (pres["stdout"] + pres["stderr"]):
                errors.append(f"{pname} reported missing shared libraries")

        rtld_now_results, rtld_now_errors = _parse_sandbox_rtld_now_probe(
            probes["dlopen_rtld_now"], SANDBOX_RTLD_NOW_LIBS
        )
        errors.extend(rtld_now_errors)

        legacy_dri_stubs_absent = not os.path.lexists(merged / "usr/lib/dri")
        if not legacy_dri_stubs_absent:
            errors.append("Composed base unexpectedly contains /usr/lib/dri (legacy DRIL/swrast stubs must stay absent)")

        help_text = probes["gamescope_help"]["stdout"] + "\n" + probes["gamescope_help"]["stderr"]
        openvr_flags_observed = {m: (m in help_text) for m in GAMESCOPE_OPENVR_HELP_MARKERS}
        if not all(openvr_flags_observed.values()):
            missing_m = [k for k, v in openvr_flags_observed.items() if not v]
            errors.append(f"gamescope --help missing OpenVR markers: {', '.join(missing_m)}")

        xw_out = (probes["xwayland_version"]["stdout"] + "\n" + probes["xwayland_version"]["stderr"]).strip()
        if "Xwayland" not in xw_out and "X.Org" not in xw_out:
            errors.append("Xwayland -version output did not identify Xwayland/X.Org")

        session_audit: dict[str, Any] | None = None
        if resolved_tgt is not None:
            xrs = import_frico_xr_session()
            session_audit = xrs.inspect_session_prerequisites(
                merged,
                resolved_tgt,
                verify_target_manifest=True,
                redact_paths=True,
            )
            if session_audit["foss_integration_status"] != "ready":
                errors.append(
                    f"xr/session audit foss_integration_status={session_audit['foss_integration_status']}"
                )
    finally:
        if td is not None:
            td.cleanup()

    return {
        "schema_version": 1,
        "verified": len(errors) == 0,
        "inputs_verified_before_exec": True,
        "trusted_shipped_digest_verified": True,
        "trusted_composed_base_tree_sha256": TRUSTED_SHIPPED_COMPOSED_BASE_TREE_SHA256,
        "isolation": f"bwrap --unshare-all --clearenv --die-with-parent + ro /_emu/qemu-aarch64 -cpu {qemu_cpu} + synthetic /dev + empty tmpfs /home /tmp /run (no display, no D-Bus, no network, no SteamVR)",
        "qemu_cpu": qemu_cpu,
        "compositor_started": False,
        "steamvr_started": False,
        "hardware_touched": False,
        "gamescope_version_line": (
            probes["gamescope_version"]["stdout"] or probes["gamescope_version"]["stderr"]
        ).splitlines()[:2],
        "gamescope_openvr_help_markers": openvr_flags_observed,
        "xwayland_version_lines": xw_out.splitlines()[:4],
        "xkbcomp_version_line": (
            probes["xkbcomp_version"]["stdout"] or probes["xkbcomp_version"]["stderr"]
        ).splitlines()[:2],
        "ld_list_clean": {
            k: (probes[k]["returncode"] == 0 and "not found" not in (probes[k]["stdout"] + probes[k]["stderr"]))
            for k in ld_list_keys
        },
        "rtld_now_checks": rtld_now_results,
        "rtld_now_all_loaded": bool(rtld_now_results) and all(v["ok"] for v in rtld_now_results.values()),
        "legacy_dri_stubs_absent": legacy_dri_stubs_absent,
        "xr_session_audit": (
            {
                "overall_status": session_audit["overall_status"],
                "foss_integration_status": session_audit["foss_integration_status"],
                "owner_steamvr_status": session_audit["owner_steamvr_status"],
                "foss_error_count": len(session_audit["foss_errors"]),
                "owner_prerequisite_codes": [g["code"] for g in session_audit["owner_prerequisites"]],
            }
            if session_audit is not None
            else None
        ),
        "errors": errors,
        "boot_ready": False,
        "flashable_image": False,
    }
