# SPDX-License-Identifier: MIT
"""Verified, strictly scoped private host backup for standard PICO 4 shared owner files.

Scope boundaries:
- Backs up ONLY regular files inside a conservative, fixed allowlist of standard
  shared-media, PICO screenshot/recording, document, and download folders.
- NEVER performs raw partition dumps, `adb backup`, app-private directory reads
  (`Android/data`, `Android/obb`, `/data/data`), key/calibration/settings extraction,
  or writes/restores onto a headset.
- Reuses Frico's local-only ADB validation, explicit single physical USB selection,
  strict standard PICO 4 identity verification (before any storage query), and
  privacy redaction.
- Requires a brand-new exclusive private host destination (`0700`/`0600`) outside
  the Frico repository, writes a private SHA-256 manifest, and never claims success
  without full independent readback verification.
- Offline restore/export writes ONLY to a different fresh private host directory for
  subsequent owner-controlled transfer.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import shutil
import stat
import subprocess
import time
from typing import Any, Callable, Final, Iterable

from .adb import ReadOnlyAdbClient, SafetyStopError, build_local_adb_env
from .probe import IdentityVerdict, classify_target_identity
from .sanitize import (
    IDENTITY_PROPS,
    ValidationError,
    sanitize_dt_compatible,
    sanitize_text,
    validate_usb_serial,
)

BACKUP_MANIFEST_SCHEMA_VERSION: Final[str] = "frico.backup.manifest.v1"
BACKUP_REPORT_SCHEMA_VERSION: Final[str] = "frico.backup.v1"
MANIFEST_FILENAME: Final[str] = "backup-manifest.json"
SNAPSHOT_MANIFEST_SCHEMA_VERSION: Final[str] = "frico.owner_shared_snapshot.v1"
SNAPSHOT_REPORT_SCHEMA_VERSION: Final[str] = "frico.owner_shared_snapshot.report.v1"
SNAPSHOT_MANIFEST_FILENAME: Final[str] = "snapshot-manifest.json"
SNAPSHOT_SOURCE_DIGEST_MATCHED: Final[str] = "matched"
SNAPSHOT_SOURCE_DIGEST_CHANGED: Final[str] = "changed_on_device_after_pull"
PAYLOAD_DIRNAME: Final[str] = "files"
STAGING_DIRNAME: Final[str] = ".frico-staging"
REMOTE_STORAGE_ROOT: Final[str] = "/storage/emulated/0"

# Conservative, fixed allowlist of standard Android shared-media/document/download
# folders plus PICO-documented lowercase `download`. PICO docs do not guarantee a
# fixed PICO-specific screenshots/recordings root layout; standard Android locations
# include DCIM, Pictures/Screenshots, Movies, Recordings, Documents, Download, Music.
# Never includes Android/data, Android/obb, /data, partitions, keys, calibration, or settings.
ALLOWED_SHARED_FOLDERS: Final[tuple[str, ...]] = (
    "DCIM",
    "Pictures",
    "Movies",
    "Recordings",
    "Documents",
    "Download",
    "download",
    "Music",
)
_ALLOWED_SHARED_FOLDER_SET: Final[frozenset[str]] = frozenset(ALLOWED_SHARED_FOLDERS)

STREAM_CHUNK_BYTES: Final[int] = 65536
MAX_INVENTORY_BYTES: Final[int] = 16 * 1024 * 1024
MAX_MANIFEST_BYTES: Final[int] = 32 * 1024 * 1024
MAX_ERROR_BYTES: Final[int] = 65536
MAX_BACKUP_FILES: Final[int] = 50_000
MAX_PATH_DEPTH: Final[int] = 32
MAX_RELPATH_CHARS: Final[int] = 1024
MAX_SEGMENT_UTF8_BYTES: Final[int] = 255
MIN_DISK_HEADROOM_BYTES: Final[int] = 16 * 1024 * 1024

_SHA256_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{64}$")
_BIDI_FORMAT_CHARS: Final[frozenset[str]] = frozenset(
    {
        "\u200e",
        "\u200f",
        "\u202a",
        "\u202b",
        "\u202c",
        "\u202d",
        "\u202e",
        "\u2066",
        "\u2067",
        "\u2068",
        "\u2069",
    }
)

_FORBIDDEN_EXACT_DIRS: Final[frozenset[Path]] = frozenset(
    {
        Path("/"),
        Path("/bin"),
        Path("/boot"),
        Path("/dev"),
        Path("/etc"),
        Path("/home"),
        Path("/lib"),
        Path("/lib64"),
        Path("/media"),
        Path("/mnt"),
        Path("/opt"),
        Path("/proc"),
        Path("/root"),
        Path("/run"),
        Path("/run/media"),
        Path("/sbin"),
        Path("/sys"),
        Path("/tmp"),
        Path("/usr"),
        Path("/var"),
        Path("/var/tmp"),
    }
)

_FORBIDDEN_SUBTREE_PREFIXES: Final[tuple[Path, ...]] = (
    Path("/bin"),
    Path("/boot"),
    Path("/dev"),
    Path("/etc"),
    Path("/lib"),
    Path("/lib64"),
    Path("/proc"),
    Path("/root"),
    Path("/sbin"),
    Path("/sys"),
    Path("/usr"),
    Path("/var"),
)

_ALLOWED_CASE_PATTERN: Final[str] = "|".join(ALLOWED_SHARED_FOLDERS)

# Static constant inventory script executed read-only via `adb shell -T`.
# ZERO filenames or user strings are ever interpolated into this command.
# Enumerates real top-level entries once via POSIX globs (preventing
# double-scans of Download/download on case-insensitive Android shared storage),
# uses default `find` without `-L`/`-H` (never follows symlinks; omits `-P`
# because AOSP Android 10-12 Toybox `find` rejects `-P` as `bad arg '-P'`),
# counts excluded top-level entries (`X`) and unreadable paths (`E`) honestly
# without emitting non-allowlisted names, and uses NUL-delimited 4-field records:
#   <kind>\0<size>\0<mtime>\0<path_or_tag>\0
# Ends with an explicit `END\00\00\0OK\0` sentinel ONLY after clean completion.
_REMOTE_INVENTORY_SCRIPT: Final[str] = (
    f"root={REMOTE_STORAGE_ROOT}; "
    'if [ -L "$root" ]; then printf \'R\\000%s\\000%s\\000%s\\000\' 0 0 SYMLINK; exit 0; fi; '
    'if [ ! -d "$root" ]; then printf \'R\\000%s\\000%s\\000%s\\000\' 0 0 MISSING; exit 0; fi; '
    'if [ ! -r "$root" ] || [ ! -x "$root" ]; then printf \'R\\000%s\\000%s\\000%s\\000\' 0 0 UNREADABLE; exit 0; fi; '
    'for p in "$root"/* "$root"/.[!.]* "$root"/..?*; do '
    '[ -e "$p" ] || [ -L "$p" ] || continue; '
    'base=${p##*/}; '
    f'case "$base" in {_ALLOWED_CASE_PATTERN}) '
    'if [ -L "$p" ]; then printf \'L\\000%s\\000%s\\000%s\\000\' 0 0 "$p"; '
    'elif [ -d "$p" ]; then '
    'if [ ! -r "$p" ] || [ ! -x "$p" ]; then printf \'E\\000%s\\000%s\\000%s\\000\' 0 0 UNREADABLE; '
    "else "
    'find "$p" -mindepth 1 -exec sh -c \''
    "for f do "
    'if [ -L "$f" ]; then printf "L\\000%s\\000%s\\000%s\\000" 0 0 "$f"; '
    'elif [ -f "$f" ]; then '
    'if [ ! -r "$f" ]; then printf "E\\000%s\\000%s\\000%s\\000" 0 0 UNREADABLE; '
    'else meta=$(stat -c "%s:%Y" -- "$f" 2>/dev/null) || { printf "E\\000%s\\000%s\\000%s\\000" 0 0 UNREADABLE; continue; }; '
    'printf "F\\000%s\\000%s\\000%s\\000" "${meta%%:*}" "${meta#*:}" "$f"; fi; '
    'elif [ -d "$f" ]; then '
    'if [ ! -r "$f" ] || [ ! -x "$f" ]; then printf "E\\000%s\\000%s\\000%s\\000" 0 0 UNREADABLE; fi; '
    'else printf "S\\000%s\\000%s\\000%s\\000" 0 0 "$f"; fi; '
    "done' _ {} + || printf 'E\\000%s\\000%s\\000%s\\000' 0 0 UNREADABLE; "
    "fi; "
    'elif [ -e "$p" ]; then printf \'S\\000%s\\000%s\\000%s\\000\' 0 0 "$p"; fi;; '
    '*) printf \'X\\000%s\\000%s\\000%s\\000\' 0 0 EXCLUDED;; '
    "esac; "
    "done; "
    'printf \'END\\000%s\\000%s\\000%s\\000\' 0 0 OK'
)


def backup_coverage_statement() -> dict[str, Any]:
    """Return a fresh copy of Frico's explicit partial-coverage boundary declaration."""
    return {
        "scope": "partial_owner_shared_files_only",
        "included_folders": list(ALLOWED_SHARED_FOLDERS),
        "included_categories": [
            "Standard Android shared media folders (DCIM, Pictures including Pictures/Screenshots, Movies, Music, Recordings)",
            "Standard document and download folders (Documents, Download, and PICO-documented lowercase download)",
        ],
        "excluded_categories": [
            "Non-standard or vendor-specific folders outside the fixed allowlist (PICO docs do not guarantee a fixed PICO-specific screenshots/recordings folder layout)",
            "Full PICO OS system/vendor/boot partitions or raw block dumps",
            "App installations, APKs, and app-private saves or data (Android/data, Android/obb, /data/data)",
            "Device settings, accounts, Wi-Fi credentials, keys, and sensor/factory calibration",
            "Stock PICO OS recovery or rollback images",
        ],
        "fixed_pico_media_layout_guaranteed": False,
        "full_os_backup": False,
        "app_save_backup": False,
        "supports_stock_os_rollback": False,
        "implies_install_readiness": False,
        "restore_method": "offline_host_export_only_for_owner_controlled_transfer",
    }


BACKUP_COVERAGE_STATEMENT: Final[dict[str, Any]] = backup_coverage_statement()


@dataclass(frozen=True)
class _PlannedFile:
    """Internal inventory item (kept private; never emitted in public logs)."""

    relpath: str
    size: int
    mtime: int
    src_dev: int | None = None
    src_ino: int | None = None
    src_mtime_ns: int | None = None


def _project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _get_free_bytes(path: Path) -> int:
    return int(shutil.disk_usage(path).free)


def _dir_open_flags() -> int:
    return os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)


def _assert_no_private_leak(
    payload: dict[str, Any],
    *,
    raw_serial: str | None = None,
    raw_paths: Iterable[str | Path | None] = (),
    relpaths: Iterable[str] = (),
) -> None:
    """Defense-in-depth invariant: raw serials, host paths, and private relpaths never leak."""
    serialized = json.dumps(payload, sort_keys=True)
    lowered = serialized.lower()

    if raw_serial and len(raw_serial) >= 4 and raw_serial.lower() in lowered:
        raise SafetyStopError(
            code="REDACTION_INVARIANT_VIOLATION",
            reason="Internal privacy check detected a device identifier in public output; output aborted.",
            remediation="Do not share output; inspect redaction logic before retrying.",
        )

    for raw in raw_paths:
        if raw is None:
            continue
        text = str(raw).strip()
        if len(text) >= 4 and text.lower() in lowered:
            raise SafetyStopError(
                code="REDACTION_INVARIANT_VIOLATION",
                reason="Internal privacy check detected a raw host path in public output; output aborted.",
                remediation="Do not share output; inspect redaction logic before retrying.",
            )

    for rel in relpaths:
        if rel and rel in serialized:
            raise SafetyStopError(
                code="REDACTION_INVARIANT_VIOLATION",
                reason="Internal privacy check detected a private file path in public output; output aborted.",
                remediation="Do not share output; inspect redaction logic before retrying.",
            )


def _validate_posix_relpath_parts(
    relpath: str,
    *,
    min_depth: int,
    error_code: str,
    remediation: str,
) -> list[str]:
    """Validate bounded, normalized POSIX relative path segments (no traversal/control/bidi)."""
    if not isinstance(relpath, str) or not relpath:
        raise SafetyStopError(
            code=error_code,
            reason="Encountered an empty or non-string relative file path.",
            remediation=remediation,
        )
    if len(relpath) > MAX_RELPATH_CHARS:
        raise SafetyStopError(
            code=error_code,
            reason="Encountered a file path exceeding Frico's bounded relative path length.",
            remediation=remediation,
        )
    if relpath.startswith("/") or relpath.endswith("/") or "\\" in relpath:
        raise SafetyStopError(
            code=error_code,
            reason="Refusing absolute, trailing-slash, or backslash-containing relative file path.",
            remediation=remediation,
        )
    try:
        relpath.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise SafetyStopError(
            code=error_code,
            reason="Encountered a non-UTF-8 or lone-surrogate relative path.",
            remediation=remediation,
        ) from exc

    for ch in relpath:
        code_pt = ord(ch)
        if code_pt < 0x20 or code_pt == 0x7F or ch in _BIDI_FORMAT_CHARS:
            raise SafetyStopError(
                code=error_code,
                reason="Encountered a filename containing control or bidirectional override characters.",
                remediation=remediation,
            )

    parts = relpath.split("/")
    if len(parts) < min_depth or len(parts) > MAX_PATH_DEPTH:
        raise SafetyStopError(
            code=error_code,
            reason="Encountered a file path outside allowed nesting depth bounds.",
            remediation=remediation,
        )
    for part in parts:
        if not part or part in (".", ".."):
            raise SafetyStopError(
                code=error_code,
                reason="Encountered a path traversal or empty path component.",
                remediation=remediation,
            )
        if len(part.encode("utf-8")) > MAX_SEGMENT_UTF8_BYTES:
            raise SafetyStopError(
                code=error_code,
                reason="Encountered a filename component exceeding 255 UTF-8 bytes.",
                remediation=remediation,
            )
    return parts


def validate_allowlisted_relpath(relpath: str) -> str:
    """Strictly validate a POSIX relative path under ALLOWED_SHARED_FOLDERS."""
    parts = _validate_posix_relpath_parts(
        relpath,
        min_depth=2,
        error_code="UNSAFE_FILENAME",
        remediation="Only valid normalized POSIX relative paths inside allowlisted shared folders are permitted.",
    )
    if parts[0] not in _ALLOWED_SHARED_FOLDER_SET:
        raise SafetyStopError(
            code="DISALLOWED_STORAGE_PATH",
            reason="Encountered a path outside Frico's fixed shared-media/document/download allowlist.",
            remediation="Only files inside allowlisted shared folders may be included.",
        )
    return "/".join(parts)


def _validate_planned_entries(entries: list[_PlannedFile]) -> list[_PlannedFile]:
    """Enforce file count ceiling, non-negative sizes, uniqueness, and no file/dir collisions."""
    if len(entries) > MAX_BACKUP_FILES:
        raise SafetyStopError(
            code="BACKUP_FILE_LIMIT_EXCEEDED",
            reason=f"Selection exceeds Frico's safety ceiling of {MAX_BACKUP_FILES} files.",
            remediation="Reduce the number of files in shared folders or back up in bounded batches.",
        )

    seen_files: set[str] = set()
    dir_prefixes: set[str] = set()
    normalized: list[_PlannedFile] = []

    for item in entries:
        rel = validate_allowlisted_relpath(item.relpath)
        if isinstance(item.size, bool) or not isinstance(item.size, int) or item.size < 0:
            raise SafetyStopError(
                code="INVALID_FILE_METADATA",
                reason="Encountered an invalid file byte size in inventory metadata.",
                remediation="Verify source storage health and retry.",
            )
        if rel in seen_files:
            raise SafetyStopError(
                code="DUPLICATE_PATH_IN_INVENTORY",
                reason="Inventory contained duplicate normalized file paths.",
                remediation="Inspect source storage for conflicting entries before retrying.",
            )
        seen_files.add(rel)
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            dir_prefixes.add("/".join(parts[:depth]))
        normalized.append(
            _PlannedFile(
                relpath=rel,
                size=item.size,
                mtime=item.mtime,
                src_dev=item.src_dev,
                src_ino=item.src_ino,
                src_mtime_ns=item.src_mtime_ns,
            )
        )

    if seen_files & dir_prefixes:
        raise SafetyStopError(
            code="PATH_COLLISION_IN_INVENTORY",
            reason="Inventory contained a file path that collides with a directory prefix.",
            remediation="Resolve conflicting file/directory names before retrying.",
        )

    normalized.sort(key=lambda entry: entry.relpath)
    return normalized


def _summarize_by_folder(entries: Iterable[tuple[str, int]]) -> dict[str, dict[str, int]]:
    """Aggregate counts and bytes strictly by fixed allowlisted top-level folder name."""
    summary: dict[str, dict[str, int]] = {}
    for relpath, size in entries:
        folder = relpath.split("/", 1)[0]
        bucket = summary.setdefault(folder, {"file_count": 0, "total_bytes": 0})
        bucket["file_count"] += 1
        bucket["total_bytes"] += size
    return {k: summary[k] for k in ALLOWED_SHARED_FOLDERS if k in summary}


def _validate_basic_host_path(raw: str | Path, label: str) -> Path:
    if not isinstance(raw, (str, Path)):
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason=f"Invalid {label} path type.",
            remediation=f"Provide a valid local filesystem path for {label}.",
        )
    text = str(raw)
    if not text or not text.strip():
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason=f"The {label} path must not be empty.",
            remediation=f"Provide a non-empty local path for {label}.",
        )
    for ch in text:
        if ord(ch) < 0x20 or ord(ch) == 0x7F:
            raise SafetyStopError(
                code="UNSAFE_PATH",
                reason=f"The {label} path contains disallowed control characters.",
                remediation=f"Provide a clean local path without control characters for {label}.",
            )
    if ".." in Path(text).parts:
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason=f"Refusing {label} path containing '..' traversal components.",
            remediation=f"Provide a canonical path without '..' segments for {label}.",
        )
    return Path(os.path.abspath(text))


def _assert_allowed_host_location(abs_path: Path, label: str) -> None:
    if abs_path in _FORBIDDEN_EXACT_DIRS:
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason=f"Refusing broad system or shared root directory as {label}.",
            remediation=f"Choose a dedicated private subdirectory owned by your user for {label}.",
        )
    for prefix in _FORBIDDEN_SUBTREE_PREFIXES:
        if abs_path == prefix or abs_path.is_relative_to(prefix):
            raise SafetyStopError(
                code="UNSAFE_PATH",
                reason=f"Refusing host system directory tree as {label}.",
                remediation=f"Choose a private owner-controlled directory outside system trees for {label}.",
            )
    rroot = _project_root()
    if abs_path == rroot or abs_path.is_relative_to(rroot) or rroot.is_relative_to(abs_path):
        raise SafetyStopError(
            code="PATH_INSIDE_PROJECT_REPO",
            reason=f"Refusing {label} path inside or containing the Frico project directory.",
            remediation=f"Choose a private {label} directory strictly outside the Frico repository.",
        )


def _assert_non_overlapping(a: Path, a_label: str, b: Path, b_label: str) -> None:
    if a == b or a.is_relative_to(b) or b.is_relative_to(a):
        raise SafetyStopError(
            code="OVERLAPPING_PATHS",
            reason=f"The {a_label} path must not equal, lie inside, or contain the {b_label} path.",
            remediation=f"Select completely separate, non-overlapping directories for {a_label} and {b_label}.",
        )


def _walk_confined_dir_fd(abs_dir: Path, label: str, *, require_private_leaf_parent: bool = False) -> int:
    """Open an existing directory by walking every component from '/' with O_NOFOLLOW."""
    if not abs_dir.is_absolute():
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason=f"Expected an absolute path for {label}.",
            remediation=f"Provide a valid local path for {label}.",
        )
    flags = _dir_open_flags()
    try:
        cur_fd = os.open("/", flags)
    except OSError as exc:
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason=f"Unable to open filesystem root while validating {label}.",
            remediation="Verify local filesystem accessibility and retry.",
        ) from exc

    open_fds = [cur_fd]
    parts = abs_dir.parts[1:]
    try:
        for idx, part in enumerate(parts):
            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except FileNotFoundError as exc:
                raise SafetyStopError(
                    code="PATH_NOT_FOUND",
                    reason=f"Required {label} directory or parent directory does not exist.",
                    remediation=f"Ensure the existing private parent directory for {label} exists before retrying.",
                ) from exc
            except (NotADirectoryError, OSError) as exc:
                is_symlink = exc.errno == errno.ELOOP
                if not is_symlink:
                    try:
                        is_symlink = stat.S_ISLNK(os.lstat(part, dir_fd=cur_fd).st_mode)
                    except OSError:
                        is_symlink = False
                if is_symlink:
                    raise SafetyStopError(
                        code="SYMLINK_PATH_REFUSED",
                        reason=f"Refusing symlink component in {label} path.",
                        remediation=f"Use a real physical directory path with no symlink ancestors for {label}.",
                    ) from exc
                raise SafetyStopError(
                    code="UNSAFE_PATH",
                    reason=f"A component of the {label} path is not an accessible directory.",
                    remediation=f"Verify directory permissions and path components for {label}.",
                ) from exc

            open_fds.append(next_fd)
            cur_fd = next_fd
            st = os.fstat(cur_fd)
            mode = stat.S_IMODE(st.st_mode)
            is_last = idx == len(parts) - 1

            # World-writable without sticky bit is always unsafe on any ancestor.
            if (mode & 0o002) and not (st.st_mode & stat.S_ISVTX):
                raise SafetyStopError(
                    code="UNSAFE_PARENT_PERMISSIONS",
                    reason=f"Refusing {label} under a world-writable non-sticky directory.",
                    remediation="Place private backups only under an owner-controlled directory without group/world write access.",
                )
            if is_last and require_private_leaf_parent:
                if st.st_uid != os.geteuid():
                    raise SafetyStopError(
                        code="UNSAFE_PARENT_OWNER",
                        reason=f"Refusing {label} because its parent directory is not owned by the current user.",
                        remediation="Create or select an existing parent directory owned by your user (mode 0700).",
                    )
                if mode & 0o022:
                    raise SafetyStopError(
                        code="UNSAFE_PARENT_PERMISSIONS",
                        reason=f"Refusing {label} because its parent directory is group- or world-writable.",
                        remediation="Use a private owner-only parent directory (for example `chmod 0700`) without group/world write bits.",
                    )

        # Keep only the final fd open; close intermediate ancestors.
        final_fd = open_fds.pop()
        return final_fd
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def _validate_new_dest_readonly(
    dest: str | Path,
    *,
    label: str = "destination",
    forbidden_overlaps: Iterable[tuple[Path, str]] = (),
) -> tuple[Path, int, str]:
    """Validate a brand-new exclusive destination path and return (abs_dest, parent_fd, leaf)."""
    abs_dest = _validate_basic_host_path(dest, label)
    _assert_allowed_host_location(abs_dest, label)
    for other, other_label in forbidden_overlaps:
        _assert_non_overlapping(abs_dest, label, other, other_label)

    leaf = abs_dest.name
    if not leaf or leaf in (".", ".."):
        raise SafetyStopError(
            code="UNSAFE_PATH",
            reason=f"Invalid leaf directory name for {label}.",
            remediation=f"Provide a dedicated new subdirectory name for {label}.",
        )

    parent_fd = _walk_confined_dir_fd(
        abs_dest.parent,
        f"{label} parent",
        require_private_leaf_parent=True,
    )
    try:
        try:
            os.lstat(leaf, dir_fd=parent_fd)
        except FileNotFoundError:
            pass
        else:
            raise SafetyStopError(
                code="DESTINATION_ALREADY_EXISTS",
                reason=f"Refusing to overwrite or reuse an existing {label} path.",
                remediation=f"Specify a brand-new, non-existent {label} directory path (there is no force override).",
            )
    except Exception:
        os.close(parent_fd)
        raise

    return abs_dest, parent_fd, leaf


def _check_disk_space(
    parent_dir: Path,
    *,
    payload_bytes: int,
    staging_extra_bytes: int = 0,
    reserve_bytes: int = MIN_DISK_HEADROOM_BYTES,
) -> dict[str, int | bool]:
    required_bytes = payload_bytes + staging_extra_bytes + reserve_bytes
    try:
        available_bytes = _get_free_bytes(parent_dir)
    except OSError as exc:
        raise SafetyStopError(
            code="DISK_SPACE_CHECK_FAILED",
            reason="Unable to inspect free disk space on the destination filesystem.",
            remediation="Verify the destination volume is mounted and accessible before retrying.",
        ) from exc

    return {
        "available_bytes": available_bytes,
        "required_bytes": required_bytes,
        "reserve_bytes": reserve_bytes,
        "sufficient": available_bytes >= required_bytes,
    }


def _require_sufficient_disk_space(
    parent_dir: Path,
    *,
    payload_bytes: int,
    staging_extra_bytes: int = 0,
) -> dict[str, int | bool]:
    check = _check_disk_space(
        parent_dir,
        payload_bytes=payload_bytes,
        staging_extra_bytes=staging_extra_bytes,
    )
    if not check["sufficient"]:
        raise SafetyStopError(
            code="INSUFFICIENT_DISK_SPACE",
            reason=(
                f"Destination volume has insufficient free space "
                f"({check['available_bytes']} bytes free, need at least {check['required_bytes']} bytes "
                f"including safety headroom)."
            ),
            remediation="Free space on the destination volume or choose another private volume with enough capacity.",
            details={
                "available_bytes": check["available_bytes"],
                "required_bytes": check["required_bytes"],
                "reserve_bytes": check["reserve_bytes"],
            },
        )
    return check


def _create_exclusive_private_dest(
    dest: str | Path,
    *,
    label: str = "destination",
    forbidden_overlaps: Iterable[tuple[Path, str]] = (),
) -> tuple[Path, int, int, str]:
    """Create a brand-new exclusive mode-0700 directory; returns (abs_dest, parent_fd, root_fd, leaf)."""
    abs_dest, parent_fd, leaf = _validate_new_dest_readonly(
        dest,
        label=label,
        forbidden_overlaps=forbidden_overlaps,
    )
    try:
        try:
            os.mkdir(leaf, 0o700, dir_fd=parent_fd)
        except FileExistsError as exc:
            raise SafetyStopError(
                code="DESTINATION_ALREADY_EXISTS",
                reason=f"Refusing to overwrite or reuse an existing {label} path.",
                remediation=f"Specify a brand-new, non-existent {label} directory path.",
            ) from exc
        except OSError as exc:
            if exc.errno == errno.ENOSPC:
                raise SafetyStopError(
                    code="INSUFFICIENT_DISK_SPACE",
                    reason=f"No space left on device while creating {label} directory.",
                    remediation="Free disk space on the destination volume and retry.",
                ) from exc
            raise SafetyStopError(
                code="DESTINATION_CREATE_FAILED",
                reason=f"Unable to create exclusive private {label} directory.",
                remediation="Verify parent permissions and filesystem state before retrying.",
            ) from exc

        try:
            root_fd = os.open(leaf, _dir_open_flags(), dir_fd=parent_fd)
        except OSError as exc:
            raise SafetyStopError(
                code="DESTINATION_CREATE_FAILED",
                reason=f"Unable to securely open newly created {label} directory.",
                remediation="Verify filesystem state and retry.",
            ) from exc

        try:
            os.fchmod(root_fd, 0o700)
            st = os.fstat(root_fd)
            if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                raise SafetyStopError(
                    code="PRIVATE_PERMISSIONS_UNSUPPORTED",
                    reason=f"Destination filesystem did not enforce private 0700 permissions on {label}.",
                    remediation="Use a local POSIX filesystem supporting owner-only 0700/0600 permissions.",
                )
        except Exception:
            os.close(root_fd)
            try:
                os.rmdir(leaf, dir_fd=parent_fd)
            except OSError:
                pass
            raise

        return abs_dest, parent_fd, root_fd, leaf
    except Exception:
        os.close(parent_fd)
        raise


def _remove_confined_tree(parent_fd: int, name: str) -> None:
    """Safely remove a newly created confined directory tree without following symlinks."""
    try:
        st = os.lstat(name, dir_fd=parent_fd)
    except FileNotFoundError:
        return
    except OSError:
        return

    if not stat.S_ISDIR(st.st_mode):
        try:
            os.unlink(name, dir_fd=parent_fd)
        except OSError:
            pass
        return

    try:
        dir_fd = os.open(name, _dir_open_flags(), dir_fd=parent_fd)
    except OSError:
        return

    try:
        for child in os.listdir(dir_fd):
            _remove_confined_tree(dir_fd, child)
    except OSError:
        pass
    finally:
        os.close(dir_fd)

    try:
        os.rmdir(name, dir_fd=parent_fd)
    except OSError:
        pass


def _ensure_confined_subdirs(base_fd: int, parts: list[str]) -> int:
    """Create/open nested private 0700 directories relative to base_fd using O_NOFOLLOW."""
    flags = _dir_open_flags()
    cur_fd = os.dup(base_fd)
    try:
        for part in parts:
            try:
                os.mkdir(part, 0o700, dir_fd=cur_fd)
            except FileExistsError:
                pass
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    raise SafetyStopError(
                        code="INSUFFICIENT_DISK_SPACE",
                        reason="No space left on device while creating private backup subdirectory.",
                        remediation="Free disk space on the destination volume and retry.",
                    ) from exc
                raise SafetyStopError(
                    code="DESTINATION_WRITE_FAILED",
                    reason="Failed to create private subdirectory inside destination.",
                    remediation="Verify destination filesystem health and permissions.",
                ) from exc

            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except OSError as exc:
                raise SafetyStopError(
                    code="DESTINATION_WRITE_FAILED",
                    reason="Failed to securely open subdirectory inside destination.",
                    remediation="Verify destination is untouched and contains no symlinks.",
                ) from exc

            os.close(cur_fd)
            cur_fd = next_fd
            os.fchmod(cur_fd, 0o700)
            st = os.fstat(cur_fd)
            if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                raise SafetyStopError(
                    code="PRIVATE_PERMISSIONS_UNSUPPORTED",
                    reason="Destination filesystem did not retain private 0700 subdirectory permissions.",
                    remediation="Use a local POSIX filesystem supporting owner-only permissions.",
                )
        return cur_fd
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


def _write_confined_new_bytes(parent_fd: int, filename: str, data: bytes) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(filename, flags, 0o600, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            raise SafetyStopError(
                code="INSUFFICIENT_DISK_SPACE",
                reason="No space left on device while writing private backup manifest.",
                remediation="Free disk space on the destination volume and retry.",
            ) from exc
        raise SafetyStopError(
            code="DESTINATION_WRITE_FAILED",
            reason="Failed to exclusively create private metadata file.",
            remediation="Verify destination is fresh and writable by your user.",
        ) from exc

    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        written = 0
        while written < len(view):
            try:
                n = os.write(fd, view[written:])
            except OSError as exc:
                if exc.errno == errno.ENOSPC:
                    raise SafetyStopError(
                        code="INSUFFICIENT_DISK_SPACE",
                        reason="No space left on device while writing private backup manifest.",
                        remediation="Free disk space on the destination volume and retry.",
                    ) from exc
                raise SafetyStopError(
                    code="DESTINATION_WRITE_FAILED",
                    reason="I/O error while writing private metadata file.",
                    remediation="Verify destination storage health and retry.",
                ) from exc
            if n <= 0:
                raise SafetyStopError(
                    code="DESTINATION_WRITE_FAILED",
                    reason="Short write while writing private metadata file.",
                    remediation="Verify destination storage health and retry.",
                )
            written += n
        os.fsync(fd)
        st = os.fstat(fd)
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise SafetyStopError(
                code="PRIVATE_PERMISSIONS_UNSUPPORTED",
                reason="Destination filesystem did not enforce private 0600 file permissions.",
                remediation="Use a local POSIX filesystem supporting owner-only permissions.",
            )
    finally:
        os.close(fd)


def _stream_copy_fd_to_new_file(
    src_fd: int,
    dst_parent_fd: int,
    dst_name: str,
    *,
    expected_size: int,
) -> tuple[int, str]:
    """Stream-copy src_fd into a fresh exclusive 0600 file; returns (bytes_written, sha256)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    try:
        dst_fd = os.open(dst_name, flags, 0o600, dir_fd=dst_parent_fd)
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            raise SafetyStopError(
                code="INSUFFICIENT_DISK_SPACE",
                reason="No space left on device while creating destination file.",
                remediation="Free disk space on the destination volume and retry.",
            ) from exc
        raise SafetyStopError(
            code="DESTINATION_WRITE_FAILED",
            reason="Failed to exclusively create private destination file.",
            remediation="Ensure destination does not already contain conflicting files.",
        ) from exc

    digest = hashlib.sha256()
    total_written = 0
    try:
        os.fchmod(dst_fd, 0o600)
        while True:
            try:
                chunk = os.read(src_fd, STREAM_CHUNK_BYTES)
            except OSError as exc:
                raise SafetyStopError(
                    code="SOURCE_READ_FAILED",
                    reason="I/O error while reading source file during copy.",
                    remediation="Verify source storage health and retry.",
                ) from exc
            if not chunk:
                break
            total_written += len(chunk)
            if total_written > expected_size:
                raise SafetyStopError(
                    code="SOURCE_MODIFIED_DURING_BACKUP",
                    reason="Source file grew beyond its inspected size during streaming copy.",
                    remediation="Keep the source folder idle during backup and retry.",
                )
            digest.update(chunk)
            view = memoryview(chunk)
            off = 0
            while off < len(view):
                try:
                    n = os.write(dst_fd, view[off:])
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        raise SafetyStopError(
                            code="INSUFFICIENT_DISK_SPACE",
                            reason="No space left on device while writing backup data.",
                            remediation="Free disk space on the destination volume and retry.",
                        ) from exc
                    raise SafetyStopError(
                        code="DESTINATION_WRITE_FAILED",
                        reason="I/O error while writing destination file.",
                        remediation="Verify destination storage health and retry.",
                    ) from exc
                if n <= 0:
                    raise SafetyStopError(
                        code="DESTINATION_WRITE_FAILED",
                        reason="Short write while writing destination file.",
                        remediation="Verify destination storage health and retry.",
                    )
                off += n

        if total_written < expected_size:
            raise SafetyStopError(
                code="TRUNCATED_TRANSFER",
                reason="Streaming copy ended early with fewer bytes than expected.",
                remediation="Verify source stability and retry the operation.",
            )
        os.fsync(dst_fd)
        st = os.fstat(dst_fd)
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            raise SafetyStopError(
                code="PRIVATE_PERMISSIONS_UNSUPPORTED",
                reason="Destination filesystem did not enforce private 0600 permissions.",
                remediation="Use a local POSIX filesystem supporting owner-only permissions.",
            )
        return total_written, digest.hexdigest()
    finally:
        os.close(dst_fd)


def _hash_open_regular_fd(fd: int) -> tuple[int, str]:
    """Stream-read an already-opened file descriptor from offset 0 and return (size, sha256)."""
    digest = hashlib.sha256()
    total = 0
    while True:
        chunk = os.read(fd, STREAM_CHUNK_BYTES)
        if not chunk:
            break
        total += len(chunk)
        digest.update(chunk)
    return total, digest.hexdigest()


# ---------------------------------------------------------------------------
# Device-side ADB target verification, bounded inventory, and bounded pull
# ---------------------------------------------------------------------------


def _verify_pico4_usb_device(
    *,
    usb: bool,
    serial: str | None,
    adb_bin: str | None,
    timeout: float,
) -> tuple[ReadOnlyAdbClient, str, IdentityVerdict]:
    """Enforce explicit USB selection and strict standard PICO 4 identity BEFORE any storage query."""
    if usb and serial is not None:
        raise SafetyStopError(
            code="CONFLICTING_TARGET_SELECTORS",
            reason="Specify only one source selector: `--usb`, `--serial`, or `--from-export`.",
            remediation="Choose a single explicit source and retry.",
        )
    if not usb and serial is None:
        raise SafetyStopError(
            code="MISSING_TARGET_SELECTOR",
            reason="Explicit target selection is required (`--usb`, `--serial`, or `--from-export`).",
            remediation="Specify `--usb` for one connected PICO 4, `--serial`, or `--from-export <DIR>`.",
        )

    validated_serial: str
    if usb:
        client = ReadOnlyAdbClient(adb_bin=adb_bin, timeout=timeout)
        validated_serial = client.resolve_single_usb_target()
    else:
        try:
            validated_serial = validate_usb_serial(serial)
        except ValidationError as exc:
            raise SafetyStopError(
                code="INVALID_SERIAL_SELECTOR",
                reason=str(exc),
                remediation="Connect one headset with `--usb` or pass a valid local USB serial via `--serial`.",
            ) from exc
        client = ReadOnlyAdbClient(adb_bin=adb_bin, timeout=timeout)
        client.verify_explicit_target(validated_serial)

    # Gate 2: Minimal identity-only read BEFORE any runtime or storage query.
    identity_props: dict[str, str] = {}
    for prop in IDENTITY_PROPS:
        raw_val = client.read_allowed_prop(validated_serial, prop)
        if raw_val is not None:
            cleaned = sanitize_text(raw_val, redact_serial=validated_serial)
            if cleaned:
                identity_props[prop] = cleaned

    verdict = classify_target_identity(identity_props)
    if not verdict.allowed:
        stop_details = {
            "identity_status": verdict.status,
            "matched_signals": list(verdict.matched_signals),
        }
        _assert_no_private_leak(stop_details, raw_serial=validated_serial)
        raise SafetyStopError(
            code=f"IDENTITY_STOP_{verdict.status.upper()}",
            reason=verdict.reason,
            remediation=(
                "Verify you selected a standard PICO 4 headset (not PICO 4 Ultra, "
                "PICO 4 Enterprise, PICO 4 Pro, or another Android device) before backing up."
            ),
            details=stop_details,
        )

    # Gate 2b: Verify architecture and device-tree consistency BEFORE any storage query.
    machine_arch_raw = client.read_uname(validated_serial, "-m")
    machine_arch = (
        sanitize_text(machine_arch_raw, redact_serial=validated_serial)
        if machine_arch_raw
        else None
    )
    dt_comp_bytes, dt_comp_status = client.read_proc_bytes(
        validated_serial, "/proc/device-tree/compatible"
    )
    dt_compatible: list[str] = []
    if dt_comp_status == "ok" and dt_comp_bytes is not None:
        dt_compatible = sanitize_dt_compatible(dt_comp_bytes, redact_serial=validated_serial)

    dt_model_bytes, dt_model_status = client.read_proc_bytes(
        validated_serial, "/proc/device-tree/model"
    )
    dt_model: str | None = None
    if dt_model_status == "ok" and dt_model_bytes is not None:
        cleaned_model = sanitize_text(
            dt_model_bytes.decode("utf-8", errors="replace"),
            redact_serial=validated_serial,
        )
        dt_model = cleaned_model or None

    final_verdict = classify_target_identity(
        identity_props,
        dt_compatible=dt_compatible,
        dt_model=dt_model,
        machine_arch=machine_arch,
    )
    if not final_verdict.allowed:
        stop_details = {
            "identity_status": final_verdict.status,
            "matched_signals": list(final_verdict.matched_signals),
        }
        _assert_no_private_leak(stop_details, raw_serial=validated_serial)
        raise SafetyStopError(
            code=f"IDENTITY_STOP_{final_verdict.status.upper()}",
            reason=final_verdict.reason,
            remediation="Observed runtime or device-tree metadata conflicted with standard PICO 4 criteria; stopping safely.",
            details=stop_details,
        )

    return client, validated_serial, final_verdict


def _run_bounded_adb_inventory(client: ReadOnlyAdbClient, validated_serial: str) -> bytes:
    """Execute Frico's static remote inventory command with bounded memory and timeout."""
    child_env = build_local_adb_env()
    # Explicit `-T` disables PTY allocation so NUL-delimited binary stdout stays raw.
    argv = [client.adb_bin, "-s", validated_serial, "shell", "-T", _REMOTE_INVENTORY_SCRIPT]
    stall_timeout = client.timeout
    overall_deadline = time.monotonic() + max(client.timeout * 6.0, client.timeout)

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
            close_fds=True,
        )
    except OSError as exc:
        raise SafetyStopError(
            code="ADB_EXEC_ERROR",
            reason="Failed to invoke the configured `adb` executable for storage inventory.",
            remediation="Verify that the `adb` binary is healthy and executable.",
        ) from exc

    assert proc.stdout is not None and proc.stderr is not None
    stdout_fd = proc.stdout.fileno()
    stderr_fd = proc.stderr.fileno()
    sel = selectors.DefaultSelector()
    sel.register(stdout_fd, selectors.EVENT_READ)
    sel.register(stderr_fd, selectors.EVENT_READ)

    stdout_chunks: list[bytes] = []
    stdout_len = 0
    stderr_len = 0
    last_activity = time.monotonic()

    try:
        while sel.get_map():
            now = time.monotonic()
            remaining_overall = overall_deadline - now
            remaining_stall = stall_timeout - (now - last_activity)
            wait_for = min(remaining_overall, remaining_stall)
            if wait_for <= 0:
                proc.kill()
                proc.wait()
                raise SafetyStopError(
                    code="ADB_TIMEOUT",
                    reason=f"Read-only ADB storage inventory timed out after {stall_timeout:.1f}s.",
                    remediation="Check USB cable stability and ensure the headset is awake and authorized.",
                )

            events = sel.select(timeout=wait_for)
            if not events:
                proc.kill()
                proc.wait()
                raise SafetyStopError(
                    code="ADB_TIMEOUT",
                    reason=f"Read-only ADB storage inventory timed out after {stall_timeout:.1f}s.",
                    remediation="Check USB cable stability and ensure the headset is awake and authorized.",
                )

            for key, _ in events:
                chunk = os.read(key.fd, STREAM_CHUNK_BYTES)
                if not chunk:
                    sel.unregister(key.fd)
                    continue
                last_activity = time.monotonic()
                if key.fd == stdout_fd:
                    stdout_len += len(chunk)
                    if stdout_len > MAX_INVENTORY_BYTES:
                        proc.kill()
                        proc.wait()
                        raise SafetyStopError(
                            code="INVENTORY_LIMIT_EXCEEDED",
                            reason="Device storage inventory exceeded Frico's bounded memory limit.",
                            remediation="Reduce file counts in shared folders or use an offline exported folder.",
                        )
                    stdout_chunks.append(chunk)
                else:
                    # Drain stderr with bounded discard so the child pipe cannot deadlock.
                    if stderr_len < MAX_ERROR_BYTES:
                        stderr_len += len(chunk)

        remaining_wait = max(0.05, overall_deadline - time.monotonic())
        try:
            rc = proc.wait(timeout=remaining_wait)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise SafetyStopError(
                code="ADB_TIMEOUT",
                reason="Read-only ADB storage inventory did not exit cleanly within timeout.",
                remediation="Reconnect USB and verify the headset remained authorized.",
            ) from exc
    finally:
        sel.close()
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.stderr.close()
        except OSError:
            pass

    if rc != 0:
        raise SafetyStopError(
            code="ADB_INVENTORY_FAILED",
            reason=f"Read-only ADB shared-storage inventory failed (exit code {rc}).",
            remediation="Confirm USB connection stability and shared storage accessibility, then retry.",
        )

    return b"".join(stdout_chunks)


def _parse_remote_inventory(raw_bytes: bytes) -> tuple[list[_PlannedFile], int, int]:
    """Parse NUL-delimited 4-field remote inventory stream strictly and fail closed.

    Returns (validated_entries, excluded_top_level_count, unreadable_count).
    """
    if not raw_bytes:
        raise SafetyStopError(
            code="TRUNCATED_INVENTORY",
            reason="Remote storage inventory returned empty output without a completion marker.",
            remediation="Confirm the headset remained connected and authorized, then retry.",
        )
    if not raw_bytes.endswith(b"\x00"):
        raise SafetyStopError(
            code="TRUNCATED_INVENTORY",
            reason="Remote storage inventory ended abruptly with a truncated record.",
            remediation="Reconnect USB and retry the backup plan.",
        )

    tokens = raw_bytes[:-1].split(b"\x00")
    if len(tokens) % 4 != 0:
        raise SafetyStopError(
            code="TRUNCATED_INVENTORY",
            reason="Remote storage inventory contained malformed or truncated field boundaries.",
            remediation="Reconnect USB and retry the backup plan.",
        )

    entries: list[_PlannedFile] = []
    excluded_top_level = 0
    unreadable_count = 0
    saw_end = False
    prefix = f"{REMOTE_STORAGE_ROOT}/"

    for idx in range(0, len(tokens), 4):
        if saw_end:
            raise SafetyStopError(
                code="MALFORMED_INVENTORY",
                reason="Remote storage inventory contained trailing data after completion marker.",
                remediation="Retry the backup plan on an idle headset.",
            )
        try:
            kind = tokens[idx].decode("ascii", errors="strict")
            size_str = tokens[idx + 1].decode("ascii", errors="strict")
            mtime_str = tokens[idx + 2].decode("ascii", errors="strict")
            path_str = tokens[idx + 3].decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise SafetyStopError(
                code="UNSAFE_FILENAME",
                reason="Remote storage inventory contained non-UTF-8 metadata or filename bytes.",
                remediation="Inspect shared storage for invalid filenames before retrying.",
            ) from exc

        if kind == "END":
            if path_str != "OK":
                raise SafetyStopError(
                    code="TRUNCATED_INVENTORY",
                    reason="Remote storage inventory completion marker was invalid.",
                    remediation="Reconnect USB and retry.",
                )
            saw_end = True
            continue

        if kind == "R":
            if path_str == "SYMLINK":
                raise SafetyStopError(
                    code="UNSAFE_SYMLINK_OR_SPECIAL_FILE",
                    reason="Remote shared storage root is a symlink; refusing symlink escape.",
                    remediation="Verify standard PICO OS shared storage state before retrying.",
                )
            if path_str == "UNREADABLE":
                raise SafetyStopError(
                    code="REMOTE_STORAGE_UNAVAILABLE",
                    reason="Standard shared storage root (/storage/emulated/0) is not readable on target.",
                    remediation="Unlock the headset screen so shared storage is accessible, then retry.",
                )
            raise SafetyStopError(
                code="REMOTE_STORAGE_UNAVAILABLE",
                reason="Standard shared storage root (/storage/emulated/0) is unavailable on target.",
                remediation="Unlock the headset screen so shared storage is mounted, then retry.",
            )

        if kind == "X":
            excluded_top_level += 1
            continue

        if kind == "L":
            raise SafetyStopError(
                code="UNSAFE_SYMLINK_OR_SPECIAL_FILE",
                reason="Encountered a symlink inside an allowlisted shared folder; refusing symlink traversal.",
                remediation="Remove symlinks from allowlisted shared folders before backing up.",
            )
        if kind == "S":
            raise SafetyStopError(
                code="UNSAFE_SYMLINK_OR_SPECIAL_FILE",
                reason="Encountered a special non-regular file inside an allowlisted shared folder; refusing.",
                remediation="Remove special files from allowlisted shared folders before backing up.",
            )
        if kind == "E":
            unreadable_count += 1
            continue
        if kind != "F":
            raise SafetyStopError(
                code="MALFORMED_INVENTORY",
                reason="Remote storage inventory returned an unrecognized record type.",
                remediation="Verify standard PICO OS environment and retry.",
            )

        if not path_str.startswith(prefix):
            raise SafetyStopError(
                code="DISALLOWED_STORAGE_PATH",
                reason="Remote inventory returned a path outside /storage/emulated/0.",
                remediation="Stopping safely because reported path escaped shared storage root.",
            )
        relpath = validate_allowlisted_relpath(path_str[len(prefix) :])

        try:
            size = int(size_str)
            mtime = int(mtime_str)
        except ValueError as exc:
            raise SafetyStopError(
                code="INVALID_FILE_METADATA",
                reason="Remote inventory returned non-numeric size or timestamp metadata.",
                remediation="Retry on an idle headset.",
            ) from exc
        if size < 0:
            raise SafetyStopError(
                code="INVALID_FILE_METADATA",
                reason="Remote inventory reported a negative file size.",
                remediation="Verify storage health on the headset before retrying.",
            )

        entries.append(_PlannedFile(relpath=relpath, size=size, mtime=mtime))
        if len(entries) > MAX_BACKUP_FILES:
            raise SafetyStopError(
                code="BACKUP_FILE_LIMIT_EXCEEDED",
                reason=f"Selection exceeds Frico's safety ceiling of {MAX_BACKUP_FILES} files.",
                remediation="Reduce file counts in shared folders before backing up.",
            )

    if not saw_end:
        raise SafetyStopError(
            code="TRUNCATED_INVENTORY",
            reason="Remote storage inventory ended without an explicit completion marker.",
            remediation="Check USB cable stability and retry.",
        )

    return _validate_planned_entries(entries), excluded_top_level, unreadable_count


def _pull_remote_file_bounded(
    client: ReadOnlyAdbClient,
    validated_serial: str,
    *,
    relpath: str,
    expected_size: int,
    stage_dir_fd: int,
    stage_dir_path: Path,
    stage_name: str,
) -> tuple[int, str]:
    """Pull one regular file via ADB binary sync (`adb pull`, zero shell) with strict bounds."""
    safe_rel = validate_allowlisted_relpath(relpath)
    remote_abs = f"{REMOTE_STORAGE_ROOT}/{safe_rel}"
    stage_path = stage_dir_path / stage_name
    child_env = build_local_adb_env()

    # Uses `adb pull` (binary sync protocol), never `adb shell`, so filenames are never shell-evaluated.
    argv = [client.adb_bin, "-s", validated_serial, "pull", remote_abs, str(stage_path)]
    stall_timeout = client.timeout
    last_activity = time.monotonic()
    last_size = -1

    try:
        proc = subprocess.Popen(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=child_env,
            umask=0o077,
            close_fds=True,
        )
    except OSError as exc:
        raise SafetyStopError(
            code="ADB_EXEC_ERROR",
            reason="Failed to launch `adb pull` for file transfer.",
            remediation="Verify the configured `adb` executable and retry.",
        ) from exc

    assert proc.stdout is not None and proc.stderr is not None
    sel = selectors.DefaultSelector()
    sel.register(proc.stdout.fileno(), selectors.EVENT_READ)
    sel.register(proc.stderr.fileno(), selectors.EVENT_READ)
    drained_out = 0
    drained_err = 0

    try:
        while True:
            if sel.get_map():
                events = sel.select(timeout=0.05)
                for key, _ in events:
                    chunk = os.read(key.fd, STREAM_CHUNK_BYTES)
                    if not chunk:
                        sel.unregister(key.fd)
                        continue
                    if key.fd == proc.stdout.fileno():
                        if drained_out < MAX_ERROR_BYTES:
                            drained_out += len(chunk)
                    else:
                        if drained_err < MAX_ERROR_BYTES:
                            drained_err += len(chunk)
                    last_activity = time.monotonic()
            else:
                if proc.poll() is not None:
                    break
                time.sleep(0.02)

            # Inspect staged file progress without following symlinks.
            try:
                st = os.lstat(stage_name, dir_fd=stage_dir_fd)
            except FileNotFoundError:
                st = None
            except OSError:
                st = None

            if st is not None:
                if not stat.S_ISREG(st.st_mode):
                    proc.kill()
                    proc.wait()
                    raise SafetyStopError(
                        code="UNSAFE_TRANSFER_ARTIFACT",
                        reason="ADB transfer produced a non-regular file or symlink; aborting.",
                        remediation="Inspect source folder on headset for symlinks or special files.",
                    )
                if st.st_size > expected_size:
                    proc.kill()
                    proc.wait()
                    raise SafetyStopError(
                        code="REMOTE_FILE_SIZE_MISMATCH",
                        reason="Transferred file exceeded its expected inventory byte size; aborting.",
                        remediation="Keep the headset idle during backup and retry.",
                    )
                if st.st_size > last_size:
                    last_size = st.st_size
                    last_activity = time.monotonic()

            if proc.poll() is not None and not sel.get_map():
                break

            if time.monotonic() - last_activity > stall_timeout:
                proc.kill()
                proc.wait()
                raise SafetyStopError(
                    code="ADB_TRANSFER_TIMEOUT",
                    reason=f"ADB file transfer stalled for more than {stall_timeout:.1f}s.",
                    remediation="Check USB cable quality and ensure the headset stayed awake and authorized.",
                )

        rc = proc.wait()
    finally:
        sel.close()
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.stderr.close()
        except OSError:
            pass

    if rc != 0:
        raise SafetyStopError(
            code="ADB_PULL_FAILED",
            reason=f"ADB file transfer failed with exit code {rc}.",
            remediation="Verify USB connection stability and headset authorization, then retry.",
        )

    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(stage_name, open_flags, dir_fd=stage_dir_fd)
    except FileNotFoundError as exc:
        raise SafetyStopError(
            code="TRUNCATED_TRANSFER",
            reason="ADB pull exited 0 but did not produce the expected staged file.",
            remediation="Verify USB connection stability and retry.",
        ) from exc
    except OSError as exc:
        raise SafetyStopError(
            code="UNSAFE_TRANSFER_ARTIFACT",
            reason="Staged transfer output could not be safely opened as a regular file.",
            remediation="Verify source file type and local filesystem health.",
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise SafetyStopError(
                code="UNSAFE_TRANSFER_ARTIFACT",
                reason="Staged transfer output is not a single-link regular file.",
                remediation="Aborting safely; inspect source storage for symlinks or special entries.",
            )
        if st.st_size < expected_size:
            raise SafetyStopError(
                code="TRUNCATED_TRANSFER",
                reason=(
                    f"Transferred file was truncated ({st.st_size} bytes received, "
                    f"expected {expected_size} bytes)."
                ),
                remediation="Check USB cable stability and retry on an idle headset.",
            )
        if st.st_size > expected_size:
            raise SafetyStopError(
                code="REMOTE_FILE_SIZE_MISMATCH",
                reason=(
                    f"Transferred file size mismatch ({st.st_size} bytes received, "
                    f"expected {expected_size} bytes)."
                ),
                remediation="Keep the headset idle during backup and retry.",
            )
        os.fchmod(fd, 0o600)
        os.fsync(fd)
        actual_bytes, sha256_hex = _hash_open_regular_fd(fd)
        if actual_bytes != expected_size:
            raise SafetyStopError(
                code="TRUNCATED_TRANSFER",
                reason="Readback byte count of staged transfer did not match expected size.",
                remediation="Retry the backup on a stable USB connection.",
            )
        return actual_bytes, sha256_hex
    finally:
        os.close(fd)


def _move_staged_file_exclusively(
    *,
    stage_dir_fd: int,
    stage_name: str,
    target_dir_fd: int,
    target_name: str,
    expected_size: int,
) -> None:
    """Place a verified staged regular file into target_dir_fd without ever overwriting."""
    try:
        os.link(stage_name, target_name, src_dir_fd=stage_dir_fd, dst_dir_fd=target_dir_fd)
    except FileExistsError as exc:
        raise SafetyStopError(
            code="DESTINATION_WRITE_FAILED",
            reason="Refusing to overwrite an existing file in the backup destination.",
            remediation="Ensure the backup destination is exclusive and retry.",
        ) from exc
    except OSError as exc:
        if exc.errno not in (errno.EXDEV, errno.EPERM, errno.ENOTSUP, errno.EOPNOTSUPP):
            if exc.errno == errno.ENOSPC:
                raise SafetyStopError(
                    code="INSUFFICIENT_DISK_SPACE",
                    reason="No space left on device while finalizing backed-up file.",
                    remediation="Free disk space on the destination volume and retry.",
                ) from exc
            raise SafetyStopError(
                code="DESTINATION_WRITE_FAILED",
                reason="Failed to place staged file into backup destination.",
                remediation="Verify destination filesystem health and retry.",
            ) from exc
        # Fallback when filesystem does not support hardlinks: exclusive confined copy.
        src_fd = os.open(stage_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=stage_dir_fd)
        try:
            _stream_copy_fd_to_new_file(
                src_fd,
                target_dir_fd,
                target_name,
                expected_size=expected_size,
            )
        finally:
            os.close(src_fd)

    os.unlink(stage_name, dir_fd=stage_dir_fd)


# ---------------------------------------------------------------------------
# Offline exported USB/MTP folder inventory
# ---------------------------------------------------------------------------


def _scan_offline_export_dir(export_dir: str | Path) -> tuple[Path, list[_PlannedFile], int, int]:
    """Read-only, O_NOFOLLOW inventory of allowlisted shared folders inside an offline export.

    Returns (abs_src, validated_entries, excluded_top_level_count, unreadable_count).
    """
    abs_src = _validate_basic_host_path(export_dir, "export source")
    _assert_allowed_host_location(abs_src, "export source")
    root_fd = _walk_confined_dir_fd(abs_src, "export source")

    entries: list[_PlannedFile] = []
    excluded_top_level = 0
    unreadable_count = 0
    flags = _dir_open_flags()

    def _walk_folder(dir_fd: int, rel_prefix: str, depth: int) -> None:
        nonlocal unreadable_count
        if depth > MAX_PATH_DEPTH:
            raise SafetyStopError(
                code="UNSAFE_FILENAME",
                reason="Offline export directory exceeds Frico's maximum allowed nesting depth.",
                remediation="Flatten deeply nested folders before backing up.",
            )
        try:
            names = sorted(os.listdir(dir_fd))
        except PermissionError:
            unreadable_count += 1
            return

        for name in names:
            rel = f"{rel_prefix}/{name}"
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except PermissionError:
                unreadable_count += 1
                continue
            if stat.S_ISLNK(st.st_mode):
                raise SafetyStopError(
                    code="UNSAFE_SYMLINK_OR_SPECIAL_FILE",
                    reason="Encountered a symlink inside an allowlisted folder of the offline export; refusing.",
                    remediation="Remove symlinks from allowlisted export folders before backing up.",
                )
            if stat.S_ISDIR(st.st_mode):
                # Validate directory segment syntax via a probe relpath before descending.
                validate_allowlisted_relpath(f"{rel}/_check")
                try:
                    sub_fd = os.open(name, flags, dir_fd=dir_fd)
                except PermissionError:
                    unreadable_count += 1
                    continue
                try:
                    _walk_folder(sub_fd, rel, depth + 1)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                safe_rel = validate_allowlisted_relpath(rel)
                try:
                    probe_fd = os.open(
                        name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=dir_fd
                    )
                except PermissionError:
                    unreadable_count += 1
                    continue
                os.close(probe_fd)
                entries.append(
                    _PlannedFile(
                        relpath=safe_rel,
                        size=int(st.st_size),
                        mtime=int(st.st_mtime),
                        src_dev=int(st.st_dev),
                        src_ino=int(st.st_ino),
                        src_mtime_ns=int(st.st_mtime_ns),
                    )
                )
                if len(entries) > MAX_BACKUP_FILES:
                    raise SafetyStopError(
                        code="BACKUP_FILE_LIMIT_EXCEEDED",
                        reason=f"Selection exceeds Frico's safety ceiling of {MAX_BACKUP_FILES} files.",
                        remediation="Reduce the number of files in the export folder before backing up.",
                    )
            else:
                raise SafetyStopError(
                    code="UNSAFE_SYMLINK_OR_SPECIAL_FILE",
                    reason="Encountered a special non-regular file inside an allowlisted export folder; refusing.",
                    remediation="Remove FIFOs, sockets, or device nodes from allowlisted folders before backing up.",
                )

    try:
        top_names = sorted(os.listdir(root_fd))
        for top in top_names:
            if top not in _ALLOWED_SHARED_FOLDER_SET:
                excluded_top_level += 1
                continue
            st = os.lstat(top, dir_fd=root_fd)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise SafetyStopError(
                    code="UNSAFE_SYMLINK_OR_SPECIAL_FILE",
                    reason="An allowlisted folder in the offline export is a symlink or non-directory; refusing.",
                    remediation="Ensure allowlisted top-level entries in the export folder are real directories.",
                )
            try:
                sub_fd = os.open(top, flags, dir_fd=root_fd)
            except PermissionError:
                unreadable_count += 1
                continue
            try:
                _walk_folder(sub_fd, top, 2)
            finally:
                os.close(sub_fd)
    finally:
        os.close(root_fd)

    return abs_src, _validate_planned_entries(entries), excluded_top_level, unreadable_count


def _open_relpath_confined_readonly(base_fd: int, relpath: str) -> int:
    """Open an existing regular file under base_fd walking every component with O_NOFOLLOW."""
    parts = relpath.split("/")
    dir_flags = _dir_open_flags()
    cur_fd = os.dup(base_fd)
    try:
        for part in parts[:-1]:
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = next_fd
        file_fd = os.open(
            parts[-1],
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
            dir_fd=cur_fd,
        )
        os.close(cur_fd)
        return file_fd
    except Exception:
        try:
            os.close(cur_fd)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------------------
# Public API: plan_backup, create_backup, verify_backup, export_backup
# ---------------------------------------------------------------------------


def _validate_source_args(
    *,
    usb: bool,
    serial: str | None,
    from_export: str | Path | None,
    adb_bin: str | None,
) -> str:
    chosen = int(bool(usb)) + int(serial is not None) + int(from_export is not None)
    if chosen == 0:
        raise SafetyStopError(
            code="MISSING_TARGET_SELECTOR",
            reason="Explicit source selection is required (`--usb`, `--serial`, or `--from-export`).",
            remediation="Pass `--usb` for one connected PICO 4, `--serial <USB_SERIAL>`, or `--from-export <DIR>`.",
        )
    if chosen > 1:
        raise SafetyStopError(
            code="CONFLICTING_TARGET_SELECTORS",
            reason="Specify exactly one source selector (`--usb`, `--serial`, or `--from-export`).",
            remediation="Provide only one source option and retry.",
        )
    if from_export is not None:
        if adb_bin is not None:
            raise SafetyStopError(
                code="CONFLICTING_TARGET_SELECTORS",
                reason="`--adb-bin` cannot be combined with `--from-export` offline mode.",
                remediation="Omit `--adb-bin` when backing up an offline exported directory.",
            )
        return "offline_export_dir"
    return "usb_pico4_adb"


def plan_backup(
    *,
    usb: bool = False,
    serial: str | None = None,
    from_export: str | Path | None = None,
    dest: str | Path | None = None,
    adb_bin: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Read-only dry-run inventory and preflight for a partial PICO 4 owner shared-file backup."""
    source_kind = _validate_source_args(
        usb=usb,
        serial=serial,
        from_export=from_export,
        adb_bin=adb_bin,
    )

    raw_serial: str | None = None
    src_abs: Path | None = None
    identity_summary: dict[str, Any] | None = None
    excluded_top_level = 0
    unreadable_count = 0

    if source_kind == "usb_pico4_adb":
        client, validated_serial, verdict = _verify_pico4_usb_device(
            usb=usb,
            serial=serial,
            adb_bin=adb_bin,
            timeout=timeout,
        )
        raw_serial = validated_serial
        identity_summary = {
            "status": verdict.status,
            "matched_signals": list(verdict.matched_signals),
        }
        raw_inventory = _run_bounded_adb_inventory(client, validated_serial)
        planned, excluded_top_level, unreadable_count = _parse_remote_inventory(raw_inventory)
    else:
        assert from_export is not None
        src_abs, planned, excluded_top_level, unreadable_count = _scan_offline_export_dir(
            from_export
        )

    file_count = len(planned)
    total_bytes = sum(item.size for item in planned)
    max_file_size = max((item.size for item in planned), default=0)
    folder_summary = _summarize_by_folder((item.relpath, item.size) for item in planned)

    dest_preflight: dict[str, Any] | None = None
    dest_abs: Path | None = None
    if dest is not None:
        overlaps: list[tuple[Path, str]] = []
        if src_abs is not None:
            overlaps.append((src_abs, "export source"))
        dest_abs, parent_fd, _leaf = _validate_new_dest_readonly(
            dest,
            label="destination",
            forbidden_overlaps=overlaps,
        )
        os.close(parent_fd)
        staging_extra = max_file_size if source_kind == "usb_pico4_adb" else 0
        space = _check_disk_space(
            dest_abs.parent,
            payload_bytes=total_bytes,
            staging_extra_bytes=staging_extra,
        )
        dest_preflight = {
            "path_confined": True,
            "parent_private": True,
            "destination_is_new": True,
            "disk_space_sufficient": bool(space["sufficient"]),
            "available_bytes": space["available_bytes"],
            "required_bytes": space["required_bytes"],
            "reserve_bytes": space["reserve_bytes"],
        }

    warnings: list[str] = []
    if file_count == 0:
        warnings.append(
            "Selection is empty: no readable regular files were found in the fixed allowlisted shared folders. "
            "`frico backup create` will refuse to claim a verified backup on an empty selection."
        )
    if unreadable_count > 0:
        warnings.append(
            f"Encountered {unreadable_count} unreadable path(s) inside allowlisted folders; "
            "`frico backup create` will stop rather than silently skipping unreadable data."
        )
    if excluded_top_level > 0:
        warnings.append(
            f"Excluded {excluded_top_level} top-level entry/entries outside the fixed shared-folder allowlist."
        )
    if dest_preflight is not None and not dest_preflight["disk_space_sufficient"]:
        warnings.append("Destination volume does not currently have enough free space for this backup.")

    ready_for_backup = (
        file_count > 0
        and unreadable_count == 0
        and (dest_preflight is None or bool(dest_preflight["disk_space_sufficient"]))
    )

    result: dict[str, Any] = {
        "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
        "operation": "plan",
        "dry_run": True,
        "source_kind": source_kind,
        "target_selection": (
            "explicit_usb_verified_redacted"
            if source_kind == "usb_pico4_adb"
            else "offline_export_dir_redacted"
        ),
        "target_identity": identity_summary,
        "selection_status": "empty" if file_count == 0 else "non_empty",
        "ready_for_backup": ready_for_backup,
        "file_count": file_count,
        "total_bytes": total_bytes,
        "folder_summary": folder_summary,
        "excluded_top_level_count": excluded_top_level,
        "unreadable_count": unreadable_count,
        "destination_preflight": dest_preflight,
        "coverage": backup_coverage_statement(),
        "implies_install_readiness": False,
        "warnings": warnings,
        "privacy_guarantees": {
            "serial_emitted": False,
            "raw_paths_emitted": False,
            "private_filenames_emitted": False,
            "device_write_attempted": False,
        },
    }

    _assert_no_private_leak(
        result,
        raw_serial=raw_serial,
        raw_paths=(from_export, dest, adb_bin, src_abs, dest_abs),
        relpaths=(item.relpath for item in planned),
    )
    return result


def create_backup(
    *,
    dest: str | Path,
    usb: bool = False,
    serial: str | None = None,
    from_export: str | Path | None = None,
    adb_bin: str | None = None,
    timeout: float = 5.0,
) -> dict[str, Any]:
    """Create a fresh, exclusive, private verified backup and confirm via independent readback."""
    source_kind = _validate_source_args(
        usb=usb,
        serial=serial,
        from_export=from_export,
        adb_bin=adb_bin,
    )

    raw_serial: str | None = None
    client: ReadOnlyAdbClient | None = None
    identity_summary: dict[str, Any] | None = None
    src_abs: Path | None = None
    excluded_top_level = 0
    unreadable_count = 0

    if source_kind == "usb_pico4_adb":
        client, validated_serial, verdict = _verify_pico4_usb_device(
            usb=usb,
            serial=serial,
            adb_bin=adb_bin,
            timeout=timeout,
        )
        raw_serial = validated_serial
        identity_summary = {
            "status": verdict.status,
            "matched_signals": list(verdict.matched_signals),
        }
        planned, excluded_top_level, unreadable_count = _parse_remote_inventory(
            _run_bounded_adb_inventory(client, validated_serial)
        )
    else:
        assert from_export is not None
        src_abs, planned, excluded_top_level, unreadable_count = _scan_offline_export_dir(
            from_export
        )

    if unreadable_count > 0:
        raise SafetyStopError(
            code="SOURCE_UNREADABLE",
            reason=(
                f"Encountered {unreadable_count} unreadable path(s) inside allowlisted shared folders; "
                "refusing to silently skip unreadable files or claim a complete backup."
            ),
            remediation="Verify permissions/unlock state for allowlisted folders and rerun `frico backup plan`.",
            details={"unreadable_count": unreadable_count},
        )

    if not planned:
        raise SafetyStopError(
            code="EMPTY_BACKUP_SELECTION",
            reason=(
                "No regular files were found in Frico's allowlisted shared folders; "
                "refusing to create or claim an empty verified backup."
            ),
            remediation=(
                "Verify shared storage is unlocked/populated (or check the offline export layout) "
                "and run `frico backup plan` first."
            ),
        )

    total_bytes = sum(item.size for item in planned)
    max_file_size = max(item.size for item in planned)

    overlaps: list[tuple[Path, str]] = []
    if src_abs is not None:
        overlaps.append((src_abs, "export source"))

    # Preflight destination and free space BEFORE creating any directory.
    dest_abs_check, check_parent_fd, _ = _validate_new_dest_readonly(
        dest,
        label="destination",
        forbidden_overlaps=overlaps,
    )
    os.close(check_parent_fd)
    _require_sufficient_disk_space(
        dest_abs_check.parent,
        payload_bytes=total_bytes,
        staging_extra_bytes=max_file_size if source_kind == "usb_pico4_adb" else 0,
    )

    dest_abs, parent_fd, root_fd, leaf = _create_exclusive_private_dest(
        dest,
        label="destination",
        forbidden_overlaps=overlaps,
    )
    cleanup_needed = True
    manifest_entries: list[dict[str, Any]] = []

    try:
        os.mkdir(PAYLOAD_DIRNAME, 0o700, dir_fd=root_fd)
        payload_fd = os.open(PAYLOAD_DIRNAME, _dir_open_flags(), dir_fd=root_fd)
        try:
            os.fchmod(payload_fd, 0o700)

            if source_kind == "usb_pico4_adb":
                assert client is not None and raw_serial is not None
                os.mkdir(STAGING_DIRNAME, 0o700, dir_fd=root_fd)
                stage_fd = os.open(STAGING_DIRNAME, _dir_open_flags(), dir_fd=root_fd)
                stage_path = dest_abs / STAGING_DIRNAME
                try:
                    os.fchmod(stage_fd, 0o700)
                    for idx, item in enumerate(planned):
                        stage_name = f"pull-{idx}.part"
                        actual_size, sha256_hex = _pull_remote_file_bounded(
                            client,
                            raw_serial,
                            relpath=item.relpath,
                            expected_size=item.size,
                            stage_dir_fd=stage_fd,
                            stage_dir_path=stage_path,
                            stage_name=stage_name,
                        )
                        parts = item.relpath.split("/")
                        target_dir_fd = _ensure_confined_subdirs(payload_fd, parts[:-1])
                        try:
                            _move_staged_file_exclusively(
                                stage_dir_fd=stage_fd,
                                stage_name=stage_name,
                                target_dir_fd=target_dir_fd,
                                target_name=parts[-1],
                                expected_size=actual_size,
                            )
                        finally:
                            os.close(target_dir_fd)
                        manifest_entries.append(
                            {
                                "relpath": item.relpath,
                                "size": actual_size,
                                "sha256": sha256_hex,
                            }
                        )
                finally:
                    os.close(stage_fd)
                    _remove_confined_tree(root_fd, STAGING_DIRNAME)

                # Post-pull remote consistency check (zero filename interpolation).
                post_planned, _post_excluded, post_unreadable = _parse_remote_inventory(
                    _run_bounded_adb_inventory(client, raw_serial)
                )
                if post_unreadable > 0:
                    raise SafetyStopError(
                        code="SOURCE_UNREADABLE",
                        reason="Allowlisted shared storage became unreadable during backup; aborting.",
                        remediation="Keep the headset unlocked and idle during backup and retry.",
                        details={"unreadable_count": post_unreadable},
                    )
                pre_sig = [(p.relpath, p.size, p.mtime) for p in planned]
                post_sig = [(p.relpath, p.size, p.mtime) for p in post_planned]
                if pre_sig != post_sig:
                    raise SafetyStopError(
                        code="SOURCE_MODIFIED_DURING_BACKUP",
                        reason=(
                            "Shared storage changed on the headset while backup was in progress; "
                            "refusing to certify a potentially inconsistent snapshot."
                        ),
                        remediation="Keep the headset idle while backing up and retry into a new destination.",
                    )
            else:
                assert src_abs is not None
                src_root_fd = _walk_confined_dir_fd(src_abs, "export source")
                try:
                    for item in planned:
                        try:
                            src_file_fd = _open_relpath_confined_readonly(src_root_fd, item.relpath)
                        except OSError as exc:
                            raise SafetyStopError(
                                code="SOURCE_MODIFIED_DURING_BACKUP",
                                reason="Source file disappeared or became inaccessible during backup.",
                                remediation="Keep the offline export folder unchanged during backup and retry.",
                            ) from exc
                        try:
                            st_before = os.fstat(src_file_fd)
                            if (
                                not stat.S_ISREG(st_before.st_mode)
                                or st_before.st_dev != item.src_dev
                                or st_before.st_ino != item.src_ino
                                or st_before.st_size != item.size
                                or st_before.st_mtime_ns != item.src_mtime_ns
                            ):
                                raise SafetyStopError(
                                    code="SOURCE_MODIFIED_DURING_BACKUP",
                                    reason="Source file changed between inventory and copy; aborting.",
                                    remediation="Keep the offline export folder idle during backup and retry.",
                                )
                            parts = item.relpath.split("/")
                            target_dir_fd = _ensure_confined_subdirs(payload_fd, parts[:-1])
                            try:
                                actual_size, sha256_hex = _stream_copy_fd_to_new_file(
                                    src_file_fd,
                                    target_dir_fd,
                                    parts[-1],
                                    expected_size=item.size,
                                )
                            finally:
                                os.close(target_dir_fd)

                            st_after = os.fstat(src_file_fd)
                            if (
                                st_after.st_size != item.size
                                or st_after.st_mtime_ns != item.src_mtime_ns
                            ):
                                raise SafetyStopError(
                                    code="SOURCE_MODIFIED_DURING_BACKUP",
                                    reason="Source file was modified while being copied; aborting.",
                                    remediation="Keep the offline export folder idle during backup and retry.",
                                )
                        finally:
                            os.close(src_file_fd)

                        manifest_entries.append(
                            {
                                "relpath": item.relpath,
                                "size": actual_size,
                                "sha256": sha256_hex,
                            }
                        )
                finally:
                    os.close(src_root_fd)
        finally:
            os.close(payload_fd)

        manifest_entries.sort(key=lambda entry: entry["relpath"])
        manifest: dict[str, Any] = {
            "schema_version": BACKUP_MANIFEST_SCHEMA_VERSION,
            "created_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "source_kind": source_kind,
            "target_identity": identity_summary,
            "payload_root": PAYLOAD_DIRNAME,
            "file_count": len(manifest_entries),
            "total_bytes": sum(int(entry["size"]) for entry in manifest_entries),
            "coverage": backup_coverage_statement(),
            "files": manifest_entries,
        }
        # Manifest itself must never contain raw device serials or host absolute paths.
        _assert_no_private_leak(
            manifest,
            raw_serial=raw_serial,
            raw_paths=(from_export, dest, adb_bin, src_abs, dest_abs),
        )
        manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=False) + "\n").encode("utf-8")
        _write_confined_new_bytes(root_fd, MANIFEST_FILENAME, manifest_bytes)
        os.fsync(root_fd)

        # Mandatory full independent readback verification before declaring success.
        os.close(root_fd)
        root_fd = -1
        verification = verify_backup(dest_abs)
        if not verification.get("verified"):
            raise SafetyStopError(
                code="READBACK_VERIFICATION_FAILED",
                reason="Independent post-backup readback verification failed.",
                remediation="Inspect destination storage health and retry into a new directory.",
            )

        result: dict[str, Any] = {
            "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
            "operation": "create",
            "verified": True,
            "readback_verified": True,
            "source_kind": source_kind,
            "target_identity": identity_summary,
            "file_count": verification["file_count"],
            "total_bytes": verification["total_bytes"],
            "folder_summary": verification["folder_summary"],
            "excluded_top_level_count": excluded_top_level,
            "unreadable_count": 0,
            "destination_permissions": "0700",
            "manifest_permissions": "0600",
            "coverage": backup_coverage_statement(),
            "implies_install_readiness": False,
            "privacy_guarantees": {
                "serial_emitted": False,
                "raw_paths_emitted": False,
                "private_filenames_emitted": False,
                "manifest_kept_private": True,
                "device_write_attempted": False,
            },
        }
        _assert_no_private_leak(
            result,
            raw_serial=raw_serial,
            raw_paths=(from_export, dest, adb_bin, src_abs, dest_abs),
            relpaths=(item.relpath for item in planned),
        )
        cleanup_needed = False
        return result
    finally:
        if root_fd >= 0:
            try:
                os.close(root_fd)
            except OSError:
                pass
        if cleanup_needed:
            _remove_confined_tree(parent_fd, leaf)
        try:
            os.close(parent_fd)
        except OSError:
            pass


def _reject_json_constant(_token: str) -> Any:
    raise ValueError("Non-standard JSON constant")


def _read_confined_manifest_json(
    root_fd: int,
    *,
    filename: str,
    kind: str,
    code_prefix: str,
) -> tuple[dict[str, Any], int]:
    """Open, permission-check, stream-read, and parse a private manifest JSON inside root_fd.

    Uses O_NOFOLLOW | O_NONBLOCK so symlinks, FIFOs, sockets, device nodes, directories,
    and hardlinks fail closed immediately without blocking, and catches parser ValueError
    (e.g., oversized integers) / RecursionError and mid-stream read OSError safely.
    """
    label = kind.capitalize()
    permission_issues = 0
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        mfd = os.open(filename, open_flags, dir_fd=root_fd)
    except FileNotFoundError as exc:
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_MISSING",
            reason=f"Private {kind} manifest ({filename}) is missing.",
            remediation=f"Verify you pointed to a completed {kind} directory.",
        ) from exc
    except OSError as exc:
        is_unsafe = exc.errno in (errno.ELOOP, errno.ENXIO, errno.ENODEV, errno.EISDIR)
        if not is_unsafe:
            try:
                lst = os.lstat(filename, dir_fd=root_fd)
                is_unsafe = stat.S_ISLNK(lst.st_mode) or not stat.S_ISREG(lst.st_mode)
            except OSError:
                is_unsafe = False
        if is_unsafe:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{label} manifest is a symlink or non-regular special file.",
                remediation=f"Treat this {kind} directory as untrusted or tampered.",
                details={"unsafe_entry_count": 1},
            ) from exc
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_UNREADABLE",
            reason=f"Unable to open private {kind} manifest.",
            remediation=f"Verify {kind} directory permissions and integrity.",
        ) from exc

    try:
        st = os.fstat(mfd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{label} manifest is not a single-link regular file.",
                remediation=f"Treat this {kind} directory as untrusted or tampered.",
                details={"unsafe_entry_count": 1},
            )
        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
            permission_issues += 1
        if st.st_size <= 0 or st.st_size > MAX_MANIFEST_BYTES:
            raise SafetyStopError(
                code=f"{code_prefix}_MANIFEST_INVALID",
                reason=f"{label} manifest size is empty or exceeds Frico's bounded manifest limit.",
                remediation=f"Treat this {kind} directory as corrupted.",
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            try:
                chunk = os.read(mfd, STREAM_CHUNK_BYTES)
            except OSError as exc:
                raise SafetyStopError(
                    code=f"{code_prefix}_MANIFEST_UNREADABLE",
                    reason=f"I/O error while reading private {kind} manifest.",
                    remediation="Verify local storage health and retry.",
                ) from exc
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_MANIFEST_BYTES:
                raise SafetyStopError(
                    code=f"{code_prefix}_MANIFEST_INVALID",
                    reason=f"{label} manifest exceeded Frico's bounded manifest read cap.",
                    remediation=f"Treat this {kind} directory as corrupted.",
                )
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
    finally:
        os.close(mfd)

    try:
        parsed = json.loads(
            raw_bytes.decode("utf-8", errors="strict"),
            parse_constant=_reject_json_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_INVALID",
            reason=f"{label} manifest is not valid bounded UTF-8 JSON.",
            remediation=f"Treat this {kind} directory as corrupted or tampered.",
        ) from exc

    if not isinstance(parsed, dict):
        raise SafetyStopError(
            code=f"{code_prefix}_MANIFEST_INVALID",
            reason=f"{label} manifest root must be a JSON object.",
            remediation=f"Treat this {kind} directory as corrupted.",
        )
    return parsed, permission_issues


def _load_and_validate_manifest_from_fd(root_fd: int) -> tuple[dict[str, Any], list[dict[str, Any]], int]:
    """Open, permission-check, parse, and strictly validate backup-manifest.json inside root_fd."""
    parsed, permission_issues = _read_confined_manifest_json(
        root_fd,
        filename=MANIFEST_FILENAME,
        kind="backup",
        code_prefix="BACKUP",
    )
    if parsed.get("schema_version") != BACKUP_MANIFEST_SCHEMA_VERSION:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest schema_version is missing or unsupported.",
            remediation="Verify this directory was created by a compatible Frico backup version.",
        )
    if parsed.get("payload_root") != PAYLOAD_DIRNAME:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest payload_root is invalid.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )
    coverage = parsed.get("coverage")
    if (
        not isinstance(coverage, dict)
        or coverage.get("full_os_backup") is not False
        or coverage.get("implies_install_readiness") is not False
    ):
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest coverage metadata is missing or invalid.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )

    raw_files = parsed.get("files")
    if not isinstance(raw_files, list) or len(raw_files) == 0:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_EMPTY",
            reason="Backup manifest has no file entries; refusing to verify an empty backup.",
            remediation="Create a new backup from a non-empty allowlisted source.",
        )
    if len(raw_files) > MAX_BACKUP_FILES:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest entry count exceeds Frico's bounded safety limit.",
            remediation="Treat this backup directory as corrupted.",
        )

    validated_entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    dir_prefixes: set[str] = set()
    summed_bytes = 0

    for entry in raw_files:
        if not isinstance(entry, dict) or set(entry.keys()) != {"relpath", "size", "sha256"}:
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains a malformed file entry.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        rel = validate_allowlisted_relpath(entry["relpath"])
        size = entry["size"]
        sha = entry["sha256"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains an invalid file byte size.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha):
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains a malformed SHA-256 digest.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        if rel in seen:
            raise SafetyStopError(
                code="BACKUP_MANIFEST_INVALID",
                reason="Backup manifest contains duplicate relative file paths.",
                remediation="Treat this backup directory as corrupted or tampered.",
            )
        seen.add(rel)
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            dir_prefixes.add("/".join(parts[:depth]))
        summed_bytes += size
        validated_entries.append({"relpath": rel, "size": size, "sha256": sha})

    if seen & dir_prefixes:
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest contains conflicting file and directory paths.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )

    declared_count = parsed.get("file_count")
    declared_bytes = parsed.get("total_bytes")
    if (
        isinstance(declared_count, bool)
        or declared_count != len(validated_entries)
        or isinstance(declared_bytes, bool)
        or declared_bytes != summed_bytes
    ):
        raise SafetyStopError(
            code="BACKUP_MANIFEST_INVALID",
            reason="Backup manifest summary totals do not match its file entries.",
            remediation="Treat this backup directory as corrupted or tampered.",
        )

    return parsed, validated_entries, permission_issues


def _verify_payload_tree_against_entries(
    payload_root_fd: int,
    expected_entries: list[dict[str, Any]],
) -> dict[str, int]:
    """Walk payload_root_fd with O_NOFOLLOW and verify every file, dir, size, SHA-256, and mode."""
    expected_map = {entry["relpath"]: entry for entry in expected_entries}
    expected_dirs: set[str] = set()
    for rel in expected_map:
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            expected_dirs.add("/".join(parts[:depth]))

    counts = {
        "verified_files": 0,
        "verified_bytes": 0,
        "missing_count": 0,
        "unexpected_count": 0,
        "size_mismatch_count": 0,
        "hash_mismatch_count": 0,
        "unsafe_entry_count": 0,
        "permission_issue_count": 0,
    }
    seen_files: set[str] = set()
    dir_flags = _dir_open_flags()

    root_st = os.fstat(payload_root_fd)
    if root_st.st_uid != os.geteuid() or (stat.S_IMODE(root_st.st_mode) & 0o077) != 0:
        counts["permission_issue_count"] += 1

    def _walk(dir_fd: int, rel_prefix: str, depth: int) -> None:
        if depth > MAX_PATH_DEPTH + 1:
            counts["unsafe_entry_count"] += 1
            return
        try:
            names = sorted(os.listdir(dir_fd))
        except OSError:
            counts["unsafe_entry_count"] += 1
            return
        for name in names:
            rel = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError:
                counts["unsafe_entry_count"] += 1
                continue

            if stat.S_ISLNK(st.st_mode):
                counts["unsafe_entry_count"] += 1
                continue

            if stat.S_ISDIR(st.st_mode):
                if rel not in expected_dirs:
                    counts["unexpected_count"] += 1
                if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                    counts["permission_issue_count"] += 1
                try:
                    sub_fd = os.open(name, dir_flags, dir_fd=dir_fd)
                except OSError:
                    counts["unsafe_entry_count"] += 1
                    continue
                try:
                    _walk(sub_fd, rel, depth + 1)
                finally:
                    os.close(sub_fd)
                continue

            if not stat.S_ISREG(st.st_mode):
                counts["unsafe_entry_count"] += 1
                continue

            if rel not in expected_map:
                counts["unexpected_count"] += 1
                continue

            seen_files.add(rel)
            expected = expected_map[rel]
            try:
                ffd = os.open(
                    name,
                    os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
                    dir_fd=dir_fd,
                )
            except OSError:
                counts["unsafe_entry_count"] += 1
                continue
            try:
                fst = os.fstat(ffd)
                if not stat.S_ISREG(fst.st_mode) or fst.st_nlink != 1:
                    counts["unsafe_entry_count"] += 1
                    continue
                if fst.st_uid != os.geteuid() or (stat.S_IMODE(fst.st_mode) & 0o077) != 0:
                    counts["permission_issue_count"] += 1
                try:
                    actual_size, actual_sha = _hash_open_regular_fd(ffd)
                except OSError:
                    counts["unsafe_entry_count"] += 1
                    continue
                size_ok = actual_size == expected["size"]
                hash_ok = actual_sha == expected["sha256"]
                if not size_ok:
                    counts["size_mismatch_count"] += 1
                if not hash_ok:
                    counts["hash_mismatch_count"] += 1
                if size_ok and hash_ok:
                    counts["verified_files"] += 1
                    counts["verified_bytes"] += actual_size
            finally:
                os.close(ffd)

    _walk(payload_root_fd, "", 1)
    counts["missing_count"] = len(expected_map) - len(seen_files)
    return counts


def _verify_archive_dir(
    archive_dir: str | Path,
    *,
    kind: str,
    manifest_filename: str,
    code_prefix: str,
    load_manifest_fn: Callable[[int], tuple[Any, list[dict[str, Any]], int]],
) -> tuple[Path, Any, list[dict[str, Any]]]:
    """Confined, bounded, read-only verification of a private archive dir (manifest + files/)."""
    label = f"{kind} directory"
    cap = kind.capitalize()
    abs_dir = _validate_basic_host_path(archive_dir, label)
    _assert_allowed_host_location(abs_dir, label)
    root_fd = _walk_confined_dir_fd(abs_dir, label)

    try:
        root_st = os.fstat(root_fd)
        permission_issues = 0
        if root_st.st_uid != os.geteuid() or (stat.S_IMODE(root_st.st_mode) & 0o077) != 0:
            permission_issues += 1

        try:
            top_entries = set(os.listdir(root_fd))
        except OSError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_UNREADABLE",
                reason=f"Unable to list {kind} directory entries.",
                remediation=f"Verify owner permissions on the {kind} directory and retry.",
            ) from exc

        unexpected_top = sorted(top_entries - {manifest_filename, PAYLOAD_DIRNAME})
        unexpected_count = 0
        unsafe_entry_count = 0
        for extra in unexpected_top:
            try:
                est = os.lstat(extra, dir_fd=root_fd)
                if stat.S_ISLNK(est.st_mode) or not (
                    stat.S_ISREG(est.st_mode) or stat.S_ISDIR(est.st_mode)
                ):
                    unsafe_entry_count += 1
                else:
                    unexpected_count += 1
            except OSError:
                unsafe_entry_count += 1

        manifest_meta, entries, manifest_perm_issues = load_manifest_fn(root_fd)
        permission_issues += manifest_perm_issues

        try:
            pst = os.lstat(PAYLOAD_DIRNAME, dir_fd=root_fd)
        except FileNotFoundError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{cap} payload directory (`files`) is missing.",
                remediation=f"Treat this {kind} directory as incomplete or tampered.",
                details={"missing_count": len(entries)},
            ) from exc
        except OSError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"Unable to inspect {kind} payload directory (`files`).",
                remediation=f"Treat this {kind} directory as untrusted or unreadable.",
                details={"unsafe_entry_count": 1},
            ) from exc

        if stat.S_ISLNK(pst.st_mode) or not stat.S_ISDIR(pst.st_mode):
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"{cap} payload root (`files`) is a symlink or non-directory.",
                remediation=f"Treat this {kind} directory as tampered.",
                details={"unsafe_entry_count": 1},
            )

        try:
            payload_fd = os.open(PAYLOAD_DIRNAME, _dir_open_flags(), dir_fd=root_fd)
        except OSError as exc:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=f"Unable to securely open {kind} payload directory (`files`).",
                remediation=f"Treat this {kind} directory as untrusted or tampered.",
                details={"unsafe_entry_count": 1},
            ) from exc
        try:
            tree_counts = _verify_payload_tree_against_entries(payload_fd, entries)
        finally:
            os.close(payload_fd)

        details = {
            "missing_count": tree_counts["missing_count"],
            "unexpected_count": unexpected_count + tree_counts["unexpected_count"],
            "size_mismatch_count": tree_counts["size_mismatch_count"],
            "hash_mismatch_count": tree_counts["hash_mismatch_count"],
            "unsafe_entry_count": unsafe_entry_count + tree_counts["unsafe_entry_count"],
            "permission_issue_count": permission_issues + tree_counts["permission_issue_count"],
        }

        has_tamper = any(
            details[key] > 0
            for key in (
                "missing_count",
                "unexpected_count",
                "size_mismatch_count",
                "hash_mismatch_count",
                "unsafe_entry_count",
            )
        )
        if has_tamper:
            raise SafetyStopError(
                code=f"{code_prefix}_TAMPER_DETECTED",
                reason=(
                    f"Offline {kind} verification failed: detected missing, extra, modified, "
                    "symlink, hardlink, or special entries."
                ),
                remediation=f"Do not trust or export this {kind}; inspect aggregate counts and recover from another copy.",
                details=details,
            )
        if details["permission_issue_count"] > 0:
            raise SafetyStopError(
                code=f"{code_prefix}_PERMISSIONS_NOT_PRIVATE",
                reason=(
                    f"Offline {kind} verification failed: one or more {kind} files or directories "
                    "do not have private owner-only permissions (0700/0600)."
                ),
                remediation=f"Restrict {kind} permissions to owner-only (`0700` dirs, `0600` files) before retrying.",
                details=details,
            )

        return abs_dir, manifest_meta, entries
    finally:
        os.close(root_fd)


def _verify_backup_internal(
    backup_dir: str | Path,
) -> tuple[Path, dict[str, Any], list[dict[str, Any]]]:
    """Perform full offline verification and return (abs_dir, manifest, entries)."""
    return _verify_archive_dir(
        backup_dir,
        kind="backup",
        manifest_filename=MANIFEST_FILENAME,
        code_prefix="BACKUP",
        load_manifest_fn=_load_and_validate_manifest_from_fd,
    )


def verify_backup(backup_dir: str | Path) -> dict[str, Any]:
    """Offline, strictly read-only verification of a private Frico backup directory."""
    abs_dir, manifest, entries = _verify_backup_internal(backup_dir)
    folder_summary = _summarize_by_folder((e["relpath"], int(e["size"])) for e in entries)

    result: dict[str, Any] = {
        "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
        "operation": "verify",
        "verified": True,
        "source_kind": manifest.get("source_kind"),
        "target_identity": manifest.get("target_identity"),
        "file_count": len(entries),
        "total_bytes": sum(int(e["size"]) for e in entries),
        "folder_summary": folder_summary,
        "checks": {
            "missing_count": 0,
            "unexpected_count": 0,
            "size_mismatch_count": 0,
            "hash_mismatch_count": 0,
            "unsafe_entry_count": 0,
            "permission_issue_count": 0,
        },
        "coverage": backup_coverage_statement(),
        "implies_install_readiness": False,
        "privacy_guarantees": {
            "serial_emitted": False,
            "raw_paths_emitted": False,
            "private_filenames_emitted": False,
            "device_write_attempted": False,
        },
    }
    _assert_no_private_leak(
        result,
        raw_paths=(backup_dir, abs_dir),
        relpaths=(e["relpath"] for e in entries),
    )
    return result


def _run_offline_export_transaction(
    source_dir: str | Path,
    *,
    dest: str | Path,
    kind: str,
    code_prefix: str,
    verify_source_fn: Callable[[Path], tuple[Path, Any, list[dict[str, Any]]]],
    build_report_fn: Callable[[Path, Path, Any, list[dict[str, Any]], dict[str, int]], dict[str, Any]],
) -> dict[str, Any]:
    """Shared offline host-only export transaction with exclusive create, readback, and late-error cleanup."""
    src_label = f"{kind} directory"
    cap = kind.capitalize()
    abs_source = _validate_basic_host_path(source_dir, src_label)
    abs_dest_pre = _validate_basic_host_path(dest, "export destination")
    _assert_allowed_host_location(abs_source, src_label)
    _assert_allowed_host_location(abs_dest_pre, "export destination")
    _assert_non_overlapping(abs_dest_pre, "export destination", abs_source, src_label)

    # Gate 1: Full offline verification of source BEFORE touching destination.
    verified_src_abs, meta, entries = verify_source_fn(abs_source)
    total_bytes = sum(int(e["size"]) for e in entries)

    # Gate 2: Preflight destination & free disk space BEFORE creating destination.
    dest_check, check_parent_fd, _ = _validate_new_dest_readonly(
        dest,
        label="export destination",
        forbidden_overlaps=((verified_src_abs, src_label),),
    )
    os.close(check_parent_fd)
    _require_sufficient_disk_space(dest_check.parent, payload_bytes=total_bytes)

    dest_abs, parent_fd, root_fd, leaf = _create_exclusive_private_dest(
        dest,
        label="export destination",
        forbidden_overlaps=((verified_src_abs, src_label),),
    )
    cleanup_needed = True

    try:
        src_root_fd = _walk_confined_dir_fd(verified_src_abs, src_label)
        try:
            try:
                src_payload_fd = os.open(PAYLOAD_DIRNAME, _dir_open_flags(), dir_fd=src_root_fd)
            except OSError as exc:
                raise SafetyStopError(
                    code=f"{code_prefix}_TAMPER_DETECTED",
                    reason=f"{cap} payload directory (`files`) became inaccessible during offline export.",
                    remediation=f"Re-verify the {kind} directory before retrying export.",
                ) from exc
            try:
                for entry in entries:
                    rel = entry["relpath"]
                    expected_size = int(entry["size"])
                    expected_sha = str(entry["sha256"])

                    try:
                        src_fd = _open_relpath_confined_readonly(src_payload_fd, rel)
                    except OSError as exc:
                        raise SafetyStopError(
                            code="SOURCE_MODIFIED_DURING_BACKUP",
                            reason=f"{cap} source file changed or disappeared during offline export.",
                            remediation=f"Re-verify the {kind} directory before retrying export.",
                        ) from exc
                    try:
                        st = os.fstat(src_fd)
                        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
                            raise SafetyStopError(
                                code=f"{code_prefix}_TAMPER_DETECTED",
                                reason=f"{cap} source file is no longer a single-link regular file.",
                                remediation=f"Re-verify the {kind} directory before retrying export.",
                            )
                        if st.st_uid != os.geteuid() or (stat.S_IMODE(st.st_mode) & 0o077) != 0:
                            raise SafetyStopError(
                                code=f"{code_prefix}_PERMISSIONS_NOT_PRIVATE",
                                reason=f"{cap} source file no longer has private owner-only permissions.",
                                remediation=f"Restrict {kind} permissions to owner-only before retrying export.",
                            )
                        parts = rel.split("/")
                        dst_dir_fd = _ensure_confined_subdirs(root_fd, parts[:-1])
                        try:
                            actual_size, actual_sha = _stream_copy_fd_to_new_file(
                                src_fd,
                                dst_dir_fd,
                                parts[-1],
                                expected_size=expected_size,
                            )
                        finally:
                            os.close(dst_dir_fd)
                        if actual_size != expected_size or actual_sha != expected_sha:
                            raise SafetyStopError(
                                code="EXPORT_VERIFICATION_FAILED",
                                reason=f"Exported {kind} file checksum or size did not match verified manifest.",
                                remediation=f"Inspect source {kind} and destination storage health.",
                            )
                    finally:
                        os.close(src_fd)
            finally:
                os.close(src_payload_fd)
        finally:
            os.close(src_root_fd)

        os.fsync(root_fd)
        os.close(root_fd)
        root_fd = -1

        # Mandatory independent readback verification of the exported host directory.
        verify_fd = _walk_confined_dir_fd(dest_abs, "export destination")
        try:
            tree_counts = _verify_payload_tree_against_entries(verify_fd, entries)
        finally:
            os.close(verify_fd)

        failure_keys = (
            "missing_count",
            "unexpected_count",
            "size_mismatch_count",
            "hash_mismatch_count",
            "unsafe_entry_count",
            "permission_issue_count",
        )
        if any(tree_counts[k] > 0 for k in failure_keys):
            raise SafetyStopError(
                code="EXPORT_VERIFICATION_FAILED",
                reason=f"Independent readback verification of exported {kind} directory failed.",
                remediation="Verify destination storage health and retry export into a new directory.",
                details={k: tree_counts[k] for k in failure_keys},
            )

        # Build and validate the entire final report BEFORE committing destination ownership,
        # so any late report/privacy failure cleans up the fresh export directory cleanly.
        result = build_report_fn(verified_src_abs, dest_abs, meta, entries, tree_counts)
        cleanup_needed = False
        return result
    finally:
        if root_fd >= 0:
            try:
                os.close(root_fd)
            except OSError:
                pass
        if cleanup_needed:
            _remove_confined_tree(parent_fd, leaf)
        try:
            os.close(parent_fd)
        except OSError:
            pass


def export_backup(backup_dir: str | Path, *, dest: str | Path) -> dict[str, Any]:
    """Verify an existing private backup and export its files to a different fresh private host dir.

    Strictly host-to-host offline export for subsequent owner-controlled transfer;
    never communicates with or writes onto any device.
    """

    def _build_v1_export_report(
        verified_backup_abs: Path,
        dest_abs: Path,
        manifest: dict[str, Any],
        entries: list[dict[str, Any]],
        tree_counts: dict[str, int],
    ) -> dict[str, Any]:
        folder_summary = _summarize_by_folder((e["relpath"], int(e["size"])) for e in entries)
        result: dict[str, Any] = {
            "schema_version": BACKUP_REPORT_SCHEMA_VERSION,
            "operation": "export",
            "verified": True,
            "readback_verified": True,
            "source_kind": manifest.get("source_kind"),
            "exported_files": tree_counts["verified_files"],
            "exported_bytes": tree_counts["verified_bytes"],
            "folder_summary": folder_summary,
            "destination_permissions": "0700",
            "file_permissions": "0600",
            "restore_method": "offline_host_export_only_for_owner_controlled_transfer",
            "device_write_attempted": False,
            "coverage": backup_coverage_statement(),
            "implies_install_readiness": False,
            "privacy_guarantees": {
                "serial_emitted": False,
                "raw_paths_emitted": False,
                "private_filenames_emitted": False,
                "device_write_attempted": False,
            },
        }
        _assert_no_private_leak(
            result,
            raw_paths=(backup_dir, dest, verified_backup_abs, dest_abs),
            relpaths=(e["relpath"] for e in entries),
        )
        return result

    return _run_offline_export_transaction(
        backup_dir,
        dest=dest,
        kind="backup",
        code_prefix="BACKUP",
        verify_source_fn=_verify_backup_internal,
        build_report_fn=_build_v1_export_report,
    )


# ---------------------------------------------------------------------------
# Offline verification and host-only export for owner shared-storage snapshots
# (schema: frico.owner_shared_snapshot.v1; strictly offline, zero ADB)
# ---------------------------------------------------------------------------


def snapshot_coverage_statement() -> dict[str, Any]:
    """Return an explicit boundary declaration for an owner shared-storage snapshot."""
    return {
        "scope": "owner_shared_storage_snapshot_only",
        "source_root": REMOTE_STORAGE_ROOT,
        "is_frico_allowlist_backup": False,
        "full_os_or_internal_data_backup": False,
        "full_os_backup": False,
        "private_internal_app_save_backup": False,
        "supports_stock_os_rollback": False,
        "implies_install_readiness": False,
        "eligible_for_frico_assess_backup_gate": False,
        "restore_method": "offline_host_export_only_for_owner_controlled_transfer",
    }


def validate_snapshot_relpath(relpath: str) -> str:
    """Strictly validate a normalized POSIX relative path inside a shared-storage snapshot.

    Snapshots may include top-level files (depth >= 1), hidden files/dirs, and
    `Android/data` or `Android/obb` entries where present without widening v1 allowlists.
    """
    parts = _validate_posix_relpath_parts(
        relpath,
        min_depth=1,
        error_code="SNAPSHOT_MANIFEST_INVALID",
        remediation="Only normalized POSIX relative paths (depth 1..32) are permitted inside snapshots.",
    )
    return "/".join(parts)


def _load_and_validate_snapshot_manifest_from_fd(
    root_fd: int,
) -> tuple[dict[str, int], list[dict[str, Any]], int]:
    """Open, permission-check, parse, and validate snapshot-manifest.json inside root_fd.

    Treats optional unrelated top-level and per-record fields as untrusted/opaque and
    never retains or echoes them. Returns (source_digest_summary, validated_entries, permission_issues).
    """

    def _invalid(reason: str, remediation: str = "Treat this snapshot directory as corrupted or tampered.") -> SafetyStopError:
        return SafetyStopError(code="SNAPSHOT_MANIFEST_INVALID", reason=reason, remediation=remediation)

    parsed, permission_issues = _read_confined_manifest_json(
        root_fd,
        filename=SNAPSHOT_MANIFEST_FILENAME,
        kind="snapshot",
        code_prefix="SNAPSHOT",
    )
    if parsed.get("schema_version") != SNAPSHOT_MANIFEST_SCHEMA_VERSION:
        raise _invalid(
            "Snapshot manifest schema_version is missing or unsupported.",
            "Expected schema_version='frico.owner_shared_snapshot.v1'.",
        )
    if parsed.get("payload_root") != PAYLOAD_DIRNAME:
        raise _invalid("Snapshot manifest payload_root must equal 'files'.")
    if parsed.get("source_root") != REMOTE_STORAGE_ROOT:
        raise _invalid("Snapshot manifest source_root must equal '/storage/emulated/0'.")
    if (
        parsed.get("full_os_or_internal_data_backup") is not False
        or parsed.get("is_frico_allowlist_backup") is not False
        or parsed.get("implies_install_readiness") is not False
    ):
        raise _invalid(
            "Snapshot manifest boundary flags are missing or invalid.",
            "Snapshot manifests must declare full_os_or_internal_data_backup=false, "
            "is_frico_allowlist_backup=false, and implies_install_readiness=false.",
        )

    raw_files = parsed.get("files")
    if not isinstance(raw_files, list) or len(raw_files) == 0:
        raise SafetyStopError(
            code="SNAPSHOT_MANIFEST_EMPTY",
            reason="Snapshot manifest has no file entries; refusing to verify an empty snapshot.",
            remediation="Provide a non-empty owner shared-storage snapshot directory.",
        )
    if len(raw_files) > MAX_BACKUP_FILES:
        raise _invalid("Snapshot manifest entry count exceeds Frico's bounded safety limit.")

    validated_entries: list[dict[str, Any]] = []
    seen: set[str] = set()
    dir_prefixes: set[str] = set()
    summed_bytes = 0
    matched_count = 0
    changed_after_pull_count = 0
    transient_size_changed_count = 0
    required_keys = {"relpath", "size", "sha256", "source_digest_status", "source_sha256_verified"}

    for entry in raw_files:
        if not isinstance(entry, dict) or not required_keys.issubset(entry.keys()):
            raise _invalid("Snapshot manifest contains a malformed or incomplete file record.")
        rel = validate_snapshot_relpath(entry["relpath"])
        size = entry["size"]
        sha = entry["sha256"]
        if isinstance(size, bool) or not isinstance(size, int) or size < 0:
            raise _invalid("Snapshot manifest contains an invalid file byte size.")
        if not isinstance(sha, str) or not _SHA256_HEX_RE.fullmatch(sha):
            raise _invalid("Snapshot manifest contains a malformed SHA-256 digest.")

        digest_status = entry["source_digest_status"]
        digest_verified = entry["source_sha256_verified"]
        if digest_status == SNAPSHOT_SOURCE_DIGEST_MATCHED and digest_verified is True:
            matched_count += 1
        elif digest_status == SNAPSHOT_SOURCE_DIGEST_CHANGED and digest_verified is False:
            changed_after_pull_count += 1
        else:
            raise _invalid("Snapshot manifest contains an unsupported or contradictory source digest status.")

        if "transient_size_changed" in entry:
            raw_transient = entry["transient_size_changed"]
            if not isinstance(raw_transient, bool):
                raise _invalid("Snapshot manifest transient_size_changed field must be a JSON boolean.")
            if raw_transient:
                transient_size_changed_count += 1

        if rel in seen:
            raise _invalid("Snapshot manifest contains duplicate relative file paths.")
        seen.add(rel)
        parts = rel.split("/")
        for depth in range(1, len(parts)):
            dir_prefixes.add("/".join(parts[:depth]))
        summed_bytes += size
        validated_entries.append({"relpath": rel, "size": size, "sha256": sha})

    if seen & dir_prefixes:
        raise _invalid("Snapshot manifest contains conflicting file and directory prefix paths.")

    declared_count = parsed.get("file_count")
    declared_bytes = parsed.get("total_bytes")
    if (
        isinstance(declared_count, bool)
        or not isinstance(declared_count, int)
        or declared_count != len(validated_entries)
        or isinstance(declared_bytes, bool)
        or not isinstance(declared_bytes, int)
        or declared_bytes != summed_bytes
    ):
        raise _invalid("Snapshot manifest summary totals do not match its file entries.")

    source_digest_summary = {
        "matched_count": matched_count,
        "changed_on_device_after_pull_count": changed_after_pull_count,
        "transient_size_changed_count": transient_size_changed_count,
    }
    return source_digest_summary, validated_entries, permission_issues


def _verify_snapshot_internal(
    snapshot_dir: str | Path,
) -> tuple[Path, dict[str, int], list[dict[str, Any]]]:
    """Perform confined, bounded, read-only local verification of a shared-storage snapshot."""
    return _verify_archive_dir(
        snapshot_dir,
        kind="snapshot",
        manifest_filename=SNAPSHOT_MANIFEST_FILENAME,
        code_prefix="SNAPSHOT",
        load_manifest_fn=_load_and_validate_snapshot_manifest_from_fd,
    )


def _build_snapshot_warnings(source_digest_summary: dict[str, int]) -> list[str]:
    """Build fixed safe aggregate warnings from recorded capture-time source digest counts."""
    warnings: list[str] = []
    changed = source_digest_summary["changed_on_device_after_pull_count"]
    transient = source_digest_summary["transient_size_changed_count"]
    if changed > 0:
        warnings.append(
            f"Manifest recorded {changed} file(s) with source_digest_status='changed_on_device_after_pull' "
            "(source_sha256_verified=false); local snapshot files match the manifest SHA-256 digests, "
            "but those files changed on the device after pull."
        )
    if transient > 0:
        warnings.append(
            f"Manifest recorded {transient} file(s) with transient_size_changed=true during capture; "
            "verify point-in-time consistency even where post-pull digests matched."
        )
    return warnings


def _build_snapshot_report(
    *,
    operation: str,
    file_count: int,
    total_bytes: int,
    source_digest_summary: dict[str, int],
) -> dict[str, Any]:
    """Construct a fixed-schema aggregate snapshot report that is private by construction.

    Accepts only fixed operation tokens and integer aggregate counts — never host paths,
    relative filenames, folder names, or opaque manifest metadata.
    """
    if operation not in ("verify-snapshot", "export-snapshot"):
        raise ValueError(f"Unsupported snapshot report operation: {operation!r}")
    matched = int(source_digest_summary["matched_count"])
    changed = int(source_digest_summary["changed_on_device_after_pull_count"])
    transient = int(source_digest_summary["transient_size_changed_count"])
    count = int(file_count)
    nbytes = int(total_bytes)

    report: dict[str, Any] = {
        "schema_version": SNAPSHOT_REPORT_SCHEMA_VERSION,
        "manifest_schema_version": SNAPSHOT_MANIFEST_SCHEMA_VERSION,
        "operation": operation,
        "source_kind": "owner_shared_snapshot",
        "local_integrity_verified": True,
        "file_count": count,
        "total_bytes": nbytes,
    }
    if operation == "verify-snapshot":
        report["local_integrity"] = {
            "verified": True,
            "verified_files": count,
            "verified_bytes": nbytes,
            "checks": {
                "missing_count": 0,
                "unexpected_count": 0,
                "size_mismatch_count": 0,
                "hash_mismatch_count": 0,
                "unsafe_entry_count": 0,
                "permission_issue_count": 0,
            },
        }
    else:
        report["readback_verified"] = True
        report["exported_files"] = count
        report["exported_bytes"] = nbytes
        report["local_integrity"] = {
            "source_verified": True,
            "readback_verified": True,
            "exported_files": count,
            "exported_bytes": nbytes,
            "destination_permissions": "0700",
            "file_permissions": "0600",
        }
        report["destination_permissions"] = "0700"
        report["file_permissions"] = "0600"
        report["restore_method"] = "offline_host_export_only_for_owner_controlled_transfer"
        report["device_write_attempted"] = False

    report["recorded_source_digests"] = {
        "rechecked_against_device": False,
        "matched_count": matched,
        "changed_on_device_after_pull_count": changed,
        "transient_size_changed_count": transient,
        "all_source_digests_matched": changed == 0,
    }
    report["coverage"] = snapshot_coverage_statement()
    report["is_frico_allowlist_backup"] = False
    report["implies_install_readiness"] = False
    report["warnings"] = _build_snapshot_warnings(source_digest_summary)
    report["privacy_guarantees"] = {
        "serial_emitted": False,
        "raw_paths_emitted": False,
        "private_filenames_emitted": False,
        "opaque_metadata_emitted": False,
        "device_write_attempted": False,
        "adb_invoked": False,
    }
    return report


def verify_shared_snapshot(snapshot_dir: str | Path) -> dict[str, Any]:
    """Offline, strictly read-only verification of a private owner shared-storage snapshot."""
    _abs_dir, source_digest_summary, entries = _verify_snapshot_internal(snapshot_dir)
    return _build_snapshot_report(
        operation="verify-snapshot",
        file_count=len(entries),
        total_bytes=sum(int(e["size"]) for e in entries),
        source_digest_summary=source_digest_summary,
    )


def export_shared_snapshot(snapshot_dir: str | Path, *, dest: str | Path) -> dict[str, Any]:
    """Verify a private owner shared-storage snapshot and export its files to a fresh private host dir.

    Strictly offline host-to-host export for owner-controlled recovery; never invokes ADB,
    never modifies the source snapshot, and requires independent readback verification.
    """
    return _run_offline_export_transaction(
        snapshot_dir,
        dest=dest,
        kind="snapshot",
        code_prefix="SNAPSHOT",
        verify_source_fn=_verify_snapshot_internal,
        build_report_fn=lambda _src, _dst, source_digest_summary, _entries, tree_counts: _build_snapshot_report(
            operation="export-snapshot",
            file_count=tree_counts["verified_files"],
            total_bytes=tree_counts["verified_bytes"],
            source_digest_summary=source_digest_summary,
        ),
    )
