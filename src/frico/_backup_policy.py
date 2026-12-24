# SPDX-License-Identifier: MIT
"""Path and privacy policy shared by Frico backup operations."""

from collections.abc import Iterable
from dataclasses import dataclass
import errno
import json
import os
from pathlib import Path
import re
import stat
from typing import Any, Final

from .adb import SafetyStopError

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


def _dir_open_flags() -> int:
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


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
        if (
            isinstance(item.size, bool)
            or not isinstance(item.size, int)
            or item.size < 0
        ):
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


def _summarize_by_folder(
    entries: Iterable[tuple[str, int]],
) -> dict[str, dict[str, int]]:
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
    if (
        abs_path == rroot
        or abs_path.is_relative_to(rroot)
        or rroot.is_relative_to(abs_path)
    ):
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


def _walk_confined_dir_fd(
    abs_dir: Path, label: str, *, require_private_leaf_parent: bool = False
) -> int:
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
