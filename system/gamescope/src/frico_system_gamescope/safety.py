# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Fail-closed path confinement, symlink-safe tree conflict checks, and private atomic I/O."""

from __future__ import annotations

from collections.abc import Iterable
from contextlib import ExitStack
import json
import os
from pathlib import Path, PurePosixPath
import stat
from typing import Any

from ._imports import repo_root

MAX_JSON_READ_BYTES = 16 * 1024 * 1024
MAX_WALK_ENTRIES = 60_000
COPY_CHUNK_SIZE = 65_536
_DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
_MAX_COPY_FILE_BYTES = 64 * 1024 * 1024
_MAX_COPY_TREE_BYTES = 2 * 1024 * 1024 * 1024

_FORBIDDEN_EXACT_DIRS: frozenset[Path] = frozenset(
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
        Path("/sbin"),
        Path("/sys"),
        Path("/tmp"),
        Path("/usr"),
        Path("/var"),
    }
)

_FORBIDDEN_SUBTREE_PREFIXES: tuple[Path, ...] = (
    Path("/bin"),
    Path("/boot"),
    Path("/dev"),
    Path("/etc"),
    Path("/home"),
    Path("/lib"),
    Path("/lib64"),
    Path("/media"),
    Path("/proc"),
    Path("/root"),
    Path("/run/media"),
    Path("/sbin"),
    Path("/sys"),
    Path("/usr"),
    Path("/var"),
)


class GamescopeSafetyError(ValueError):
    """Raised when an input, output, or archive member path violates confinement policy."""


def _basic_path_checks(raw_path: Path, label: str) -> Path:
    raw = str(raw_path)
    if not raw or not raw.strip():
        raise GamescopeSafetyError(f"{label} path must not be empty")
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise GamescopeSafetyError(f"{label} path contains control characters")
    if ".." in raw_path.parts:
        raise GamescopeSafetyError(f"Refusing {label} path containing '..'")
    return Path(os.path.abspath(raw))


def _check_no_symlink_components(
    abs_path: Path, label: str, *, require_existing: bool
) -> None:
    cur = Path(abs_path.anchor)
    parts = abs_path.parts[1:]
    for idx, part in enumerate(parts):
        cur = cur / part
        if not os.path.lexists(cur):
            if require_existing:
                raise GamescopeSafetyError(f"{label} does not exist: {abs_path}")
            if idx != len(parts) - 1:
                raise GamescopeSafetyError(
                    f"{label} parent directory does not exist: {cur}"
                )
            break
        if os.path.islink(cur):
            raise GamescopeSafetyError(
                f"Refusing symlink component in {label} path: {cur}"
            )


def _live_home_candidates() -> list[Path]:
    homes: list[Path] = []
    try:
        homes.append(Path.home().resolve(strict=False))
    except RuntimeError:
        pass
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        homes.append(Path(env_home).resolve(strict=False))
    try:
        import pwd

        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if pw_dir:
            homes.append(Path(pw_dir).resolve(strict=False))
    except (ImportError, KeyError):
        pass
    return homes


def _assert_not_host_home_or_repo(
    abs_path: Path,
    label: str,
    *,
    allow_inside_repo: bool = False,
) -> None:
    if abs_path in _FORBIDDEN_EXACT_DIRS:
        raise GamescopeSafetyError(f"Refusing broad system directory as {label}")
    for prefix in _FORBIDDEN_SUBTREE_PREFIXES:
        if abs_path == prefix or abs_path.is_relative_to(prefix):
            raise GamescopeSafetyError(
                f"Refusing live host/system/home path as {label}"
            )
    for live_home in _live_home_candidates():
        if (
            abs_path == live_home
            or abs_path.is_relative_to(live_home)
            or live_home.is_relative_to(abs_path)
        ):
            raise GamescopeSafetyError(
                f"Refusing path overlapping live user $HOME as {label}"
            )
    if not allow_inside_repo:
        rroot = repo_root().resolve()
        if (
            abs_path == rroot
            or abs_path.is_relative_to(rroot)
            or rroot.is_relative_to(abs_path)
        ):
            raise GamescopeSafetyError(
                f"Refusing path overlapping repository tree as {label}"
            )


def assert_non_overlapping(a: Path, a_label: str, b: Path, b_label: str) -> None:
    if a == b or a.is_relative_to(b) or b.is_relative_to(a):
        raise GamescopeSafetyError(f"{a_label} must not overlap {b_label}")


def validate_existing_dir(
    path: Path,
    label: str,
    *,
    allow_inside_repo: bool = False,
) -> Path:
    """Validate an existing non-symlink directory without symlink ancestors."""
    abs_path = _basic_path_checks(path, label)
    _assert_not_host_home_or_repo(abs_path, label, allow_inside_repo=allow_inside_repo)
    _check_no_symlink_components(abs_path, label, require_existing=True)
    if not abs_path.is_dir():
        raise GamescopeSafetyError(f"{label} is not a directory")
    return abs_path


def create_private_fresh_dir(
    out_dir: Path,
    *,
    label: str = "output",
    forbidden_overlaps: Iterable[tuple[Path, str]] = (),
) -> tuple[int, Path]:
    """Atomically create a brand-new, mode-0700 private directory outside repo/host/home.

    Refuses any pre-existing path (including empty directories or symlinks) so existing
    directories are never reused, overwritten, or chmodded.
    """
    abs_path = _basic_path_checks(out_dir, label)
    _assert_not_host_home_or_repo(abs_path, label, allow_inside_repo=False)
    for other, other_label in forbidden_overlaps:
        assert_non_overlapping(abs_path, label, other, other_label)

    if os.path.lexists(abs_path):
        raise GamescopeSafetyError(
            f"{label} already exists (refusing overwrite or reuse)"
        )

    parent_parts = abs_path.parent.parts
    leaf = abs_path.name
    if not leaf or leaf in (".", ".."):
        raise GamescopeSafetyError(f"Invalid {label} leaf name")

    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    cur_fd = os.open("/", dir_flags)
    open_fds = [cur_fd]
    try:
        for part in parent_parts[1:]:
            try:
                next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            except OSError as exc:
                raise GamescopeSafetyError(
                    f"{label} parent component is missing, non-directory, or symlink: {exc}"
                ) from exc
            open_fds.append(next_fd)
            cur_fd = next_fd

        try:
            os.mkdir(leaf, 0o700, dir_fd=cur_fd)
        except FileExistsError as exc:
            raise GamescopeSafetyError(
                f"{label} already exists (refusing overwrite or reuse)"
            ) from exc
        except OSError as exc:
            raise GamescopeSafetyError(
                f"Cannot create private {label} directory: {exc}"
            ) from exc

        root_fd = os.open(leaf, dir_flags, dir_fd=cur_fd)
        os.fchmod(root_fd, 0o700)
        return root_fd, abs_path
    finally:
        for fd in reversed(open_fds):
            try:
                os.close(fd)
            except OSError:
                pass


def assert_private_dir_mode(path: Path, label: str = "output") -> None:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise GamescopeSafetyError(f"Cannot inspect {label}: {exc}") from exc
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise GamescopeSafetyError(f"{label} is not a real directory")
    mode = stat.S_IMODE(st.st_mode)
    if mode != 0o700:
        raise GamescopeSafetyError(
            f"{label} must be private mode 0700 (got {mode:04o})"
        )


def read_regular_file_bounded_nofollow(
    path: Path,
    label: str,
    *,
    max_bytes: int = 64 * 1024 * 1024,
    dir_fd: int | None = None,
) -> bytes:
    """Read a regular file without following symlinks, enforcing a strict byte ceiling."""
    if dir_fd is None and os.path.islink(path):
        raise GamescopeSafetyError(f"Refusing symlink {label}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags, dir_fd=dir_fd)
    except OSError as exc:
        raise GamescopeSafetyError(f"Cannot open {label}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GamescopeSafetyError(f"{label} is not a regular file")
        if st.st_size > max_bytes:
            raise GamescopeSafetyError(
                f"{label} exceeds bounded size limit ({st.st_size} > {max_bytes})"
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, COPY_CHUNK_SIZE)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise GamescopeSafetyError(
                    f"{label} grew past bounded size limit ({max_bytes} bytes)"
                )
            chunks.append(chunk)
        return b"".join(chunks)
    except GamescopeSafetyError:
        raise
    except OSError as exc:
        raise GamescopeSafetyError(f"Cannot read {label}: {exc}") from exc
    finally:
        os.close(fd)


def read_json_nofollow_strict(
    path: Path,
    label: str,
    *,
    require_mode: int | None = None,
) -> tuple[dict[str, Any], bytes]:
    """Read a JSON object without following symlinks, rejecting duplicate keys and oversized inputs."""
    if os.path.islink(path):
        raise GamescopeSafetyError(f"Refusing symlink {label}")

    def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key {k!r}")
            out[k] = v
        return out

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags), "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode):
                raise GamescopeSafetyError(f"{label} is not a regular file")
            if require_mode is not None and stat.S_IMODE(st.st_mode) != require_mode:
                raise GamescopeSafetyError(
                    f"{label} must have mode {require_mode:04o} (got {stat.S_IMODE(st.st_mode):04o})"
                )
            raw = fh.read(MAX_JSON_READ_BYTES + 1)
            if len(raw) > MAX_JSON_READ_BYTES:
                raise GamescopeSafetyError(f"{label} exceeds bounded JSON size limit")
            doc = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except GamescopeSafetyError:
        raise
    except (OSError, UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise GamescopeSafetyError(f"Cannot parse {label}: {exc}") from exc
    if not isinstance(doc, dict):
        raise GamescopeSafetyError(f"{label} must be a JSON object")
    return doc, raw


def normalize_relpath(raw: str) -> str:
    """Normalize an archive or virtual relative path, rejecting escapes, control chars, and absolutes."""
    if not isinstance(raw, str) or not raw or "\x00" in raw or "\\" in raw:
        raise GamescopeSafetyError(f"Invalid relative path: {raw!r}")
    stripped = raw
    while stripped.startswith("./"):
        stripped = stripped[2:]
    stripped = stripped.strip("/")
    if not stripped:
        raise GamescopeSafetyError(f"Empty relative path: {raw!r}")
    parts = PurePosixPath(stripped).parts
    if any(p in ("", ".", "..") or p.startswith("/") for p in parts):
        raise GamescopeSafetyError(f"Unsafe relative path component in {raw!r}")
    return "/".join(parts)


def validate_symlink_target_confined(link_relpath: str, target: str) -> str:
    """Verify symlink target stays strictly within the virtual root without escaping."""
    if not target or "\x00" in target or "\\" in target:
        raise GamescopeSafetyError(
            f"Unsafe symlink target {target!r} for /{link_relpath}"
        )
    if target.startswith("/"):
        parts: list[str] = []
    else:
        parts = list(PurePosixPath(link_relpath).parent.parts)
        if parts == ["."]:
            parts = []
    for seg in target.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                raise GamescopeSafetyError(
                    f"Symlink /{link_relpath} -> {target!r} escapes virtual root"
                )
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


def open_or_mkdir_confined_dir(
    root_fd: int,
    rel_parts: tuple[str, ...],
    *,
    mode: int = 0o755,
) -> tuple[int, list[int]]:
    """Descend/create relative directory segments under ``root_fd`` using O_NOFOLLOW.

    Applies ``os.fchmod(next_fd, mode)`` ONLY on directories newly created by this call
    so process ``umask`` (e.g., ``077``) never corrupts internal directory modes while
    pre-existing directories are never chmodded.
    """
    dir_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    cur_fd = root_fd
    opened: list[int] = []
    try:
        for part in rel_parts:
            if part in ("", ".", "..") or "/" in part or "\x00" in part:
                raise GamescopeSafetyError(f"Unsafe directory segment: {part!r}")
            created = False
            try:
                os.mkdir(part, mode, dir_fd=cur_fd)
                created = True
            except FileExistsError:
                pass
            next_fd = os.open(part, dir_flags, dir_fd=cur_fd)
            opened.append(next_fd)
            if created:
                os.fchmod(next_fd, mode)
            cur_fd = next_fd
        return cur_fd, opened
    except Exception:
        for fd in reversed(opened):
            try:
                os.close(fd)
            except OSError:
                pass
        raise


def write_all_fd(fd: int, data: bytes, label: str) -> None:
    """Write every byte of ``data`` to ``fd``, failing closed on short/zero writes."""
    view = memoryview(data)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise GamescopeSafetyError(
                f"Short write while writing {label} ({written}/{len(view)} bytes)"
            )
        written += n


def write_confined_new_file(
    dir_fd: int,
    filename: str,
    data: bytes,
    *,
    mode: int = 0o644,
) -> None:
    """Atomically create a brand-new regular file via O_CREAT|O_EXCL|O_NOFOLLOW."""
    if not filename or filename in (".", "..") or "/" in filename or "\x00" in filename:
        raise GamescopeSafetyError(f"Unsafe filename: {filename!r}")
    if mode & 0o6000:
        raise GamescopeSafetyError(f"Refusing SUID/SGID mode {mode:04o} on {filename}")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(filename, flags, mode, dir_fd=dir_fd)
    try:
        write_all_fd(fd, data, filename)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def create_confined_symlink(dir_fd: int, name: str, target: str) -> None:
    """Create a symlink strictly inside ``dir_fd``, refusing pre-existing targets."""
    if not name or name in (".", "..") or "/" in name or "\x00" in name:
        raise GamescopeSafetyError(f"Unsafe symlink name: {name!r}")
    try:
        os.symlink(target, name, dir_fd=dir_fd)
    except FileExistsError as exc:
        raise GamescopeSafetyError(
            f"Refusing to clobber existing symlink/file {name!r}"
        ) from exc


def _open_source_dir(
    stack: ExitStack, parts: tuple[str, ...], root_fd: int | None = None
) -> int:
    if root_fd is None:
        root_fd = os.open(parts[0], _DIR_FLAGS)
        stack.callback(os.close, root_fd)
        parts = parts[1:]
    for part in parts:
        root_fd = os.open(part, _DIR_FLAGS, dir_fd=root_fd)
        stack.callback(os.close, root_fd)
    return root_fd


def scan_tree_structure(root_dir: Path) -> dict[str, dict[str, Any]]:
    """Read-only lstat/readlink walk of ``root_dir`` without following symlinks.

    Returns ``{relpath: {"kind": "dir"|"file"|"symlink", "mode": int, "size": int, "linkname": str|None}}``.
    Rejects special file nodes (devices/FIFOs/sockets), escaping symlinks, and oversized trees.
    """
    with ExitStack() as stack:
        root_fd = _open_source_dir(stack, root_dir.absolute().parts)
        return _scan_tree(root_fd, check_links=True)


def _scan_tree(root_fd: int, *, check_links: bool) -> dict[str, dict[str, Any]]:
    entries: dict[str, dict[str, Any]] = {}

    def _walk(cur: int, rel_parts: list[str]) -> None:
        try:
            with os.scandir(cur) as it:
                names: list[str] = []
                for entry in it:
                    names.append(entry.name)
                    if len(names) + len(entries) > MAX_WALK_ENTRIES:
                        raise GamescopeSafetyError(
                            f"Tree walk exceeded safety limit ({MAX_WALK_ENTRIES} entries)"
                        )
        except OSError as exc:
            raise GamescopeSafetyError(
                f"Cannot read directory {'/'.join(rel_parts) or '.'}: {exc}"
            ) from exc
        for name in sorted(names):
            if len(entries) >= MAX_WALK_ENTRIES:
                raise GamescopeSafetyError(
                    f"Tree walk exceeded safety limit ({MAX_WALK_ENTRIES} entries)"
                )
            rel = "/".join([*rel_parts, name])
            try:
                st = os.stat(name, dir_fd=cur, follow_symlinks=False)
            except OSError as exc:
                raise GamescopeSafetyError(f"Cannot stat /{rel}: {exc}") from exc
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                try:
                    target = os.readlink(name, dir_fd=cur)
                except OSError as exc:
                    raise GamescopeSafetyError(
                        f"Cannot read symlink /{rel}: {exc}"
                    ) from exc
                if check_links:
                    validate_symlink_target_confined(rel, target)
                entries[rel] = {
                    "kind": "symlink",
                    "mode": 0o777,
                    "size": 0,
                    "linkname": target,
                }
            elif stat.S_ISDIR(st.st_mode):
                entries[rel] = {
                    "kind": "dir",
                    "mode": mode,
                    "size": 0,
                    "linkname": None,
                }
                with ExitStack() as stack:
                    _walk(_open_source_dir(stack, (name,), cur), [*rel_parts, name])
            elif stat.S_ISREG(st.st_mode):
                entries[rel] = {
                    "kind": "file",
                    "mode": mode,
                    "size": st.st_size,
                    "linkname": None,
                }
            else:
                raise GamescopeSafetyError(
                    f"Refusing special non-regular/non-dir node /{rel}"
                )
            entries[rel]["mtime_ns"] = st.st_mtime_ns

    _walk(root_fd, [])
    return entries


def detect_tree_conflicts(
    base_entries: dict[str, dict[str, Any]],
    overlay_entries: dict[str, dict[str, Any]],
) -> list[str]:
    """Detect ALL structural conflicts between two virtual trees without following symlinks.

    Catches:
      - leaf-vs-leaf collisions (file/symlink vs file/symlink at same path)
      - leaf-vs-directory and directory-vs-leaf collisions
      - ancestor symlink or file traversal (overlay descending through a base symlink/file,
        or base descending through an overlay symlink/file)
    """
    conflicts: list[str] = []

    def _ancestors(rel: str) -> list[str]:
        parts = rel.split("/")
        return ["/".join(parts[:i]) for i in range(1, len(parts))]

    for rel in sorted(set(base_entries) & set(overlay_entries)):
        bk = base_entries[rel]["kind"]
        ok = overlay_entries[rel]["kind"]
        if bk == "dir" and ok == "dir":
            continue
        conflicts.append(f"/{rel}: conflict (base={bk}, overlay={ok})")

    for rel in sorted(overlay_entries):
        for anc in _ancestors(rel):
            b_anc = base_entries.get(anc)
            if b_anc is not None and b_anc["kind"] != "dir":
                conflicts.append(
                    f"/{rel}: overlay traverses non-directory base entry /{anc} (base={b_anc['kind']})"
                )

    for rel in sorted(base_entries):
        for anc in _ancestors(rel):
            o_anc = overlay_entries.get(anc)
            if o_anc is not None and o_anc["kind"] != "dir":
                conflicts.append(
                    f"/{rel}: base traverses non-directory overlay entry /{anc} (overlay={o_anc['kind']})"
                )

    return conflicts


def _copy_regular_file(
    source_parent: int, name: str, dest_parent: int, limit: int
) -> None:
    with ExitStack() as stack:
        leaf = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=source_parent)
        stack.callback(os.close, leaf)
        st = os.fstat(leaf)
        if not stat.S_ISREG(st.st_mode):
            raise GamescopeSafetyError(f"Source is not a regular file: {name}")
        mode = stat.S_IMODE(st.st_mode)
        if mode & 0o6000:
            raise GamescopeSafetyError(f"Refusing SUID/SGID mode {mode:04o} on {name}")
        if st.st_size > limit:
            raise GamescopeSafetyError(f"Source file exceeds copy size limit: {name}")
        in_fd = os.open(f"/proc/self/fd/{leaf}", os.O_RDONLY)
        stack.callback(os.close, in_fd)
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
        out_fd = os.open(name, flags, mode, dir_fd=dest_parent)
        stack.callback(os.close, out_fd)
        remaining = st.st_size
        while True:
            chunk = os.read(in_fd, min(COPY_CHUNK_SIZE, remaining + 1))
            if not chunk:
                break
            remaining -= len(chunk)
            if remaining < 0:
                raise GamescopeSafetyError(f"Source grew during copy: {name}")
            write_all_fd(out_fd, chunk, name)
        after = os.stat(name, dir_fd=source_parent, follow_symlinks=False)
        if remaining or (st.st_ino, st.st_ctime_ns) != (
            after.st_ino,
            after.st_ctime_ns,
        ):
            raise GamescopeSafetyError(f"Source changed during copy: {name}")
        os.fchmod(out_fd, mode)
        os.utime(out_fd, ns=(st.st_atime_ns, st.st_mtime_ns))


def copy_merge_no_clobber_confined(
    base_dir: Path,
    overlay_dir: Path,
    dest_root_fd: int,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    """Safely merge ``base_dir`` + ``overlay_dir`` into an empty confined ``dest_root_fd``.

    Never follows symlinks in source or destination, never overwrites or clobbers any path,
    rejects leaf-vs-directory and ancestor-symlink conflicts, preserves exact modes even under
    ``umask 077``, and never modifies either source tree.
    """
    with ExitStack() as stack:
        base_fd = _open_source_dir(stack, base_dir.absolute().parts)
        overlay_fd = _open_source_dir(stack, overlay_dir.absolute().parts)
        base_entries = _scan_tree(base_fd, check_links=True)
        ov_entries = _scan_tree(overlay_fd, check_links=True)
        conflicts = detect_tree_conflicts(base_entries, ov_entries)
        if conflicts:
            raise GamescopeSafetyError(
                "Refusing merge due to base/overlay path or symlink conflict: "
                + "; ".join(conflicts[:10])
            )
        _copy_tree_entries(
            dest_root_fd, [(base_fd, base_entries), (overlay_fd, ov_entries)]
        )
    return base_entries, ov_entries


def copy_stage_for_verification(
    source: Path, dest: Path, payload: str, manifest: str, *, manifest_limit: int
) -> None:
    """Copy the original control file before the payload; callers verify this private stage."""
    with ExitStack() as stack:
        src = _open_source_dir(stack, source.absolute().parts)
        dest.mkdir(mode=0o700)
        dst = _open_source_dir(stack, dest.absolute().parts)
        _copy_regular_file(src, manifest, dst, manifest_limit)
        if manifest != "manifest.json":
            try:
                os.stat("manifest.json", dir_fd=src, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise GamescopeSafetyError(
                    "Composed base directory unexpectedly contains manifest.json"
                )
        src_tree = _open_source_dir(stack, (payload,), src)
        dst_tree, opened = open_or_mkdir_confined_dir(dst, (payload,))
        for fd in opened:
            stack.callback(os.close, fd)
        # Leave symlink dialect checks to this stage's original verifier.
        entries = _scan_tree(src_tree, check_links=False)
        _copy_tree_entries(dst_tree, [(src_tree, entries)])
        os.fchmod(dst_tree, stat.S_IMODE(os.fstat(src_tree).st_mode))
        os.fchmod(dst, stat.S_IMODE(os.fstat(src).st_mode))


def _copy_tree_entries(
    dest_root_fd: int, layers: list[tuple[int, dict[str, dict[str, Any]]]]
) -> None:
    all_dirs: dict[str, dict[str, Any]] = {}
    total = 0
    for _, entries in layers:
        for rel, meta in entries.items():
            if meta["kind"] == "dir":
                all_dirs.setdefault(rel, meta)
            elif meta["kind"] == "file":
                size = meta["size"]
                total += size
                if size > _MAX_COPY_FILE_BYTES or total > _MAX_COPY_TREE_BYTES:
                    raise GamescopeSafetyError(
                        f"Tree exceeds copy size limit at /{rel}"
                    )

    # Create all directories initially writable (0755) via O_NOFOLLOW so child writes succeed
    # even for read-only dirs like /proc (0555) or /sys (0555); apply final modes afterward.
    for rel in sorted(all_dirs):
        _, opened = open_or_mkdir_confined_dir(
            dest_root_fd, tuple(rel.split("/")), mode=0o755
        )
        for fd in reversed(opened):
            os.close(fd)

    # 2. Materialize regular files and symlinks from both layers via O_CREAT|O_EXCL|O_NOFOLLOW.
    for src_root, entries in layers:
        for rel in sorted(entries):
            meta = entries[rel]
            kind = meta["kind"]
            if kind == "dir":
                continue
            parts = rel.split("/")
            parent_fd, opened = open_or_mkdir_confined_dir(
                dest_root_fd, tuple(parts[:-1]), mode=0o755
            )
            try:
                if kind == "file":
                    with ExitStack() as stack:
                        src_parent = _open_source_dir(
                            stack, tuple(parts[:-1]), src_root
                        )
                        _copy_regular_file(
                            src_parent, parts[-1], parent_fd, meta["size"]
                        )
                elif kind == "symlink":
                    assert meta["linkname"] is not None
                    create_confined_symlink(parent_fd, parts[-1], meta["linkname"])
                    os.utime(
                        parts[-1],
                        ns=(meta["mtime_ns"], meta["mtime_ns"]),
                        dir_fd=parent_fd,
                        follow_symlinks=False,
                    )
            finally:
                for fd in reversed(opened):
                    os.close(fd)

    # 3. Apply exact non-0755 directory modes bottom-up (deepest first) via O_NOFOLLOW fchmod.
    for rel in sorted(all_dirs, key=lambda p: (p.count("/"), p), reverse=True):
        meta = all_dirs[rel]
        with ExitStack() as stack:
            fd = _open_source_dir(stack, tuple(rel.split("/")), dest_root_fd)
            os.fchmod(fd, meta["mode"])
            os.utime(fd, ns=(meta["mtime_ns"], meta["mtime_ns"]))
