# SPDX-License-Identifier: MIT
"""Descriptor-scoped backup filesystem reads, staging, and copies."""

from collections.abc import Iterable
import errno
import hashlib
import os
from pathlib import Path
import stat
from typing import Any

from ._backup_policy import (
    _ALLOWED_SHARED_FOLDER_SET,
    MAX_BACKUP_FILES,
    MAX_PATH_DEPTH,
    STREAM_CHUNK_BYTES,
    _assert_allowed_host_location,
    _assert_non_overlapping,
    _dir_open_flags,
    _PlannedFile,
    _validate_basic_host_path,
    _validate_planned_entries,
    _walk_confined_dir_fd,
    validate_allowlisted_relpath,
)
from .adb import SafetyStopError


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


def _create_exclusive_private_dest(
    dest: str | Path,
    *,
    label: str = "destination",
    forbidden_overlaps: Iterable[tuple[Path, str]] = (),
    preflight: tuple[Path, int, str] | None = None,
) -> tuple[Path, int, int, str]:
    """Create a private directory, consuming a pinned preflight parent if supplied."""
    if preflight is None:
        preflight = _validate_new_dest_readonly(
            dest,
            label=label,
            forbidden_overlaps=forbidden_overlaps,
        )
    abs_dest, parent_fd, leaf = preflight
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


def _same_directory(first: os.stat_result, second: os.stat_result) -> bool:
    return stat.S_ISDIR(second.st_mode) and (first.st_dev, first.st_ino) == (
        second.st_dev,
        second.st_ino,
    )


def _output_still_bound(parent_fd: int, leaf: str, output_fd: int) -> bool:
    try:
        return _same_directory(os.fstat(output_fd), os.lstat(leaf, dir_fd=parent_fd))
    except OSError:
        return False


def _remove_pinned_output(parent_fd: int, leaf: str, output_fd: int) -> None:
    """Remove only the job-owned tree, even if its name has been replaced."""
    try:
        cleanup_fd = os.open(".", _dir_open_flags(), dir_fd=output_fd)
        try:
            for child in os.listdir(cleanup_fd):
                _remove_confined_tree(cleanup_fd, child)
        finally:
            os.close(cleanup_fd)
        if _output_still_bound(parent_fd, leaf, output_fd):
            os.rmdir(leaf, dir_fd=parent_fd)
    except OSError:
        pass


def _copy_verified_payload(
    payload_fd: int,
    output_fd: int,
    entries: list[dict[str, Any]],
    kind: str,
    code_prefix: str,
) -> None:
    """Copy checked single-link files while rechecking their bytes during the copy."""
    cap = kind.capitalize()
    for entry in entries:
        rel = str(entry["relpath"])
        expected_size, expected_sha = int(entry["size"]), str(entry["sha256"])
        try:
            src_fd = _open_relpath_confined_readonly(payload_fd, rel)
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
            if st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) & 0o077:
                raise SafetyStopError(
                    code=f"{code_prefix}_PERMISSIONS_NOT_PRIVATE",
                    reason=f"{cap} source file no longer has private owner-only permissions.",
                    remediation=f"Restrict {kind} permissions to owner-only before retrying export.",
                )
            parts = rel.split("/")
            dst_dir_fd = _ensure_confined_subdirs(output_fd, parts[:-1])
            try:
                actual_size, actual_sha = _stream_copy_fd_to_new_file(
                    src_fd,
                    dst_dir_fd,
                    parts[-1],
                    expected_size=expected_size,
                )
            finally:
                os.close(dst_dir_fd)
            if (actual_size, actual_sha) != (expected_size, expected_sha):
                raise SafetyStopError(
                    code="EXPORT_VERIFICATION_FAILED",
                    reason=f"Exported {kind} file checksum or size did not match verified manifest.",
                    remediation=f"Inspect source {kind} and destination storage health.",
                )
        finally:
            os.close(src_fd)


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
        os.link(
            stage_name, target_name, src_dir_fd=stage_dir_fd, dst_dir_fd=target_dir_fd
        )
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
        src_fd = os.open(
            stage_name, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0), dir_fd=stage_dir_fd
        )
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


def _scan_offline_export_dir(
    export_dir: str | Path,
) -> tuple[Path, list[_PlannedFile], int, int]:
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

    return (
        abs_src,
        _validate_planned_entries(entries),
        excluded_top_level,
        unreadable_count,
    )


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
