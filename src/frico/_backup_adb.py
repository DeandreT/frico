# SPDX-License-Identifier: MIT
"""Read-only input discovery and capture over authorized ADB."""

import os
from pathlib import Path
import selectors
import stat
import subprocess
import time
from typing import Final

from ._backup_files import (
    _hash_open_regular_fd,
)
from ._backup_policy import (
    _ALLOWED_CASE_PATTERN,
    MAX_BACKUP_FILES,
    MAX_ERROR_BYTES,
    REMOTE_STORAGE_ROOT,
    STREAM_CHUNK_BYTES,
    _assert_no_private_leak,
    _PlannedFile,
    _validate_planned_entries,
    validate_allowlisted_relpath,
)
from ._probe_identity import (
    IdentityVerdict,
    classify_target_identity,
    require_identity_engine,
)
from .adb import ReadOnlyAdbClient, SafetyStopError, build_local_adb_env
from .sanitize import (
    IDENTITY_PROPS,
    ValidationError,
    sanitize_dt_compatible,
    sanitize_text,
    validate_usb_serial,
)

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
    "if [ -L \"$root\" ]; then printf 'R\\000%s\\000%s\\000%s\\000' 0 0 SYMLINK; exit 0; fi; "
    "if [ ! -d \"$root\" ]; then printf 'R\\000%s\\000%s\\000%s\\000' 0 0 MISSING; exit 0; fi; "
    'if [ ! -r "$root" ] || [ ! -x "$root" ]; then printf \'R\\000%s\\000%s\\000%s\\000\' 0 0 UNREADABLE; exit 0; fi; '
    'for p in "$root"/* "$root"/.[!.]* "$root"/..?*; do '
    '[ -e "$p" ] || [ -L "$p" ] || continue; '
    "base=${p##*/}; "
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
    "*) printf 'X\\000%s\\000%s\\000%s\\000' 0 0 EXCLUDED;; "
    "esac; "
    "done; "
    "printf 'END\\000%s\\000%s\\000%s\\000' 0 0 OK"
)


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

    validated_serial = None
    if not usb:
        try:
            validated_serial = validate_usb_serial(serial)
        except ValidationError as exc:
            raise SafetyStopError(
                code="INVALID_SERIAL_SELECTOR",
                reason=str(exc),
                remediation="Connect one headset with `--usb` or pass a valid local USB serial via `--serial`.",
            ) from exc
    client = ReadOnlyAdbClient(adb_bin=adb_bin, timeout=timeout)
    require_identity_engine()
    if validated_serial is None:
        validated_serial = client.resolve_single_usb_target()
    else:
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
        stop_details: dict[str, object] = {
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
        dt_compatible = sanitize_dt_compatible(
            dt_comp_bytes, redact_serial=validated_serial
        )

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
        runtime_stop_details: dict[str, object] = {
            "identity_status": final_verdict.status,
            "matched_signals": list(final_verdict.matched_signals),
        }
        _assert_no_private_leak(runtime_stop_details, raw_serial=validated_serial)
        raise SafetyStopError(
            code=f"IDENTITY_STOP_{final_verdict.status.upper()}",
            reason=final_verdict.reason,
            remediation="Observed runtime or device-tree metadata conflicted with standard PICO 4 criteria; stopping safely.",
            details=runtime_stop_details,
        )

    return client, validated_serial, final_verdict


def _run_bounded_adb_inventory(
    client: ReadOnlyAdbClient, validated_serial: str, *, max_inventory_bytes: int
) -> bytes:
    """Execute Frico's static remote inventory command with bounded memory and timeout."""
    child_env = build_local_adb_env()
    # Explicit `-T` disables PTY allocation so NUL-delimited binary stdout stays raw.
    argv = [
        client.adb_bin,
        "-s",
        validated_serial,
        "shell",
        "-T",
        _REMOTE_INVENTORY_SCRIPT,
    ]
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
                    if stdout_len > max_inventory_bytes:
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
