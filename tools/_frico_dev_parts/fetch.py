# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded verified transfers and private staging transactions."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import http.client
import math
import os
from pathlib import Path
import ssl
import stat
from typing import IO, Any
import urllib.error
import urllib.parse
import urllib.request
import weakref

from .plan import load_staging_plan
from .policy import (
    ALLOWED_INITIAL_HOSTS,
    ALLOWED_REDIRECT_HOSTS,
    CHUNK_SIZE,
    MAX_REDIRECTS,
    MAX_TOTAL_FETCH_BYTES,
    REPO_ROOT,
    DevToolError,
    PinnedInput,
    _normalize_includes,
    _validate_url,
)


def _canonical_path_for_check(path: Path) -> tuple[Path, Path, list[Path]]:
    """Return `(abs_path, deepest_existing_ancestor, missing_dirs)` resolving symlinks on ancestors."""
    raw = str(path)
    if not raw or "\x00" in raw:
        raise DevToolError("Path must be non-empty without NUL bytes")
    abs_path = Path(os.path.abspath(raw))
    probe = abs_path
    missing_parts: list[str] = []
    while not os.path.lexists(probe):
        if probe.parent == probe:
            break
        missing_parts.append(probe.name)
        probe = probe.parent
    missing_parts.reverse()

    try:
        anc_stat = os.stat(probe)
    except OSError as exc:
        raise DevToolError(f"Path ancestor is not accessible ({probe}): {exc}") from exc
    if not stat.S_ISDIR(anc_stat.st_mode):
        raise DevToolError(f"Path ancestor is not a directory: {probe}")

    canonical_anc = probe.resolve(strict=True)
    canonical_target = canonical_anc.joinpath(*missing_parts)

    missing_dirs: list[Path] = []
    cur = probe
    for part in missing_parts:
        cur = cur / part
        missing_dirs.append(cur)

    return canonical_target, probe, missing_dirs


def _validate_outside_repo_dest(
    dest: Path, repo_root: Path
) -> tuple[Path, Path, list[Path]]:
    """Validate that `dest` is a non-existent path strictly outside `repo_root`.

    Returns `(dest_abs, deepest_existing_ancestor, missing_dirs)`.
    """
    raw = str(dest)
    if not raw or "\x00" in raw:
        raise DevToolError("Destination path must be non-empty without NUL bytes")
    dest_abs = Path(os.path.abspath(raw))
    if os.path.lexists(dest_abs):
        raise DevToolError(
            f"Destination already exists (refusing overwrite): {dest_abs}. "
            "Specify a new private directory outside the repository."
        )

    canonical_repo = repo_root.resolve(strict=True)
    canonical_dest, probe, missing_dirs = _canonical_path_for_check(dest_abs)

    if (
        canonical_dest == canonical_repo
        or canonical_dest.is_relative_to(canonical_repo)
        or canonical_repo.is_relative_to(canonical_dest)
    ):
        raise DevToolError(
            f"Destination must be outside the repository tree ({canonical_repo}): {dest_abs}"
        )

    for forbidden_prefix in (Path("/dev"), Path("/proc"), Path("/sys")):
        if canonical_dest == forbidden_prefix or canonical_dest.is_relative_to(
            forbidden_prefix
        ):
            raise DevToolError(
                f"Refusing system pseudo-filesystem destination: {canonical_dest}"
            )

    return dest_abs, probe, missing_dirs


def _create_new_private_dest(dest: Path, repo_root: Path) -> tuple[Path, list[Path]]:
    """Atomically create a new private (0700) directory strictly outside `repo_root`."""
    dest_abs, _anc, missing_dirs = _validate_outside_repo_dest(dest, repo_root)
    canonical_repo = repo_root.resolve(strict=True)

    created_dirs: list[Path] = []
    try:
        for idx, dpath in enumerate(missing_dirs):
            is_final = idx == len(missing_dirs) - 1
            try:
                os.mkdir(dpath, 0o700)
                created_dirs.append(dpath)
            except FileExistsError as exc:
                if is_final:
                    raise DevToolError(
                        f"Destination already exists (refusing overwrite): {dest_abs}"
                    ) from exc
                st = os.lstat(dpath)
                if not stat.S_ISDIR(st.st_mode):
                    raise DevToolError(
                        f"Destination ancestor is not a real directory: {dpath}"
                    ) from exc
            except OSError as exc:
                raise DevToolError(
                    f"Failed creating private directory {dpath}: {exc}"
                ) from exc

        st = os.lstat(dest_abs)
        if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
            raise DevToolError(f"Destination is not a real directory: {dest_abs}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise DevToolError(
                f"Destination is not owned by the current user: {dest_abs}"
            )
        os.chmod(dest_abs, 0o700)

        resolved_final = dest_abs.resolve(strict=True)
        if (
            resolved_final == canonical_repo
            or resolved_final.is_relative_to(canonical_repo)
            or canonical_repo.is_relative_to(resolved_final)
        ):
            raise DevToolError(
                f"Destination resolved inside repository tree: {resolved_final}"
            )
    except Exception:
        for created in reversed(created_dirs):
            try:
                os.rmdir(created)
            except OSError:
                pass
        raise

    return dest_abs, created_dirs


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(
        self,
        *,
        allowed_hosts: frozenset[str],
        allowed_schemes: frozenset[str],
        max_redirects: int = MAX_REDIRECTS,
    ) -> None:
        super().__init__()
        self._allowed_hosts = allowed_hosts
        self._allowed_schemes = allowed_schemes
        self._max_redirects = max_redirects
        self._redirect_hops: weakref.WeakKeyDictionary[urllib.request.Request, int] = (
            weakref.WeakKeyDictionary()
        )

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> urllib.request.Request | None:
        hops = self._redirect_hops.get(req, 0) + 1
        if hops > self._max_redirects:
            raise DevToolError(
                f"Too many HTTP redirects (>{self._max_redirects}) for {req.full_url}"
            )
        target = urllib.parse.urljoin(req.full_url, newurl)
        _validate_url(
            target,
            "redirect target",
            allowed_hosts=self._allowed_hosts,
            allowed_schemes=self._allowed_schemes,
        )
        next_req = super().redirect_request(req, fp, code, msg, headers, target)
        if next_req is None:
            return None
        for sensitive in ("Authorization", "Cookie", "Proxy-Authorization"):
            next_req.remove_header(sensitive)
            next_req.unredirected_hdrs.pop(sensitive.capitalize(), None)
        self._redirect_hops[next_req] = hops
        return next_req


def _build_safe_opener(
    *,
    allowed_redirect_hosts: frozenset[str] = ALLOWED_REDIRECT_HOSTS,
    allowed_schemes: frozenset[str] = frozenset({"https"}),
) -> urllib.request.OpenerDirector:
    handlers: list[urllib.request.BaseHandler] = [
        urllib.request.ProxyHandler({}),
        urllib.request.UnknownHandler(),
        urllib.request.HTTPDefaultErrorHandler(),
        urllib.request.HTTPErrorProcessor(),
        _SafeRedirectHandler(
            allowed_hosts=allowed_redirect_hosts,
            allowed_schemes=allowed_schemes,
        ),
    ]
    if "https" in allowed_schemes:
        handlers.append(
            urllib.request.HTTPSHandler(context=ssl.create_default_context())
        )
    if "http" in allowed_schemes:
        handlers.append(urllib.request.HTTPHandler())
    opener = urllib.request.OpenerDirector()
    for handler in handlers:
        opener.add_handler(handler)
    return opener


def _download_verified_item(
    item: PinnedInput,
    dest_dir: Path,
    *,
    opener: urllib.request.OpenerDirector,
    timeout: float,
    remaining_total_budget: int,
) -> tuple[Path, int]:
    final_path = dest_dir / item.filename
    if os.path.lexists(final_path):
        raise DevToolError(f"Refusing to overwrite existing file: {final_path}")

    req = urllib.request.Request(
        item.url,
        headers={
            "User-Agent": "frico-fetch-inputs/1.0",
            "Accept": "application/octet-stream",
        },
        method="GET",
    )
    tmp_path = (
        dest_dir
        / f".frico-stage-{os.getpid()}-{hashlib.sha256(item.filename.encode()).hexdigest()[:12]}.part"
    )
    if os.path.lexists(tmp_path):
        raise DevToolError(f"Temporary staging file already exists: {tmp_path}")

    fd: int | None = None
    bytes_read = 0
    hasher = hashlib.sha256()
    max_allowed = min(item.max_bytes, remaining_total_budget)
    if max_allowed <= 0 or (
        item.expected_size is not None and item.expected_size > max_allowed
    ):
        raise DevToolError(
            f"Cumulative transfer cap ({MAX_TOTAL_FETCH_BYTES} bytes) exceeded before {item.filename}"
        )

    try:
        try:
            resp = opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            code = exc.code
            exc.close()
            raise DevToolError(f"HTTP {code} fetching {item.filename}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise DevToolError(
                f"Network error fetching {item.filename}: {exc}"
            ) from exc

        with resp:
            status_code = getattr(resp, "status", 200)
            if status_code != 200:
                raise DevToolError(
                    f"Unexpected HTTP status {status_code} fetching {item.filename}"
                )
            raw_cl = (
                resp.headers.get("Content-Length")
                if hasattr(resp, "headers") and resp.headers
                else None
            )
            if raw_cl is not None:
                try:
                    content_length = int(raw_cl.strip())
                except ValueError as exc:
                    raise DevToolError(
                        f"Invalid Content-Length for {item.filename}: {raw_cl!r}"
                    ) from exc
                if content_length < 0:
                    raise DevToolError(f"Negative Content-Length for {item.filename}")
                if (
                    item.expected_size is not None
                    and content_length != item.expected_size
                ):
                    raise DevToolError(
                        f"Content-Length mismatch for {item.filename}: "
                        f"got {content_length}, expected {item.expected_size}"
                    )
                if content_length > max_allowed:
                    raise DevToolError(
                        f"Content-Length exceeds bound for {item.filename}: "
                        f"{content_length} > {max_allowed}"
                    )

            fd = os.open(
                tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
            )
            while True:
                chunk = resp.read(CHUNK_SIZE)
                if not chunk:
                    break
                bytes_read += len(chunk)
                if bytes_read > max_allowed:
                    raise DevToolError(
                        f"Transfer for {item.filename} exceeded size bound ({max_allowed} bytes)"
                    )
                hasher.update(chunk)
                view = memoryview(chunk)
                written = 0
                while written < len(view):
                    written += os.write(fd, view[written:])
            os.close(fd)
            fd = None

        if bytes_read <= 0:
            raise DevToolError(f"Empty download for {item.filename}")
        if item.expected_size is not None and bytes_read != item.expected_size:
            raise DevToolError(
                f"Size mismatch for {item.filename}: got {bytes_read}, expected {item.expected_size}"
            )
        digest = hasher.hexdigest()
        if digest != item.sha256:
            raise DevToolError(
                f"SHA-256 mismatch for {item.filename}: got {digest}, expected {item.sha256}"
            )

        # Hard-link without overwrite (fails if destination somehow appeared).
        os.link(tmp_path, final_path)
        os.unlink(tmp_path)
        return final_path, bytes_read
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        if os.path.lexists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _ensure_private_subdir(
    dest_dir: Path, subdir: str, created_dirs: list[Path]
) -> Path:
    cur = dest_dir
    for part in subdir.split("/"):
        cur = cur / part
        if not os.path.lexists(cur):
            os.mkdir(cur, 0o700)
            os.chmod(cur, 0o700)
            created_dirs.append(cur)
        else:
            st = os.lstat(cur)
            if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
                raise DevToolError(
                    f"Segregated subdirectory is not a real directory: {cur}"
                )
    return cur


def stage_inputs(
    *,
    dest: Path,
    repo_root: Path = REPO_ROOT,
    kernel_profile: str = "phoenix-7.2-15",
    include_xr: bool = True,
    include_system_subset: bool = False,
    include_steamframe: bool = False,
    include_native: bool = False,
    include_network_delta: bool = False,
    include_pico4_runtime_delta: bool = False,
    includes: list[str] | tuple[str, ...] | None = None,
    timeout: float = 60.0,
    dry_run: bool = False,
    allowed_initial_hosts: frozenset[str] = ALLOWED_INITIAL_HOSTS,
    allowed_redirect_hosts: frozenset[str] = ALLOWED_REDIRECT_HOSTS,
    allowed_schemes: frozenset[str] = frozenset({"https"}),
    opener: urllib.request.OpenerDirector | None = None,
    progress_cb: Callable[[str], None] | None = None,
) -> dict[str, Any]:
    """Explicitly stage pinned public FOSS inputs into a new private directory."""
    if not math.isfinite(timeout) or timeout < 1.0 or timeout > 300.0:
        raise DevToolError(
            "--timeout must be a finite number between 1 and 300 seconds"
        )

    norm_includes = _normalize_includes(includes)
    plan = load_staging_plan(
        repo_root=repo_root,
        kernel_profile=kernel_profile,
        include_xr=include_xr,
        include_system_subset=include_system_subset,
        include_steamframe=include_steamframe,
        include_native=include_native,
        include_network_delta=include_network_delta,
        include_pico4_runtime_delta=include_pico4_runtime_delta,
        includes=norm_includes,
        allowed_hosts=allowed_initial_hosts,
        allowed_schemes=allowed_schemes,
    )

    include_vm_layer = (
        not include_native
        and not include_network_delta
        and not include_pico4_runtime_delta
    ) or include_steamframe
    if dry_run:
        dest_abs, _anc, _missing = _validate_outside_repo_dest(dest, repo_root)
        return {
            "mode": "dry-run",
            "dest": str(dest_abs),
            "kernel_profile": kernel_profile,
            "include_xr": include_xr if include_vm_layer else False,
            "include_system_subset": include_system_subset,
            "include_steamframe": include_steamframe,
            "include_native": include_native,
            "include_network_delta": include_network_delta,
            "include_pico4_runtime_delta": include_pico4_runtime_delta,
            "includes": list(norm_includes),
            "file_count": len(plan),
            "files": [item.to_dict() for item in plan],
            "executed_or_installed": False,
        }

    dest_dir, created_dirs = _create_new_private_dest(dest, repo_root)
    active_opener = opener or _build_safe_opener(
        allowed_redirect_hosts=allowed_redirect_hosts,
        allowed_schemes=allowed_schemes,
    )

    staged_files: list[dict[str, Any]] = []
    created_files: list[Path] = []
    total_bytes = 0

    try:
        for idx, item in enumerate(plan, start=1):
            if progress_cb is not None:
                size_note = (
                    f"{item.expected_size} B"
                    if item.expected_size
                    else f"<= {item.max_bytes} B"
                )
                progress_cb(
                    f"[{idx}/{len(plan)}] Fetching {item.relative_path} ({size_note})..."
                )
            target_dir = (
                _ensure_private_subdir(dest_dir, item.subdir, created_dirs)
                if item.subdir is not None
                else dest_dir
            )
            final_path, actual_bytes = _download_verified_item(
                item,
                target_dir,
                opener=active_opener,
                timeout=timeout,
                remaining_total_budget=MAX_TOTAL_FETCH_BYTES - total_bytes,
            )
            created_files.append(final_path)
            total_bytes += actual_bytes
            rec: dict[str, Any] = {
                "filename": item.filename,
                "relative_path": item.relative_path,
                "path": str(final_path),
                "role": item.role,
                "size": actual_bytes,
                "sha256": item.sha256,
                "licenses": list(item.licenses),
                "source_manifest": item.source_manifest,
            }
            if item.subdir is not None:
                rec["subdir"] = item.subdir
            staged_files.append(rec)
    except Exception:
        # Roll back only files and directories created by this staging attempt.
        for fpath in reversed(created_files):
            try:
                os.unlink(fpath)
            except OSError:
                pass
        for dpath in reversed(created_dirs):
            try:
                os.rmdir(dpath)
            except OSError:
                pass
        raise

    return {
        "mode": "staged",
        "dest": str(dest_dir),
        "kernel_profile": kernel_profile,
        "include_xr": include_xr if include_vm_layer else False,
        "include_system_subset": include_system_subset,
        "include_steamframe": include_steamframe,
        "include_native": include_native,
        "include_network_delta": include_network_delta,
        "include_pico4_runtime_delta": include_pico4_runtime_delta,
        "includes": list(norm_includes),
        "file_count": len(staged_files),
        "total_bytes": total_bytes,
        "files": staged_files,
        "executed_or_installed": False,
    }
