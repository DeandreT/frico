# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded, read-only path inspection over the staged and base layers."""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import stat
from typing import TypedDict

MAX_INSPECT_ELF_BYTES = 64 * 1024 * 1024
MAX_INSPECT_TEXT_BYTES = 2 * 1024 * 1024
MAX_SYMLINK_HOPS = 16


_UNSAFE_PATH_STATUSES: frozenset[str] = frozenset(
    {"escaping_symlink", "symlink_loop", "unsafe_path"}
)


class SessionAuditError(RuntimeError):
    """Raised on invalid CLI paths, unsafe seed destinations, or malformed reference data."""


def _normalize_vpath(raw: str) -> str:
    """Normalize a virtual root path (without leading '/'); reject empty or '..' escape."""
    cleaned = raw.strip()
    if not cleaned or "\x00" in cleaned or "\\" in cleaned:
        raise ValueError(f"unsafe virtual path: {raw!r}")
    parts: list[str] = []
    for seg in cleaned.lstrip("/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if not parts:
                raise ValueError(f"virtual path escapes root: {raw!r}")
            parts.pop()
        else:
            parts.append(seg)
    return "/".join(parts)


@dataclass(frozen=True)
class VirtualLookup:
    requested: str
    status: str  # "file" | "dir" | "missing" | "unresolved_symlink" | "escaping_symlink" | "symlink_loop" | "special"
    layer: str | None = None  # "target_overlay" | "base_root"
    resolved_vpath: str | None = None
    host_path: Path | None = None
    symlink_chain: tuple[tuple[str, str], ...] = ()
    detail: str | None = None


class TwoLayerRoot:
    """Strict read-only virtual two-layer filesystem (upper target overlay over lower OS base).

    Never executes files, never follows host symlinks outside either root, and detects
    escaping, dangling, or looping symlinks across the merged view.
    """

    def __init__(
        self,
        base_root: Path,
        overlay_root: Path,
        *,
        scoped_overlay: tuple[str, Path, str] | None = None,
        additional_overlays: tuple[tuple[str, Path], ...] = (),
        excluded_paths: frozenset[str] = frozenset(),
        strict: bool = False,
    ) -> None:
        self.base_root = self._check_root_dir(base_root, "base_root")
        self.overlay_root = self._check_root_dir(overlay_root, "target_overlay")
        self._layers: tuple[tuple[str, Path], ...] = (
            *(
                (name, self._check_root_dir(path, name))
                for name, path in reversed(additional_overlays)
            ),
            ("target_overlay", self.overlay_root),
            ("base_root", self.base_root),
        )
        self._excluded_paths = excluded_paths
        self._strict = strict
        self._scoped_layer: tuple[str, Path, str, str, frozenset[str]] | None = None
        if scoped_overlay is not None:
            sc_name, sc_path, sc_scope = scoped_overlay
            sc_norm = _normalize_vpath(sc_scope)
            sc_parts = sc_norm.split("/")
            sc_ancestors = frozenset(
                "/".join(sc_parts[:i]) for i in range(1, len(sc_parts))
            )
            self._scoped_layer = (
                sc_name,
                self._check_root_dir(sc_path, sc_name),
                sc_norm,
                sc_norm + "/",
                sc_ancestors,
            )

    @staticmethod
    def _check_root_dir(path: Path, label: str) -> Path:
        try:
            st = os.lstat(path)
        except OSError as exc:
            raise SessionAuditError(f"{label} is not accessible: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise SessionAuditError(f"Refusing symlink {label}")
        if not stat.S_ISDIR(st.st_mode):
            raise SessionAuditError(f"{label} is not a directory")
        return path.resolve(strict=True)

    def _lstat_raw(
        self, vpath: str
    ) -> tuple[str | None, Path | None, os.stat_result | None]:
        """Inspect the exact raw entry at ``vpath`` (scoped overlay if in scope, target overlay, then base)."""
        if not vpath:
            return "base_root", self.base_root, os.lstat(self.base_root)
        parts = vpath.split("/")
        if any(
            vpath == path or vpath.startswith(path + "/")
            for path in self._excluded_paths
        ):
            return None, None, None
        layers: list[tuple[str, Path]] = []
        if self._scoped_layer is not None:
            sc_name, sc_root, sc_norm, sc_prefix, sc_anc = self._scoped_layer
            if vpath == sc_norm or vpath.startswith(sc_prefix) or vpath in sc_anc:
                layers.append((sc_name, sc_root))
        layers.extend(self._layers)
        for layer_name, root in layers:
            cur = root
            found = True
            st_cur: os.stat_result | None = None
            for idx, part in enumerate(parts):
                cur = cur / part
                try:
                    st_cur = os.lstat(cur)
                except FileNotFoundError:
                    found = False
                    break
                except OSError:
                    if self._strict:
                        raise
                    found = False
                    break
                # Stop early if an intermediate component is a symlink (handled by caller)
                if idx < len(parts) - 1 and not stat.S_ISDIR(st_cur.st_mode):
                    found = False
                    break
            if found and st_cur is not None:
                return layer_name, cur, st_cur
        return None, None, None

    def lstat_link_raw(self, vpath: str) -> tuple[str | None, str | None, str]:
        """Inspect raw entry at ``vpath`` without following final symlink.

        Returns ``(layer, link_target_if_symlink, kind)`` where kind is
        ``'symlink' | 'file' | 'dir' | 'missing' | 'special'``.
        """
        norm = _normalize_vpath(vpath)
        layer, host_p, st = self._lstat_raw(norm)
        if layer is None or host_p is None or st is None:
            return None, None, "missing"
        if stat.S_ISLNK(st.st_mode):
            return layer, os.readlink(host_p), "symlink"
        if stat.S_ISREG(st.st_mode):
            return layer, None, "file"
        if stat.S_ISDIR(st.st_mode):
            return layer, None, "dir"
        return layer, None, "special"

    def resolve(self, vpath: str) -> VirtualLookup:
        """Resolve ``vpath`` (including intermediate and final symlinks) strictly within the two layers."""
        try:
            norm = _normalize_vpath(vpath)
        except ValueError as exc:
            return VirtualLookup(
                requested=vpath, status="escaping_symlink", detail=str(exc)
            )

        chain: list[tuple[str, str]] = []
        hops = 0
        pending = norm.split("/") if norm else []
        resolved_parts: list[str] = []

        while pending:
            part = pending.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if not resolved_parts:
                    safe_chain = tuple(
                        (vp, "<unsafe-symlink-target>") for vp, _ in chain
                    )
                    return VirtualLookup(
                        requested=vpath,
                        status="escaping_symlink",
                        symlink_chain=safe_chain,
                        detail="symlink target escapes virtual root",
                    )
                resolved_parts.pop()
                continue

            candidate = "/".join([*resolved_parts, part])
            if candidate in self._excluded_paths:
                return VirtualLookup(requested=vpath, status="excluded_path")
            layer, host_p, st = self._lstat_raw(candidate)
            if layer is None or host_p is None or st is None:
                # The legacy audit infers usr-merge aliases. Strict launch paths
                # must instead exist in the proposed tree, including any alias.
                if (
                    not self._strict
                    and not resolved_parts
                    and part in ("lib", "lib64", "bin", "sbin")
                ):
                    mapped = "lib" if part in ("lib", "lib64") else "bin"
                    mlayer, _, mst = self._lstat_raw(f"usr/{mapped}")
                    if (
                        mlayer is not None
                        and mst is not None
                        and stat.S_ISDIR(mst.st_mode)
                    ):
                        resolved_parts = ["usr", mapped]
                        continue
                status = "unresolved_symlink" if chain else "missing"
                return VirtualLookup(
                    requested=vpath,
                    status=status,
                    resolved_vpath=candidate,
                    symlink_chain=tuple(chain),
                    detail=f"target not found at /{candidate}",
                )

            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > MAX_SYMLINK_HOPS:
                    safe_chain = tuple(
                        (vp, "<unsafe-symlink-target>") for vp, _ in chain
                    )
                    return VirtualLookup(
                        requested=vpath,
                        status="symlink_loop",
                        resolved_vpath=candidate,
                        symlink_chain=safe_chain,
                        detail=f"exceeded {MAX_SYMLINK_HOPS} symlink hops",
                    )
                target = os.readlink(host_p)
                if "\x00" in target or "\\" in target:
                    safe_chain = tuple(
                        (vp, "<unsafe-symlink-target>") for vp, _ in chain
                    ) + ((f"/{candidate}", "<unsafe-symlink-target>"),)
                    return VirtualLookup(
                        requested=vpath,
                        status="escaping_symlink",
                        symlink_chain=safe_chain,
                        detail="unsafe symlink target",
                    )
                chain.append((f"/{candidate}", target))
                target_parts = [p for p in target.split("/") if p not in ("", ".")]
                if target.startswith("/"):
                    resolved_parts = []
                    pending = target_parts + pending
                else:
                    pending = target_parts + pending
                continue

            if pending:
                if not stat.S_ISDIR(st.st_mode):
                    status = "unresolved_symlink" if chain else "missing"
                    return VirtualLookup(
                        requested=vpath,
                        status="non_directory_parent" if self._strict else status,
                        resolved_vpath=candidate,
                        symlink_chain=tuple(chain),
                        detail=f"non-directory component /{candidate}",
                    )
                resolved_parts.append(part)
                continue

            # Final component reached
            resolved_parts.append(part)
            final_vpath = "/".join(resolved_parts)
            if stat.S_ISREG(st.st_mode):
                return VirtualLookup(
                    requested=vpath,
                    status="file",
                    layer=layer,
                    resolved_vpath=final_vpath,
                    host_path=host_p,
                    symlink_chain=tuple(chain),
                )
            if stat.S_ISDIR(st.st_mode):
                return VirtualLookup(
                    requested=vpath,
                    status="dir",
                    layer=layer,
                    resolved_vpath=final_vpath,
                    host_path=host_p,
                    symlink_chain=tuple(chain),
                )
            return VirtualLookup(
                requested=vpath,
                status="special",
                layer=layer,
                resolved_vpath=final_vpath,
                host_path=host_p,
                symlink_chain=tuple(chain),
                detail="non-regular special file",
            )

        return VirtualLookup(
            requested=vpath,
            status="dir",
            layer="base_root",
            resolved_vpath="",
            host_path=self.base_root,
            symlink_chain=tuple(chain),
        )

    def read_bytes_with_mode(
        self,
        vpath: str,
        *,
        max_bytes: int = MAX_INSPECT_TEXT_BYTES,
        prefix_only: bool = False,
    ) -> tuple[bytes | None, int | None, VirtualLookup, str | None]:
        res = self.resolve(vpath)
        if res.status != "file" or res.host_path is None:
            return None, None, res, res.detail or f"/{vpath} status={res.status}"
        try:
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            if self._strict:
                assert res.layer is not None  # A resolved file belongs to a layer.
                layer_root = dict(self._layers)[res.layer]
                parent, _, leaf = (res.resolved_vpath or "").rpartition("/")
                dir_fd = self._open_layer_dirfd_nofollow(
                    layer_root, parent, strict=True
                )
                if dir_fd is None:
                    return None, None, res, "Virtual file parent is unavailable."
                try:
                    fd = os.open(leaf, flags, dir_fd=dir_fd)
                finally:
                    os.close(dir_fd)
            else:
                fd = os.open(res.host_path, flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    return None, None, res, f"/{vpath} is not a regular file"
                if prefix_only:
                    return os.read(fd, max_bytes), st.st_mode, res, None
                if st.st_size > max_bytes:
                    return (
                        None,
                        st.st_mode,
                        res,
                        f"/{vpath} exceeds bounded read limit ({st.st_size} > {max_bytes})",
                    )
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        return (
                            None,
                            st.st_mode,
                            res,
                            f"/{vpath} stream exceeded bounded read limit",
                        )
                    chunks.append(chunk)
                return b"".join(chunks), st.st_mode, res, None
            finally:
                os.close(fd)
        except OSError as exc:
            return None, None, res, f"cannot read /{vpath}: {exc}"

    def read_bytes(
        self, vpath: str, *, max_bytes: int = MAX_INSPECT_TEXT_BYTES
    ) -> tuple[bytes | None, VirtualLookup, str | None]:
        data, _mode, res, err = self.read_bytes_with_mode(vpath, max_bytes=max_bytes)
        return data, res, err

    @staticmethod
    def _open_layer_dirfd_nofollow(
        layer_root: Path, resolved_vpath: str, *, strict: bool = False
    ) -> int | None:
        """Walk ``resolved_vpath`` component-by-component inside ``layer_root`` with O_DIRECTORY|O_NOFOLLOW."""
        flags = (
            os.O_RDONLY
            | os.O_DIRECTORY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0)
        )
        try:
            cur_fd = os.open(layer_root, flags)
        except OSError:
            if strict:
                raise
            return None
        if not resolved_vpath:
            return cur_fd
        for part in resolved_vpath.split("/"):
            if not part or part in (".", ".."):
                os.close(cur_fd)
                return None
            try:
                next_fd = os.open(part, flags, dir_fd=cur_fd)
            except OSError as exc:
                os.close(cur_fd)
                if strict and not isinstance(exc, FileNotFoundError):
                    raise
                return None
            os.close(cur_fd)
            cur_fd = next_fd
        return cur_fd

    def list_merged_dir(self, vpath: str, *, limit: int | None = None) -> list[str]:
        """List merged entry names in a virtual directory across active layers (read-only, nofollow per component)."""
        res = self.resolve(vpath)
        if res.status != "dir" or res.resolved_vpath is None:
            return []
        names: set[str] = set()
        layer_roots: list[Path] = []
        if self._scoped_layer is not None:
            _sc_name, sc_root, sc_norm, sc_prefix, _sc_anc = self._scoped_layer
            if res.resolved_vpath == sc_norm or res.resolved_vpath.startswith(
                sc_prefix
            ):
                layer_roots.append(sc_root)
        layer_roots.extend(path for _, path in self._layers)
        for layer_root in layer_roots:
            dir_fd = self._open_layer_dirfd_nofollow(
                layer_root, res.resolved_vpath, strict=self._strict
            )
            if dir_fd is None:
                continue
            try:
                with os.scandir(dir_fd) as entries:
                    for entry in entries:
                        names.add(entry.name)
                        if limit is not None and len(names) > limit:
                            raise SessionAuditError(
                                "Virtual directory exceeds the entry budget."
                            )
            except OSError:
                if limit is not None:
                    raise
                continue
            finally:
                os.close(dir_fd)
        return sorted(names)


def _is_within_vdir(vpath: str, base_vdir: str) -> bool:
    """Return True iff ``vpath`` equals ``base_vdir`` or is inside it on a path component boundary."""
    v = vpath.strip("/")
    b = base_vdir.strip("/")
    return v == b or v.startswith(b + "/")


def _inspect_vpath_entry(root_obj: TwoLayerRoot, vpath: str) -> VirtualEntry:
    """Inspect ``vpath`` via confined parent resolution + raw final lstat + confined full resolution.

    Detects unsafe symlinked ancestors, preserves raw final symlink targets (e.g. systemd
    ``-> /dev/null`` masks and relative ``.steam/{steam,root}`` links) even beneath a
    redirected parent directory, and flags chained ``/dev/null`` masks.
    """
    norm = vpath.strip("/")
    parent_status = "dir"
    if "/" in norm:
        parent_vpath, leaf = norm.rsplit("/", 1)
        parent_lk = root_obj.resolve(parent_vpath)
        parent_status = parent_lk.status
        if parent_lk.status in _UNSAFE_PATH_STATUSES:
            return {
                "present": True,
                "unsafe": True,
                "is_devnull_mask": False,
                "status": parent_lk.status,
                "raw_layer": parent_lk.layer,
                "raw_target": None,
                "raw_kind": parent_lk.status,
                "resolved": parent_lk,
                "parent_status": parent_status,
            }
        if parent_lk.status == "missing":
            return {
                "present": False,
                "unsafe": False,
                "is_devnull_mask": False,
                "status": "missing",
                "raw_layer": None,
                "raw_target": None,
                "raw_kind": "missing",
                "resolved": root_obj.resolve(norm),
                "parent_status": "missing",
            }
        if parent_lk.status != "dir" or parent_lk.resolved_vpath is None:
            res = root_obj.resolve(norm)
            is_unsafe = (
                res.status in _UNSAFE_PATH_STATUSES
                or parent_lk.status in _UNSAFE_PATH_STATUSES
            )
            return {
                "present": True,
                "unsafe": is_unsafe,
                "is_devnull_mask": False,
                "status": res.status if res.status != "missing" else parent_lk.status,
                "raw_layer": parent_lk.layer,
                "raw_target": None,
                "raw_kind": parent_lk.status,
                "resolved": res,
                "parent_status": parent_status,
            }
        target_vpath = (
            f"{parent_lk.resolved_vpath}/{leaf}" if parent_lk.resolved_vpath else leaf
        )
    else:
        target_vpath = norm

    raw_layer, raw_target, raw_kind = root_obj.lstat_link_raw(target_vpath)
    res = root_obj.resolve(norm)
    is_unsafe = res.status in _UNSAFE_PATH_STATUSES
    is_devnull_mask = (raw_kind == "symlink" and raw_target == "/dev/null") or (
        res.status == "unresolved_symlink"
        and bool(res.symlink_chain)
        and res.symlink_chain[-1][1] == "/dev/null"
    )
    if raw_kind == "missing":
        present = res.status != "missing"
        return {
            "present": present,
            "unsafe": is_unsafe,
            "is_devnull_mask": is_devnull_mask,
            "status": res.status,
            "raw_layer": raw_layer or res.layer,
            "raw_target": None,
            "raw_kind": raw_kind if not present else res.status,
            "resolved": res,
            "parent_status": parent_status,
        }
    return {
        "present": True,
        "unsafe": is_unsafe,
        "is_devnull_mask": is_devnull_mask,
        "status": res.status,
        "raw_layer": raw_layer,
        "raw_target": raw_target,
        "raw_kind": raw_kind,
        "resolved": res,
        "parent_status": parent_status,
    }


def _inspect_seed_entry_nofollow(
    user_config_dir: Path, vpath: str
) -> tuple[str, Path | None]:
    """Directly inspect ``vpath`` inside ``user_config_dir`` component-by-component without following symlinks.

    Returns ``(kind, host_path)`` where ``kind`` is one of:
    ``'absent' | 'symlinked_parent' | 'non_dir_parent' | 'symlink' | 'file' | 'dir' | 'special'``.
    """
    parts = [p for p in vpath.strip("/").split("/") if p]
    cur = user_config_dir
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            return "absent", None
        except OSError:
            return "special", None
        if idx < len(parts) - 1:
            if stat.S_ISLNK(st.st_mode):
                return "symlinked_parent", None
            if not stat.S_ISDIR(st.st_mode):
                return "non_dir_parent", None
        else:
            if stat.S_ISLNK(st.st_mode):
                return "symlink", cur
            if stat.S_ISREG(st.st_mode):
                return "file", cur
            if stat.S_ISDIR(st.st_mode):
                return "dir", cur
            return "special", cur
    return "dir", user_config_dir


def _read_regular_nofollow(
    path: Path, max_bytes: int
) -> tuple[bytes | None, str | None]:
    fd = -1
    try:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0),
        )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if st.st_size > max_bytes:
            return None, "exceeds bounded read limit"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, "exceeds bounded read limit"
            chunks.append(chunk)
        return b"".join(chunks), None
    except OSError:
        return None, "unreadable"
    finally:
        if fd >= 0:
            os.close(fd)


class VirtualEntry(TypedDict):
    present: bool
    unsafe: bool
    is_devnull_mask: bool
    status: str
    raw_layer: str | None
    raw_target: str | None
    raw_kind: str
    resolved: VirtualLookup
    parent_status: str | None


def read_json_vpath(
    root: TwoLayerRoot, vpath: str, label: str
) -> tuple[object, list[str]]:
    raw, lk, err = root.read_bytes(vpath)
    if raw is None:
        return None, [f"{label}: {err or lk.status}"]
    try:
        return json.loads(raw.decode("utf-8")), []
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        return None, [f"{label}: invalid JSON ({exc})"]


def _lookup_status(lk: VirtualLookup) -> str:
    return "directory_decoy" if lk.status == "dir" else lk.status


def _validate_icd_library_path(raw: object) -> tuple[str, str]:
    """Validate an EGL/Vulkan ICD ``library_path`` string without echoing raw unsafe text.

    Returns ``(kind, normalized_or_reason)`` where ``kind`` is one of:
    ``'ok_abs'``, ``'ok_soname'``, ``'malformed'``, or ``'unsafe'``.
    """
    if not isinstance(raw, str) or not raw.strip():
        return "malformed", "missing or empty ICD.library_path"
    if raw != raw.strip() or "\x00" in raw or "\\" in raw:
        return "unsafe", "unsafe characters in ICD.library_path"
    if raw.startswith("/"):
        parts = [p for p in raw.split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            return "unsafe", "unsafe path segments in ICD.library_path"
        return "ok_abs", "/".join(parts)
    if "/" in raw or raw in (".", ".."):
        return "unsafe", "unsafe relative path in ICD.library_path"
    return "ok_soname", raw
