# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline read-only ARM64 SteamVR + Gamescope session prerequisite inspector.

Audits two read-only layers — a private offline ARM64 OS base (``--base-root``)
and a verified staged ``frico_target`` overlay directory (``--target-stage``) —
without executing any file from either layer, contacting devices, downloading
proprietary binaries, or touching host user configuration.

Reuses ``xr/bridge/validate_steamvr_contract.py`` and ``target/src/frico_target/verifier.py``
read-only rather than duplicating contract or staging validators.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import getpass
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import sys
import tempfile
from typing import Any

from .handoff import (
    BASALT_SO_PATH,
    BASALT_VIO_CONFIG_PATH,
    RECOMMENDED_STEAMVR_USER_ENV,
    REQUIRED_BASALT_VIT_EXPORTS,
    STEAMVR_USER_ENV_DROPIN_REL,
    SWAPCHAIN_LAYER_JSON_PATH,
    SWAPCHAIN_LAYER_SO_PATH,
    inspect_active_user_handoff,
    inspect_basalt_slam,
    inspect_gamescope_launch_units,
    inspect_openxr_and_layer_conflicts,
    inspect_required_executables,
    inspect_swapchain_usage_layer,
    parse_systemd_env_dropin,
    render_inert_steamvr_env_dropin,
)

SESSION_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SESSION_DIR.parent.parent
DEFAULT_EVIDENCE_PATH = SESSION_DIR / "data" / "gamescope_openvr_evidence.json"

MAX_INSPECT_ELF_BYTES = 64 * 1024 * 1024
MAX_INSPECT_TEXT_BYTES = 2 * 1024 * 1024
MAX_SYMLINK_HOPS = 16

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_EXEC = 2
ET_DYN = 3
EM_AARCH64 = 183

_ELF_MACHINE_NAMES: dict[int, str] = {
    3: "x86",
    40: "ARM32",
    62: "x86_64",
    183: "AArch64",
    243: "RISC-V",
}

FORBIDDEN_PRIVILEGE_PATHS: tuple[str, ...] = (
    "etc/pam.d/pico4-session",
    "etc/pico4/session.pam-env",
    "usr/lib/sysusers.d/pico4-steamos.conf",
    "usr/lib/systemd/system/pico4-session.service",
    "usr/lib/systemd/system/pico4-vr-performance.service",
    "usr/lib/systemd/system/pico4-kthread-priorities.service",
    "usr/lib/systemd/system/pico4-monado.service",
    "usr/lib/systemd/system/pico4-monado.socket",
    "usr/share/polkit-1/rules.d/50-pico4-timezone.rules",
    "etc/systemd/system/rtkit-daemon.service.d/rtkit-limits.conf",
)

DRIVER_MONADO_PATH = "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
REMAP_LINK_PATH = "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json"
REMAP_DEST_PATH = "opt/steamvr/resources/input/default_pico_controller_remapping.json"
DEFAULT_USER_HOME_REL = "home/steamos"

REQUIRED_DRIVER_SONAMES: tuple[str, ...] = (
    "libudev.so.1",
    "libusb-1.0.so.0",
    "libopencv_imgcodecs.so.412",
    "libopencv_core.so.412",
    "libsystemd.so.0",
    "libstdc++.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libc.so.6",
    "ld-linux-aarch64.so.1",
)

REQUIRED_GRAPHICS_SONAMES: tuple[str, ...] = (
    "libvulkan.so.1",
    "libdrm.so.2",
    "libwayland-client.so.0",
    "libwayland-server.so.0",
    "libX11.so.6",
    "libxkbcommon.so.0",
    "libseat.so.1",
    "libinput.so.10",
    "libpipewire-0.3.so.0",
    "libeis.so.1",
    "libSDL2-2.0.so.0",
)

# Verified GLVND + Wayland/XCB/GBM dispatch libraries required for Gamescope/Xwayland
# OpenGL/EGL/GLX dispatch under MESA_LOADER_DRIVER_OVERRIDE=zink on Steam Frame ARM64.
REQUIRED_EGL_GLX_DISPATCH_SONAMES: tuple[str, ...] = (
    "libEGL.so.1",
    "libGLESv2.so.2",
    "libOpenGL.so.0",
    "libGL.so.1",
    "libGLdispatch.so.0",
    "libGLX.so.0",
    "libwayland-egl.so.1",
    "libxcb-glx.so.0",
    "libgbm.so.1",
)

EGL_VENDOR_SEARCH_DIRS: tuple[str, ...] = (
    "etc/glvnd/egl_vendor.d",
    "usr/share/glvnd/egl_vendor.d",
)

GBM_BACKEND_SEARCH_DIRS: tuple[str, ...] = (
    "usr/lib/gbm",
    "lib/gbm",
    "usr/lib/aarch64-linux-gnu/gbm",
    "lib/aarch64-linux-gnu/gbm",
)

DRI_SEARCH_DIRS: tuple[str, ...] = (
    "usr/lib/dri",
    "lib/dri",
    "usr/lib/aarch64-linux-gnu/dri",
    "lib/aarch64-linux-gnu/dri",
)

_GALLIUM_SONAME_RE = re.compile(r"^libgallium(?:-[A-Za-z0-9.+_-]+)?\.so(?:\.[0-9A-Za-z._+-]+)*$")
_GLVND_EGL_FORMAT_VERSION_RE = re.compile(r"^1(?:\.0(?:\.\d+)?)?$")

# Direct DT_NEEDED entries found on a Mesa libdril_dri.so stub (no Gallium, DRM, or Vulkan linkage).
_DRIL_STUB_ONLY_DEPS: frozenset[str] = frozenset(
    {
        "libgbm.so.1",
        "libc.so.6",
        "libm.so.6",
        "libstdc++.so.6",
        "libgcc_s.so.1",
        "ld-linux-aarch64.so.1",
    }
)

_UNSAFE_PATH_STATUSES: frozenset[str] = frozenset({"escaping_symlink", "symlink_loop", "unsafe_path"})

_STATUS_SEVERITY: dict[str, int] = {
    "escaping_symlink": 100,
    "symlink_loop": 95,
    "unsafe_path": 90,
    "wrong_elf_arch": 80,
    "wrong_elf_format": 78,
    "wrong_elf_type": 76,
    "not_elf": 74,
    "truncated_elf": 72,
    "invalid_elf_structure": 70,
    "directory_decoy": 68,
    "special": 66,
    "unreadable": 64,
    "malformed_json": 60,
    "unresolved_symlink": 30,
    "missing": 20,
}

GAMESCOPE_OPENVR_MARKERS: tuple[bytes, ...] = (
    b"COpenVRBackend",
    b"--backend",
    b"openvr",
    b"vr-overlay-key",
)

EXPECTED_GAMESCOPE_DROPIN_ENV: dict[str, str] = {
    "WLR_LIBINPUT_NO_DEVICES": "1",
    "MESA_LOADER_DRIVER_OVERRIDE": "zink",
}

_FORBIDDEN_SEED_DIRS: frozenset[Path] = frozenset(
    {
        Path("/"),
        Path("/bin"),
        Path("/boot"),
        Path("/dev"),
        Path("/etc"),
        Path("/home"),
        Path("/lib"),
        Path("/lib64"),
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


class SessionAuditError(RuntimeError):
    """Raised on invalid CLI paths, unsafe seed destinations, or malformed reference data."""


def _load_steamvr_contract_module() -> Any:
    """Import ``xr/bridge/validate_steamvr_contract.py`` read-only."""
    mod_path = REPO_ROOT / "xr" / "bridge" / "validate_steamvr_contract.py"
    if not mod_path.is_file():
        raise SessionAuditError(f"Required sibling validator missing: {mod_path}")
    mod_name = "_frico_xr_validate_steamvr_contract"
    if mod_name in sys.modules:
        return sys.modules[mod_name]
    spec = importlib.util.spec_from_file_location(mod_name, mod_path)
    if spec is None or spec.loader is None:
        raise SessionAuditError(f"Cannot load module spec from {mod_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def _try_import_target_verifier() -> Any | None:
    """Import ``target/src/frico_target/verifier.py`` read-only when available."""
    target_src = str(REPO_ROOT / "target" / "src")
    if target_src not in sys.path:
        sys.path.insert(0, target_src)
    try:
        from frico_target import verifier as target_verifier  # type: ignore[import-not-found]

        return target_verifier
    except ImportError:
        return None


def load_session_reference(path: Path = DEFAULT_EVIDENCE_PATH) -> dict[str, Any]:
    """Load verified ARM64 Gamescope OpenVR reference data and component-consumer map."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SessionAuditError(f"Cannot load session reference {path}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema_version") != 1:
        raise SessionAuditError(f"Malformed session reference JSON: {path}")
    return doc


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
        self._layers = (
            *((name, self._check_root_dir(path, name)) for name, path in reversed(additional_overlays)),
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
            sc_ancestors = frozenset("/".join(sc_parts[:i]) for i in range(1, len(sc_parts)))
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

    def _lstat_raw(self, vpath: str) -> tuple[str | None, Path | None, os.stat_result | None]:
        """Inspect the exact raw entry at ``vpath`` (scoped overlay if in scope, target overlay, then base)."""
        if not vpath:
            return "base_root", self.base_root, os.lstat(self.base_root)
        parts = vpath.split("/")
        if any(vpath == path or vpath.startswith(path + "/") for path in self._excluded_paths):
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
            return VirtualLookup(requested=vpath, status="escaping_symlink", detail=str(exc))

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
                    safe_chain = tuple((vp, "<unsafe-symlink-target>") for vp, _ in chain)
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
                if not self._strict and not resolved_parts and part in ("lib", "lib64", "bin", "sbin"):
                    mapped = "lib" if part in ("lib", "lib64") else "bin"
                    mlayer, mhost, mst = self._lstat_raw(f"usr/{mapped}")
                    if mlayer is not None and mst is not None and stat.S_ISDIR(mst.st_mode):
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
                    safe_chain = tuple((vp, "<unsafe-symlink-target>") for vp, _ in chain)
                    return VirtualLookup(
                        requested=vpath,
                        status="symlink_loop",
                        resolved_vpath=candidate,
                        symlink_chain=safe_chain,
                        detail=f"exceeded {MAX_SYMLINK_HOPS} symlink hops",
                    )
                target = os.readlink(host_p)
                if "\x00" in target or "\\" in target:
                    safe_chain = tuple((vp, "<unsafe-symlink-target>") for vp, _ in chain) + (
                        (f"/{candidate}", "<unsafe-symlink-target>"),
                    )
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
        self, vpath: str, *, max_bytes: int = MAX_INSPECT_TEXT_BYTES, prefix_only: bool = False
    ) -> tuple[bytes | None, int | None, VirtualLookup, str | None]:
        res = self.resolve(vpath)
        if res.status != "file" or res.host_path is None:
            return None, None, res, res.detail or f"/{vpath} status={res.status}"
        try:
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            if self._strict:
                layer_root = dict(self._layers)[res.layer]
                parent, _, leaf = (res.resolved_vpath or "").rpartition("/")
                dir_fd = self._open_layer_dirfd_nofollow(layer_root, parent, strict=True)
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
                    return None, st.st_mode, res, f"/{vpath} exceeds bounded read limit ({st.st_size} > {max_bytes})"
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > max_bytes:
                        return None, st.st_mode, res, f"/{vpath} stream exceeded bounded read limit"
                    chunks.append(chunk)
                return b"".join(chunks), st.st_mode, res, None
            finally:
                os.close(fd)
        except OSError as exc:
            return None, None, res, f"cannot read /{vpath}: {exc}"

    def read_bytes(self, vpath: str, *, max_bytes: int = MAX_INSPECT_TEXT_BYTES) -> tuple[bytes | None, VirtualLookup, str | None]:
        data, _mode, res, err = self.read_bytes_with_mode(vpath, max_bytes=max_bytes)
        return data, res, err

    @staticmethod
    def _open_layer_dirfd_nofollow(layer_root: Path, resolved_vpath: str, *, strict: bool = False) -> int | None:
        """Walk ``resolved_vpath`` component-by-component inside ``layer_root`` with O_DIRECTORY|O_NOFOLLOW."""
        flags = os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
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
            if res.resolved_vpath == sc_norm or res.resolved_vpath.startswith(sc_prefix):
                layer_roots.append(sc_root)
        layer_roots.extend(path for _, path in self._layers)
        for layer_root in layer_roots:
            dir_fd = self._open_layer_dirfd_nofollow(layer_root, res.resolved_vpath, strict=self._strict)
            if dir_fd is None:
                continue
            try:
                with os.scandir(dir_fd) as entries:
                    for entry in entries:
                        names.add(entry.name)
                        if limit is not None and len(names) > limit:
                            raise SessionAuditError("Virtual directory exceeds the entry budget.")
            except OSError:
                if limit is not None:
                    raise
                continue
            finally:
                os.close(dir_fd)
        return sorted(names)


def inspect_elf64_aarch64_bytes(
    data: bytes,
    *,
    expect_shared_object: bool = False,
    parse_dynamic: bool = True,
    check_exports: tuple[str, ...] = (),
    require_executable_entry: bool = False,
) -> dict[str, Any]:
    """Pure-Python read-only ELF64 Little-Endian AArch64 structural, DT_NEEDED, and .dynsym inspector.

    Requires a minimally structurally loadable ELF64 image: valid ELF header, bounded program
    header table with at least one loadable PT_LOAD segment, all segment file extents within
    EOF, and (when section headers are present) bounded section table and non-NOBITS extents.
    The direct-launch caller also requires a file-backed AArch64 entry instruction.
    """
    nbytes = len(data)
    if nbytes < 64 or data[:4] != ELF_MAGIC:
        return {"ok": False, "code": "not_elf", "detail": "missing ELF magic or file < 64 bytes"}
    ei_class, ei_data, ei_version = data[4], data[5], data[6]
    if ei_class != ELFCLASS64 or ei_data != ELFDATA2LSB or ei_version != 1:
        return {
            "ok": False,
            "code": "wrong_elf_format",
            "detail": f"expected ELF64 LSB v1, got class={ei_class} data={ei_data} ver={ei_version}",
        }
    e_type, e_machine, e_version = struct.unpack_from("<HHI", data, 16)
    machine_name = _ELF_MACHINE_NAMES.get(e_machine, f"machine({e_machine})")
    if e_version != 1:
        return {
            "ok": False,
            "code": "wrong_elf_format",
            "machine": machine_name,
            "detail": f"expected ELF e_version=1, got {e_version}",
        }
    if e_machine != EM_AARCH64:
        return {
            "ok": False,
            "code": "wrong_elf_arch",
            "machine": machine_name,
            "e_machine": e_machine,
            "detail": f"expected AArch64 (183), got {machine_name} ({e_machine})",
        }
    if expect_shared_object and e_type != ET_DYN:
        return {
            "ok": False,
            "code": "wrong_elf_type",
            "machine": machine_name,
            "detail": f"expected ET_DYN (3), got e_type={e_type}",
        }
    if not expect_shared_object and e_type not in (ET_EXEC, ET_DYN):
        return {
            "ok": False,
            "code": "wrong_elf_type",
            "machine": machine_name,
            "detail": f"expected ET_EXEC/ET_DYN, got e_type={e_type}",
        }

    e_entry, e_phoff, e_shoff = struct.unpack_from("<QQQ", data, 24)
    e_ehsize, e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHHH", data, 52)
    if e_ehsize < 64:
        return {
            "ok": False,
            "code": "invalid_elf_structure",
            "machine": machine_name,
            "detail": f"invalid ELF64 header size e_ehsize={e_ehsize}",
        }
    if e_phoff < 64 or e_phentsize < 56 or e_phnum == 0 or e_phnum > 4096:
        return {
            "ok": False,
            "code": "invalid_elf_structure",
            "machine": machine_name,
            "detail": (
                f"missing or invalid ELF64 program header table "
                f"(e_phoff={e_phoff}, e_phentsize={e_phentsize}, e_phnum={e_phnum})"
            ),
        }
    ph_end = e_phoff + e_phnum * e_phentsize
    if ph_end > nbytes:
        return {
            "ok": False,
            "code": "truncated_elf",
            "machine": machine_name,
            "detail": f"ELF64 program header table truncated ({ph_end} > {nbytes} bytes)",
        }

    pt_load_count = 0
    entry_file_backed = False
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _p_align = (
            struct.unpack_from("<IIQQQQQQ", data, off)
        )
        if p_filesz > 0 and p_offset + p_filesz > nbytes:
            return {
                "ok": False,
                "code": "truncated_elf",
                "machine": machine_name,
                "detail": f"ELF64 program segment {i} (type={p_type}) truncated ({p_offset + p_filesz} > {nbytes} bytes)",
            }
        if p_type == 1:  # PT_LOAD
            if p_filesz > p_memsz:
                return {
                    "ok": False,
                    "code": "invalid_elf_structure",
                    "machine": machine_name,
                    "detail": f"ELF64 PT_LOAD segment {i} has p_filesz ({p_filesz}) > p_memsz ({p_memsz})",
                }
            if p_offset > nbytes:
                return {
                    "ok": False,
                    "code": "truncated_elf",
                    "machine": machine_name,
                    "detail": f"ELF64 PT_LOAD segment {i} offset past EOF ({p_offset} > {nbytes})",
                }
            if p_memsz > 0 and p_filesz > 0:
                pt_load_count += 1
            if require_executable_entry and (p_flags & 1) and 0 <= e_entry - p_vaddr <= p_filesz - 4:
                entry_file_backed = True

    if pt_load_count == 0:
        return {
            "ok": False,
            "code": "invalid_elf_structure",
            "machine": machine_name,
            "detail": "ELF64 image has no file-backed loadable PT_LOAD segment",
        }
    if require_executable_entry and (e_entry == 0 or e_entry % 4 != 0 or not entry_file_backed):
        return {
            "ok": False,
            "code": "invalid_elf_entry",
            "machine": machine_name,
            "detail": "AArch64 entry must be nonzero, aligned, and backed by four bytes in an executable PT_LOAD.",
        }

    sections: list[tuple[int, int, int, int, int]] = []
    if e_shoff != 0 or e_shnum != 0:
        if e_shoff < 64 or e_shentsize < 64 or e_shnum == 0:
            return {
                "ok": False,
                "code": "invalid_elf_structure",
                "machine": machine_name,
                "detail": (
                    f"invalid ELF64 section header table "
                    f"(e_shoff={e_shoff}, e_shentsize={e_shentsize}, e_shnum={e_shnum})"
                ),
            }
        sh_end = e_shoff + e_shnum * e_shentsize
        if sh_end > nbytes:
            return {
                "ok": False,
                "code": "truncated_elf",
                "machine": machine_name,
                "detail": f"ELF64 section header table truncated ({sh_end} > {nbytes} bytes)",
            }
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            _name, sh_type, _flags, _addr, sh_offset, sh_size, sh_link, _info, _align, sh_entsize = (
                struct.unpack_from("<IIQQQQIIQQ", data, off)
            )
            if sh_type != 8 and sh_size > 0 and sh_offset + sh_size > nbytes:  # SHT_NOBITS == 8
                return {
                    "ok": False,
                    "code": "truncated_elf",
                    "machine": machine_name,
                    "detail": f"ELF64 section {i} (type={sh_type}) truncated ({sh_offset + sh_size} > {nbytes} bytes)",
                }
            sections.append((sh_type, sh_offset, sh_size, sh_link, sh_entsize))

    dt_needed: list[str] = []
    dt_rpaths: list[str] = []
    exported_symbols: set[str] = set()

    if parse_dynamic and sections:
        def _cstr(strtab: bytes, idx: int) -> str:
            if idx < 0 or idx >= len(strtab):
                return ""
            end = strtab.find(b"\x00", idx)
            return strtab[idx : end if end != -1 else len(strtab)].decode("utf-8", errors="replace")

        for sh_type, sh_offset, sh_size, sh_link, sh_entsize in sections:
            # SHT_DYNAMIC == 6
            if sh_type == 6 and 0 <= sh_link < len(sections):
                _, st_off, st_sz, _, _ = sections[sh_link]
                strtab = data[st_off : st_off + st_sz]
                step = sh_entsize if sh_entsize >= 16 else 16
                for pos in range(sh_offset, sh_offset + sh_size - 15, step):
                    d_tag, d_val = struct.unpack_from("<qQ", data, pos)
                    if d_tag == 0:
                        break
                    if d_tag == 1:  # DT_NEEDED
                        s = _cstr(strtab, d_val)
                        if s:
                            dt_needed.append(s)
                    elif d_tag in (15, 29):  # DT_RPATH / DT_RUNPATH
                        s = _cstr(strtab, d_val)
                        if s:
                            dt_rpaths.extend(p for p in s.split(":") if p)
            # SHT_DYNSYM == 11
            elif sh_type == 11 and 0 <= sh_link < len(sections):
                _, st_off, st_sz, _, _ = sections[sh_link]
                strtab = data[st_off : st_off + st_sz]
                step = sh_entsize if sh_entsize >= 24 else 24
                for pos in range(sh_offset, sh_offset + sh_size - 23, step):
                    st_name, st_info, _other, st_shndx, _val, _sz = struct.unpack_from(
                        "<IBBHQQ", data, pos
                    )
                    bind = st_info >> 4
                    if st_shndx != 0 and bind in (1, 2):  # STB_GLOBAL or STB_WEAK defined
                        sym = _cstr(strtab, st_name)
                        if sym:
                            exported_symbols.add(sym)

    result: dict[str, Any] = {
        "ok": True,
        "code": "ok",
        "machine": machine_name,
        "e_type": e_type,
        "size_bytes": nbytes,
        "pt_load_segments": pt_load_count,
        "dt_needed": dt_needed,
        "dt_rpaths": dt_rpaths,
        "has_hmd_driver_factory": "HmdDriverFactory" in exported_symbols,
    }
    if check_exports:
        result["present_exports"] = [s for s in check_exports if s in exported_symbols]
        result["missing_exports"] = [s for s in check_exports if s not in exported_symbols]
    return result


def _expand_elf_rpaths(rpaths: list[str], binary_vpath: str) -> tuple[str, ...]:
    """Expand $ORIGIN in ELF DT_RPATH/DT_RUNPATH entries into safe in-root virtual prefixes."""
    origin_dir = "/" + "/".join(binary_vpath.strip("/").split("/")[:-1])
    out: list[str] = []
    for raw in rpaths:
        expanded = raw.replace("${ORIGIN}", origin_dir).replace("$ORIGIN", origin_dir)
        if not expanded.startswith("/") or "\x00" in expanded or "\\" in expanded:
            continue
        parts: list[str] = []
        escaped = False
        for seg in expanded.split("/"):
            if seg in ("", "."):
                continue
            if seg == "..":
                if not parts:
                    escaped = True
                    break
                parts.pop()
            else:
                parts.append(seg)
        if not escaped and parts:
            v = "/".join(parts)
            if v not in out:
                out.append(v)
    return tuple(out)


def _find_library_in_root(
    root: TwoLayerRoot,
    soname: str,
    *,
    extra_prefixes: tuple[str, ...] = (),
) -> VirtualLookup:
    seen: set[str] = set()
    for prefix in (*extra_prefixes, "usr/lib", "lib", "usr/lib/aarch64-linux-gnu", "lib/aarch64-linux-gnu"):
        clean = prefix.strip("/")
        if not clean or clean in seen:
            continue
        seen.add(clean)
        res = root.resolve(f"{clean}/{soname}")
        if res.status != "missing":
            return res
    return VirtualLookup(requested=f"usr/lib/{soname}", status="missing", detail=f"{soname} not found")


def _find_file_in_dirs(root: TwoLayerRoot, search_dirs: tuple[str, ...], filename: str) -> VirtualLookup:
    """Locate ``filename`` across candidate virtual directories without masking non-missing hazards."""
    seen: set[str] = set()
    for d in search_dirs:
        clean = d.strip("/")
        if not clean or clean in seen:
            continue
        seen.add(clean)
        res = root.resolve(f"{clean}/{filename}")
        if res.status != "missing":
            return res
    default_dir = search_dirs[0].strip("/") if search_dirs else "usr/lib"
    return VirtualLookup(requested=f"{default_dir}/{filename}", status="missing", detail=f"{filename} not found")


def _is_gallium_soname(soname: str) -> bool:
    return bool(_GALLIUM_SONAME_RE.match(soname))


def _is_supported_glvnd_egl_format_version(raw: Any) -> bool:
    """Match libglvnd libEGL.so.1 file_format_version check (major == 1, minor == 0)."""
    return isinstance(raw, str) and bool(_GLVND_EGL_FORMAT_VERSION_RE.match(raw))


def _lookup_status(lk: VirtualLookup) -> str:
    return "directory_decoy" if lk.status == "dir" else lk.status


def _pick_highest_severity(statuses: list[str]) -> str:
    return max(statuses, key=lambda s: _STATUS_SEVERITY.get(s, 50))


def _validate_icd_library_path(raw: Any) -> tuple[str, str]:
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


def _inspect_binary_entry(
    root: TwoLayerRoot,
    vpath: str,
    *,
    expect_shared_object: bool = False,
    parse_dynamic: bool = False,
    require_executable: bool = False,
    require_executable_entry: bool = False,
    check_exports: tuple[str, ...] = (),
    required_markers: tuple[bytes, ...] = (),
) -> dict[str, Any]:
    """Inspect a binary/shared-object path, distinguishing absent, dir decoy, bad symlink, mode, and ELF validity."""
    res = root.resolve(vpath)
    if res.status == "missing":
        return {"path": f"/{vpath}", "status": "missing"}
    if res.status == "dir":
        return {
            "path": f"/{vpath}",
            "status": "directory_decoy",
            "layer": res.layer,
            "detail": f"expected ELF binary at /{vpath}, found directory decoy",
        }
    if res.status in ("unresolved_symlink", "escaping_symlink", "symlink_loop"):
        return {
            "path": f"/{vpath}",
            "status": res.status,
            "symlink_chain": [list(p) for p in res.symlink_chain],
            "detail": res.detail,
        }
    data, st_mode, _, err = root.read_bytes_with_mode(vpath, max_bytes=MAX_INSPECT_ELF_BYTES)
    if data is None or st_mode is None:
        return {"path": f"/{vpath}", "status": "unreadable", "detail": err}
    if require_executable and (st_mode & 0o111) == 0:
        return {
            "path": f"/{vpath}",
            "status": "not_executable",
            "layer": res.layer,
            "mode": oct(stat.S_IMODE(st_mode)),
            "detail": f"expected executable binary at /{vpath}, mode {oct(stat.S_IMODE(st_mode))} lacks execute bits",
        }
    elf = inspect_elf64_aarch64_bytes(
        data,
        expect_shared_object=expect_shared_object,
        parse_dynamic=parse_dynamic,
        check_exports=check_exports,
        require_executable_entry=require_executable_entry,
    )
    if not elf["ok"]:
        return {
            "path": f"/{vpath}",
            "status": elf["code"],
            "layer": res.layer,
            "machine": elf.get("machine"),
            "detail": elf["detail"],
        }
    if any(marker not in data for marker in required_markers):
        return {"status": "missing_binary_markers"}
    out: dict[str, Any] = {
        "path": f"/{vpath}",
        "status": "ok_aarch64",
        "layer": res.layer,
        "resolved_vpath": f"/{res.resolved_vpath}",
        "mode": oct(stat.S_IMODE(st_mode)),
        "machine": elf["machine"],
        "size_bytes": elf["size_bytes"],
        "pt_load_segments": elf["pt_load_segments"],
        "dt_needed": elf["dt_needed"],
        "dt_rpaths": elf["dt_rpaths"],
        "has_hmd_driver_factory": elf["has_hmd_driver_factory"],
        "_raw_bytes_checked": True,
    }
    if check_exports:
        out["present_exports"] = elf.get("present_exports", [])
        out["missing_exports"] = elf.get("missing_exports", [])
    return out


def redact_report(obj: Any, sensitive_roots: list[tuple[str, str]]) -> Any:
    """Recursively replace raw host paths and current username with redacted tokens."""
    pairs = sorted(
        [(raw, tok) for raw, tok in sensitive_roots if raw],
        key=lambda item: len(item[0]),
        reverse=True,
    )

    def _scrub_str(s: str) -> str:
        out = s
        for raw, tok in pairs:
            out = out.replace(raw, tok)
        return out

    if isinstance(obj, str):
        return _scrub_str(obj)
    if isinstance(obj, list):
        return [redact_report(x, pairs) for x in obj]
    if isinstance(obj, tuple):
        return [redact_report(x, pairs) for x in obj]
    if isinstance(obj, dict):
        return {str(k): redact_report(v, pairs) for k, v in obj.items()}
    return obj


def _build_redaction_pairs(
    *,
    base_root: Path | None = None,
    target_stage: Path | None = None,
    seed_dir: Path | None = None,
    user_config_dir: Path | None = None,
) -> list[tuple[str, str]]:
    pairs: list[tuple[str, str]] = []
    for path_val, token in (
        (base_root, "<BASE_ROOT>"),
        (target_stage, "<TARGET_STAGE>"),
        (seed_dir, "<SEED_DIR>"),
        (user_config_dir, "<USER_CONFIG_DIR>"),
    ):
        if path_val is not None:
            pairs.append((str(path_val.resolve(strict=False)), token))
            pairs.append((os.path.abspath(os.fspath(path_val)), token))
            pairs.append((str(path_val), token))
    try:
        home_str = str(Path.home().resolve())
        pairs.append((home_str, "<REDACTED_HOME>"))
    except RuntimeError:
        pass
    try:
        user = getpass.getuser()
        if user and user not in ("root", "steamos"):
            pairs.append((f"/home/{user}", "<REDACTED_HOME>"))
    except Exception:
        pass
    return pairs


def _collect_live_home_paths() -> list[Path]:
    home_candidates: list[Path] = []
    try:
        home_candidates.append(Path.home().resolve(strict=False))
    except RuntimeError:
        pass
    env_home = os.environ.get("HOME", "").strip()
    if env_home:
        home_candidates.append(Path(env_home).resolve(strict=False))
    try:
        import pwd

        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if pw_dir:
            home_candidates.append(Path(pw_dir).resolve(strict=False))
    except (ImportError, KeyError):
        pass
    return home_candidates


def _validate_read_only_user_config_dir(user_config_dir: Path) -> Path:
    """Validate an explicit read-only ``--user-config-dir`` strictly outside live ``$HOME`` and system roots."""
    resolved = TwoLayerRoot._check_root_dir(user_config_dir, "user_config_dir")
    if resolved in _FORBIDDEN_SEED_DIRS:
        raise SessionAuditError("Refusing broad system directory as user_config_dir")
    for live_home in _collect_live_home_paths():
        if resolved == live_home or resolved.is_relative_to(live_home) or live_home.is_relative_to(resolved):
            raise SessionAuditError("Refusing user_config_dir overlapping live user $HOME")
    return resolved


def inspect_session_prerequisites(
    base_root: Path,
    target_stage: Path,
    *,
    verify_target_manifest: bool = True,
    user_config_dir: Path | None = None,
    user_home_rel: str = DEFAULT_USER_HOME_REL,
    redact_paths: bool = True,
) -> dict[str, Any]:
    """Read-only offline audit of ARM64 OS base + staged ``frico_target`` overlay (+ optional private user-config seed)."""
    contract = _load_steamvr_contract_module()
    if user_home_rel != DEFAULT_USER_HOME_REL:
        raise SessionAuditError(
            f"Unsupported user_home_rel; only {DEFAULT_USER_HOME_REL!r} matches upstream openvrpaths.vrpath"
        )
    resolved_user_cfg: Path | None = None
    if user_config_dir is not None:
        resolved_user_cfg = _validate_read_only_user_config_dir(user_config_dir)

    # Determine whether target_stage is a full frico_target output (manifest.json + overlay/) or direct overlay dir
    target_resolved = TwoLayerRoot._check_root_dir(target_stage, "target_stage")
    target_manifest_report: dict[str, Any] = {"format": "raw_overlay_dir", "verified": None, "errors": []}
    if (target_resolved / "manifest.json").is_file() and (target_resolved / "overlay").is_dir():
        overlay_dir = target_resolved / "overlay"
        target_manifest_report["format"] = "frico_target_stage"
        if verify_target_manifest:
            tv = _try_import_target_verifier()
            if tv is not None:
                try:
                    ver = tv.verify_staged_target(target_resolved, validate_xr=False)
                    target_manifest_report["verified"] = bool(ver.get("verified"))
                    target_manifest_report["errors"] = list(ver.get("errors", []))
                except Exception as exc:
                    target_manifest_report["verified"] = False
                    target_manifest_report["errors"] = [str(exc)]
            else:
                target_manifest_report["verified"] = False
                target_manifest_report["errors"] = ["frico_target.verifier unavailable"]
    else:
        overlay_dir = target_resolved

    root = TwoLayerRoot(base_root=base_root, overlay_root=overlay_dir)

    foss_errors: list[dict[str, str]] = []
    foss_warnings: list[dict[str, str]] = []
    owner_gaps: list[dict[str, str]] = []

    if target_manifest_report["verified"] is False:
        for err in target_manifest_report["errors"]:
            foss_errors.append({"code": "target_stage_invalid", "message": err})

    # 1. Forbidden privilege/PAM/autologin/CPU-tuning files must never be staged
    forbidden_hits: list[str] = []
    for fpath in FORBIDDEN_PRIVILEGE_PATHS:
        layer, _, kind = root.lstat_link_raw(fpath)
        if kind != "missing" and layer == "target_overlay":
            forbidden_hits.append(f"/{fpath}")
    if forbidden_hits:
        foss_errors.append(
            {
                "code": "forbidden_privilege_or_tuning_staged",
                "message": "Disallowed PAM/autologin/polkit/RT-tuning files in target stage: "
                + ", ".join(forbidden_hits),
            }
        )

    # 2. driver_monado.so (ELF64 AArch64 + HmdDriverFactory + DT_NEEDED library checks)
    drv_info = _inspect_binary_entry(
        root, DRIVER_MONADO_PATH, expect_shared_object=True, parse_dynamic=True
    )
    if drv_info["status"] != "ok_aarch64":
        foss_errors.append(
            {
                "code": f"driver_monado_{drv_info['status']}",
                "message": f"/{DRIVER_MONADO_PATH}: {drv_info.get('detail') or drv_info['status']}",
            }
        )
    elif not drv_info.get("has_hmd_driver_factory"):
        foss_errors.append(
            {
                "code": "driver_monado_missing_factory",
                "message": f"/{DRIVER_MONADO_PATH} does not export HmdDriverFactory",
            }
        )

    driver_lib_checks: dict[str, dict[str, Any]] = {}
    sonames_to_check = list(dict.fromkeys([*REQUIRED_DRIVER_SONAMES, *(drv_info.get("dt_needed") or [])]))
    for soname in sonames_to_check:
        lk = _find_library_in_root(root, soname)
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = _inspect_binary_entry(root, lk.resolved_vpath, expect_shared_object=True)
            driver_lib_checks[soname] = {
                "status": lib_elf["status"],
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "layer": lk.layer,
                "machine": lib_elf.get("machine"),
            }
            if lib_elf["status"] != "ok_aarch64":
                foss_errors.append(
                    {
                        "code": f"driver_dep_{lib_elf['status']}",
                        "message": f"driver_monado dependency {soname} at /{lk.resolved_vpath}: "
                        f"{lib_elf.get('detail') or lib_elf['status']}",
                    }
                )
        else:
            driver_lib_checks[soname] = {"status": lk.status, "detail": lk.detail}
            foss_errors.append(
                {
                    "code": f"driver_dep_{lk.status}",
                    "message": f"driver_monado dependency {soname}: {lk.detail or lk.status}",
                }
            )

    # 3. SteamVR contract JSONs & profiles (reusing xr/bridge/validate_steamvr_contract.py read-only)
    def _read_json_vpath(vpath: str, label: str) -> tuple[Any | None, list[str]]:
        raw, lk, err = root.read_bytes(vpath)
        if raw is None:
            return None, [f"{label}: {err or lk.status}"]
        try:
            return json.loads(raw.decode("utf-8")), []
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return None, [f"{label}: invalid JSON ({exc})"]

    contract_errors: list[str] = []
    drv_man, e = _read_json_vpath("usr/share/steamvr-monado/driver.vrdrivermanifest", "driver.vrdrivermanifest")
    contract_errors.extend(e or contract.validate_driver_manifest(drv_man))

    oxr_man, e = _read_json_vpath("usr/share/openxr/1/openxr_monado.json", "openxr_monado.json")
    contract_errors.extend(e or contract.validate_openxr_manifest(oxr_man))

    oxr_layer, oxr_tgt, oxr_kind = root.lstat_link_raw("etc/openxr/1/active_runtime.json")
    if oxr_kind != "symlink" or oxr_tgt != "/usr/share/openxr/1/openxr_monado.json":
        contract_errors.append(
            f"etc/openxr/1/active_runtime.json: expected symlink -> /usr/share/openxr/1/openxr_monado.json "
            f"(got kind={oxr_kind}, target={oxr_tgt!r})"
        )

    vrpath_doc, vrpath_tpl_read_errs = _read_json_vpath("usr/share/pico4/openvrpaths.vrpath", "openvrpaths.vrpath")
    vrpath_tpl_errs = vrpath_tpl_read_errs or contract.validate_openvrpaths(vrpath_doc, require_user_dirs=True)
    contract_errors.extend(vrpath_tpl_errs)

    vrset_doc, vrset_tpl_read_errs = _read_json_vpath("usr/share/pico4/steamvr.vrsettings", "steamvr.vrsettings")
    vrset_tpl_errs = vrset_tpl_read_errs or contract.validate_steamvr_settings(
        vrset_doc, require_runtime_flags=True
    )
    contract_errors.extend(vrset_tpl_errs)

    template_contracts_report: dict[str, Any] = {
        "status": "ok" if (not vrpath_tpl_errs and not vrset_tpl_errs) else "invalid",
        "openvrpaths_template": {
            "path": "/usr/share/pico4/openvrpaths.vrpath",
            "status": "ok" if not vrpath_tpl_errs else "invalid",
            "errors": vrpath_tpl_errs,
        },
        "steamvr_settings_template": {
            "path": "/usr/share/pico4/steamvr.vrsettings",
            "status": "ok" if not vrset_tpl_errs else "invalid",
            "errors": vrset_tpl_errs,
        },
    }

    ctrl_prof, e = _read_json_vpath(
        "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
        "pico4_controller_profile.json",
    )
    contract_errors.extend(e or contract.validate_controller_profile(ctrl_prof))
    if ctrl_prof is not None and not e:
        for bname in ("pico4_vrcompositor_bindings.json", "pico4_vrlink_bindings.json"):
            bdoc, be = _read_json_vpath(
                f"usr/share/steamvr-monado/resources/input/{bname}", bname
            )
            contract_errors.extend(be or contract.validate_bindings(ctrl_prof, bdoc, label=bname))
        remap_ref, re_errs = _read_json_vpath(
            "usr/share/pico4/frame-controller-remapping.json", "frame-controller-remapping.json"
        )
        contract_errors.extend(re_errs or contract.validate_remapping(ctrl_prof, remap_ref))

    hmd_prof, e = _read_json_vpath(
        "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json", "pico4_hmd_profile.json"
    )
    contract_errors.extend(e or contract.validate_hmd_profile(hmd_prof))
    if hmd_prof is not None and not e:
        hmd_bind, hbe = _read_json_vpath(
            "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
            "pico4_hmd_vrcompositor_bindings.json",
        )
        contract_errors.extend(
            hbe or contract.validate_bindings(hmd_prof, hmd_bind, label="pico4_hmd_vrcompositor_bindings")
        )

    # Proprietary stock render models must never be bundled
    rm_entries = root.list_merged_dir("usr/share/steamvr-monado/resources/rendermodels")
    if any(name.startswith("pico4_controller_") for name in rm_entries):
        contract_errors.append("proprietary stock pico4_controller_* render models must not be bundled")

    for cerr in contract_errors:
        foss_errors.append({"code": "steamvr_contract_error", "message": cerr})

    # 4. Owner Valve SteamVR runtime (/opt/steamvr) + controller remapping destination
    steamvr_dir_lk = root.resolve("opt/steamvr")
    steamvr_entries = root.list_merged_dir("opt/steamvr") if steamvr_dir_lk.status == "dir" else []
    vrserver_vpath = "opt/steamvr/bin/linuxarm64/vrserver"
    vrcomp_vpath = "opt/steamvr/bin/linuxarm64/vrcompositor"
    vrserver_info = _inspect_binary_entry(
        root, vrserver_vpath, expect_shared_object=False, parse_dynamic=True, require_executable=True
    )
    vrcomp_info = _inspect_binary_entry(
        root, vrcomp_vpath, expect_shared_object=False, parse_dynamic=True, require_executable=True
    )
    remap_dest_lk = root.resolve(REMAP_DEST_PATH)
    steamvr_dep_checks: dict[str, dict[str, dict[str, Any]]] = {"vrserver": {}, "vrcompositor": {}}

    if steamvr_dir_lk.status == "missing":
        owner_steamvr_status = "absent_owner_prerequisite"
        owner_gaps.append(
            {
                "code": "owner_steamvr_absent",
                "message": "Owner-supplied restricted Valve SteamVR ARM64 runtime (/opt/steamvr) is not present.",
            }
        )
    elif steamvr_dir_lk.status != "dir":
        owner_steamvr_status = "incompatible"
        owner_gaps.append(
            {
                "code": f"owner_steamvr_{steamvr_dir_lk.status}",
                "message": f"/opt/steamvr is not a valid directory ({steamvr_dir_lk.status})",
            }
        )
    elif not steamvr_entries:
        owner_steamvr_status = "directory_decoy"
        owner_gaps.append(
            {
                "code": "owner_steamvr_directory_decoy",
                "message": "/opt/steamvr exists as an empty directory decoy without vrserver/vrcompositor.",
            }
        )
    else:
        bad_rt: list[str] = []
        bad_rt_deps: list[str] = []
        for label, b_vpath, binfo in (
            ("vrserver", vrserver_vpath, vrserver_info),
            ("vrcompositor", vrcomp_vpath, vrcomp_info),
        ):
            if binfo["status"] != "ok_aarch64":
                bad_rt.append(f"{label}={binfo['status']}" + (f" ({binfo.get('detail')})" if binfo.get("detail") else ""))
                continue
            rpath_prefixes = _expand_elf_rpaths(binfo.get("dt_rpaths") or [], b_vpath)
            extra_prefixes = (*rpath_prefixes, "opt/steamvr/bin/linuxarm64", "opt/steamvr/lib/linuxarm64")
            for soname in binfo.get("dt_needed") or []:
                lk = _find_library_in_root(root, soname, extra_prefixes=extra_prefixes)
                if lk.status == "file" and lk.resolved_vpath is not None:
                    lib_elf = _inspect_binary_entry(root, lk.resolved_vpath, expect_shared_object=True)
                    steamvr_dep_checks[label][soname] = {
                        "status": lib_elf["status"],
                        "resolved_vpath": f"/{lk.resolved_vpath}",
                        "layer": lk.layer,
                        "machine": lib_elf.get("machine"),
                    }
                    if lib_elf["status"] != "ok_aarch64":
                        bad_rt_deps.append(f"{label}:{soname}={lib_elf['status']}")
                else:
                    steamvr_dep_checks[label][soname] = {"status": lk.status, "detail": lk.detail}
                    bad_rt_deps.append(f"{label}:{soname}={lk.status}")
        if bad_rt:
            owner_steamvr_status = "incompatible"
            owner_gaps.append(
                {
                    "code": "owner_steamvr_binaries_incompatible",
                    "message": "Owner /opt/steamvr ARM64 runtime incomplete or incompatible: " + "; ".join(bad_rt),
                }
            )
        elif bad_rt_deps:
            owner_steamvr_status = "incompatible"
            owner_gaps.append(
                {
                    "code": "owner_steamvr_dependencies_incompatible",
                    "message": "Owner /opt/steamvr direct DT_NEEDED dependencies missing or incompatible: "
                    + "; ".join(bad_rt_deps),
                }
            )
        elif remap_dest_lk.status != "file":
            owner_steamvr_status = "incompatible"
            owner_gaps.append(
                {
                    "code": "owner_steamvr_missing_remap_destination",
                    "message": f"Owner /opt/steamvr is present but /{REMAP_DEST_PATH} status={remap_dest_lk.status}",
                }
            )
        else:
            owner_steamvr_status = "present_aarch64"

    # Controller remapping symlink check (FOSS symlink vs owner destination)
    rm_layer, rm_target, rm_kind = root.lstat_link_raw(REMAP_LINK_PATH)
    remap_report: dict[str, Any] = {
        "symlink_path": f"/{REMAP_LINK_PATH}",
        "expected_target": contract.EXPECTED_REMAPPING_SYMLINK_TARGET,
        "symlink_kind": rm_kind,
        "symlink_target": rm_target,
        "symlink_layer": rm_layer,
        "destination_status": remap_dest_lk.status,
        "frame_controller_remap_merged": None,
    }
    remap_frame_ready = False
    if rm_kind != "symlink" or rm_target != contract.EXPECTED_REMAPPING_SYMLINK_TARGET:
        remap_report["status"] = "symlink_missing_or_wrong"
        foss_errors.append(
            {
                "code": "controller_remap_symlink_invalid",
                "message": f"/{REMAP_LINK_PATH} expected symlink -> {contract.EXPECTED_REMAPPING_SYMLINK_TARGET} "
                f"(got kind={rm_kind}, target={rm_target!r})",
            }
        )
    elif remap_dest_lk.status != "file":
        if owner_steamvr_status in ("absent_owner_prerequisite", "directory_decoy"):
            remap_report["status"] = "missing_remap_destination_owner_steamvr"
            owner_gaps.append(
                {
                    "code": "controller_remap_destination_absent",
                    "message": f"Controller remapping symlink is valid, but owner destination /{REMAP_DEST_PATH} "
                    f"is absent ({remap_dest_lk.status}).",
                }
            )
        else:
            remap_report["status"] = "missing_remap_destination_in_steamvr"
    else:
        dest_doc, dest_errs = _read_json_vpath(REMAP_DEST_PATH, REMAP_DEST_PATH)
        if dest_errs or not isinstance(dest_doc, dict):
            remap_report["status"] = "destination_invalid_json"
            owner_gaps.append(
                {
                    "code": "controller_remap_destination_invalid",
                    "message": "; ".join(dest_errs) or f"/{REMAP_DEST_PATH} is not a JSON object",
                }
            )
            if owner_steamvr_status == "present_aarch64":
                owner_steamvr_status = "incompatible"
        elif not isinstance(ctrl_prof, dict):
            remap_report["status"] = "controller_profile_unavailable"
            owner_gaps.append(
                {
                    "code": "controller_remap_profile_unavailable",
                    "message": f"Cannot validate /{REMAP_DEST_PATH} without a valid pico4_controller_profile.json.",
                }
            )
        else:
            col = contract.validate_remapping_collection(ctrl_prof, dest_doc)
            remap_report["layout_count"] = col["layout_count"]
            remap_report["controller_types"] = col["controller_types"]
            remap_report["schema_errors"] = col["errors"]
            remap_report["frame_errors"] = col["frame_errors"]
            if not col["valid_schema"]:
                remap_report["status"] = "destination_invalid_schema"
                remap_report["frame_controller_remap_merged"] = False
                owner_gaps.append(
                    {
                        "code": "controller_remap_destination_invalid",
                        "message": f"/{REMAP_DEST_PATH} failed multi-layout schema check: "
                        + "; ".join(col["errors"]),
                    }
                )
                if owner_steamvr_status == "present_aarch64":
                    owner_steamvr_status = "incompatible"
            elif not col["frame_controller_found"]:
                remap_report["status"] = "resolved_valid_layouts_missing_frame_merge"
                remap_report["frame_controller_remap_merged"] = False
                owner_gaps.append(
                    {
                        "code": "frame_controller_remap_not_merged",
                        "message": f"/{REMAP_DEST_PATH} has valid layouts[] ({col['layout_count']} layout(s)) "
                        "but no 'frame_controller' layout; merge /usr/share/pico4/frame-controller-remapping.json "
                        "for Steam Frame controller bindings.",
                    }
                )
            elif not col["frame_controller_valid"]:
                remap_report["status"] = "destination_invalid_frame_remapping"
                remap_report["frame_controller_remap_merged"] = False
                owner_gaps.append(
                    {
                        "code": "controller_remap_frame_invalid",
                        "message": f"/{REMAP_DEST_PATH} contains an invalid 'frame_controller' layout: "
                        + "; ".join(col["frame_errors"]),
                    }
                )
                if owner_steamvr_status == "present_aarch64":
                    owner_steamvr_status = "incompatible"
            else:
                remap_report["status"] = "resolved_valid_layouts_with_frame_merge"
                remap_report["frame_controller_remap_merged"] = True
                remap_frame_ready = True

    # 5. Nested Gamescope (--backend openvr) + ARM64 graphics-capable userspace
    gs_info = _inspect_binary_entry(
        root, "usr/bin/gamescope", expect_shared_object=False, parse_dynamic=True, require_executable=True
    )
    gamescope_report: dict[str, Any] = {
        "path": "/usr/bin/gamescope",
        "status": gs_info["status"],
        "layer": gs_info.get("layer"),
        "machine": gs_info.get("machine"),
        "mode": gs_info.get("mode"),
        "openvr_backend_markers": {},
        "openvr_backend_supported": False,
    }
    if gs_info["status"] != "ok_aarch64":
        foss_errors.append(
            {
                "code": f"gamescope_{gs_info['status']}",
                "message": f"/usr/bin/gamescope: {gs_info.get('detail') or gs_info['status']}",
            }
        )
    else:
        gs_bytes, _, _ = root.read_bytes("usr/bin/gamescope", max_bytes=MAX_INSPECT_ELF_BYTES)
        assert gs_bytes is not None
        markers = {m.decode("ascii"): (m in gs_bytes) for m in GAMESCOPE_OPENVR_MARKERS}
        gamescope_report["openvr_backend_markers"] = markers
        gamescope_report["openvr_backend_supported"] = all(markers.values())
        if not gamescope_report["openvr_backend_supported"]:
            missing_m = [k for k, v in markers.items() if not v]
            gamescope_report["status"] = "missing_openvr_backend"
            foss_errors.append(
                {
                    "code": "gamescope_missing_openvr_backend",
                    "message": "/usr/bin/gamescope is AArch64 ELF but lacks OpenVR backend markers: "
                    + ", ".join(missing_m),
                }
            )

    xwayland_info = _inspect_binary_entry(root, "usr/bin/Xwayland", require_executable=True)
    if xwayland_info["status"] != "ok_aarch64":
        foss_errors.append(
            {
                "code": f"xwayland_{xwayland_info['status']}",
                "message": f"/usr/bin/Xwayland: {xwayland_info.get('detail') or xwayland_info['status']}",
            }
        )

    graphics_lib_checks: dict[str, dict[str, Any]] = {}
    for soname in REQUIRED_GRAPHICS_SONAMES:
        lk = _find_library_in_root(root, soname)
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = _inspect_binary_entry(root, lk.resolved_vpath, expect_shared_object=True)
            graphics_lib_checks[soname] = {
                "status": lib_elf["status"],
                "resolved_vpath": f"/{lk.resolved_vpath}",
                "layer": lk.layer,
                "machine": lib_elf.get("machine"),
            }
            if lib_elf["status"] != "ok_aarch64":
                foss_errors.append(
                    {
                        "code": f"graphics_dep_{lib_elf['status']}",
                        "message": f"Nested compositor dependency {soname} at /{lk.resolved_vpath}: "
                        f"{lib_elf.get('detail') or lib_elf['status']}",
                    }
                )
        else:
            graphics_lib_checks[soname] = {"status": lk.status, "detail": lk.detail}
            foss_errors.append(
                {
                    "code": f"graphics_dep_{lk.status}",
                    "message": f"Nested compositor dependency {soname}: {lk.detail or lk.status}",
                }
            )

    # Check sdl2-compat -> libSDL3.so.0 runtime dlopen requirement!
    sdl3_lk = _find_library_in_root(root, "libSDL3.so.0")
    sdl3_status = "missing"
    if sdl3_lk.status == "file" and sdl3_lk.resolved_vpath is not None:
        sdl3_elf = _inspect_binary_entry(root, sdl3_lk.resolved_vpath, expect_shared_object=True)
        sdl3_status = sdl3_elf["status"]
    else:
        sdl3_status = sdl3_lk.status
    graphics_lib_checks["libSDL3.so.0"] = {"status": sdl3_status, "note": "dlopened by sdl2-compat"}
    sdl2_ok = graphics_lib_checks.get("libSDL2-2.0.so.0", {}).get("status") == "ok_aarch64"
    if sdl2_ok and sdl3_status != "ok_aarch64":
        # Inspect libSDL2-2.0.so.0 bytes to see if it is sdl2-compat referencing libSDL3.so.0
        sdl2_vpath = graphics_lib_checks["libSDL2-2.0.so.0"]["resolved_vpath"].lstrip("/")
        sdl2_raw, _, _ = root.read_bytes(sdl2_vpath, max_bytes=MAX_INSPECT_ELF_BYTES)
        if sdl2_raw is not None and b"libSDL3.so.0" in sdl2_raw:
            foss_errors.append(
                {
                    "code": "sdl2_compat_missing_libSDL3",
                    "message": "libSDL2-2.0.so.0 is sdl2-compat and dlopens libSDL3.so.0 at startup, "
                    f"but libSDL3.so.0 status={sdl3_status} (gamescope aborts without sdl3).",
                }
            )

    # Vulkan ICD check (distinguish absent vs empty icd.d decoy vs wrong-arch/unsafe ICD .so)
    icd_dir_lk = root.resolve("usr/share/vulkan/icd.d")
    icd_report: dict[str, Any] = {
        "icd_dir_status": icd_dir_lk.status,
        "valid_aarch64_icds": [],
        "icd_errors": [],
    }
    if icd_dir_lk.status != "dir":
        foss_errors.append(
            {
                "code": f"vulkan_icd_dir_{icd_dir_lk.status}",
                "message": f"/usr/share/vulkan/icd.d missing or invalid ({icd_dir_lk.status})",
            }
        )
    else:
        json_names = [n for n in root.list_merged_dir("usr/share/vulkan/icd.d") if n.endswith(".json")]
        if not json_names:
            icd_report["icd_dir_status"] = "directory_decoy"
            foss_errors.append(
                {
                    "code": "vulkan_icd_directory_decoy",
                    "message": "/usr/share/vulkan/icd.d exists as an empty directory decoy (no Vulkan ICD JSON).",
                }
            )
        else:
            unsafe_vk_statuses: list[str] = []
            for jname in json_names:
                vk_jvpath = f"usr/share/vulkan/icd.d/{jname}"
                vk_jlk = root.resolve(vk_jvpath)
                if vk_jlk.status in _UNSAFE_PATH_STATUSES:
                    unsafe_vk_statuses.append(vk_jlk.status)
                    icd_report["icd_errors"].append(f"{jname}: unsafe symlink ({vk_jlk.status})")
                    continue
                jdoc, jerrs = _read_json_vpath(vk_jvpath, jname)
                if jerrs or not isinstance(jdoc, dict) or not isinstance(jdoc.get("ICD"), dict):
                    icd_report["icd_errors"].append(f"{jname}: malformed Vulkan ICD JSON")
                    continue
                pkind, norm_or_reason = _validate_icd_library_path(jdoc["ICD"].get("library_path"))
                if pkind == "malformed":
                    icd_report["icd_errors"].append(f"{jname}: {norm_or_reason}")
                    continue
                if pkind == "unsafe":
                    unsafe_vk_statuses.append("unsafe_path")
                    icd_report["icd_errors"].append(f"{jname}: {norm_or_reason}")
                    continue
                lib_path = str(jdoc["ICD"]["library_path"])
                if pkind == "ok_abs":
                    lib_res = _inspect_binary_entry(root, norm_or_reason, expect_shared_object=True)
                else:
                    lk = _find_library_in_root(root, norm_or_reason)
                    lib_res = (
                        _inspect_binary_entry(root, lk.resolved_vpath, expect_shared_object=True)
                        if lk.status == "file" and lk.resolved_vpath
                        else {"status": _lookup_status(lk), "detail": lk.detail}
                    )
                if lib_res["status"] in _UNSAFE_PATH_STATUSES:
                    unsafe_vk_statuses.append(lib_res["status"])
                    icd_report["icd_errors"].append(f"{jname}: unsafe library symlink ({lib_res['status']})")
                    continue
                if lib_res["status"] == "ok_aarch64":
                    icd_report["valid_aarch64_icds"].append(
                        {
                            "manifest": f"/usr/share/vulkan/icd.d/{jname}",
                            "library_path": lib_path,
                            "api_version": jdoc["ICD"].get("api_version"),
                        }
                    )
                else:
                    icd_report["icd_errors"].append(
                        f"{jname} -> {norm_or_reason}: {lib_res.get('detail') or lib_res['status']}"
                    )
            if unsafe_vk_statuses:
                worst_vk = _pick_highest_severity(unsafe_vk_statuses)
                icd_report["icd_dir_status"] = worst_vk
                foss_errors.append(
                    {
                        "code": "vulkan_icd_unsafe_path" if worst_vk == "unsafe_path" else f"vulkan_icd_{worst_vk}",
                        "message": "Unsafe manifest or library path in /usr/share/vulkan/icd.d: "
                        + "; ".join(icd_report["icd_errors"]),
                    }
                )
            elif not icd_report["valid_aarch64_icds"]:
                foss_errors.append(
                    {
                        "code": "vulkan_icd_no_valid_aarch64",
                        "message": "No valid ARM64 Vulkan ICD found: " + "; ".join(icd_report["icd_errors"]),
                    }
                )

    # 5b. Dynamic OpenGL/EGL/GLX/GLVND, GBM, and Mesa Zink/Gallium providers
    # Targets verified modern ARM64 deckard-mesa-linux-aarch64 26.3 + libglvnd 1.7.0:
    #   - GLVND dispatchers (libEGL, libGLESv2, libOpenGL, libGL, libGLdispatch, libGLX)
    #     plus libwayland-egl, libxcb-glx, and libgbm.
    #   - GLVND EGL vendor JSON (file_format_version 1.0.x, ICD.library_path -> libEGL_mesa.so.0)
    #     and GLVND GLX vendor provider (libGLX_mesa.so.0).
    #   - Modern Mesa 26.3 directly links libgallium-*.so from libEGL_mesa.so.0, libGLX_mesa.so.0,
    #     and split /usr/lib/gbm/dri_gbm.so (no /usr/lib/dri/zink_dri.so or libdril_dri.so required);
    #     also supports built-in Gallium libgbm.so.1, conservatively leaves unsupported pre-split
    #     non-Gallium GBM layouts unverified/blocked, and rejects copied/hardlinked DRIL stubs.
    #   - Direct DT_NEEDED of providers and every linked libgallium-*.so (e.g. libsensors.so.5) are
    #     verified statically within MAX_INSPECT_ELF_BYTES (64 MiB) without executing files.
    elf_cache: dict[tuple[str, bool], dict[str, Any]] = {}

    def _cached_so_inspect(vpath: str, *, parse_dynamic: bool = False) -> dict[str, Any]:
        key = (vpath, parse_dynamic)
        if key not in elf_cache:
            if not parse_dynamic and (vpath, True) in elf_cache:
                return elf_cache[(vpath, True)]
            elf_cache[key] = _inspect_binary_entry(
                root, vpath, expect_shared_object=True, parse_dynamic=parse_dynamic
            )
        return elf_cache[key]

    def _resolve_so_lookup(
        lk: VirtualLookup, *, parse_dynamic: bool = True
    ) -> tuple[dict[str, Any] | None, str, str | None, str | None, str | None]:
        if lk.status == "file" and lk.resolved_vpath is not None:
            lib_elf = _cached_so_inspect(lk.resolved_vpath, parse_dynamic=parse_dynamic)
            return lib_elf, lib_elf["status"], lk.resolved_vpath, lk.layer, lib_elf.get("detail")
        st_code = _lookup_status(lk)
        detail = None if st_code in _UNSAFE_PATH_STATUSES else lk.detail
        return None, st_code, None, lk.layer, detail

    def _check_direct_dt_needed(
        owner_label: str,
        owner_vpath: str,
        owner_elf: dict[str, Any],
        error_prefix: str,
    ) -> tuple[dict[str, dict[str, Any]], list[str]]:
        deps_report: dict[str, dict[str, Any]] = {}
        bad_statuses: list[str] = []
        rpath_prefixes = _expand_elf_rpaths(owner_elf.get("dt_rpaths") or [], owner_vpath)
        for dep in owner_elf.get("dt_needed") or []:
            dlk = _find_library_in_root(root, dep, extra_prefixes=rpath_prefixes)
            delf, dst, dvpath, dlayer, ddetail = _resolve_so_lookup(
                dlk, parse_dynamic=_is_gallium_soname(dep)
            )
            if dst == "ok_aarch64" and delf is not None and dvpath is not None:
                deps_report[dep] = {
                    "status": dst,
                    "resolved_vpath": f"/{dvpath}",
                    "layer": dlayer,
                    "machine": delf.get("machine"),
                }
            else:
                bad_statuses.append(dst)
                dep_entry: dict[str, Any] = {"status": dst}
                if dvpath is not None:
                    dep_entry["resolved_vpath"] = f"/{dvpath}"
                    dep_entry["layer"] = dlayer
                if delf is not None and delf.get("machine") is not None:
                    dep_entry["machine"] = delf.get("machine")
                if ddetail is not None:
                    dep_entry["detail"] = ddetail
                deps_report[dep] = dep_entry
                loc = f" at /{dvpath}" if dvpath is not None else ""
                reason = ddetail or dst
                foss_errors.append(
                    {
                        "code": f"{error_prefix}_{dst}",
                        "message": f"{owner_label} dependency {dep}{loc}: {reason}",
                    }
                )
        return deps_report, bad_statuses

    # Gate 1: GLVND / Wayland-EGL / XCB-GLX / GBM dispatch & client libraries
    dispatch_lib_checks: dict[str, dict[str, Any]] = {}
    libgbm_elf: dict[str, Any] | None = None
    libgbm_vpath: str | None = None
    libgbm_dep_bads: list[str] = []
    for soname in REQUIRED_EGL_GLX_DISPATCH_SONAMES:
        lk = _find_library_in_root(root, soname)
        lib_elf, st_code, rvpath, rlayer, rdetail = _resolve_so_lookup(lk, parse_dynamic=True)
        if st_code == "ok_aarch64" and lib_elf is not None and rvpath is not None:
            deps_rep, dep_bads = _check_direct_dt_needed(soname, rvpath, lib_elf, "glvnd_dispatch_dep")
            entry: dict[str, Any] = {
                "status": "ok_aarch64" if not dep_bads else f"dep_{_pick_highest_severity(dep_bads)}",
                "elf_status": "ok_aarch64",
                "resolved_vpath": f"/{rvpath}",
                "layer": rlayer,
                "machine": lib_elf.get("machine"),
                "dependencies": deps_rep,
            }
            if soname == "libgbm.so.1":
                libgbm_elf = lib_elf
                libgbm_vpath = rvpath
                libgbm_dep_bads = dep_bads
            dispatch_lib_checks[soname] = entry
        else:
            bad_entry: dict[str, Any] = {"status": st_code}
            if rvpath is not None:
                bad_entry["resolved_vpath"] = f"/{rvpath}"
                bad_entry["layer"] = rlayer
            if lib_elf is not None and lib_elf.get("machine") is not None:
                bad_entry["machine"] = lib_elf.get("machine")
            if rdetail is not None:
                bad_entry["detail"] = rdetail
            dispatch_lib_checks[soname] = bad_entry
            loc = f" at /{rvpath}" if rvpath is not None else ""
            foss_errors.append(
                {
                    "code": f"glvnd_dispatch_{st_code}",
                    "message": f"EGL/GLX/GBM dispatch library {soname}{loc}: {rdetail or st_code}",
                }
            )

    # Gate 2: GLVND EGL vendor manifests (/etc/glvnd/egl_vendor.d, /usr/share/glvnd/egl_vendor.d) + Mesa EGL providers
    egl_dir_statuses: dict[str, str] = {}
    egl_json_vpaths: list[tuple[str, str]] = []
    seen_egl_jnames: set[str] = set()
    bad_egl_dir_status: str | None = None
    unsafe_egl_dir_status: str | None = None
    for ed in EGL_VENDOR_SEARCH_DIRS:
        dlk = root.resolve(ed)
        egl_dir_statuses[f"/{ed}"] = dlk.status
        if dlk.status == "dir":
            for jname in root.list_merged_dir(ed):
                if jname.endswith(".json") and jname not in seen_egl_jnames:
                    seen_egl_jnames.add(jname)
                    egl_json_vpaths.append((f"{ed}/{jname}", jname))
        elif dlk.status in _UNSAFE_PATH_STATUSES:
            if unsafe_egl_dir_status is None:
                unsafe_egl_dir_status = dlk.status
        elif dlk.status != "missing" and bad_egl_dir_status is None:
            bad_egl_dir_status = dlk.status

    egl_vendor_report: dict[str, Any] = {
        "search_dirs": egl_dir_statuses,
        "status": "missing",
        "valid_aarch64_providers": [],
        "valid_mesa_aarch64_providers": [],
        "errors": [],
    }
    mesa_egl_providers: list[tuple[str, str, dict[str, Any], dict[str, Any]]] = []
    unsafe_egl_statuses: list[str] = []

    if unsafe_egl_dir_status is not None:
        egl_vendor_report["status"] = unsafe_egl_dir_status
        foss_errors.append(
            {
                "code": f"egl_vendor_dir_{unsafe_egl_dir_status}",
                "message": f"GLVND egl_vendor.d has unsafe symlink ({unsafe_egl_dir_status})",
            }
        )
    elif bad_egl_dir_status is not None and not any(v == "dir" for v in egl_dir_statuses.values()):
        egl_vendor_report["status"] = bad_egl_dir_status
        foss_errors.append(
            {
                "code": f"egl_vendor_dir_{bad_egl_dir_status}",
                "message": f"GLVND egl_vendor.d invalid ({bad_egl_dir_status})",
            }
        )
    elif not any(v == "dir" for v in egl_dir_statuses.values()):
        egl_vendor_report["status"] = "missing"
        foss_errors.append(
            {
                "code": "egl_vendor_dir_missing",
                "message": "No GLVND egl_vendor.d directory found (/etc/glvnd/egl_vendor.d or /usr/share/glvnd/egl_vendor.d)",
            }
        )
    elif not egl_json_vpaths:
        egl_vendor_report["status"] = "directory_decoy"
        foss_errors.append(
            {
                "code": "egl_vendor_directory_decoy",
                "message": "GLVND egl_vendor.d exists as an empty directory decoy (no EGL vendor JSON).",
            }
        )
    else:
        mesa_candidate_failures: list[str] = []
        other_vendor_failures: list[str] = []
        mesa_egl_dep_bad_statuses: list[str] = []

        for jvpath, jname in egl_json_vpaths:
            jname_is_mesa = "mesa" in jname.lower()
            jlk = root.resolve(jvpath)
            if jlk.status in _UNSAFE_PATH_STATUSES:
                unsafe_egl_statuses.append(jlk.status)
                egl_vendor_report["errors"].append(f"/{jvpath}: unsafe symlink ({jlk.status})")
                continue
            if jlk.status != "file":
                jst = _lookup_status(jlk)
                (mesa_candidate_failures if jname_is_mesa else other_vendor_failures).append(jst)
                egl_vendor_report["errors"].append(f"/{jvpath}: invalid manifest entry ({jst})")
                continue
            jdoc, jerrs = _read_json_vpath(jvpath, jname)
            if (
                jerrs
                or not isinstance(jdoc, dict)
                or not _is_supported_glvnd_egl_format_version(jdoc.get("file_format_version"))
                or not isinstance(jdoc.get("ICD"), dict)
            ):
                (mesa_candidate_failures if jname_is_mesa else other_vendor_failures).append("malformed_json")
                egl_vendor_report["errors"].append(
                    f"/{jvpath}: malformed GLVND EGL vendor JSON (requires file_format_version 1.0.x and ICD object)"
                )
                continue
            path_kind, norm_or_reason = _validate_icd_library_path(jdoc["ICD"].get("library_path"))
            if path_kind == "malformed":
                (mesa_candidate_failures if jname_is_mesa else other_vendor_failures).append("malformed_json")
                egl_vendor_report["errors"].append(f"/{jvpath}: {norm_or_reason}")
                continue
            if path_kind == "unsafe":
                unsafe_egl_statuses.append("unsafe_path")
                egl_vendor_report["errors"].append(f"/{jvpath}: {norm_or_reason}")
                continue

            raw_lib_path = str(jdoc["ICD"]["library_path"])
            lib_lk = (
                root.resolve(norm_or_reason)
                if path_kind == "ok_abs"
                else _find_library_in_root(root, norm_or_reason)
            )
            lib_elf, lib_status, resolved_vpath, resolved_layer, lib_detail = _resolve_so_lookup(
                lib_lk, parse_dynamic=True
            )
            if lib_status in _UNSAFE_PATH_STATUSES:
                unsafe_egl_statuses.append(lib_status)
                egl_vendor_report["errors"].append(
                    f"/{jvpath}: library path resolved to unsafe symlink ({lib_status})"
                )
                continue

            req_base = Path(norm_or_reason).name
            if lib_status == "ok_aarch64" and lib_elf is not None and resolved_vpath is not None:
                gallium_needed = [s for s in (lib_elf.get("dt_needed") or []) if _is_gallium_soname(s)]
                res_base = Path(resolved_vpath).name
                is_mesa_provider = (
                    req_base.startswith("libEGL_mesa.so")
                    or res_base.startswith("libEGL_mesa.so")
                    or bool(gallium_needed)
                )
                prov_entry: dict[str, Any] = {
                    "manifest": f"/{jvpath}",
                    "file_format_version": jdoc["file_format_version"],
                    "library_path": raw_lib_path,
                    "resolved_vpath": f"/{resolved_vpath}",
                    "layer": resolved_layer,
                    "is_mesa_provider": is_mesa_provider,
                    "gallium_needed": gallium_needed,
                }
                egl_vendor_report["valid_aarch64_providers"].append(prov_entry)
                if is_mesa_provider:
                    deps_rep, dep_bads = _check_direct_dt_needed(
                        req_base, resolved_vpath, lib_elf, "mesa_egl_dep"
                    )
                    prov_entry["dependencies"] = deps_rep
                    prov_entry["status"] = (
                        "ok_aarch64" if not dep_bads else f"dep_{_pick_highest_severity(dep_bads)}"
                    )
                    mesa_egl_dep_bad_statuses.extend(dep_bads)
                    egl_vendor_report["valid_mesa_aarch64_providers"].append(prov_entry)
                    mesa_egl_providers.append((jname, resolved_vpath, lib_elf, prov_entry))
            else:
                is_mesa_cand = req_base.startswith("libEGL_mesa.so") or jname_is_mesa
                (mesa_candidate_failures if is_mesa_cand else other_vendor_failures).append(lib_status)
                egl_vendor_report["errors"].append(
                    f"/{jvpath} -> {norm_or_reason}: {lib_detail or lib_status}"
                )

        if unsafe_egl_statuses:
            worst_unsafe = _pick_highest_severity(unsafe_egl_statuses)
            egl_vendor_report["status"] = worst_unsafe
            foss_errors.append(
                {
                    "code": "egl_vendor_unsafe_path" if worst_unsafe == "unsafe_path" else f"egl_vendor_{worst_unsafe}",
                    "message": "Unsafe manifest or library path in GLVND egl_vendor.d: "
                    + "; ".join(egl_vendor_report["errors"]),
                }
            )
        if not mesa_egl_providers:
            if mesa_candidate_failures:
                chosen_fail = _pick_highest_severity(mesa_candidate_failures)
            elif other_vendor_failures:
                chosen_fail = _pick_highest_severity(other_vendor_failures)
            else:
                chosen_fail = "no_valid_mesa_aarch64"
            if not unsafe_egl_statuses:
                egl_vendor_report["status"] = chosen_fail
            if chosen_fail == "malformed_json":
                err_code = "egl_vendor_malformed_json"
            elif chosen_fail == "no_valid_mesa_aarch64":
                err_code = "egl_vendor_no_valid_mesa_aarch64"
            else:
                err_code = f"mesa_egl_{chosen_fail}"
            foss_errors.append(
                {
                    "code": err_code,
                    "message": "No valid ARM64 Mesa EGL vendor provider found in egl_vendor.d"
                    + (": " + "; ".join(egl_vendor_report["errors"]) if egl_vendor_report["errors"] else ""),
                }
            )
        elif not unsafe_egl_statuses:
            if mesa_egl_dep_bad_statuses:
                egl_vendor_report["status"] = f"dep_{_pick_highest_severity(mesa_egl_dep_bad_statuses)}"
            else:
                egl_vendor_report["status"] = "ok_aarch64"

    # Gate 3: GLVND GLX vendor provider (libGLX_mesa.so.0, dlopened by libGLX.so.0)
    glx_lk = _find_library_in_root(root, "libGLX_mesa.so.0")
    glx_elf, glx_status, glx_vpath, glx_layer, glx_detail = _resolve_so_lookup(glx_lk, parse_dynamic=True)
    mesa_glx_elf: dict[str, Any] | None = None
    mesa_glx_vpath: str | None = None
    if glx_status == "ok_aarch64" and glx_elf is not None and glx_vpath is not None:
        glx_gallium = [s for s in (glx_elf.get("dt_needed") or []) if _is_gallium_soname(s)]
        glx_deps, glx_dep_bads = _check_direct_dt_needed("libGLX_mesa.so.0", glx_vpath, glx_elf, "mesa_glx_dep")
        mesa_glx_elf = glx_elf
        mesa_glx_vpath = glx_vpath
        glx_mesa_report: dict[str, Any] = {
            "soname": "libGLX_mesa.so.0",
            "status": "ok_aarch64" if not glx_dep_bads else f"dep_{_pick_highest_severity(glx_dep_bads)}",
            "elf_status": "ok_aarch64",
            "resolved_vpath": f"/{glx_vpath}",
            "layer": glx_layer,
            "machine": glx_elf.get("machine"),
            "gallium_needed": glx_gallium,
            "dependencies": glx_deps,
        }
    else:
        glx_mesa_report = {"soname": "libGLX_mesa.so.0", "status": glx_status, "gallium_needed": []}
        if glx_vpath is not None:
            glx_mesa_report["resolved_vpath"] = f"/{glx_vpath}"
            glx_mesa_report["layer"] = glx_layer
        if glx_elf is not None and glx_elf.get("machine") is not None:
            glx_mesa_report["machine"] = glx_elf.get("machine")
        if glx_detail is not None:
            glx_mesa_report["detail"] = glx_detail
        loc = f" at /{glx_vpath}" if glx_vpath is not None else ""
        foss_errors.append(
            {
                "code": f"mesa_glx_{glx_status}",
                "message": f"GLVND Mesa GLX provider libGLX_mesa.so.0{loc}: {glx_detail or glx_status}",
            }
        )

    # Gate 4: GBM backend (split /usr/lib/gbm/dri_gbm.so plugin OR built-in Gallium libgbm.so.1;
    # unsupported pre-split non-Gallium GBM layouts remain conservatively unverified/blocked)
    dri_gbm_lk = _find_file_in_dirs(root, GBM_BACKEND_SEARCH_DIRS, "dri_gbm.so")
    gbm_backend_elf: dict[str, Any] | None = None
    gbm_backend_vpath: str | None = None
    if dri_gbm_lk.status != "missing":
        dg_elf, dg_status, dg_vpath, dg_layer, dg_detail = _resolve_so_lookup(dri_gbm_lk, parse_dynamic=True)
        if dg_status == "ok_aarch64" and dg_elf is not None and dg_vpath is not None:
            dg_gallium = [s for s in (dg_elf.get("dt_needed") or []) if _is_gallium_soname(s)]
            dg_deps, dg_dep_bads = _check_direct_dt_needed("dri_gbm.so", dg_vpath, dg_elf, "gbm_dri_plugin_dep")
            gbm_backend_elf = dg_elf
            gbm_backend_vpath = dg_vpath
            gbm_backend_report: dict[str, Any] = {
                "mode": "split_dri_gbm_plugin",
                "status": "ok_aarch64" if not dg_dep_bads else f"dep_{_pick_highest_severity(dg_dep_bads)}",
                "elf_status": "ok_aarch64",
                "resolved_vpath": f"/{dg_vpath}",
                "layer": dg_layer,
                "machine": dg_elf.get("machine"),
                "gallium_needed": dg_gallium,
                "dependencies": dg_deps,
            }
        else:
            gbm_backend_report = {
                "mode": "split_dri_gbm_plugin",
                "status": dg_status,
                "gallium_needed": [],
            }
            if dg_vpath is not None:
                gbm_backend_report["resolved_vpath"] = f"/{dg_vpath}"
                gbm_backend_report["layer"] = dg_layer
            if dg_elf is not None and dg_elf.get("machine") is not None:
                gbm_backend_report["machine"] = dg_elf.get("machine")
            if dg_detail is not None:
                gbm_backend_report["detail"] = dg_detail
            loc = f" at /{dg_vpath}" if dg_vpath is not None else ""
            foss_errors.append(
                {
                    "code": f"gbm_dri_plugin_{dg_status}",
                    "message": f"Split GBM DRI plugin dri_gbm.so{loc}: {dg_detail or dg_status}",
                }
            )
    else:
        libgbm_gallium = (
            [s for s in (libgbm_elf.get("dt_needed") or []) if _is_gallium_soname(s)]
            if libgbm_elf is not None
            else []
        )
        if libgbm_elf is not None and libgbm_vpath is not None and libgbm_gallium:
            gbm_backend_elf = libgbm_elf
            gbm_backend_vpath = libgbm_vpath
            gbm_backend_report = {
                "mode": "builtin_gallium",
                "status": "ok_aarch64" if not libgbm_dep_bads else f"dep_{_pick_highest_severity(libgbm_dep_bads)}",
                "elf_status": "ok_aarch64",
                "resolved_vpath": f"/{libgbm_vpath}",
                "layer": dispatch_lib_checks["libgbm.so.1"].get("layer"),
                "machine": libgbm_elf.get("machine"),
                "gallium_needed": libgbm_gallium,
            }
        else:
            gbm_backend_report = {
                "mode": "missing",
                "status": "missing",
                "detail": "Split GBM plugin /usr/lib/gbm/dri_gbm.so missing and libgbm.so.1 does not directly link libgallium-*.so",
                "gallium_needed": [],
            }
            foss_errors.append(
                {
                    "code": "gbm_dri_plugin_missing",
                    "message": "Split GBM DRI plugin /usr/lib/gbm/dri_gbm.so is missing and libgbm.so.1 does not directly link libgallium-*.so.",
                }
            )

    # Gate 5: Direct-linked Mesa Gallium DSO dependencies across EVERY qualifying provider
    # (including all valid Mesa EGL manifests, GLX Mesa, and GBM backend), plus legacy DRI fallback
    # guard that rejects copied/hardlinked/hollow DRIL stubs.
    gallium_lib_reports: dict[str, dict[str, Any]] = {}

    def _inspect_gallium_soname(gsoname: str, provider_vpath: str, provider_elf: dict[str, Any]) -> bool:
        if gsoname in gallium_lib_reports:
            return bool(gallium_lib_reports[gsoname].get("ok"))
        rpath_prefixes = _expand_elf_rpaths(provider_elf.get("dt_rpaths") or [], provider_vpath)
        glk = _find_library_in_root(root, gsoname, extra_prefixes=rpath_prefixes)
        gelf, gstatus, gvpath, glayer, gdetail = _resolve_so_lookup(glk, parse_dynamic=True)
        if gstatus == "ok_aarch64" and gelf is not None and gvpath is not None:
            gdeps, gdep_bads = _check_direct_dt_needed(gsoname, gvpath, gelf, "mesa_gallium_dep")
            gok = len(gdep_bads) == 0
            gallium_lib_reports[gsoname] = {
                "status": "ok_aarch64" if gok else f"dep_{_pick_highest_severity(gdep_bads)}",
                "elf_status": "ok_aarch64",
                "ok": gok,
                "resolved_vpath": f"/{gvpath}",
                "layer": glayer,
                "machine": gelf.get("machine"),
                "dependencies": gdeps,
            }
            return gok
        gentry: dict[str, Any] = {"status": gstatus, "ok": False}
        if gvpath is not None:
            gentry["resolved_vpath"] = f"/{gvpath}"
            gentry["layer"] = glayer
        if gelf is not None and gelf.get("machine") is not None:
            gentry["machine"] = gelf.get("machine")
        if gdetail is not None:
            gentry["detail"] = gdetail
        gallium_lib_reports[gsoname] = gentry
        return False

    active_mesa_providers: list[tuple[str, str, dict[str, Any], dict[str, Any] | None]] = []
    for jname, mvpath, melf, mentry in mesa_egl_providers:
        active_mesa_providers.append((f"mesa_egl:{jname}", mvpath, melf, mentry))
    if mesa_glx_elf is not None and mesa_glx_vpath is not None:
        active_mesa_providers.append(("mesa_glx", mesa_glx_vpath, mesa_glx_elf, glx_mesa_report))
    if gbm_backend_elf is not None and gbm_backend_vpath is not None:
        active_mesa_providers.append(("gbm_backend", gbm_backend_vpath, gbm_backend_elf, gbm_backend_report))

    providers_with_gallium: list[str] = []
    providers_without_gallium: list[str] = []
    mesa_egl_gallium_blocked = False
    for pname, pvpath, pelf, prep in active_mesa_providers:
        g_list = [s for s in (pelf.get("dt_needed") or []) if _is_gallium_soname(s)]
        if g_list:
            providers_with_gallium.append(pname)
            prov_gallium_ok = True
            for gs in g_list:
                if not _inspect_gallium_soname(gs, pvpath, pelf):
                    prov_gallium_ok = False
            if not prov_gallium_ok:
                if prep is not None and prep.get("status") == "ok_aarch64":
                    prep["status"] = "gallium_dep_blocked"
                if pname.startswith("mesa_egl:"):
                    mesa_egl_gallium_blocked = True
        else:
            providers_without_gallium.append(pname)

    if mesa_egl_gallium_blocked and egl_vendor_report["status"] == "ok_aarch64":
        egl_vendor_report["status"] = "gallium_dep_blocked"

    all_roles_present = bool(mesa_egl_providers) and (mesa_glx_elf is not None) and (gbm_backend_elf is not None)
    gallium_all_ok = bool(gallium_lib_reports) and all(bool(v.get("ok")) for v in gallium_lib_reports.values())

    zink_backing_report: dict[str, Any] = {
        "mode": "unverified",
        "ready": False,
        "legacy_dri_required": False,
        "providers_with_direct_gallium": providers_with_gallium,
        "providers_without_direct_gallium": providers_without_gallium,
        "legacy_zink_dri": None,
    }

    if all_roles_present and not providers_without_gallium:
        if gallium_all_ok:
            # Verified modern Mesa 26.3 layout: all qualifying EGL, GLX, and GBM providers directly link valid libgallium-*.so
            zink_backing_report["mode"] = "direct_linked_gallium"
            zink_backing_report["ready"] = True
        else:
            zink_backing_report["mode"] = "direct_linked_gallium_blocked"
            zink_backing_report["ready"] = False
        zink_backing_report["legacy_dri_required"] = False
    elif providers_without_gallium:
        if providers_with_gallium:
            zink_backing_report["mode"] = "inconsistent_partial_gallium"
            foss_errors.append(
                {
                    "code": "mesa_zink_provider_unbacked",
                    "message": "Inconsistent Mesa Zink provider linkage: direct libgallium-*.so present on "
                    f"{', '.join(providers_with_gallium)} but absent on {', '.join(providers_without_gallium)}.",
                }
            )
        else:
            # Legacy alternative layout: no provider links libgallium-*.so directly; require real non-stub dri/zink_dri.so
            zink_backing_report["legacy_dri_required"] = True
            zlk = _find_file_in_dirs(root, DRI_SEARCH_DIRS, "zink_dri.so")
            zelf, zstatus, zvpath, zlayer, zdetail = _resolve_so_lookup(zlk, parse_dynamic=True)
            if zstatus == "ok_aarch64" and zelf is not None and zvpath is not None:
                z_needed = list(zelf.get("dt_needed") or [])
                z_gallium = [s for s in z_needed if _is_gallium_soname(s)]
                resolved_base = Path(zvpath).name
                is_dril_or_hollow_stub = (
                    (resolved_base == "libdril_dri.so" and not z_gallium)
                    or (not z_gallium and set(z_needed).issubset(_DRIL_STUB_ONLY_DEPS))
                )
                zentry: dict[str, Any] = {
                    "status": zstatus,
                    "resolved_vpath": f"/{zvpath}",
                    "layer": zlayer,
                    "machine": zelf.get("machine"),
                    "gallium_needed": z_gallium,
                }
                if is_dril_or_hollow_stub:
                    zentry["status"] = "dril_stub_without_gallium"
                    zink_backing_report["mode"] = "dril_stub_without_gallium"
                    zink_backing_report["legacy_zink_dri"] = zentry
                    foss_errors.append(
                        {
                            "code": "mesa_zink_dril_stub_without_gallium",
                            "message": f"/{zvpath} is a hollow or Mesa libdril_dri.so stub (no Gallium, DRM, or Vulkan linkage) "
                            "without direct-linked libgallium-*.so on EGL/GLX/GBM providers.",
                        }
                    )
                else:
                    zdeps, zdep_bads = _check_direct_dt_needed("zink_dri.so", zvpath, zelf, "mesa_zink_dri_dep")
                    zentry["dependencies"] = zdeps
                    zgallium_ok = all(_inspect_gallium_soname(gs, zvpath, zelf) for gs in z_gallium)
                    if zdep_bads or not zgallium_ok:
                        zentry["status"] = (
                            f"dep_{_pick_highest_severity(zdep_bads)}" if zdep_bads else "gallium_dep_blocked"
                        )
                        zink_backing_report["mode"] = "legacy_dri_blocked"
                    elif all_roles_present:
                        zink_backing_report["mode"] = "legacy_dri_zink"
                        zink_backing_report["ready"] = True
                    else:
                        zink_backing_report["mode"] = "missing_providers"
                    zink_backing_report["legacy_zink_dri"] = zentry
            else:
                zentry_bad: dict[str, Any] = {"status": zstatus}
                if zvpath is not None:
                    zentry_bad["resolved_vpath"] = f"/{zvpath}"
                    zentry_bad["layer"] = zlayer
                if zdetail is not None:
                    zentry_bad["detail"] = zdetail
                zink_backing_report["mode"] = "missing" if zstatus == "missing" else "legacy_dri_invalid"
                zink_backing_report["legacy_zink_dri"] = zentry_bad
                foss_errors.append(
                    {
                        "code": "mesa_zink_backend_missing" if zstatus == "missing" else f"mesa_zink_dri_{zstatus}",
                        "message": "Mesa EGL/GLX/GBM providers do not directly link libgallium-*.so and "
                        f"legacy dri/zink_dri.so status={zstatus}.",
                    }
                )
    else:
        zink_backing_report["mode"] = "missing_providers"

    opengl_egl_zink_report: dict[str, Any] = {
        "dispatch_libraries": dispatch_lib_checks,
        "egl_vendor": egl_vendor_report,
        "glx_mesa": glx_mesa_report,
        "gbm_backend": gbm_backend_report,
        "gallium_libraries": gallium_lib_reports,
        "zink_backing": zink_backing_report,
    }

    # 6. Systemd user drop-in & session helpers (read-only)
    dropin_vpath = "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf"
    dropin_bytes, dropin_lk, dropin_err = root.read_bytes(dropin_vpath)
    dropin_report: dict[str, Any] = {
        "path": f"/{dropin_vpath}",
        "status": dropin_lk.status,
        "parsed_env": {},
        "missing_env": [],
    }
    if dropin_bytes is None:
        foss_errors.append(
            {
                "code": f"gamescope_dropin_{dropin_lk.status}",
                "message": f"/{dropin_vpath}: {dropin_err or dropin_lk.status}",
            }
        )
    else:
        parsed_gs = parse_systemd_env_dropin(dropin_bytes.decode("utf-8", errors="replace"))
        parsed_env = parsed_gs["env"]
        dropin_report["parsed_env"] = parsed_env
        if parsed_gs["unsupported_features"]:
            dropin_report["unsupported_features"] = parsed_gs["unsupported_features"]
            foss_errors.append(
                {
                    "code": "gamescope_dropin_unsupported_override",
                    "message": f"/{dropin_vpath}: unsupported or ambiguous systemd syntax ("
                    + ", ".join(parsed_gs["unsupported_features"])
                    + ")",
                }
            )
        missing_env = [
            f"{k}={v}" for k, v in EXPECTED_GAMESCOPE_DROPIN_ENV.items() if parsed_env.get(k) != v
        ]
        dropin_report["missing_env"] = missing_env
        if missing_env:
            foss_errors.append(
                {
                    "code": "gamescope_dropin_env_mismatch",
                    "message": f"/{dropin_vpath} missing required Environment entries: {', '.join(missing_env)}",
                }
            )

    # 6b. FOSS Basalt 6DoF VIO, implicit Vulkan swapchain-usage layer, required executables, and OpenXR conflicts
    basalt_report_raw = inspect_basalt_slam(
        root,
        inspect_binary_entry=_inspect_binary_entry,
        check_direct_dt_needed=_check_direct_dt_needed,
        read_json_vpath=_read_json_vpath,
        foss_errors=foss_errors,
    )
    verified_basalt_so_vpath = basalt_report_raw.get("_canonical_so_vpath")
    verified_vio_config_vpath = basalt_report_raw.get("_canonical_vio_vpath")
    basalt_report = {k: v for k, v in basalt_report_raw.items() if not k.startswith("_")}

    swapchain_layer_report = inspect_swapchain_usage_layer(
        root,
        inspect_binary_entry=_inspect_binary_entry,
        find_library_in_root=_find_library_in_root,
        validate_icd_library_path=_validate_icd_library_path,
        check_direct_dt_needed=_check_direct_dt_needed,
        read_json_vpath=_read_json_vpath,
        foss_errors=foss_errors,
    )
    required_execs_report = inspect_required_executables(
        root,
        max_text_bytes=MAX_INSPECT_TEXT_BYTES,
        foss_errors=foss_errors,
    )
    openxr_conflicts_report = inspect_openxr_and_layer_conflicts(
        root,
        foss_errors=foss_errors,
        foss_warnings=foss_warnings,
    )

    # 7. Active effective SteamVR user config + inert env drop-in (strictly separate from /usr/share/pico4/* templates)
    home_root = (
        TwoLayerRoot(
            base_root=base_root,
            overlay_root=overlay_dir,
            scoped_overlay=("user_config_dir", resolved_user_cfg, user_home_rel),
        )
        if resolved_user_cfg is not None
        else root
    )
    active_user_report = inspect_active_user_handoff(
        root,
        home_root,
        normalize_vpath=_normalize_vpath,
        contract=contract,
        user_config_dir=resolved_user_cfg,
        home_rel=user_home_rel,
        max_text_bytes=MAX_INSPECT_TEXT_BYTES,
        owner_steamvr_present=(owner_steamvr_status == "present_aarch64"),
        verified_basalt_so_vpath=verified_basalt_so_vpath,
        verified_vio_config_vpath=verified_vio_config_vpath,
        owner_gaps=owner_gaps,
        foss_errors=foss_errors,
        foss_warnings=foss_warnings,
    )

    session_units = {
        u: root.resolve(f"usr/lib/systemd/user/{u}").status
        for u in ("gamescope-session.target", "gamescope-session.service", "steamvr.service")
    }
    gamescope_launch = inspect_gamescope_launch_units(
        root, home_rel=user_home_rel, user_config_dir=resolved_user_cfg, max_text_bytes=MAX_INSPECT_TEXT_BYTES
    )
    gamescope_launch_status = gamescope_launch["status"]
    if gamescope_launch_status == "seed_override_forbidden":
        foss_errors.append({
            "code": "gamescope_seed_override_forbidden",
            "message": "The private seed must not define or override gamescope-session.service.",
        })
    elif gamescope_launch["unsafe"]:
        foss_errors.append({
            "code": f"gamescope_service_{gamescope_launch_status}",
            "message": f"Unsafe staged Gamescope service or drop-in path: {gamescope_launch_status}.",
        })
    elif owner_steamvr_status == "present_aarch64" and gamescope_launch_status != "ok":
        owner_gaps.append({
            "code": f"gamescope_service_{gamescope_launch_status}",
            "message": f"Effective gamescope-session.service for the staged nested session: {gamescope_launch_status}.",
        })

    # Final structured status classification
    if not foss_errors:
        foss_status = "ready"
    elif any(
        e["code"].endswith(
            (
                "wrong_elf_arch",
                "wrong_elf_format",
                "wrong_elf_type",
                "not_elf",
                "truncated_elf",
                "invalid_elf_structure",
                "not_executable",
                "empty_file",
                "missing_openvr_backend",
                "escaping_symlink",
                "symlink_loop",
                "unsafe_path",
                "_unsafe",
                "_seed_symlink",
                "_outside_home",
                "directory_decoy",
                "special",
                "unreadable",
            )
        )
        or e["code"]
        in (
            "forbidden_privilege_or_tuning_staged",
            "steamvr_contract_error",
            "sdl2_compat_missing_libSDL3",
            "vulkan_icd_unsafe_path",
            "egl_vendor_unsafe_path",
            "egl_vendor_malformed_json",
            "mesa_zink_dril_stub_without_gallium",
            "mesa_zink_provider_unbacked",
            "basalt_missing_vit_exports",
            "basalt_so_unexpected_target",
            "basalt_vio_config_malformed_json",
            "swapchain_layer_manifest_malformed_json",
            "swapchain_layer_unsafe_path",
            "swapchain_layer_missing_negotiate_export",
            "steam_frame_fdm_implicit_layer_conflict",
            "user_steamvr_dropin_not_inert_env_only",
            "user_seed_dropin_symlink",
            "user_seed_symlinked_parent",
            "user_seed_unit_override_forbidden",
            "user_seed_dropin_dir_invalid",
            "active_openvrpaths_seed_symlink",
            "active_steamvr_settings_seed_symlink",
            "active_openvrpaths_config_outside_home",
            "active_openvrpaths_log_outside_home",
            "gamescope_dropin_unsupported_override",
            "gamescope_seed_override_forbidden",
        )
        for e in foss_errors
    ):
        foss_status = "incompatible"
    else:
        foss_status = "incomplete"

    if foss_status != "ready":
        overall_status = "blocked"
    elif owner_steamvr_status == "present_aarch64":
        if active_user_report["ready_for_owner_bringup"] and remap_frame_ready and gamescope_launch_status == "ok":
            overall_status = "prerequisites-ready-for-owner-bringup"
        else:
            overall_status = "blocked"
    elif owner_steamvr_status == "absent_owner_prerequisite":
        if active_user_report["blocking"]:
            overall_status = "blocked"
        else:
            overall_status = "foss-ready-pending-owner-steamvr"
    else:
        overall_status = "blocked"

    report: dict[str, Any] = {
        "schema_version": 1,
        "scope_boundaries": {
            "offline_prerequisite_only": True,
            "staged_configuration_only": True,
            "live_runtime_proven": False,
            "base_files_executed": False,
            "session_executed": False,
            "hardware_tested": False,
            "tracking_verified": False,
            "host_home_touched": False,
            "user_config_dir_provided": resolved_user_cfg is not None,
            "redacted": redact_paths,
            "max_inspect_elf_bytes": MAX_INSPECT_ELF_BYTES,
            "dependency_inspection_scope": (
                "Static direct DT_NEEDED checks (64 MiB per-ELF cap; pinned Gallium excludes LLVM/Lavapipe) "
                "for driver_monado.so, libbasalt.so, libVkLayer_PICO4_swapchain_usage.so, vrserver, vrcompositor, "
                "GLVND/EGL/GLX/GBM dispatchers, Mesa EGL/GLX/GBM/DRI providers, and every linked libgallium-*.so "
                "library, plus selected core graphics libraries and sdl2-compat->libSDL3.so.0 for gamescope/Xwayland; "
                "targets modern Mesa direct-linked Gallium + split dri_gbm.so (pre-split non-Gallium GBM layouts "
                "remain conservatively unverified); checks staged/offline configuration only and does not execute "
                "binaries, verify full transitive dependency closures, bind symbols, or prove live runtime behavior."
            ),
        },
        "overall_status": overall_status,
        "foss_integration_status": foss_status,
        "owner_steamvr_status": owner_steamvr_status,
        "target_stage_verification": target_manifest_report,
        "template_contracts": template_contracts_report,
        "active_user_config": active_user_report,
        "driver_monado": {
            "binary": {k: v for k, v in drv_info.items() if k != "_raw_bytes_checked"},
            "dependencies": driver_lib_checks,
            "contract_errors": contract_errors,
            "controller_remapping": remap_report,
        },
        "basalt_slam": basalt_report,
        "openxr_and_layer_conflicts": openxr_conflicts_report,
        "owner_steamvr_runtime": {
            "root_status": steamvr_dir_lk.status,
            "vrserver": {k: v for k, v in vrserver_info.items() if k != "_raw_bytes_checked"},
            "vrcompositor": {k: v for k, v in vrcomp_info.items() if k != "_raw_bytes_checked"},
            "dependencies": steamvr_dep_checks,
            "remapping_destination_status": remap_dest_lk.status,
        },
        "nested_compositor_and_graphics": {
            "gamescope": gamescope_report,
            "xwayland": {k: v for k, v in xwayland_info.items() if k != "_raw_bytes_checked"},
            "libraries": graphics_lib_checks,
            "vulkan_icd": icd_report,
            "opengl_egl_zink": opengl_egl_zink_report,
            "swapchain_usage_layer": swapchain_layer_report,
            "optional_swapchain_usage_layer": swapchain_layer_report["status"],
        },
        "systemd_user_session": {
            "gamescope_dropin": dropin_report,
            "displays_turn_off_drm_master": required_execs_report["displays_turn_off_drm_master"]["status"],
            "monado_service_wrapper": required_execs_report["monado_service_wrapper"]["status"],
            "required_executables": required_execs_report,
            "steamvr_env_dropins": active_user_report["steamvr_env_dropins"],
            "gamescope_launch_units": gamescope_launch,
            "base_user_units_observed": session_units,
            "mutual_exclusion_note": (
                "Do not run standalone monado-service concurrently with SteamVR driver_monado; "
                "both require exclusive DRM, SLPI IMU, OV7251 camera, SPI19, and UART1 ownership."
            ),
        },
        "foss_errors": foss_errors,
        "foss_warnings": foss_warnings,
        "owner_prerequisites": owner_gaps,
    }

    if redact_paths:
        pairs = _build_redaction_pairs(
            base_root=base_root,
            target_stage=target_stage,
            user_config_dir=user_config_dir,
        )
        if resolved_user_cfg is not None:
            pairs.append((str(resolved_user_cfg), "<USER_CONFIG_DIR>"))
        return redact_report(report, pairs)
    return report


def _validate_fresh_seed_dir(
    output_dir: Path,
    *,
    protected_roots: list[Path],
) -> Path:
    """Enforce a fresh private empty output dir strictly outside base, stage, live $HOME, and repo."""
    raw_joined = output_dir if output_dir.is_absolute() else (Path(os.getcwd()) / output_dir)
    cur = Path(raw_joined.anchor)
    for part in raw_joined.parts[1:]:
        if part == ".":
            continue
        if part == "..":
            cur = cur.parent
            continue
        cur = cur / part
        if cur.is_symlink():
            raise SessionAuditError(f"seed output_dir must not be or traverse a symlink: {cur}")

    raw_abs = Path(os.path.abspath(os.fspath(raw_joined)))
    for anc in (raw_abs, *raw_abs.parents):
        if anc.is_symlink():
            raise SessionAuditError(f"seed output_dir must not be or traverse a symlink: {anc}")

    resolved = raw_abs.resolve(strict=False)
    if resolved in _FORBIDDEN_SEED_DIRS:
        raise SessionAuditError(f"Refusing broad system directory as seed output_dir: {resolved}")

    # Refuse live $HOME and anything overlapping live user home directories
    for live_home in _collect_live_home_paths():
        if resolved == live_home or resolved.is_relative_to(live_home) or live_home.is_relative_to(resolved):
            raise SessionAuditError("Refusing seed output_dir overlapping live user $HOME")

    # Refuse anything inside the repository tree
    repo_res = REPO_ROOT.resolve()
    if resolved == repo_res or resolved.is_relative_to(repo_res) or repo_res.is_relative_to(resolved):
        raise SessionAuditError("Refusing seed output_dir overlapping repository tree")

    for prot in protected_roots:
        prot_res = prot.resolve()
        if resolved == prot_res or resolved.is_relative_to(prot_res) or prot_res.is_relative_to(resolved):
            raise SessionAuditError("seed output_dir must not overlap base_root or target_stage")

    if raw_abs.exists() or raw_abs.is_symlink():
        raise SessionAuditError(
            "seed output_dir already exists; pass a brand-new non-existent private path "
            "(never reuse, overwrite, or chmod existing paths)"
        )
    if not raw_abs.parent.exists() or not raw_abs.parent.is_dir():
        raise SessionAuditError("parent directory of seed output_dir must already exist as a directory")

    return resolved


def _write_all(fd: int, payload: bytes, label: str) -> None:
    """Write every byte of payload to fd, handling short writes and failing closed on <= 0."""
    view = memoryview(payload)
    written = 0
    while written < len(view):
        n = os.write(fd, view[written:])
        if n <= 0:
            raise SessionAuditError(f"short write while writing {label} ({written}/{len(view)} bytes)")
        written += n


def seed_user_config(
    target_stage: Path,
    output_dir: Path,
    *,
    user_home_rel: str = DEFAULT_USER_HOME_REL,
    base_root: Path | None = None,
    verify_target_manifest: bool = True,
    redact_paths: bool = True,
) -> dict[str, Any]:
    """Generate a private owner-provisioning SteamVR user-config seed via upstream config API.

    Reads ``usr/share/pico4/{openvrpaths.vrpath,steamvr.vrsettings}`` strictly read-only from
    ``target_stage``, validates and materializes them through
    ``xr/bridge/validate_steamvr_contract.stage_steamvr_user_config()`` in an isolated temp bridge,
    and writes ONLY the resulting user files into a brand-new ``0700`` ``output_dir`` outside
    ``base_root``, ``target_stage``, ``$HOME``, and the repo. Never writes into base or actual
    home, never reuses or chmods any pre-existing path, and rejects non-default ``user_home_rel``
    values that would conflict with upstream ``/home/steamos`` paths in ``openvrpaths.vrpath``.
    """
    if user_home_rel != DEFAULT_USER_HOME_REL:
        raise SessionAuditError(
            "Refusing non-default user_home_rel: upstream pico4-session openvrpaths.vrpath targets "
            "/home/steamos config/log paths; only 'home/steamos' is supported without mutating authentic fixtures."
        )

    contract = _load_steamvr_contract_module()
    target_res = TwoLayerRoot._check_root_dir(target_stage, "target_stage")
    if (target_res / "manifest.json").is_file() and (target_res / "overlay").is_dir():
        overlay_dir = target_res / "overlay"
        if verify_target_manifest:
            tv = _try_import_target_verifier()
            if tv is None:
                raise SessionAuditError("frico_target.verifier unavailable to verify target_stage manifest")
            try:
                ver = tv.verify_staged_target(target_res, validate_xr=False)
            except Exception as exc:
                raise SessionAuditError(f"target_stage manifest verification failed: {exc}") from exc
            if not ver.get("verified"):
                errs = "; ".join(ver.get("errors", [])) or "manifest verification failed"
                raise SessionAuditError(f"Refusing to seed from unverified target_stage: {errs}")
    else:
        overlay_dir = target_res

    protected = [target_res]
    if base_root is not None:
        protected.append(TwoLayerRoot._check_root_dir(base_root, "base_root"))
    out_res = _validate_fresh_seed_dir(output_dir, protected_roots=protected)

    # Read-only lookup of the two validated reference configs
    layer = TwoLayerRoot(base_root=overlay_dir, overlay_root=overlay_dir)
    vrpath_bytes, _, e1 = layer.read_bytes("usr/share/pico4/openvrpaths.vrpath")
    vrset_bytes, _, e2 = layer.read_bytes("usr/share/pico4/steamvr.vrsettings")
    if vrpath_bytes is None or vrset_bytes is None:
        raise SessionAuditError(
            "Missing required reference configs in target_stage: "
            + "; ".join(x for x in (e1, e2) if x)
        )

    # Confirm authentic openvrpaths.vrpath config/log entries target /home/steamos/
    try:
        vrpath_parsed = json.loads(vrpath_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SessionAuditError(f"Invalid openvrpaths.vrpath JSON: {exc}") from exc
    if not isinstance(vrpath_parsed, dict):
        raise SessionAuditError("openvrpaths.vrpath root must be a JSON object")
    expected_prefix = f"/{DEFAULT_USER_HOME_REL}/"
    for key in ("config", "log"):
        vals = vrpath_parsed.get(key)
        if not isinstance(vals, list) or not vals or not all(
            isinstance(v, str) and v.startswith(expected_prefix) for v in vals
        ):
            raise SessionAuditError(
                f"openvrpaths.vrpath {key!r} paths do not match expected {expected_prefix} home prefix"
            )

    # Exercise upstream xr/bridge/validate_steamvr_contract.stage_steamvr_user_config() in temp bridge
    with tempfile.TemporaryDirectory(prefix="frico-seed-bridge-") as tmp_bridge:
        bridge = Path(tmp_bridge)
        os.chmod(bridge, 0o700)
        src_dir = bridge / "usr" / "share" / "pico4"
        src_dir.mkdir(parents=True)
        (src_dir / "openvrpaths.vrpath").write_bytes(vrpath_bytes)
        (src_dir / "steamvr.vrsettings").write_bytes(vrset_bytes)
        try:
            staged = contract.stage_steamvr_user_config(bridge, user_home_rel=DEFAULT_USER_HOME_REL)
        except ValueError as exc:
            raise SessionAuditError(str(exc)) from exc

        gen_vrpath = Path(staged["openvrpaths"]).read_bytes()
        gen_vrset = Path(staged["steamvr_vrsettings"]).read_bytes()

    # Atomically create a brand-new private 0700 output_dir (never reuse or chmod an existing path)
    home_parts = contract._validate_rel_parts(DEFAULT_USER_HOME_REL, "user_home_rel")
    gen_dropin = render_inert_steamvr_env_dropin()
    dropin_parts = home_parts + tuple(STEAMVR_USER_ENV_DROPIN_REL.split("/"))
    try:
        os.mkdir(out_res, 0o700)
    except FileExistsError as exc:
        raise SessionAuditError(
            "seed output_dir already exists; pass a brand-new non-existent private path"
        ) from exc

    def _ensure_dirs_nofollow(base_fd: int, parts: tuple[str, ...]) -> tuple[int, list[int]]:
        cur_fd = base_fd
        opened: list[int] = []
        for part in parts:
            try:
                os.mkdir(part, 0o755, dir_fd=cur_fd)
            except FileExistsError:
                pass
            cur_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=cur_fd)
            opened.append(cur_fd)
        return cur_fd, opened

    try:
        root_fd = os.open(out_res, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fchmod(root_fd, 0o700)
            for rel_parts, payload in (
                (home_parts + (".config", "openvr", "openvrpaths.vrpath"), gen_vrpath),
                (home_parts + (".local", "share", "Steam", "config", "steamvr.vrsettings"), gen_vrset),
                (dropin_parts, gen_dropin),
            ):
                opened: list[int] = []
                try:
                    cur_fd, opened = _ensure_dirs_nofollow(root_fd, rel_parts[:-1])
                    ffd = os.open(
                        rel_parts[-1],
                        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                        0o644,
                        dir_fd=cur_fd,
                    )
                    opened.append(ffd)
                    _write_all(ffd, payload, "/".join(rel_parts))
                    os.fchmod(ffd, 0o644)
                finally:
                    for fd in reversed(opened):
                        os.close(fd)

            # Steam logs directory declared by openvrpaths.vrpath
            opened_logs: list[int] = []
            try:
                _, opened_logs = _ensure_dirs_nofollow(root_fd, home_parts + (".local", "share", "Steam", "logs"))
            finally:
                for fd in reversed(opened_logs):
                    os.close(fd)

            # Safe relative .steam/{steam,root} -> ../.local/share/Steam compatibility symlinks
            opened_steam: list[int] = []
            try:
                steam_fd, opened_steam = _ensure_dirs_nofollow(root_fd, home_parts + (".steam",))
                for link_name in ("steam", "root"):
                    os.symlink("../.local/share/Steam", link_name, dir_fd=steam_fd)
            finally:
                for fd in reversed(opened_steam):
                    os.close(fd)
        finally:
            os.close(root_fd)
    except Exception:
        shutil.rmtree(out_res, ignore_errors=True)
        raise

    result = {
        "seeded": True,
        "output_dir": str(out_res),
        "output_mode": "0700",
        "files": {
            "openvrpaths": f"{DEFAULT_USER_HOME_REL}/.config/openvr/openvrpaths.vrpath",
            "steamvr_vrsettings": f"{DEFAULT_USER_HOME_REL}/.local/share/Steam/config/steamvr.vrsettings",
            "steamvr_env_dropin": f"{DEFAULT_USER_HOME_REL}/{STEAMVR_USER_ENV_DROPIN_REL}",
        },
        "directories": {
            "steam_logs": f"{DEFAULT_USER_HOME_REL}/.local/share/Steam/logs",
        },
        "symlinks": {
            "steam": {
                "path": f"{DEFAULT_USER_HOME_REL}/.steam/steam",
                "target": "../.local/share/Steam",
            },
            "root": {
                "path": f"{DEFAULT_USER_HOME_REL}/.steam/root",
                "target": "../.local/share/Steam",
            },
        },
        "scope_boundaries": {
            "base_modified": False,
            "target_stage_modified": False,
            "host_home_modified": False,
            "session_started": False,
            "inert_env_only_dropin": True,
            "auto_activation_staged": False,
        },
    }
    if redact_paths:
        pairs = _build_redaction_pairs(base_root=base_root, target_stage=target_stage, seed_dir=out_res)
        return redact_report(result, pairs)
    return result


def _render_text(cmd: str, payload: dict[str, Any]) -> str:
    if cmd == "reference":
        lines = [
            "Frico ARM64 PICO 4 SteamVR + Gamescope Session Reference",
            "=" * 60,
            "Verified FOSS ARM64 Gamescope Builds:",
        ]
        for g in payload["foss_arm64_gamescope_packages"]:
            lines.append(
                f"  - {g['name']} {g['version']} ({g['license']}): openvr={g['openvr_backend_compiled']}, "
                f"version={g.get('reported_version', 'static-only')}"
            )
        lines.append("\nSession Component Consumers:")
        for c in payload["component_consumers"]:
            lines.append(f"  - {c['path']} -> {', '.join(c['consumers'])}")
        return "\n".join(lines)

    if cmd == "seed-user-config":
        return "\n".join(
            [
                f"User Config Seed : OK ({payload['output_dir']}, mode {payload['output_mode']})",
                f"  - {payload['files']['openvrpaths']}",
                f"  - {payload['files']['steamvr_vrsettings']}",
                f"  - {payload['files']['steamvr_env_dropin']} (inert Environment= only)",
                f"  - {payload['directories']['steam_logs']}/",
                f"  - {payload['symlinks']['steam']['path']} -> {payload['symlinks']['steam']['target']}",
                f"  - {payload['symlinks']['root']['path']} -> {payload['symlinks']['root']['target']}",
            ]
        )

    lines = [
        "Frico Offline ARM64 SteamVR + Gamescope Session Prerequisite Audit",
        "=" * 66,
        f"Overall Status      : {payload['overall_status']}",
        f"FOSS Integration    : {payload['foss_integration_status']}",
        f"Owner SteamVR (/opt): {payload['owner_steamvr_status']}",
        f"Templates (/usr)    : {payload['template_contracts']['status']}",
        f"Active User Config  : {payload['active_user_config']['status']} "
        f"(mode={payload['active_user_config']['source_mode']})",
        f"Staged Launch Units : steamvr={payload['systemd_user_session']['steamvr_env_dropins']['launch_status']}, "
        f"gamescope={payload['systemd_user_session']['gamescope_launch_units']['status']}",
        f"Offline Only        : staged_only={payload['scope_boundaries']['staged_configuration_only']}, "
        f"live_runtime_proven={payload['scope_boundaries']['live_runtime_proven']}, "
        f"hardware_tested={payload['scope_boundaries']['hardware_tested']}",
        f"driver_monado.so    : {payload['driver_monado']['binary']['status']}",
        f"Basalt 6DoF (VIO)   : {payload['basalt_slam']['status']}",
        f"Swapchain Layer     : {payload['nested_compositor_and_graphics']['swapchain_usage_layer']['status']}",
        f"Controller Remap    : {payload['driver_monado']['controller_remapping']['status']} "
        f"(frame_merged={payload['driver_monado']['controller_remapping']['frame_controller_remap_merged']})",
        f"Gamescope (--openvr): {payload['nested_compositor_and_graphics']['gamescope']['status']} "
        f"(openvr_supported={payload['nested_compositor_and_graphics']['gamescope']['openvr_backend_supported']})",
        f"Vulkan ICDs (ARM64) : {len(payload['nested_compositor_and_graphics']['vulkan_icd']['valid_aarch64_icds'])} valid",
        f"EGL/GLX/GBM/Zink    : egl_mesa={len(payload['nested_compositor_and_graphics']['opengl_egl_zink']['egl_vendor']['valid_mesa_aarch64_providers'])} "
        f"glx_mesa={payload['nested_compositor_and_graphics']['opengl_egl_zink']['glx_mesa']['status']} "
        f"gbm={payload['nested_compositor_and_graphics']['opengl_egl_zink']['gbm_backend']['mode']} "
        f"zink={payload['nested_compositor_and_graphics']['opengl_egl_zink']['zink_backing']['mode']}",
    ]
    if payload["foss_errors"]:
        lines.append("\nFOSS Prerequisite Errors:")
        for e in payload["foss_errors"]:
            lines.append(f"  - [{e['code']}] {e['message']}")
    if payload["owner_prerequisites"]:
        lines.append("\nOwner-Supplied Restricted Prerequisites:")
        for g in payload["owner_prerequisites"]:
            lines.append(f"  - [{g['code']}] {g['message']}")
    if payload["foss_warnings"]:
        lines.append("\nWarnings:")
        for w in payload["foss_warnings"]:
            lines.append(f"  - [{w['code']}] {w['message']}")
    return "\n".join(lines)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="frico-xr-session",
        description=(
            "Offline read-only ARM64 SteamVR + Gamescope (--backend openvr) prerequisite "
            "inspector and private user-config seeder for PICO 4."
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_ins = sub.add_parser(
        "inspect",
        help="Read-only two-layer audit of private ARM64 OS base + staged frico_target directory.",
    )
    p_ins.add_argument("--base-root", type=Path, required=True, help="Private offline ARM64 OS base directory")
    p_ins.add_argument("--target-stage", type=Path, required=True, help="Staged frico_target directory (or overlay)")
    p_ins.add_argument("--no-verify-target-manifest", action="store_true", help="Skip frico_target manifest digest re-check")
    p_ins.add_argument(
        "--user-config-dir",
        type=Path,
        default=None,
        help="Optional read-only private user-config seed directory evaluated strictly under home/steamos/",
    )
    p_ins.add_argument(
        "--seed-user-config-dir",
        type=Path,
        default=None,
        help="Optional brand-new non-existent private directory outside base/home/repo to write owner user-config seed",
    )
    p_ins.add_argument("--user-home-rel", default=DEFAULT_USER_HOME_REL, help="Relative home path inside seed dir (only 'home/steamos' supported)")
    p_ins.add_argument("--format", choices=("text", "json"), default="text")

    p_seed = sub.add_parser(
        "seed-user-config",
        help="Write validated SteamVR user-config seed into a brand-new private directory outside base/home/repo.",
    )
    p_seed.add_argument("--target-stage", type=Path, required=True)
    p_seed.add_argument("--output-dir", type=Path, required=True)
    p_seed.add_argument("--base-root", type=Path, default=None)
    p_seed.add_argument("--user-home-rel", default=DEFAULT_USER_HOME_REL)
    p_seed.add_argument("--format", choices=("text", "json"), default="text")

    p_ref = sub.add_parser(
        "reference",
        help="Display verified FOSS ARM64 Gamescope OpenVR evidence and session component consumers.",
    )
    p_ref.add_argument("--format", choices=("text", "json"), default="text")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "reference":
            payload = load_session_reference()
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0

        if args.command == "seed-user-config":
            payload = seed_user_config(
                target_stage=args.target_stage,
                output_dir=args.output_dir,
                user_home_rel=args.user_home_rel,
                base_root=args.base_root,
                redact_paths=True,
            )
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0

        if args.command == "inspect":
            payload = inspect_session_prerequisites(
                base_root=args.base_root,
                target_stage=args.target_stage,
                verify_target_manifest=not args.no_verify_target_manifest,
                user_config_dir=args.user_config_dir,
                user_home_rel=args.user_home_rel,
                redact_paths=True,
            )
            if args.seed_user_config_dir is not None:
                payload["user_config_seed"] = seed_user_config(
                    target_stage=args.target_stage,
                    output_dir=args.seed_user_config_dir,
                    user_home_rel=args.user_home_rel,
                    base_root=args.base_root,
                    verify_target_manifest=not args.no_verify_target_manifest,
                    redact_paths=True,
                )
            print(json.dumps(payload, indent=2) if args.format == "json" else _render_text(args.command, payload))
            return 0 if payload["overall_status"] != "blocked" else 1

    except (SessionAuditError, ValueError, OSError) as exc:
        pairs = _build_redaction_pairs(
            base_root=getattr(args, "base_root", None),
            target_stage=getattr(args, "target_stage", None),
            seed_dir=getattr(args, "output_dir", None) or getattr(args, "seed_user_config_dir", None),
            user_config_dir=getattr(args, "user_config_dir", None),
        )
        raw_home_rel = getattr(args, "user_home_rel", None)
        if isinstance(raw_home_rel, str) and raw_home_rel and raw_home_rel != DEFAULT_USER_HOME_REL:
            pairs.append((raw_home_rel, "<USER_HOME_REL>"))
        redacted_msg = redact_report(str(exc), pairs)
        print(f"error: {redacted_msg}", file=sys.stderr)
        return 2
    return 1
