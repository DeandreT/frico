#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Isolated ARM64 guest verifier for `frico-gfx-check-aarch64`.

Supports two pinned FOSS ARM64 graphics profiles inside a networkless,
device-isolated bubblewrap (`bwrap --unshare-all`) + `qemu-aarch64` sandbox:

  - `turnip`: Real Steam Frame / Overpressure PICO 4 Mesa Turnip Vulkan ICD
    (`deckard-mesa-linux-aarch64 26.3.0_devel+git8aa73b4b-1`) + Khronos Vulkan
    loader (`vulkan-icd-loader 1.4.328.1-1`) + exact ELF DT_NEEDED closure
    (`systemd-libs 257.7-2.2`, `libdrm 2.4.134-1`, `wayland 1.26.0-1`,
    `overpressure-libdisplay-info 0.1.1-1`, etc.) exercised with NO GPU,
    proving real ICD loading/negotiation + `vkCreateInstance` + clean 0-GPU
    enumeration (`icd_loaded_no_gpu`) vs missing library/manifest
    (`vulkan_init_failed`).
  - `lavapipe`: Pinned Holo Core preview (`mash-20251118.3`) Vulkan loader +
    Mesa lavapipe (`vulkan-swrast`, `systemd-libs 258.2-2`) proving 4320x2160
    stereo offscreen render + 9,331,200-pixel readback and software-fallback
    rejection (`fallback_software_rejected`) in hardware/gpu-only modes.

Security & offline discipline:
  - Shipped repository manifests only (no user manifest override).
  - Offline execution requires an existing real `--inputs-dir` (read-only;
    never downloads or writes into an existing user cache).
  - Refuses symlink paths, non-basename filenames, unsafe tar members, and
    non-FOSS packages.
  - Network access occurs ONLY via explicit opt-in `--fetch-only --dest <NEW>`
    (creating a brand-new private 0700 directory outside the repository) or
    `--fetch-ephemeral` (temporary 0700 scratch cleaned unconditionally on
    exit), reusing root `tools/frico_dev.py`'s bounded HTTPS fetch helpers
    read-only (size caps enforced before and during streaming transfer).
  - Explicit subprocess deadlines on every build, extraction, and emulation
    invocation; zero `assert` statements so `PYTHONOPTIMIZE=1` cannot skip checks.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import math
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from typing import Any


GFX_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = GFX_DIR.parent
DEFAULT_FIXTURES = GFX_DIR / "tests" / "fixtures"

SHIPPED_MANIFESTS: dict[str, Path] = {
    "lavapipe": Path("graphics/manifests/holo_core_arm64_lavapipe.json"),
    "turnip": Path("graphics/manifests/steamframe_arm64_turnip.json"),
}

MAX_COMPRESSED_BYTES = 367_001_600  # 350 MiB total compressed intake cap
DEFAULT_BUILD_TIMEOUT = 180.0
DEFAULT_EXTRACT_TIMEOUT = 60.0
DEFAULT_PROBE_TIMEOUT = 60.0
DEFAULT_RENDER_TIMEOUT = 240.0
DEFAULT_FETCH_TIMEOUT = 60.0
DEFAULT_QEMU_CPU = "cortex-a76"

HOST_LDSO_CANDIDATES = (
    "/usr/lib/ld-linux-x86-64.so.2",
    "/lib64/ld-linux-x86-64.so.2",
    "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
)

# Additional verified FOSS SPDX atoms used by Mesa/LLVM/ICU/X11/DBus packages
# beyond root tools/frico_dev.py's base set.
EXTRA_GRAPHICS_FOSS_LICENSES = frozenset(
    {
        "afl-2.1",
        "apache-2.0 with llvm-exception",
        "hpnd-sell-variant",
        "licenseref-unicode-3.0",
        "naist-2003",
        "sgi-b-2.0",
        "x11",
        "x11-distribute-modifications-variant",
    }
)

_SPDX_SPLIT_RE = re.compile(r"\s+(?:and|or)\s+", re.IGNORECASE)
_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
_SONAME_RE = re.compile(r"\(SONAME\)\s+Library soname:\s+\[([^\]]+)\]")
_SAFE_SO_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]+\.so(\.[0-9A-Za-z._+-]+)*$")
_SAFE_JSON_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]+\.json$")


def require(cond: bool, msg: str) -> None:
    """Explicit invariant check immune to PYTHONOPTIMIZE / python -O."""
    if not cond:
        raise RuntimeError(f"CHECK FAILED: {msg}")


def load_frico_dev_readonly(repo_root: Path) -> Any:
    """Read-only import of root tools/frico_dev.py without writing bytecode."""
    canonical_root = repo_root.resolve(strict=True)
    dev_path = canonical_root / "tools" / "frico_dev.py"
    if dev_path.is_symlink():
        raise RuntimeError(f"Refusing symlinked tools/frico_dev.py: {dev_path}")
    resolved = dev_path.resolve(strict=True)
    if not resolved.is_relative_to(canonical_root):
        raise RuntimeError(f"tools/frico_dev.py escaped repository root: {resolved}")

    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec = importlib.util.spec_from_file_location("_frico_dev_ro", resolved)
        if spec is None or spec.loader is None:
            raise RuntimeError(f"Failed loading spec for {resolved}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules["_frico_dev_ro"] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev_dont_write


def reject_symlink_components(path: Path, label: str) -> Path:
    """Refuse symlinks on `path` itself or any existing path component."""
    raw = str(path)
    if not raw or "\x00" in raw:
        raise RuntimeError(f"{label} must be a non-empty path without NUL bytes")
    abs_path = Path(os.path.abspath(raw))
    cur = Path(abs_path.anchor) if abs_path.anchor else Path("/")
    for part in abs_path.parts[1:]:
        cur = cur / part
        if os.path.lexists(cur):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode):
                raise RuntimeError(f"Refusing symlink in {label}: {cur}")
    return abs_path


def sha256_regular_nofollow(path: Path) -> tuple[int, str]:
    """Hash a regular file using O_NOFOLLOW so symlinks are atomically refused."""
    if path.is_symlink():
        raise RuntimeError(f"Refusing symlinked input file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise RuntimeError(f"Failed opening regular input file {path}: {exc}") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise RuntimeError(f"Input path is not a regular file: {path}")
        h = hashlib.sha256()
        total = 0
        with os.fdopen(fd, "rb", closefd=False) as f:
            while True:
                chunk = f.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                h.update(chunk)
        return total, h.hexdigest()
    finally:
        os.close(fd)


def run_bounded(
    cmd: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
    capture_output: bool = True,
    check: bool = False,
    label: str = "subprocess",
) -> subprocess.CompletedProcess[str]:
    """Run a subprocess with an explicit deadline so emulation hangs terminate."""
    try:
        res = subprocess.run(
            cmd,
            env=env,
            capture_output=capture_output,
            text=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise RuntimeError(
            f"{label} timed out after {timeout:.1f}s: {' '.join(cmd[:6])}"
        ) from exc
    if check and res.returncode != 0:
        detail = ((res.stderr or "") + "\n" + (res.stdout or "")).strip()
        if len(detail) > 800:
            detail = detail[:800] + "..."
        raise RuntimeError(f"{label} failed (rc={res.returncode}): {detail}")
    return res


def find_host_ldso() -> str:
    for cand in HOST_LDSO_CANDIDATES:
        if os.path.exists(cand):
            return os.path.realpath(cand)
    raise RuntimeError("Could not locate host x86_64 dynamic linker for bwrap qemu-aarch64")


def require_tool(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise RuntimeError(f"Required tool not found in PATH: {name}")
    return found


def validate_graphics_foss_license(
    frico_dev: Any,
    pkg_name: str,
    filename: str,
    raw_licenses: Any,
    label: str,
) -> tuple[str, ...]:
    if not isinstance(raw_licenses, list) or not raw_licenses:
        raise RuntimeError(f"{label} is missing license list")
    allowed = frico_dev.ALLOWED_FOSS_LICENSES | EXTRA_GRAPHICS_FOSS_LICENSES
    lowered_ident = f"{pkg_name} {filename}".lower()
    for token in frico_dev._FORBIDDEN_NAME_TOKENS:
        if token in lowered_ident:
            raise RuntimeError(f"Refusing non-FOSS package name in {label}: {filename!r}")
    out: list[str] = []
    for item in raw_licenses:
        if not isinstance(item, str) or not item.strip():
            raise RuntimeError(f"{label} contains empty/invalid license entry")
        lowered = item.strip().lower()
        for token in frico_dev._FORBIDDEN_LICENSE_TOKENS:
            if token in lowered:
                raise RuntimeError(f"Refusing forbidden license in {label}: {item!r}")
        atoms = [part.strip() for part in _SPDX_SPLIT_RE.split(lowered)]
        if not atoms or any(atom not in allowed for atom in atoms):
            raise RuntimeError(f"Refusing unrecognized license atom in {label}: {item!r}")
        out.append(item.strip())
    return tuple(out)


def load_shipped_profile_manifest(
    frico_dev: Any,
    profile: str,
) -> tuple[dict[str, Any], list[Any]]:
    if profile not in SHIPPED_MANIFESTS:
        raise RuntimeError(f"Unsupported profile: {profile!r}")
    rel_path = SHIPPED_MANIFESTS[profile]
    data = frico_dev._load_fixed_json(REPO_ROOT, rel_path)
    max_bytes = data.get("max_compressed_bytes")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        raise RuntimeError(f"{rel_path}: invalid max_compressed_bytes")
    if max_bytes > MAX_COMPRESSED_BYTES:
        raise RuntimeError(f"{rel_path}: max_compressed_bytes exceeds 350 MiB policy cap")

    pkgs = data.get("packages")
    if not isinstance(pkgs, list) or not pkgs:
        raise RuntimeError(f"{rel_path}: packages list is missing or empty")

    pinned_items: list[Any] = []
    seen_files: set[str] = set()
    total_size = 0

    for idx, pkg in enumerate(pkgs):
        if not isinstance(pkg, dict):
            raise RuntimeError(f"{rel_path}.packages[{idx}] must be an object")
        label = f"{rel_path}.packages[{idx}]"
        name = pkg.get("name")
        if not isinstance(name, str) or not name:
            raise RuntimeError(f"{label}.name must be non-empty")
        arch = pkg.get("arch")
        if arch != "aarch64":
            raise RuntimeError(f"{label}.arch must be 'aarch64', got {arch!r}")
        fname = frico_dev._validate_basename(pkg.get("filename"), f"{label}.filename")
        if fname in seen_files:
            raise RuntimeError(f"{rel_path}: duplicate package filename {fname!r}")
        seen_files.add(fname)
        sha = frico_dev._validate_sha256(pkg.get("sha256"), f"{label}.sha256")
        size = pkg.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size <= 0:
            raise RuntimeError(f"{label}.size must be a positive integer")
        if size > frico_dev.MAX_SINGLE_FILE_BYTES:
            raise RuntimeError(
                f"{label}.size ({size}) exceeds single-file cap ({frico_dev.MAX_SINGLE_FILE_BYTES})"
            )
        url = frico_dev._validate_url(
            pkg.get("url"),
            f"{label}.url",
            allowed_hosts=frico_dev.ALLOWED_INITIAL_HOSTS,
            allowed_schemes=frozenset({"https"}),
        )
        licenses = validate_graphics_foss_license(
            frico_dev, name, fname, pkg.get("license"), label
        )
        total_size += size
        pinned_items.append(
            frico_dev.PinnedInput(
                filename=fname,
                url=url,
                sha256=sha,
                expected_size=size,
                max_bytes=size,
                licenses=licenses,
                role=f"graphics-{profile}",
                source_manifest=str(rel_path),
            )
        )

    if total_size > max_bytes:
        raise RuntimeError(
            f"{rel_path}: declared compressed total ({total_size} B) exceeds cap ({max_bytes} B)"
        )
    return data, pinned_items


def deduplicate_plan(frico_dev: Any, profiles: list[str]) -> tuple[dict[str, tuple[dict[str, Any], list[Any]]], list[Any], int]:
    """Load shipped manifests for `profiles` and deduplicate shared packages."""
    loaded: dict[str, tuple[dict[str, Any], list[Any]]] = {}
    unique_by_name: dict[str, Any] = {}
    for prof in profiles:
        data, items = load_shipped_profile_manifest(frico_dev, prof)
        loaded[prof] = (data, items)
        for item in items:
            prev = unique_by_name.get(item.filename)
            if prev is not None:
                if prev.sha256 != item.sha256 or prev.expected_size != item.expected_size or prev.url != item.url:
                    raise RuntimeError(
                        f"Conflicting pin for shared package {item.filename} across profiles"
                    )
            else:
                unique_by_name[item.filename] = item

    plan = list(unique_by_name.values())
    total_bytes = sum(int(item.expected_size) for item in plan)
    if total_bytes > MAX_COMPRESSED_BYTES:
        raise RuntimeError(
            f"Combined deduplicated intake ({total_bytes} B) exceeds 350 MiB cap ({MAX_COMPRESSED_BYTES} B)"
        )
    return loaded, plan, total_bytes


def fetch_pinned_plan(
    frico_dev: Any,
    plan: list[Any],
    dest_dir: Path,
    *,
    timeout: float,
) -> int:
    """Download pinned FOSS archives into a brand-new private 0700 directory via frico_dev."""
    opener = frico_dev._build_safe_opener(
        allowed_redirect_hosts=frico_dev.ALLOWED_REDIRECT_HOSTS,
        allowed_schemes=frozenset({"https"}),
    )
    downloaded_files: list[Path] = []
    total_bytes = 0
    try:
        for idx, item in enumerate(plan, start=1):
            remaining = MAX_COMPRESSED_BYTES - total_bytes
            print(
                f"  [{idx}/{len(plan)}] Fetching {item.filename} "
                f"({item.expected_size / (1024 * 1024):.2f} MiB)...",
                flush=True,
            )
            final_path, actual_bytes = frico_dev._download_verified_item(
                item,
                dest_dir,
                opener=opener,
                timeout=timeout,
                remaining_total_budget=remaining,
            )
            downloaded_files.append(final_path)
            total_bytes += actual_bytes
    except Exception:
        for created in reversed(downloaded_files):
            try:
                os.unlink(created)
            except OSError:
                pass
        raise
    return total_bytes


def verify_offline_inputs(inputs_dir: Path, items: list[Any]) -> int:
    """Strictly verify every required archive in read-only `--inputs-dir` (no symlinks, no writes)."""
    checked_dir = reject_symlink_components(inputs_dir, "--inputs-dir")
    if not checked_dir.exists():
        raise RuntimeError(f"Offline --inputs-dir does not exist: {checked_dir}")
    st = os.lstat(checked_dir)
    if not stat.S_ISDIR(st.st_mode):
        raise RuntimeError(f"Offline --inputs-dir is not a real directory: {checked_dir}")

    total_bytes = 0
    for item in items:
        pkg_path = checked_dir / item.filename
        if not os.path.lexists(pkg_path):
            raise RuntimeError(
                f"Missing required pinned archive in --inputs-dir: {item.filename}\n"
                "Stage pinned inputs first with --fetch-only --dest <NEW_DIR> or run with --fetch-ephemeral."
            )
        actual_size, actual_sha = sha256_regular_nofollow(pkg_path)
        if actual_size != item.expected_size:
            raise RuntimeError(
                f"Size mismatch for {item.filename}: got {actual_size}, expected {item.expected_size}"
            )
        if actual_sha != item.sha256:
            raise RuntimeError(
                f"SHA-256 mismatch for {item.filename}: got {actual_sha}, expected {item.sha256}"
            )
        total_bytes += actual_size
    if total_bytes > MAX_COMPRESSED_BYTES:
        raise RuntimeError(
            f"Verified input total ({total_bytes} B) exceeds 350 MiB cap ({MAX_COMPRESSED_BYTES} B)"
        )
    return total_bytes


def build_arm64_binary(out_bin: Path, scratch: Path, *, timeout: float) -> None:
    zig = require_tool("zig")
    vk_inc_src = Path(os.environ.get("VULKAN_INCLUDE_DIR", "/usr/include/vulkan"))
    vk_vid_src = Path(os.environ.get("VK_VIDEO_INCLUDE_DIR", "/usr/include/vk_video"))
    if not (vk_inc_src / "vulkan.h").is_file():
        raise RuntimeError(f"Khronos Vulkan headers not found at {vk_inc_src}/vulkan.h")
    if not (vk_inc_src / "vk_icd.h").is_file():
        raise RuntimeError(f"Khronos Vulkan ICD header not found at {vk_inc_src}/vk_icd.h")

    vk_inc = scratch / "vk_inc"
    vk_inc.mkdir(parents=True, exist_ok=True)
    os.symlink(vk_inc_src, vk_inc / "vulkan")
    if vk_vid_src.is_dir():
        os.symlink(vk_vid_src, vk_inc / "vk_video")

    srcs = [
        str(GFX_DIR / "src" / name)
        for name in (
            "frico_gfx_policy.c",
            "frico_gfx_display.c",
            "frico_gfx_vulkan.c",
            "frico_gfx_json.c",
            "main.c",
        )
    ]
    env = os.environ.copy()
    env["ZIG_LOCAL_CACHE_DIR"] = str(scratch / "zig-local")
    env["ZIG_GLOBAL_CACHE_DIR"] = str(scratch / "zig-global")
    run_bounded(
        [
            zig, "cc", "-target", "aarch64-linux-gnu.2.31",
            "-std=c11", "-Wall", "-Wextra", "-Werror", "-Wpedantic", "-O2",
            "-DFRICO_GFX_DLOPEN_VULKAN",
            f"-I{GFX_DIR / 'src'}",
            f"-I{vk_inc}",
            *srcs,
            "-ldl",
            "-o", str(out_bin),
        ],
        timeout=timeout,
        env=env,
        check=True,
        label="zig cc aarch64",
    )


def _is_safe_tar_member_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return False
    parts = name.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    return True


def _select_safe_members(
    bsdtar: str,
    pkg_path: Path,
    extra_exact_files: set[str],
    *,
    timeout: float,
) -> list[str]:
    """Inspect tar headers before extraction; allow only vetted usr/lib/*.so*, ICD JSON, and exact license files."""
    res = run_bounded(
        [bsdtar, "-tvf", str(pkg_path)],
        timeout=timeout,
        check=True,
        label=f"bsdtar -tvf {pkg_path.name}",
    )
    selected: list[str] = []
    for raw_line in res.stdout.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        mode = line[0]
        # bsdtar -tvf columns: perms links owner group size mon day time/yr name [-> target | link to target]
        parts = line.split(None, 8)
        if len(parts) < 9:
            continue
        rest = parts[8]
        if mode == "h" or " link to " in rest:
            # Skip/reject hardlinks (e.g. glibc usr/lib/getconf/*)
            continue
        target: str | None = None
        if mode == "l":
            if " -> " not in rest:
                raise RuntimeError(f"Malformed symlink entry in {pkg_path.name}: {line}")
            name, target = rest.split(" -> ", 1)
        elif mode == "-":
            name = rest
        else:
            continue

        if not _is_safe_tar_member_name(name):
            continue

        keep = False
        seg = name.split("/")
        if len(seg) == 3 and seg[0] == "usr" and seg[1] == "lib" and _SAFE_SO_NAME_RE.match(seg[2]):
            # Explicitly exclude DRM shims and Vulkan layer DSOs from the guest rootfs.
            if "drm_shim" not in seg[2] and not seg[2].startswith("libVkLayer_"):
                keep = True
        elif (
            len(seg) == 5
            and seg[:4] == ["usr", "share", "vulkan", "icd.d"]
            and _SAFE_JSON_NAME_RE.match(seg[4])
        ):
            keep = True
        elif name in extra_exact_files:
            keep = True

        if not keep:
            continue

        if mode == "l":
            require(
                target is not None
                and "/" not in target
                and "\\" not in target
                and target not in ("", ".", "..")
                and not target.startswith("."),
                f"Unsafe symlink target in {pkg_path.name}: {name} -> {target!r}",
            )
            require(
                len(seg) == 3 and seg[0] == "usr" and seg[1] == "lib",
                f"Symlink allowed only inside usr/lib/: {name}",
            )
        selected.append(name)
    return selected


def stage_guest_rootfs(
    manifest: dict[str, Any],
    items: list[Any],
    inputs_dir: Path,
    guest_root: Path,
    *,
    timeout: float,
) -> Path:
    """Safely extract ONLY vetted ARM64 libraries, ICD manifests, and pinned license files."""
    bsdtar = require_tool("bsdtar")
    guest_root.mkdir(parents=True, exist_ok=True)
    extra_by_pkg: dict[str, set[str]] = {}
    for p in manifest["packages"]:
        lic_file = p.get("license_file")
        if isinstance(lic_file, str) and lic_file:
            require(_is_safe_tar_member_name(lic_file), f"Unsafe license_file path: {lic_file!r}")
            extra_by_pkg.setdefault(p["filename"], set()).add(lic_file)

    for item in items:
        pkg_path = inputs_dir / item.filename
        members = _select_safe_members(
            bsdtar,
            pkg_path,
            extra_by_pkg.get(item.filename, set()),
            timeout=timeout,
        )
        if not members:
            raise RuntimeError(f"No vetted ARM64 library/ICD members found in {item.filename}")
        run_bounded(
            [
                bsdtar,
                "--no-same-owner",
                "--no-same-permissions",
                "-xf",
                str(pkg_path),
                "-C",
                str(guest_root),
                "--",
                *members,
            ],
            timeout=timeout,
            check=True,
            label=f"bsdtar -xf {item.filename}",
        )

    guest_usr = guest_root / "usr"
    require((guest_usr / "lib" / "ld-linux-aarch64.so.1").exists(), "Missing ARM64 ld-linux-aarch64.so.1")
    require((guest_usr / "lib" / "libvulkan.so.1").exists(), "Missing ARM64 libvulkan.so.1")
    return guest_usr


def verify_aarch64_elfs_and_closure(
    guest_usr: Path,
    root_elfs: list[Path],
    *,
    timeout: float,
) -> dict[str, list[str]]:
    """Verify every required binary/library is ARM64 ELF and has zero unresolved DT_NEEDED."""
    file_bin = require_tool("file")
    readelf = require_tool("readelf")
    lib_dir = guest_usr / "lib"

    queue = list(root_elfs)
    visited: set[Path] = set()
    needed_map: dict[str, list[str]] = {}

    while queue:
        cur = queue.pop(0)
        resolved = cur.resolve(strict=True)
        if not resolved.is_relative_to(guest_usr.resolve(strict=True)):
            raise RuntimeError(f"ELF symlink escaped guest rootfs: {cur} -> {resolved}")
        if resolved in visited:
            continue
        visited.add(resolved)

        f_out = run_bounded(
            [file_bin, "-L", str(resolved)],
            timeout=timeout,
            check=True,
            label=f"file {resolved.name}",
        ).stdout
        require(
            "ELF 64-bit LSB" in f_out and "ARM aarch64" in f_out,
            f"Expected ARM64 ELF for {resolved.name}, got: {f_out.strip()}",
        )

        r_out = run_bounded(
            [readelf, "-d", str(resolved)],
            timeout=timeout,
            check=True,
            label=f"readelf -d {resolved.name}",
        ).stdout
        needed = _NEEDED_RE.findall(r_out)
        needed_map[resolved.name] = needed
        for dep in needed:
            dep_path = lib_dir / dep
            require(
                dep_path.exists(),
                f"Unresolved ARM64 DT_NEEDED '{dep}' required by {resolved.name}",
            )
            queue.append(dep_path)

    return needed_map


def run_in_bwrap(
    bwrap: str,
    qemu: str,
    host_ldso: str,
    guest_usr: Path,
    fixtures_dir: Path,
    icd_path: str,
    extra_args: list[str],
    *,
    timeout: float,
    lp_threads: int | None = None,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
) -> subprocess.CompletedProcess[str]:
    """Run frico-gfx-check-aarch64 inside networkless, device-isolated bwrap + qemu-aarch64."""
    cmd = [
        bwrap,
        "--unshare-all",
        "--die-with-parent",
        "--clearenv",
        "--tmpfs", "/",
        "--dir", "/host",
        "--ro-bind", qemu, "/host/qemu-aarch64",
        "--ro-bind", host_ldso, "/host/ld-linux-x86-64.so.2",
        "--ro-bind", "/usr/lib", "/host/lib",
        "--ro-bind", str(guest_usr), "/usr",
        "--symlink", "usr/lib", "/lib",
        "--symlink", "usr/lib", "/lib64",
        "--ro-bind", str(fixtures_dir), "/fixtures",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
        "--setenv", "PATH", "/usr/bin",
        "--setenv", "HOME", "/tmp",
        "--setenv", "XDG_CONFIG_HOME", "/tmp",
        "--setenv", "XDG_DATA_HOME", "/tmp",
        "--setenv", "XDG_CACHE_HOME", "/tmp",
        "--setenv", "VK_DRIVER_FILES", icd_path,
        "--setenv", "VK_ICD_FILENAMES", icd_path,
        "--setenv", "VK_LOADER_LAYERS_DISABLE", "~all~",
    ]
    if lp_threads is not None:
        cmd.extend(["--setenv", "LP_NUM_THREADS", str(lp_threads)])
    cmd.extend([
        "/host/ld-linux-x86-64.so.2",
        "--library-path", "/host/lib",
        "/host/qemu-aarch64",
        "-cpu", qemu_cpu,
        "/usr/bin/frico-gfx-check-aarch64",
        *extra_args,
    ])
    return run_bounded(
        cmd,
        timeout=timeout,
        check=False,
        label=f"bwrap+qemu-aarch64 -cpu {qemu_cpu} {' '.join(extra_args)}",
    )


def clone_usr_without_lib(src_usr: Path, dst_usr: Path, omit_prefix: str) -> None:
    """Create a fast hard-linked copy of guest_usr omitting libraries matching `omit_prefix`."""
    for root, dirs, files in os.walk(src_usr):
        rel = Path(root).relative_to(src_usr)
        out_dir = dst_usr / rel
        out_dir.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            (out_dir / d).mkdir(exist_ok=True)
        for f in files:
            if rel == Path("lib") and f.startswith(omit_prefix):
                continue
            src_f = Path(root) / f
            dst_f = out_dir / f
            if src_f.is_symlink():
                os.symlink(os.readlink(src_f), dst_f)
            else:
                os.link(src_f, dst_f)


def run_turnip_profile(
    *,
    manifest: dict[str, Any],
    items: list[Any],
    inputs_dir: Path,
    arm64_bin: Path,
    scratch: Path,
    bwrap: str,
    qemu: str,
    host_ldso: str,
    probe_timeout: float,
    extract_timeout: float,
    print_sample_json: bool,
) -> None:
    print("=== [turnip] Staging Steam Frame / PICO 4 ARM64 Turnip ICD closure ===")
    guest_usr = stage_guest_rootfs(
        manifest, items, inputs_dir, scratch / "guest_turnip", timeout=extract_timeout
    )
    guest_bin_dir = guest_usr / "bin"
    guest_bin_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(arm64_bin, guest_bin_dir / "frico-gfx-check-aarch64")
    os.chmod(guest_bin_dir / "frico-gfx-check-aarch64", 0o755)

    # Verify extracted Mesa LICENSE text confirms FOSS MIT license
    lic_path = guest_usr / "share" / "licenses" / "deckard-mesa-linux-aarch64" / "LICENSE"
    require(lic_path.is_file() and not lic_path.is_symlink(), f"Missing extracted Mesa LICENSE: {lic_path}")
    lic_text = lic_path.read_text(encoding="utf-8", errors="replace")
    require("The Mesa 3D Graphics Library" in lic_text, "Unexpected Mesa LICENSE header")
    require("Permission is hereby granted, free of charge" in lic_text, "Mesa MIT license text missing")
    require("proprietary" not in lic_text.lower(), "Unexpected proprietary wording in Mesa LICENSE")
    lic_sha = hashlib.sha256(lic_path.read_bytes()).hexdigest()

    # Verify freedreno_icd.aarch64.json matches pinned PICO 4 Turnip expectations
    icd_path = manifest["icd_manifest_path"]
    icd_file = guest_usr / icd_path.removeprefix("/usr/")
    require(icd_file.is_file(), f"Missing Turnip ICD manifest at {icd_file}")
    icd_json = json.loads(icd_file.read_text(encoding="utf-8"))
    require(icd_json["ICD"]["library_path"] == manifest["icd_library_path"], f"Unexpected ICD library_path: {icd_json}")
    require(icd_json["ICD"]["api_version"] == manifest["expected_icd_api_version"], f"Unexpected ICD api_version: {icd_json}")
    require(icd_json["ICD"].get("library_arch") == "64", f"Unexpected ICD library_arch: {icd_json}")

    # Verify exact ARM64 library versions and complete ELF DT_NEEDED closure
    require(
        os.readlink(guest_usr / "lib" / "libsystemd.so.0") == "libsystemd.so.0.40.0",
        "Expected Steam Frame systemd-libs 257.7-2.2 (libsystemd.so.0.40.0)",
    )
    require(
        os.readlink(guest_usr / "lib" / "libudev.so.1") == "libudev.so.1.7.10",
        "Expected Steam Frame systemd-libs 257.7-2.2 (libudev.so.1.7.10)",
    )
    require(
        os.readlink(guest_usr / "lib" / "libdisplay-info.so.1") == "libdisplay-info.so.0.1.1",
        "Expected overpressure-libdisplay-info 0.1.1 (libdisplay-info.so.0.1.1)",
    )
    needed_map = verify_aarch64_elfs_and_closure(
        guest_usr,
        [
            guest_bin_dir / "frico-gfx-check-aarch64",
            guest_usr / "lib" / "libvulkan.so.1",
            guest_usr / "lib" / "libvulkan_freedreno.so",
        ],
        timeout=probe_timeout,
    )
    print(
        f"PASS: [turnip] Verified {len(needed_map)} ARM64 ELFs with 0 unresolved DT_NEEDED "
        f"(libvulkan_freedreno.so api={icd_json['ICD']['api_version']}, "
        f"Mesa LICENSE sha256={lic_sha[:16]}...)"
    )

    # T1: Positive no-GPU Turnip loader + ICD negotiation + vkCreateInstance -> 0 GPUs
    for gate in ("hardware", "gpu-only"):
        res = run_in_bwrap(
            bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES, icd_path,
            ["--mode", gate],
            timeout=probe_timeout,
        )
        require(res.returncode == 1, f"turnip --mode {gate} without GPU returned rc={res.returncode}: {res.stderr}")
        data = json.loads(res.stdout)
        require(data["schema_version"] == 2, f"bad schema_version: {data}")
        require(data["hardware_ready"] is False, f"false hardware_ready on no-GPU Turnip: {data}")
        require(data["gpu_offscreen_ready"] is False, f"false gpu_offscreen_ready on no-GPU Turnip: {data}")
        require(data["live_display_mode_advertised"] is False, f"false live_display_mode_advertised: {data}")
        require(data["scanout_verified"] is False, f"false scanout_verified: {data}")
        require(data["software_test_passed"] is False, f"false software_test_passed: {data}")
        require(data["vulkan_loaded"] is True, f"Turnip ICD failed to create VkInstance: {data}")
        require(data["vk_create_instance_result"] == 0, f"vkCreateInstance != VK_SUCCESS: {data}")
        require(
            data["vk_enum_devices_result"] in (0, -3),
            f"unexpected vkEnumeratePhysicalDevices VkResult (expected 0 or -3 on 0 GPUs): {data}",
        )
        require(data["enumerated_device_count"] == 0 and data["devices"] == [], f"expected 0 GPUs: {data}")
        require(data["verdict"] == "icd_loaded_no_gpu", f"expected icd_loaded_no_gpu, got {data['verdict']}")
        ge = data["gamescope_required_extensions"]
        require(ge["scope"] == "required_extensions_only", f"bad gamescope scope: {ge}")
        require(
            ge["status"] == "unqueried"
            and ge["reason"] == "no_physical_devices"
            and ge["queried"] is False
            and ge["all_required_present"] is False
            and ge["missing"] == []
            and all(v is None for v in ge["required"].values()),
            f"expected unqueried gamescope extensions on 0-GPU Turnip: {ge}",
        )
        ip = data["icd_probe"]
        require(ip["attempted"] is True, f"icd_probe not attempted: {ip}")
        require(ip["manifest_ok"] is True, f"icd_probe manifest_ok false: {ip}")
        require(ip["dlopen_ok"] is True, f"icd_probe dlopen_ok false: {ip}")
        require(ip["negotiate_ok"] is True and ip["negotiated_version"] >= 5, f"icd_probe negotiation failed: {ip}")
        require(ip["has_get_instance_proc_addr"] is True and ip["has_create_instance"] is True, f"icd_probe missing symbols: {ip}")
        require(ip["library_path"] == "/usr/lib/libvulkan_freedreno.so", f"unexpected library_path: {ip}")
        require(ip["api_version"] == manifest["expected_icd_api_version"], f"unexpected api_version: {ip}")
        if gate == "hardware":
            print(
                f"PASS: [turnip] Real ARM64 Vulkan loader + Mesa Turnip ICD loaded & negotiated "
                f"(v{ip['negotiated_version']}, api={ip['api_version']}), vkCreateInstance=0, "
                f"vkEnumeratePhysicalDevices={data['vk_enum_devices_result']}, "
                f"enumerated_devices=0 -> verdict=icd_loaded_no_gpu (hardware_ready=false)",
                flush=True,
            )
            if print_sample_json:
                print(res.stdout)
        else:
            print("PASS: [turnip] --mode gpu-only also classified no-GPU Turnip cleanly (verdict=icd_loaded_no_gpu)")

    # T2: Negative missing shared library (omit overpressure-libdisplay-info)
    nolib_usr = scratch / "guest_turnip_nolib" / "usr"
    clone_usr_without_lib(guest_usr, nolib_usr, "libdisplay-info.so")
    res_nolib = run_in_bwrap(
        bwrap, qemu, host_ldso, nolib_usr, DEFAULT_FIXTURES, icd_path,
        ["--mode", "hardware"],
        timeout=probe_timeout,
    )
    require(res_nolib.returncode != 0, "missing libdisplay-info unexpectedly returned 0")
    d_nolib = json.loads(res_nolib.stdout)
    require(d_nolib["hardware_ready"] is False and d_nolib["vulkan_loaded"] is False, f"expected vulkan_loaded=false: {d_nolib}")
    require(d_nolib["vk_create_instance_result"] != 0, f"expected non-zero vkCreateInstance result: {d_nolib}")
    require(d_nolib["verdict"] == "vulkan_init_failed", f"expected vulkan_init_failed, got {d_nolib['verdict']}")
    require(
        d_nolib["gamescope_required_extensions"]["status"] == "unqueried"
        and d_nolib["gamescope_required_extensions"]["reason"] == "vulkan_init_failed"
        and d_nolib["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on missing lib: {d_nolib['gamescope_required_extensions']}",
    )
    ip_nl = d_nolib["icd_probe"]
    require(ip_nl["attempted"] is True and ip_nl["manifest_ok"] is True and ip_nl["dlopen_ok"] is False, f"bad icd_probe: {ip_nl}")
    require("libdisplay-info.so.1" in ip_nl["error"], f"expected missing libdisplay-info.so.1 in error: {ip_nl}")
    print(
        f"PASS: [turnip] Negative missing-library check differentiated from no-GPU "
        f"(vkCreateInstance={d_nolib['vk_create_instance_result']}, verdict=vulkan_init_failed, "
        f"dlopen_ok=false: libdisplay-info.so.1 missing)"
    )

    # T3: Negative missing ICD manifest
    res_noman = run_in_bwrap(
        bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES,
        "/usr/share/vulkan/icd.d/missing_turnip.json",
        ["--mode", "hardware"],
        timeout=probe_timeout,
    )
    require(res_noman.returncode != 0, "missing Turnip manifest unexpectedly returned 0")
    d_noman = json.loads(res_noman.stdout)
    require(d_noman["hardware_ready"] is False and d_noman["vulkan_loaded"] is False, f"bad missing-manifest report: {d_noman}")
    require(d_noman["verdict"] == "vulkan_init_failed", f"expected vulkan_init_failed: {d_noman}")
    require(d_noman["icd_probe"]["attempted"] is True and d_noman["icd_probe"]["manifest_ok"] is False, f"bad icd_probe: {d_noman['icd_probe']}")
    require(
        d_noman["gamescope_required_extensions"]["status"] == "unqueried"
        and d_noman["gamescope_required_extensions"]["reason"] == "vulkan_init_failed"
        and d_noman["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on missing manifest: {d_noman['gamescope_required_extensions']}",
    )
    print("PASS: [turnip] Negative missing-manifest check failed cleanly (verdict=vulkan_init_failed, manifest_ok=false)")

    # T4: Offline display fixture check under Steam Frame ARM64 guest rootfs
    res_disp = run_in_bwrap(
        bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES, icd_path,
        ["--skip-render", "--target-hz", "90", "--modes-file", "/fixtures/modes_pico4_full.txt"],
        timeout=probe_timeout,
    )
    require(res_disp.returncode == 0, f"display fixture check failed: {res_disp.stderr}")
    d_disp = json.loads(res_disp.stdout)
    require(d_disp["verdict"] == "display_fixture_ok" and d_disp["hardware_ready"] is False, f"bad display fixture verdict: {d_disp}")
    require(
        d_disp["gamescope_required_extensions"]["status"] == "unqueried"
        and d_disp["gamescope_required_extensions"]["reason"] == "render_skipped"
        and d_disp["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on skip-render: {d_disp['gamescope_required_extensions']}",
    )
    print("PASS: [turnip] Offline Sharp LS026B3SA 90 Hz display fixture validated on Steam Frame ARM64 rootfs")


def run_lavapipe_profile(
    *,
    manifest: dict[str, Any],
    items: list[Any],
    inputs_dir: Path,
    arm64_bin: Path,
    scratch: Path,
    bwrap: str,
    qemu: str,
    host_ldso: str,
    lp_threads: int,
    probe_timeout: float,
    render_timeout: float,
    extract_timeout: float,
    print_sample_json: bool,
) -> None:
    print("=== [lavapipe] Staging Holo Core mash-20251118.3 ARM64 lavapipe closure ===")
    guest_usr = stage_guest_rootfs(
        manifest, items, inputs_dir, scratch / "guest_lavapipe", timeout=extract_timeout
    )
    guest_bin_dir = guest_usr / "bin"
    guest_bin_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(arm64_bin, guest_bin_dir / "frico-gfx-check-aarch64")
    os.chmod(guest_bin_dir / "frico-gfx-check-aarch64", 0o755)

    icd_path = manifest["icd_manifest_path"]
    icd_file = guest_usr / icd_path.removeprefix("/usr/")
    require(icd_file.is_file(), f"Missing lavapipe ICD manifest at {icd_file}")
    needed_map = verify_aarch64_elfs_and_closure(
        guest_usr,
        [
            guest_bin_dir / "frico-gfx-check-aarch64",
            guest_usr / "lib" / "libvulkan.so.1",
            guest_usr / "lib" / "libvulkan_lvp.so",
        ],
        timeout=probe_timeout,
    )
    print(f"PASS: [lavapipe] Verified {len(needed_map)} ARM64 ELFs with 0 unresolved DT_NEEDED")

    # L1: Real ARM64 4320x2160 stereo offscreen render + pixel readback
    res = run_in_bwrap(
        bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES, icd_path,
        ["--mode", "lavapipe-test", "--target-hz", "72", "--modes-file", "/fixtures/modes_pico4_full.txt"],
        timeout=render_timeout,
        lp_threads=lp_threads,
    )
    require(res.returncode == 0, f"ARM64 lavapipe-test failed (rc={res.returncode}): {res.stderr}\n{res.stdout}")
    data = json.loads(res.stdout)
    require(data["schema_version"] == 2, f"bad schema_version: {data}")
    require(data["verdict"] == "software_lavapipe_only", f"bad verdict: {data['verdict']}")
    require(data["gpu_offscreen_ready"] is False, "gpu_offscreen_ready must be false")
    require(data["live_display_mode_advertised"] is False, "live_display_mode_advertised must be false")
    require(data["hardware_ready"] is False, "hardware_ready must be false")
    require(data["scanout_verified"] is False, "scanout_verified must be false")
    require(data["software_test_passed"] is True, "software_test_passed must be true")
    require(len(data["devices"]) == 1, f"expected 1 lavapipe device: {data['devices']}")
    dev = data["devices"][0]
    require(
        dev["path_class"] == "software_lavapipe" and dev["driver_id"] == 13 and dev["device_type"] == "cpu",
        f"unexpected lavapipe device metadata: {dev}",
    )
    expected_lvp_req = {
        "VK_KHR_external_memory_fd": True,
        "VK_EXT_external_memory_dma_buf": True,
        "VK_KHR_external_semaphore_fd": False,
        "VK_EXT_robustness2": True,
    }
    for ge in (dev["gamescope_required_extensions"], data["gamescope_required_extensions"]):
        require(ge["scope"] == "required_extensions_only", f"bad gamescope scope: {ge}")
        require(
            ge["status"] == "missing_required_extensions"
            and ge["queried"] is True
            and ge["all_required_present"] is False
            and ge["device_extensions_enum_result"] == 0
            and ge["device_extension_count"] > 0
            and ge["required"] == expected_lvp_req
            and ge["missing"] == ["VK_KHR_external_semaphore_fd"],
            f"unexpected pinned Lavapipe 25.2.7 Gamescope extensions: {ge}",
        )
    for ext_name, ext_val in expected_lvp_req.items():
        require(dev["extensions"][ext_name] is ext_val, f"extensions[{ext_name}] mismatch: {dev['extensions']}")
    rr = data["render"]
    require(rr["passed"] is True and rr["native_pico4_geometry"] is True, f"render failed: {rr}")
    require(rr["surface_width"] == 4320 and rr["surface_height"] == 2160, f"wrong dimensions: {rr}")
    require(rr["verified_pixels"] == 9331200 and rr["bad_pixels"] == 0, f"bad pixel counts: {rr}")
    require(rr["left_eye_verified"] == 4665600 and rr["right_eye_verified"] == 4665600, f"bad eye counts: {rr}")
    require(rr["seam_verified"] == 17280 and rr["seam_bad"] == 0, f"bad seam counts: {rr}")
    sp = rr["sample_pixels"]
    require(sp["left_outer"]["rgba"] == [255, 64, 32, 255], f"bad left_outer: {sp}")
    require(sp["left_seam"]["x"] == 2159 and sp["left_seam"]["rgba"] == [64, 64, 96, 255], f"bad left_seam: {sp}")
    require(sp["right_seam"]["x"] == 2160 and sp["right_seam"]["rgba"] == [96, 192, 255, 255], f"bad right_seam: {sp}")
    require(sp["right_outer"]["rgba"] == [32, 64, 64, 255], f"bad right_outer: {sp}")
    require(data["display"]["ready"] is True and data["display"]["timing_exact_match"] is True, f"bad display: {data['display']}")
    require(data["display"]["selected_mode"]["vtotal"] == 2781, f"expected 72Hz vtotal=2781: {data['display']}")
    print(
        f"PASS: [lavapipe] ARM64 frico-gfx-check-aarch64 verified 9,331,200/9,331,200 stereo pixels "
        f"on guest {dev['device_name']} ({dev['driver_info']}); hardware_ready=false"
    )
    if print_sample_json:
        print(res.stdout)

    # L2: Software fallback strictly rejected in hardware & gpu-only modes (contrasted with Turnip icd_loaded_no_gpu)
    for gate in ("hardware", "gpu-only"):
        res_g = run_in_bwrap(
            bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES, icd_path,
            ["--mode", gate],
            timeout=probe_timeout,
            lp_threads=lp_threads,
        )
        require(res_g.returncode != 0, f"--mode {gate} falsely passed on ARM64 lavapipe")
        d_g = json.loads(res_g.stdout)
        require(d_g["hardware_ready"] is False and d_g["gpu_offscreen_ready"] is False, f"bad flags: {d_g}")
        require(d_g["verdict"] == "fallback_software_rejected", f"expected fallback_software_rejected, got {d_g['verdict']}")
        require(d_g["enumerated_device_count"] == 1, f"expected 1 software device: {d_g}")
        require(
            d_g["devices"][0]["gamescope_required_extensions"]["missing"] == ["VK_KHR_external_semaphore_fd"],
            f"unexpected rejected-device gamescope_required_extensions: {d_g['devices'][0]}",
        )
        require(
            d_g["gamescope_required_extensions"]["status"] == "unqueried"
            and d_g["gamescope_required_extensions"]["reason"] == "no_selected_device_for_mode"
            and d_g["gamescope_required_extensions"]["missing"] == [],
            f"unexpected top-level gamescope_required_extensions on rejected fallback: {d_g['gamescope_required_extensions']}",
        )
    print("PASS: [lavapipe] ARM64 --mode hardware and --mode gpu-only rejected software fallback (verdict=fallback_software_rejected)")

    # L3: Seam bleed regression on real ARM64 lavapipe
    res_bleed = run_in_bwrap(
        bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES, icd_path,
        ["--mode", "lavapipe-test", "--inject-corrupt-eye", "bleed"],
        timeout=render_timeout,
        lp_threads=lp_threads,
    )
    require(res_bleed.returncode != 0, "seam-bleed fault unexpectedly passed")
    d_bleed = json.loads(res_bleed.stdout)
    require(d_bleed["verdict"] == "render_failed", f"expected render_failed: {d_bleed}")
    require(d_bleed["render"]["left_eye_bad"] == 0, f"bad left_eye_bad: {d_bleed['render']}")
    require(d_bleed["render"]["right_eye_bad"] == 64 * 2160, f"bad right_eye_bad: {d_bleed['render']}")
    require(d_bleed["render"]["seam_bad"] == 4 * 2160, f"bad seam_bad: {d_bleed['render']}")
    print("PASS: [lavapipe] ARM64 seam-bleed regression caught (left_bad=0, right_bad=138240, seam_bad=8640)")

    # L4: Missing ICD fails cleanly
    res_noicd = run_in_bwrap(
        bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES, "/nonexistent_icd.json",
        ["--mode", "hardware"],
        timeout=probe_timeout,
        lp_threads=lp_threads,
    )
    require(res_noicd.returncode != 0, "missing ICD unexpectedly passed")
    d_noicd = json.loads(res_noicd.stdout)
    require(d_noicd["verdict"] == "vulkan_init_failed" and d_noicd["hardware_ready"] is False, f"bad missing-ICD report: {d_noicd}")
    require(d_noicd["icd_probe"]["attempted"] is True and d_noicd["icd_probe"]["manifest_ok"] is False, f"bad icd_probe: {d_noicd['icd_probe']}")
    require(
        d_noicd["gamescope_required_extensions"]["status"] == "unqueried"
        and d_noicd["gamescope_required_extensions"]["reason"] == "vulkan_init_failed"
        and d_noicd["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on lavapipe missing ICD: {d_noicd['gamescope_required_extensions']}",
    )
    print("PASS: [lavapipe] ARM64 missing ICD failed cleanly (verdict=vulkan_init_failed)")

    # L5: Unprobed 1024x768 DSI hazard rejected
    res_unp = run_in_bwrap(
        bwrap, qemu, host_ldso, guest_usr, DEFAULT_FIXTURES, icd_path,
        ["--skip-render", "--drm-sysfs-dir", "/fixtures/drm_sysfs_unprobed"],
        timeout=probe_timeout,
        lp_threads=lp_threads,
    )
    require(res_unp.returncode != 0, "unprobed 1024x768 DSI hazard unexpectedly passed")
    d_unp = json.loads(res_unp.stdout)
    require(d_unp["display"]["ready"] is False and d_unp["display"]["unprobed_1024x768_hazard"] is True, f"bad hazard report: {d_unp}")
    require(
        d_unp["gamescope_required_extensions"]["status"] == "unqueried"
        and d_unp["gamescope_required_extensions"]["reason"] == "render_skipped"
        and d_unp["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on skip-render hazard: {d_unp['gamescope_required_extensions']}",
    )
    print("PASS: [lavapipe] ARM64 unprobed 1024x768 DSI hazard rejected")


def parse_args(argv: list[str]) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description=(
            "Offline-first isolated ARM64 bwrap + qemu-aarch64 verifier for "
            "frico-gfx-check-aarch64 using shipped Turnip and/or lavapipe FOSS pins."
        )
    )
    ap.add_argument(
        "--profile",
        choices=("turnip", "lavapipe", "all"),
        default="all",
        help="Shipped ARM64 graphics profile to fetch/verify (default: all)",
    )
    ap.add_argument(
        "--inputs-dir",
        "--pkg-cache",
        dest="inputs_dir",
        type=Path,
        default=None,
        help="Existing real directory containing verified pinned packages (strictly read-only offline run)",
    )
    ap.add_argument(
        "--fetch-only",
        action="store_true",
        help="Explicit opt-in: bounded HTTPS download of shipped pins into a NEW private --dest outside the repo",
    )
    ap.add_argument(
        "--dest",
        type=Path,
        default=None,
        help="New private destination directory outside the repo (required with --fetch-only)",
    )
    ap.add_argument(
        "--fetch-ephemeral",
        action="store_true",
        help="Explicit opt-in: bounded HTTPS download into a private temporary scratch under ${TMPDIR:-/tmp}, verify, and delete on exit",
    )
    ap.add_argument(
        "--lp-threads",
        type=int,
        default=2,
        help="LP_NUM_THREADS for guest lavapipe execution (1..16, default: 2)",
    )
    ap.add_argument(
        "--fetch-timeout",
        type=float,
        default=DEFAULT_FETCH_TIMEOUT,
        help="Per-file HTTPS fetch timeout in seconds (default: 60)",
    )
    ap.add_argument(
        "--probe-timeout",
        type=float,
        default=DEFAULT_PROBE_TIMEOUT,
        help="Per-probe bwrap+qemu-aarch64 timeout in seconds (default: 60)",
    )
    ap.add_argument(
        "--render-timeout",
        type=float,
        default=DEFAULT_RENDER_TIMEOUT,
        help="Per-render lavapipe bwrap+qemu-aarch64 timeout in seconds (default: 240)",
    )
    ap.add_argument(
        "--print-sample-json",
        action="store_true",
        help="Print sample JSON output from primary guest probe(s)",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)

    # Validate numeric bounds & strict mode separation
    if args.lp_threads < 1 or args.lp_threads > 16:
        raise RuntimeError("--lp-threads must be between 1 and 16")
    for name, val, lo, hi in (
        ("--fetch-timeout", args.fetch_timeout, 1.0, 300.0),
        ("--probe-timeout", args.probe_timeout, 5.0, 300.0),
        ("--render-timeout", args.render_timeout, 10.0, 600.0),
    ):
        if not math.isfinite(val) or val < lo or val > hi:
            raise RuntimeError(f"{name} must be a finite number between {lo} and {hi} seconds")

    mode_count = sum(bool(x) for x in (args.inputs_dir is not None, args.fetch_only, args.fetch_ephemeral))
    if mode_count == 0:
        raise RuntimeError(
            "Offline execution requires --inputs-dir <EXISTING_DIR>. "
            "To explicitly download shipped FOSS pins over HTTPS, use either "
            "--fetch-only --dest <NEW_PRIVATE_DIR> or --fetch-ephemeral."
        )
    if mode_count > 1:
        raise RuntimeError(
            "Specify exactly one of --inputs-dir (offline), --fetch-only --dest <NEW_DIR>, or --fetch-ephemeral"
        )
    if args.dest is not None and not args.fetch_only:
        raise RuntimeError("--dest is valid only with --fetch-only")
    if args.fetch_only and args.dest is None:
        raise RuntimeError("--fetch-only requires --dest <NEW_PRIVATE_DIR>")

    frico_dev = load_frico_dev_readonly(REPO_ROOT)
    profiles = ["turnip", "lavapipe"] if args.profile == "all" else [args.profile]
    loaded, unique_plan, total_declared = deduplicate_plan(frico_dev, profiles)

    # Mode 1: Explicit bounded fetch into a brand-new private directory outside the repo
    if args.fetch_only:
        reject_symlink_components(args.dest, "--dest")
        dest_dir, created_dirs = frico_dev._create_new_private_dest(args.dest, REPO_ROOT)
        print(
            f"=== Fetching {len(unique_plan)} deduplicated pinned FOSS ARM64 archives "
            f"({total_declared / (1024 * 1024):.2f} MiB <= 350.00 MiB) into {dest_dir} ==="
        )
        try:
            fetched_bytes = fetch_pinned_plan(
                frico_dev, unique_plan, dest_dir, timeout=args.fetch_timeout
            )
        except Exception:
            for created in reversed(created_dirs):
                try:
                    os.rmdir(created)
                except OSError:
                    pass
            raise
        print(
            f"PASS: Staged {len(unique_plan)} verified FOSS archives "
            f"({fetched_bytes / (1024 * 1024):.2f} MiB) in {dest_dir}. "
            f"Run offline verification with --inputs-dir {dest_dir} --profile {args.profile}."
        )
        return 0

    # Modes 2 & 3: Offline execution (using existing --inputs-dir or ephemeral private scratch)
    bwrap = require_tool("bwrap")
    qemu = require_tool("qemu-aarch64")
    host_ldso = find_host_ldso()
    reject_symlink_components(DEFAULT_FIXTURES, "fixtures directory")

    scratch_parent = reject_symlink_components(
        Path(os.environ.get("TMPDIR") or tempfile.gettempdir()),
        "TMPDIR",
    )
    scratch_parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="frico-arm64-guest.", dir=str(scratch_parent)) as td:
        scratch = Path(td)
        os.chmod(scratch, 0o700)

        if args.fetch_ephemeral:
            pkg_dir, _created = frico_dev._create_new_private_dest(scratch / "ephemeral_pkgs", REPO_ROOT)
            print(
                f"=== Fetching {len(unique_plan)} deduplicated pinned FOSS ARM64 archives "
                f"({total_declared / (1024 * 1024):.2f} MiB <= 350.00 MiB) into ephemeral scratch ==="
            )
            fetch_pinned_plan(frico_dev, unique_plan, pkg_dir, timeout=args.fetch_timeout)
            active_inputs_dir = pkg_dir
        else:
            active_inputs_dir = args.inputs_dir
            require(active_inputs_dir is not None, "missing --inputs-dir")

        # Verify every required archive offline (read-only, O_NOFOLLOW, size + SHA-256)
        verified_bytes = verify_offline_inputs(active_inputs_dir, unique_plan)
        print(
            f"PASS: Verified {len(unique_plan)} pinned FOSS ARM64 archives offline "
            f"({verified_bytes / (1024 * 1024):.2f} MiB <= 350.00 MiB, read-only)"
        )

        print("=== Building Linux ARM64 frico-gfx-check-aarch64 ===")
        arm64_bin = scratch / "frico-gfx-check-aarch64"
        build_arm64_binary(arm64_bin, scratch, timeout=DEFAULT_BUILD_TIMEOUT)

        if "turnip" in profiles:
            t_manifest, t_items = loaded["turnip"]
            run_turnip_profile(
                manifest=t_manifest,
                items=t_items,
                inputs_dir=active_inputs_dir,
                arm64_bin=arm64_bin,
                scratch=scratch,
                bwrap=bwrap,
                qemu=qemu,
                host_ldso=host_ldso,
                probe_timeout=args.probe_timeout,
                extract_timeout=DEFAULT_EXTRACT_TIMEOUT,
                print_sample_json=args.print_sample_json,
            )

        if "lavapipe" in profiles:
            l_manifest, l_items = loaded["lavapipe"]
            run_lavapipe_profile(
                manifest=l_manifest,
                items=l_items,
                inputs_dir=active_inputs_dir,
                arm64_bin=arm64_bin,
                scratch=scratch,
                bwrap=bwrap,
                qemu=qemu,
                host_ldso=host_ldso,
                lp_threads=args.lp_threads,
                probe_timeout=args.probe_timeout,
                render_timeout=args.render_timeout,
                extract_timeout=DEFAULT_EXTRACT_TIMEOUT,
                print_sample_json=args.print_sample_json,
            )

    print(
        f"=== ALL ARM64 GUEST VERIFICATION CHECKS PASSED (profile={args.profile}, "
        "all temporary staging cleaned) ==="
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        sys.stdout.flush()
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        raise SystemExit(1)
