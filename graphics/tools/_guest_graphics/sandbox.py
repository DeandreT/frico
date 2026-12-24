# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Guest build, archive extraction, ELF closure and sandbox execution."""

from __future__ import annotations

from collections.abc import Mapping
from functools import lru_cache
import os
from pathlib import Path
import re
import subprocess
from typing import BinaryIO

from .common import DEFAULT_QEMU_CPU, GFX_DIR, require, require_tool, run_bounded
from .inputs import GuestManifest, PinnedPackage

_NEEDED_RE = re.compile(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]")
_SAFE_SO_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]+\.so(\.[0-9A-Za-z._+-]+)*$")
_SAFE_JSON_NAME_RE = re.compile(r"^[A-Za-z0-9._+-]+\.json$")


def build_arm64_binary(out_bin: Path, scratch: Path, *, timeout: float) -> None:
    require(
        out_bin == scratch / "frico-gfx-check-aarch64",
        "ARM64 checker must use its fixed private build output",
    )
    run_bounded(
        [
            require_tool("bash"),
            str(GFX_DIR / "native" / "build.sh"),
            "arm64",
            str(scratch),
        ],
        timeout=timeout,
        check=True,
        label="locked offline Rust ARM64 cross-build",
    )


def _is_safe_tar_member_name(name: str) -> bool:
    if not name or name.startswith("/") or "\\" in name or "\x00" in name:
        return False
    return not any(p in ("", ".", "..") for p in name.split("/"))


def _select_safe_members(
    bsdtar: str,
    archive: BinaryIO,
    filename: str,
    extra_exact_files: set[str],
    *,
    timeout: float,
) -> list[str]:
    """Inspect tar headers before extraction; allow only vetted usr/lib/*.so*, ICD JSON, and exact license files."""
    archive.seek(0)
    res = run_bounded(
        [bsdtar, "-tvf", "-"],
        stdin=archive,
        timeout=timeout,
        check=True,
        label=f"bsdtar -tvf {filename}",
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
                raise RuntimeError(f"Malformed symlink entry in {filename}: {line}")
            name, target = rest.split(" -> ", 1)
        elif mode == "-":
            name = rest
        else:
            continue

        if not _is_safe_tar_member_name(name):
            continue

        keep = False
        seg = name.split("/")
        if (
            len(seg) == 3
            and seg[0] == "usr"
            and seg[1] == "lib"
            and _SAFE_SO_NAME_RE.match(seg[2])
        ):
            # Explicitly exclude DRM shims and Vulkan layer DSOs from the guest rootfs.
            if "drm_shim" not in seg[2] and not seg[2].startswith("libVkLayer_"):
                keep = True
        elif (
            len(seg) == 5
            and seg[:4] == ["usr", "share", "vulkan", "icd.d"]
            and _SAFE_JSON_NAME_RE.match(seg[4])
        ) or name in extra_exact_files:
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
                f"Unsafe symlink target in {filename}: {name} -> {target!r}",
            )
            require(
                len(seg) == 3 and seg[0] == "usr" and seg[1] == "lib",
                f"Symlink allowed only inside usr/lib/: {name}",
            )
        selected.append(name)
    return selected


def stage_guest_rootfs(
    manifest: GuestManifest,
    items: list[PinnedPackage],
    archives: Mapping[str, BinaryIO],
    guest_root: Path,
    *,
    timeout: float,
) -> Path:
    """Extract vetted ARM64 members only from the verified archive streams."""
    bsdtar = require_tool("bsdtar")
    guest_root.mkdir(parents=True, exist_ok=True)
    extra_by_pkg: dict[str, set[str]] = {}
    for p in manifest["packages"]:
        lic_file = p.get("license_file")
        if isinstance(lic_file, str) and lic_file:
            require(
                _is_safe_tar_member_name(lic_file),
                f"Unsafe license_file path: {lic_file!r}",
            )
            extra_by_pkg.setdefault(p["filename"], set()).add(lic_file)

    for item in items:
        archive = archives[item.filename]
        members = _select_safe_members(
            bsdtar,
            archive,
            item.filename,
            extra_by_pkg.get(item.filename, set()),
            timeout=timeout,
        )
        if not members:
            raise RuntimeError(
                f"No vetted ARM64 library/ICD members found in {item.filename}"
            )
        archive.seek(0)
        run_bounded(
            [
                bsdtar,
                "--no-same-owner",
                "--no-same-permissions",
                "-xf",
                "-",
                "-C",
                str(guest_root),
                "--",
                *members,
            ],
            stdin=archive,
            timeout=timeout,
            check=True,
            label=f"bsdtar -xf {item.filename}",
        )

    guest_usr = guest_root / "usr"
    require(
        (guest_usr / "lib" / "ld-linux-aarch64.so.1").exists(),
        "Missing ARM64 ld-linux-aarch64.so.1",
    )
    require(
        (guest_usr / "lib" / "libvulkan.so.1").exists(), "Missing ARM64 libvulkan.so.1"
    )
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


@lru_cache(maxsize=1)
def _qemu_libraries(qemu: str, loader: str) -> tuple[tuple[str, str], ...]:
    """Mount only the host libraries required by the installed QEMU executable."""
    linkage = run_bounded(
        [require_tool("ldd"), qemu],
        env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        check=True,
        timeout=15,
        label="host QEMU dependency listing",
    )
    loader_path = Path(loader).resolve(strict=True)
    mounts: dict[str, str] = {}
    for line in linkage.stdout.splitlines():
        line = line.strip()
        if line.startswith("linux-vdso.so."):
            continue
        entry, marker, address = line.rpartition(" (")
        require(
            bool(marker) and address.endswith(")"),
            f"Unrecognized QEMU dependency: {line}",
        )
        alias, sep, source = entry.partition(" => ")
        source_path = Path(source if sep else alias)
        require(source_path.is_absolute(), f"Missing QEMU dependency: {line}")
        path = source_path.resolve(strict=True)
        if path == loader_path:
            continue
        name = Path(alias).name
        require(
            _SAFE_SO_NAME_RE.fullmatch(name) is not None
            and path.is_file()
            and any(path.is_relative_to(root) for root in ("/usr/lib", "/usr/lib64"))
            and name not in mounts,
            f"Unexpected host QEMU dependency: {line}",
        )
        mounts[name] = str(path)
    require(bool(mounts), "No shared dependencies found for host QEMU")
    return tuple(mounts.items())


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
        "--tmpfs",
        "/",
        "--dir",
        "/host",
        "--ro-bind",
        qemu,
        "/host/qemu-aarch64",
        "--ro-bind",
        host_ldso,
        "/host/ld-linux-x86-64.so.2",
        "--dir",
        "/host/lib",
        "--ro-bind",
        str(guest_usr),
        "/usr",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--ro-bind",
        str(fixtures_dir),
        "/fixtures",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--setenv",
        "PATH",
        "/usr/bin",
        "--setenv",
        "HOME",
        "/tmp",
        "--setenv",
        "XDG_CONFIG_HOME",
        "/tmp",
        "--setenv",
        "XDG_DATA_HOME",
        "/tmp",
        "--setenv",
        "XDG_CACHE_HOME",
        "/tmp",
        "--setenv",
        "VK_DRIVER_FILES",
        icd_path,
        "--setenv",
        "VK_ICD_FILENAMES",
        icd_path,
        "--setenv",
        "VK_LOADER_LAYERS_DISABLE",
        "~all~",
    ]
    for name, source in _qemu_libraries(qemu, host_ldso):
        cmd.extend(["--ro-bind", source, f"/host/lib/{name}"])
    if lp_threads is not None:
        cmd.extend(["--setenv", "LP_NUM_THREADS", str(lp_threads)])
    cmd.extend(
        [
            "/host/ld-linux-x86-64.so.2",
            "--library-path",
            "/host/lib",
            "/host/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            "/usr/bin/frico-gfx-check-aarch64",
            *extra_args,
        ]
    )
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
