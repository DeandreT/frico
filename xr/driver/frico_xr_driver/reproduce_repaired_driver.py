# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded offline recipe to reproduce the pinned repaired ARM64 driver_monado.so.

Reconstructs the original diagnostic, physical-only plugin, or its
optional-controller fixture from Monado v25.1.0 + Overpressure 2026.12.6 and
caller-supplied already-downloaded pinned FOSS archives. Performs no network
access, never executes PKGBUILD, and refuses to write --output unless the
resulting ELF matches the exact hardcoded size, SHA-256, and GNU Build ID.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
from typing import Literal, get_args

from frico_xr_driver._smoke_manifest import (
    DEFAULT_MANIFEST_PATH,
    DriverSmokeError,
    load_manifest,
)
from frico_xr_driver.openvr_lifecycle import (
    SDK_SHA256,
    _driver_pin,
    _verify_pinned_driver_file,
)
from frico_xr_driver.smoke import _validate_work_dir, verify_package_inputs

MONADO_COMMIT = "3b450e37b624f5edea366492ee2d267d673a35aa"
MONADO_TARBALL_URL = (
    f"https://gitlab.freedesktop.org/monado/monado/-/archive/{MONADO_COMMIT}/"
    f"monado-{MONADO_COMMIT}.tar.gz"
)
MONADO_TARBALL_BYTES = 5_263_875
MONADO_TARBALL_SHA256 = (
    "c168bf08bb924537ffd36b781fc9832b6495a3c483ba0d5bcfe142bbc33f0227"
)
MONADO_SIMULATED_HMD_SHA256 = (
    "28bc12994a8de38bbf72f94016d741cb4f56f5d34943b9bcfdb83f6929935c82"
)
MONADO_BINDINGS_PY_SHA256 = (
    "21a9ae4cbf55e1cd8d0db02920e43b2731bd85f18af4cbb3c584567622b324f6"
)

OVERPRESSURE_COMMIT = "a78867170d00cbc4cfc6854eb6968813da10eaf3"
OVERPRESSURE_TARBALL_URL = (
    f"https://github.com/overpressure/packages/archive/{OVERPRESSURE_COMMIT}.tar.gz"
)
OVERPRESSURE_TARBALL_BYTES = 824_343
OVERPRESSURE_TARBALL_SHA256 = (
    "b792cdf6f58c948084d61edc398b81ed0a2d8f0b9a38f24e4cb064dfe35dacfb"
)
OVERPRESSURE_PKGBUILD_SHA256 = (
    "dfbce411bab0eb38a4abc49a9546fc17a1d76e90d9ac450d38c26baef0c99392"
)

SOURCE_DATE_EPOCH = "1767225600"
MIN_JOBS = 1
MAX_JOBS = 16

_PKGBUILD_PATCHES: tuple[str, ...] = (
    "monado-pico4-driver.patch",
    "monado-steamvr-pico4.patch",
    "monado-service-sigterm.patch",
    "monado-slam-prediction.patch",
    "monado-steamvr-battery.patch",
    "monado-vk-mutex-init-failure.patch",
    "monado-steamvr-presence.patch",
    "monado-steamvr-camera.patch",
    "monado-steamvr-room.patch",
    "monado-steamvr-pico-controller.patch",
    "monado-steamvr-roomview-mesh.patch",
    "monado-steamvr-floor.patch",
    "monado-steamvr-frame-rates.patch",
    "monado-steamvr-lenses-standby.patch",
    "monado-steamvr-brightness.patch",
    "monado-steamvr-hidden-area.patch",
    "monado-steamvr-head-control.patch",
)

_PICO4_DRIVER_FILES: tuple[str, ...] = (
    "pico4_interface.h",
    "pico4_hmd.c",
    "pico4_ssc.h",
    "pico4_ssc.c",
    "pico4_lens.h",
    "pico4_lens.c",
    "pico4_ipd.h",
    "pico4_ipd.c",
    "pico4_cam.h",
    "pico4_cam.c",
    "pico4_station.h",
    "pico4_station.c",
    "pico4_tcam.h",
    "pico4_tcam.c",
    "pico4_passthrough.h",
    "pico4_passthrough.c",
    "pico4_roomview.h",
    "pico4_slam.h",
    "pico4_slam.c",
    "pico4_slam_feed.h",
    "pico4_blemcu.h",
    "pico4_blemcu.c",
    "pico4_controller.h",
    "pico4_controller.c",
    "pico4_fusion.h",
    "pico4_fusion.c",
    "pico4_ctrack.h",
    "pico4_ctrack.cpp",
    "pico4_ctrack_types.hpp",
    "pico4_ctrack_model.hpp",
    "pico4_ctrack_model.cpp",
    "pico4_ctrack_solve.hpp",
    "pico4_ctrack_solve.cpp",
    "pico4_ctrack_init.hpp",
    "pico4_ctrack_init.cpp",
    "pico4_ctrack_blob.hpp",
    "pico4_ctrack_blob.cpp",
    "pico4_ctrack_imu.hpp",
    "pico4_ctrack_imu.cpp",
    "pico4_ctrack_engine.hpp",
    "pico4_ctrack_engine.cpp",
    "pico4_ctrack_runner.hpp",
    "pico4_ctrack_runner.cpp",
    "pico4_ctrack_calib.hpp",
    "pico4_ctrack_calib.cpp",
    "pico4_aimgrip.h",
)

_SIMULATED_HMD_OLD = (
    "\thmd->base.update_inputs = u_device_noop_update_inputs;\n"
    "\thmd->base.get_tracked_pose = simulated_hmd_get_tracked_pose;\n"
    "\thmd->base.get_view_poses = u_device_get_view_poses;\n"
    "\thmd->base.get_visibility_mask = u_device_get_visibility_mask;\n"
    "\thmd->base.ref_space_usage = simulated_ref_space_usage;\n"
    "\thmd->base.destroy = simulated_hmd_destroy;\n"
)
_SIMULATED_HMD_NEW = (
    "\tu_device_populate_function_pointers(&hmd->base, "
    "simulated_hmd_get_tracked_pose, simulated_hmd_destroy);\n"
    "\thmd->base.get_view_poses = u_device_get_view_poses;\n"
    "\thmd->base.ref_space_usage = simulated_ref_space_usage;\n"
)
_BINDINGS_PARENT_OLD = "            for parent in parent_profiles:\n"
_BINDINGS_PARENT_NEW = (
    '            for parent in sorted(parent_profiles, key=attrgetter("name")):\n'
)

_HOST_REQUIRED_DIRS: tuple[Path, ...] = (
    Path("/usr/include/c++/16"),
    Path("/usr/include/c++/16/x86_64-pc-linux-gnu"),
    Path("/usr/share/eigen3/cmake"),
    Path("/usr/lib/zig/libc/include/aarch64-linux-any"),
    Path("/usr/lib/zig/libc/include/any-linux-any"),
)
_HOST_REQUIRED_TOOLS: tuple[str, ...] = (
    "zig",
    "cmake",
    "ninja",
    "pkg-config",
    "llvm-ar",
    "llvm-ranlib",
    "llvm-strip",
    "patch",
    "tar",
)
_WRAPPER_SAFE_PATH_RE = re.compile(r"/[A-Za-z0-9._/+-]+")


def _validate_wrapper_path(path: Path | str, *, label: str) -> str:
    text = os.fspath(path)
    if (
        not _WRAPPER_SAFE_PATH_RE.fullmatch(text)
        or text.startswith("//")
        or ".." in Path(text).parts
    ):
        raise DriverSmokeError(
            f"{label} uses an unsupported path for generated bash/CMake wrappers: "
            f"{text!r}. Use a simple absolute path containing only [A-Za-z0-9._/+-] "
            "(no spaces or shell/CMake metacharacters)."
        )
    return text


def _verify_pinned_tarball(
    path: Path, *, expected_bytes: int, expected_sha256: str, label: str
) -> bytes:
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise DriverSmokeError(f"{label} is not a regular file")
        if info.st_size != expected_bytes:
            raise DriverSmokeError(
                f"{label} size mismatch: expected {expected_bytes} B, got {info.st_size} B"
            )
        data = stream.read(expected_bytes + 1)
    if len(data) != expected_bytes:
        raise DriverSmokeError(
            f"{label} size changed while reading: expected {expected_bytes} B, got {len(data)} B"
        )
    actual_sha = hashlib.sha256(data).hexdigest()
    if actual_sha != expected_sha256:
        raise DriverSmokeError(
            f"{label} SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"
        )
    return data


def _validate_output_path(output: Path, forbidden_dirs: list[Path]) -> Path:
    if output.is_symlink() or output.exists():
        raise DriverSmokeError(f"--output must not already exist: {output}")
    parent = output.parent.resolve()
    if not parent.is_dir():
        raise DriverSmokeError(f"--output parent directory does not exist: {parent}")
    resolved = parent / output.name
    for forbidden in forbidden_dirs:
        target = forbidden.resolve()
        if (
            resolved == target
            or target in resolved.parents
            or resolved in target.parents
        ):
            raise DriverSmokeError(
                f"--output ({resolved}) must be disjoint from {target}"
            )
    return resolved


def _safe_extract_tar_gz(
    archive_bytes: bytes, *, strip_prefix: str, dest: Path
) -> None:
    """Safely extract regular files/dirs/in-tree symlinks under ``strip_prefix``."""
    dest_root = dest.resolve()
    dest_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=dest_root.parent, suffix=".tar.gz") as tmp:
        tmp.write(archive_bytes)
        tmp.flush()
        with tarfile.open(tmp.name, mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.name.startswith(strip_prefix):
                    continue
                rel_str = member.name.removeprefix(strip_prefix).lstrip("/")
                if not rel_str:
                    continue
                rel = Path(rel_str)
                if rel.is_absolute() or ".." in rel.parts:
                    raise DriverSmokeError(
                        f"Unsafe tar member path rejected: {member.name!r}"
                    )
                target = (dest_root / rel).resolve()
                if dest_root != target and dest_root not in target.parents:
                    raise DriverSmokeError(
                        f"Tar member escapes destination: {member.name!r}"
                    )
                if member.isdir():
                    target.mkdir(parents=True, exist_ok=True)
                elif member.isreg():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    src = tf.extractfile(member)
                    if src is None:
                        raise DriverSmokeError(
                            f"Could not read regular tar member: {member.name!r}"
                        )
                    with src, target.open("wb") as out:
                        shutil.copyfileobj(src, out)
                    os.chmod(target, stat.S_IMODE(member.mode) & 0o755)
                elif member.issym():
                    link_target = (target.parent / member.linkname).resolve()
                    if (
                        dest_root != link_target
                        and dest_root not in link_target.parents
                    ):
                        raise DriverSmokeError(
                            f"Tar symlink escapes destination: {member.name!r} -> {member.linkname!r}"
                        )
                    target.parent.mkdir(parents=True, exist_ok=True)
                    os.symlink(member.linkname, target)
                else:
                    raise DriverSmokeError(
                        f"Unsupported special tar member rejected: {member.name!r}"
                    )


def _verify_pkgbuild_files_as_data(overpressure_dir: Path) -> int:
    """Verify all 105 phoenix/pico4-monado files against PKGBUILD sha256sums as data only."""
    pkgbuild_path = overpressure_dir / "PKGBUILD"
    pkgbuild_bytes = pkgbuild_path.read_bytes()
    actual_pb_sha = hashlib.sha256(pkgbuild_bytes).hexdigest()
    if actual_pb_sha != OVERPRESSURE_PKGBUILD_SHA256:
        raise DriverSmokeError(
            f"PKGBUILD SHA-256 mismatch: expected {OVERPRESSURE_PKGBUILD_SHA256}, got {actual_pb_sha}"
        )
    text = pkgbuild_bytes.decode("utf-8")

    def parse_array(name: str) -> list[str]:
        match = re.search(rf"^{name}=\((.*?)\)", text, re.MULTILINE | re.DOTALL)
        if not match:
            raise DriverSmokeError(f"PKGBUILD missing {name}=(...) array")
        cleaned = "\n".join(
            re.sub(r"(?<!#)(?<=[\s(])#.*", "", line)
            for line in match.group(1).splitlines()
        )
        return [
            token.strip("\"'")
            for token in re.findall(r'"[^"]+"|\'[^\']+\'|\S+', cleaned)
        ]

    sources = parse_array("source")
    sums = parse_array("sha256sums")
    if len(sources) != len(sums):
        raise DriverSmokeError(
            f"PKGBUILD source/sha256sums length mismatch: {len(sources)} vs {len(sums)}"
        )
    verified = 0
    for src, want in zip(sources, sums, strict=True):
        if want == "SKIP":
            continue
        file_path = overpressure_dir / src
        actual = hashlib.sha256(file_path.read_bytes()).hexdigest()
        if actual != want:
            raise DriverSmokeError(
                f"overpressure file SHA-256 mismatch for {src}: expected {want}, got {actual}"
            )
        verified += 1
    return verified


def _apply_simulated_hmd_repair(simulated_hmd_c: Path) -> None:
    raw = simulated_hmd_c.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != MONADO_SIMULATED_HMD_SHA256:
        raise DriverSmokeError(
            f"simulated_hmd.c SHA-256 mismatch: expected {MONADO_SIMULATED_HMD_SHA256}, got {actual_sha}"
        )
    text = raw.decode("utf-8")
    if text.count(_SIMULATED_HMD_OLD) != 1:
        raise DriverSmokeError("Expected exact single repair anchor in simulated_hmd.c")
    simulated_hmd_c.write_text(
        text.replace(_SIMULATED_HMD_OLD, _SIMULATED_HMD_NEW, 1), encoding="utf-8"
    )


def _stabilize_bindings_generator(bindings_py: Path) -> None:
    """Sort parent_profiles by name so generated C binding order is heap-independent."""
    raw = bindings_py.read_bytes()
    actual_sha = hashlib.sha256(raw).hexdigest()
    if actual_sha != MONADO_BINDINGS_PY_SHA256:
        raise DriverSmokeError(
            f"bindings.py SHA-256 mismatch: expected {MONADO_BINDINGS_PY_SHA256}, got {actual_sha}"
        )
    text = raw.decode("utf-8")
    if text.count(_BINDINGS_PARENT_OLD) != 1:
        raise DriverSmokeError(
            "Expected exact single parent_profiles loop in bindings.py"
        )
    bindings_py.write_text(
        text.replace(_BINDINGS_PARENT_OLD, _BINDINGS_PARENT_NEW, 1), encoding="utf-8"
    )


def _check_host_prerequisites() -> dict[str, str]:
    for directory in _HOST_REQUIRED_DIRS:
        if not directory.is_dir():
            raise DriverSmokeError(
                f"Required host cross-build header directory missing: {directory}"
            )
    resolved: dict[str, str] = {}
    for tool in _HOST_REQUIRED_TOOLS:
        found = shutil.which(tool)
        if not found:
            raise DriverSmokeError(f"Required host tool not found on PATH: {tool}")
        resolved[tool] = _validate_wrapper_path(
            found, label=f"Host tool path for {tool}"
        )
    return resolved


def _run_checked(
    argv: list[str],
    *,
    env: dict[str, str],
    cwd: Path | None = None,
    stdin_bytes: bytes | None = None,
    timeout: int,
    label: str,
) -> None:
    try:
        proc = subprocess.run(
            argv,
            input=stdin_bytes,
            cwd=cwd,
            env=env,
            capture_output=True,
            timeout=timeout,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise DriverSmokeError(f"{label} exceeded {timeout}s timeout") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).decode("utf-8", "replace").strip()[-2000:]
        raise DriverSmokeError(f"{label} failed (rc={proc.returncode}): {detail}")


def _write_toolchain_files(
    stage: Path,
    *,
    monado_dir: Path,
    build_dir: Path,
    sysroot_dir: Path,
    zig_cache: Path,
    tools: dict[str, str],
    frame: bool = False,
) -> Path:
    glibc = "2.39" if frame else "2.42"
    for label, value in (
        ("stage", stage),
        ("monado_dir", monado_dir),
        ("build_dir", build_dir),
        ("sysroot_dir", sysroot_dir),
        ("zig_cache", zig_cache),
        ("zig", tools["zig"]),
        ("pkg-config", tools["pkg-config"]),
        ("llvm-ar", tools["llvm-ar"]),
        ("llvm-ranlib", tools["llvm-ranlib"]),
    ):
        _validate_wrapper_path(value, label=f"Toolchain wrapper path ({label})")

    bin_dir = stage / "bin"
    bin_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    cc_path = bin_dir / "aarch64-cc"
    cxx_path = bin_dir / "aarch64-cxx"
    pkgcfg_path = bin_dir / "aarch64-pkg-config"

    cc_path.write_text(
        "#!/usr/bin/env bash\n"
        f'export ZIG_GLOBAL_CACHE_DIR="{zig_cache}"\n'
        f'export ZIG_LOCAL_CACHE_DIR="{zig_cache}"\n'
        f'exec "{tools["zig"]}" cc -target aarch64-linux-gnu.{glibc} \\\n'
        f'  -ffile-prefix-map="{monado_dir}=/src/monado" \\\n'
        f'  -ffile-prefix-map="{build_dir}=/build" \\\n'
        f'  -ffile-prefix-map="{sysroot_dir}=/sysroot" \\\n'
        f'  -fmacro-prefix-map="{monado_dir}=/src/monado" \\\n'
        f'  -fmacro-prefix-map="{build_dir}=/build" \\\n'
        f'  -fmacro-prefix-map="{sysroot_dir}=/sysroot" \\\n'
        '  -no-canonical-prefixes "$@"\n',
        encoding="utf-8",
    )
    cxx_path.write_text(
        "#!/usr/bin/env bash\n"
        f'export ZIG_GLOBAL_CACHE_DIR="{zig_cache}"\n'
        f'export ZIG_LOCAL_CACHE_DIR="{zig_cache}"\n'
        "compile_only=0\n"
        "args=()\n"
        'for arg in "$@"; do\n'
        '  case "$arg" in\n'
        '    -c|-E|-S) compile_only=1; args+=("$arg") ;;\n'
        "    -lstdc++|-Wl,-rpath,*|-Wl,-rpath-link,*) ;;\n"
        '    *) args+=("$arg") ;;\n'
        "  esac\n"
        "done\n"
        "common=(\n"
        f"  -target aarch64-linux-gnu.{glibc} -nostdinc++ -nostdlib++\n"
        "  -isystem /usr/include/c++/16\n"
        "  -isystem /usr/include/c++/16/x86_64-pc-linux-gnu\n"
        f'  -isystem "{sysroot_dir}/usr/include"\n'
        "  -isystem /usr/lib/zig/libc/include/aarch64-linux-any\n"
        "  -isystem /usr/lib/zig/libc/include/any-linux-any\n"
        f'  -ffile-prefix-map="{monado_dir}=/src/monado"\n'
        f'  -ffile-prefix-map="{build_dir}=/build"\n'
        f'  -ffile-prefix-map="{sysroot_dir}=/sysroot"\n'
        f'  -fmacro-prefix-map="{monado_dir}=/src/monado"\n'
        f'  -fmacro-prefix-map="{build_dir}=/build"\n'
        f'  -fmacro-prefix-map="{sysroot_dir}=/sysroot"\n'
        "  -no-canonical-prefixes\n"
        ")\n"
        'if [ "$compile_only" -eq 1 ]; then\n'
        f'  exec "{tools["zig"]}" c++ "${{common[@]}}" "${{args[@]}}"\n'
        "else\n"
        f'  exec "{tools["zig"]}" c++ "${{common[@]}}" \\\n'
        "    -Wl,--as-needed \\\n"
        "    -Wl,-z,relro,-z,now \\\n"
        "    -Wl,--build-id=sha1 \\\n"
        "    -Wl,--hash-style=gnu \\\n"
        f'    "{sysroot_dir}/usr/lib/libopencv_core.so.4.12.0" \\\n'
        f'    "{sysroot_dir}/usr/lib/libopencv_imgcodecs.so.4.12.0" \\\n'
        '    "${args[@]}" \\\n'
        f'    "{sysroot_dir}/usr/lib/libstdc++.so.6" \\\n'
        f'    "{sysroot_dir}/usr/lib/libgcc_s.so.1"\n'
        "fi\n",
        encoding="utf-8",
    )
    pkgcfg_path.write_text(
        "#!/usr/bin/env bash\n"
        'export PKG_CONFIG_DIR=""\n'
        f'export PKG_CONFIG_LIBDIR="{sysroot_dir}/usr/lib/pkgconfig:{sysroot_dir}/usr/share/pkgconfig"\n'
        f'export PKG_CONFIG_SYSROOT_DIR="{sysroot_dir}"\n'
        f'exec "{tools["pkg-config"]}" "$@"\n',
        encoding="utf-8",
    )
    for wrapper in (cc_path, cxx_path, pkgcfg_path):
        wrapper.chmod(0o700)

    toolchain = stage / "toolchain-aarch64.cmake"
    toolchain.write_text(
        "set(CMAKE_SYSTEM_NAME Linux)\n"
        "set(CMAKE_SYSTEM_PROCESSOR aarch64)\n"
        f'set(CMAKE_C_COMPILER "{cc_path}")\n'
        f'set(CMAKE_CXX_COMPILER "{cxx_path}")\n'
        f'set(PKG_CONFIG_EXECUTABLE "{pkgcfg_path}")\n'
        f'set(CMAKE_AR "{tools["llvm-ar"]}")\n'
        f'set(CMAKE_RANLIB "{tools["llvm-ranlib"]}")\n'
        'set(CMAKE_C_ARCHIVE_CREATE "<CMAKE_AR> qcD <TARGET> <LINK_FLAGS> <OBJECTS>")\n'
        'set(CMAKE_CXX_ARCHIVE_CREATE "<CMAKE_AR> qcD <TARGET> <LINK_FLAGS> <OBJECTS>")\n'
        f'set(CMAKE_FIND_ROOT_PATH "{sysroot_dir}")\n'
        "set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)\n"
        "set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)\n"
        "set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)\n"
        "set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE BOTH)\n"
        'set(CMAKE_C_FLAGS_INIT "-O2 -g0 -fno-ident -Wno-unused-command-line-argument")\n'
        'set(CMAKE_CXX_FLAGS_INIT "-O2 -g0 -fno-ident -Wno-unused-command-line-argument")\n'
        f'set(CMAKE_EXE_LINKER_FLAGS_INIT "-L{sysroot_dir}/usr/lib")\n'
        f'set(CMAKE_SHARED_LINKER_FLAGS_INIT "-L{sysroot_dir}/usr/lib")\n'
        f'set(CMAKE_MODULE_LINKER_FLAGS_INIT "-L{sysroot_dir}/usr/lib")\n',
        encoding="utf-8",
    )
    return toolchain


def _register_frame_prober(path: Path) -> None:
    # The PICO patch adds the auto-prober but omits the builder identifier.
    # With every other driver off, legacy_estimate_system otherwise skips it.
    source = path.read_bytes()
    if hashlib.sha256(source).hexdigest() != (
        "07fd63c3353629c0b193f4fefa2d3c6b31829a87a1ad903d1cd02cd84f193b39"
    ):
        raise DriverSmokeError("Unexpected legacy builder SHA-256")
    start = b"static const char *driver_list[] = {\n"
    # p_select also returns zero for an empty system. SteamVR requires a head.
    assign = b"\tif (head_idx >= 0) {"
    path.write_bytes(
        source.replace(
            start, start + b'#ifdef XRT_BUILD_DRIVER_PICO4\n    "pico4",\n#endif\n', 1
        ).replace(
            assign,
            b"\tif (head_idx < 0) {\n\t\treturn XRT_ERROR_DEVICE_CREATION_FAILED;\n\t}\n"
            + assign,
            1,
        )
    )


def _disabled_driver_cmake_flags(cmakelists_path: Path) -> list[str]:
    text = cmakelists_path.read_text(encoding="utf-8")
    match = re.search(
        r"^\tAVAILABLE_DRIVERS\n(.*?)^\t\)", text, re.MULTILINE | re.DOTALL
    )
    if not match:
        raise DriverSmokeError(
            "Could not locate AVAILABLE_DRIVERS in Monado CMakeLists.txt"
        )
    drivers = re.findall(r'"([A-Z0-9_]+)"', match.group(1))
    flags = [
        f"-DXRT_BUILD_DRIVER_{name}=OFF"
        for name in drivers
        if name not in ("PICO4", "SIMULATED")
    ]
    if not flags:
        raise DriverSmokeError(
            "Expected non-empty disabled driver list in CMakeLists.txt"
        )
    return flags


BuildVariant = Literal[
    "repaired",
    "pico-only",
    "frame-pico",
    "controller-fixture",
    "frame-controller-fixture",
    "frame-action-fixture",
]


def _drive_simulated_actions(path: Path) -> None:
    """Alternate WinMR controls on the simulator clock, without client feedback."""
    src = path.read_bytes()
    if hashlib.sha256(src).hexdigest() != (
        "db8a87c51e33a13aeac74cca3cf9e92a96f304f6974bd526ba50b234eee0fa25"
    ):
        raise DriverSmokeError("Unexpected simulated_controller.c SHA-256")
    anchor = b"\t\txdev->inputs[i].active = true;"
    if src.count(anchor) != 1:
        raise DriverSmokeError("Unexpected simulator input update")
    controls = b"""
        if (xdev->name == XRT_DEVICE_WMR_CONTROLLER) {
            // One shared cycle: idle, left, idle, right.
            unsigned phase = (now / 750000000ULL) % 4;
            bool left = xdev->device_type == XRT_DEVICE_TYPE_LEFT_HAND_CONTROLLER;
            bool down = phase == (left ? 1 : 3);
            if (xdev->inputs[i].name == XRT_INPUT_WMR_SQUEEZE_CLICK)
                xdev->inputs[i].value.boolean = down;
            if (xdev->inputs[i].name == XRT_INPUT_WMR_TRIGGER_VALUE)
                xdev->inputs[i].value.vec1.x = down ? (left ? 0.375f : 0.875f) : 0.0f;
        }"""
    path.write_bytes(src.replace(anchor, anchor + controls))


def _repair_controller_cleanup(path: Path, *, wmr_grip: bool = False) -> None:
    """Apply to the exact post-Overpressure Monado source (BSL-1.0)."""
    src = path.read_bytes()
    if hashlib.sha256(src).hexdigest() != (
        "2480e72544fb420bf19c28eced9bee2b333d62c5e073d3a137c9c84c30728d7a"
    ):
        raise DriverSmokeError("Unexpected patched ovrd_driver.cpp SHA-256")
    # Init conditionally allocates each wrapper. Deactivate joins pose threads;
    # Cleanup owns the wrappers, while xrt_system_devices owns their devices.
    old = b"\tm_left->m_xdev = NULL;\n\tm_right->m_xdev = NULL;"
    new = b"\tdelete m_left;\n\tm_left = nullptr;\n\tdelete m_right;\n\tm_right = nullptr;"
    if src.count(old) != 1:
        raise DriverSmokeError("Unexpected Monado controller teardown")
    src = src.replace(old, new)
    if wmr_grip:
        # The fallback requests a head pose and consumes an unset relation
        # when the simulated WinMR controller returns INPUT_UNSUPPORTED.
        anchor = b"} else if (m_xdev->name == XRT_DEVICE_SIMPLE_CONTROLLER) {\n\t\t\tgrip_name = XRT_INPUT_SIMPLE_GRIP_POSE;"
        if src.count(anchor) != 1:
            raise DriverSmokeError("Unexpected Monado grip selection")
        src = src.replace(
            anchor,
            b"} else if (m_xdev->name == XRT_DEVICE_WMR_CONTROLLER) {\n"
            b"\t\t\tgrip_name = XRT_INPUT_WMR_GRIP_POSE;\n\t\t" + anchor,
        )
    # The pose loops read the stop flag on another thread. Reclaim each
    # heap-allocated thread only after Deactivate has joined it.
    src = src.replace(
        b"bool m_poseUpdating = true;", b"std::atomic<bool> m_poseUpdating{true};"
    )
    src = src.replace(
        b"m_poseUpdateThread->join();",
        b"m_poseUpdateThread->join(); delete m_poseUpdateThread; m_poseUpdateThread = nullptr;",
    )
    path.write_bytes(src)


def reproduce_repaired_driver(
    *,
    pkg_dir: Path,
    monado_tarball: Path,
    overpressure_tarball: Path,
    work_dir: Path,
    output: Path,
    jobs: int = 4,
    variant: BuildVariant = "repaired",
) -> dict[str, object]:
    """Deterministically build and pin-verify the repaired ARM64 driver_monado.so."""
    if variant not in get_args(BuildVariant):
        raise DriverSmokeError("Unsupported build variant")
    physical = variant in ("pico-only", "frame-pico")
    wmr_fixture = variant in ("frame-controller-fixture", "frame-action-fixture")
    frame = variant == "frame-pico" or wmr_fixture
    if not (MIN_JOBS <= jobs <= MAX_JOBS):
        raise DriverSmokeError(f"--jobs must be between {MIN_JOBS} and {MAX_JOBS}")
    tools = _check_host_prerequisites()

    # Verify all inputs before unpacking or touching work_dir/output.
    monado_bytes = _verify_pinned_tarball(
        monado_tarball,
        expected_bytes=MONADO_TARBALL_BYTES,
        expected_sha256=MONADO_TARBALL_SHA256,
        label="--monado-tarball",
    )
    overpressure_bytes = _verify_pinned_tarball(
        overpressure_tarball,
        expected_bytes=OVERPRESSURE_TARBALL_BYTES,
        expected_sha256=OVERPRESSURE_TARBALL_SHA256,
        label="--overpressure-tarball",
    )
    manifest = load_manifest(DEFAULT_MANIFEST_PATH)
    work = _validate_work_dir(
        work_dir, [pkg_dir, monado_tarball, overpressure_tarball, output]
    )
    _validate_wrapper_path(work, label="--work-dir")
    resolved_output = _validate_output_path(
        output, [work, pkg_dir, monado_tarball, overpressure_tarball]
    )
    pkg_check = verify_package_inputs(manifest, pkg_dir)
    if not pkg_check["passed"]:
        errors = "; ".join(str(err) for err in pkg_check["errors"])
        raise DriverSmokeError(f"Package verification failed: {errors}")

    env = os.environ.copy()
    # Monado passes PYTHONPATH to CMake's SHELL_PATH generator expression.
    # Frico's relative module search paths aren't build inputs.
    env.pop("PYTHONPATH", None)
    env.update(
        LC_ALL="C",
        TZ="UTC",
        SOURCE_DATE_EPOCH=SOURCE_DATE_EPOCH,
        ZERO_AR_DATE="1",
        PYTHONHASHSEED="0",
    )

    work.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(
        prefix="repro-repaired-driver-", dir=work
    ) as temporary:
        stage = Path(temporary)
        monado_dir = stage / "monado"
        overpressure_dir = stage / "overpressure"
        sysroot_dir = stage / "sysroot"
        build_dir = stage / "build"
        zig_cache = stage / "zig-cache"
        for d in (sysroot_dir, build_dir, zig_cache):
            d.mkdir(mode=0o700, parents=True, exist_ok=True)

        # Use Zig's target libc headers and stubs for Frame. The newer closure
        # libc changes the termios speed ABI and cannot supply this target.
        for pkg in manifest.packages:
            if pkg.name == "pico4-monado" or (frame and pkg.name == "glibc"):
                continue
            _run_checked(
                [
                    tools["tar"],
                    "--zstd",
                    "-xf",
                    str(pkg_dir / pkg.filename),
                    "-C",
                    str(sysroot_dir),
                    "--exclude=.PKGINFO",
                    "--exclude=.BUILDINFO",
                    "--exclude=.MTREE",
                    "--exclude=.INSTALL",
                    "--exclude=usr/share/doc*",
                    "--exclude=usr/share/man*",
                    "--exclude=usr/share/locale*",
                ],
                env=env,
                timeout=60,
                label=f"Extract verified closure package {pkg.filename}",
            )

        _safe_extract_tar_gz(
            monado_bytes,
            strip_prefix=f"monado-{MONADO_COMMIT}/",
            dest=monado_dir,
        )
        _safe_extract_tar_gz(
            overpressure_bytes,
            strip_prefix=f"packages-{OVERPRESSURE_COMMIT}/phoenix/pico4-monado/",
            dest=overpressure_dir,
        )

        # Verify unmodified OpenVR header & all 105 phoenix/pico4-monado files as data only.
        header_sha = hashlib.sha256(
            (monado_dir / "src/external/openvr_includes/openvr_driver.h").read_bytes()
        ).hexdigest()
        if header_sha != SDK_SHA256:
            raise DriverSmokeError(
                f"Extracted Monado openvr_driver.h SHA-256 mismatch: {header_sha}"
            )
        verified_overpressure_count = _verify_pkgbuild_files_as_data(overpressure_dir)

        # Apply exact 17 patches + copy exact 46 PICO 4 driver sources.
        for patch_name in _PKGBUILD_PATCHES:
            _run_checked(
                [tools["patch"], "-d", str(monado_dir), "-p1", "-s"],
                env=env,
                stdin_bytes=(overpressure_dir / patch_name).read_bytes(),
                timeout=60,
                label=f"Apply {patch_name}",
            )
        pico4_dst = monado_dir / "src/xrt/drivers/pico4"
        pico4_dst.mkdir(parents=True, exist_ok=True)
        for filename in _PICO4_DRIVER_FILES:
            shutil.copyfile(overpressure_dir / filename, pico4_dst / filename)
            (pico4_dst / filename).chmod(0o644)

        if variant == "frame-pico":
            _register_frame_prober(
                monado_dir / "src/xrt/targets/common/target_builder_legacy.c"
            )
        if variant != "repaired":
            _repair_controller_cleanup(
                monado_dir / "src/xrt/state_trackers/steamvr_drv/ovrd_driver.cpp",
                wmr_grip=wmr_fixture,
            )
        if variant == "frame-action-fixture":
            _drive_simulated_actions(
                monado_dir / "src/xrt/drivers/simulated/simulated_controller.c"
            )
        if not physical:
            _apply_simulated_hmd_repair(
                monado_dir / "src/xrt/drivers/simulated/simulated_hmd.c"
            )
        _stabilize_bindings_generator(
            monado_dir / "src/xrt/auxiliary/bindings/bindings.py"
        )

        # libstdc++ uses include_next for C headers. Zig prepends and deduplicates
        # its own include paths, so provide a distinct target header tree after C++.
        if frame:
            for headers in ("generic-glibc", "aarch64-linux-gnu"):
                shutil.copytree(
                    Path("/usr/lib/zig/libc/include") / headers,
                    sysroot_dir / "usr/include",
                    dirs_exist_ok=True,
                )
        toolchain = _write_toolchain_files(
            stage,
            monado_dir=monado_dir,
            build_dir=build_dir,
            sysroot_dir=sysroot_dir,
            zig_cache=zig_cache,
            tools=tools,
            frame=frame,
        )
        off_flags = _disabled_driver_cmake_flags(monado_dir / "CMakeLists.txt")
        cmake_cmd = [
            tools["cmake"],
            "-S",
            str(monado_dir),
            "-B",
            str(build_dir),
            "-G",
            "Ninja",
            f"-DCMAKE_TOOLCHAIN_FILE={toolchain}",
            "-DCMAKE_BUILD_TYPE=None",
            "-DCMAKE_INSTALL_PREFIX=/usr",
            "-DCMAKE_INSTALL_LIBDIR=lib",
            "-DEigen3_DIR=/usr/share/eigen3/cmake",
            f"-DOpenCV_DIR={sysroot_dir}/usr/lib/cmake/opencv4",
            f"-DUDEV_ROOT_DIR={sysroot_dir}/usr",
            f"-DLIBUSB1_ROOT_DIR={sysroot_dir}/usr",
            "-DXRT_BUILD_DRIVER_PICO4=ON",
            "-DXRT_BUILD_DRIVER_SIMULATED=OFF"
            if physical
            else "-DXRT_BUILD_DRIVER_SIMULATED=ON",
            *off_flags,
            "-DXRT_FEATURE_STEAMVR_PLUGIN=ON",
            "-DXRT_HAVE_OPENCV=ON",
            "-DXRT_FEATURE_SLAM=ON",
            "-DXRT_HAVE_SYSTEMD=ON",
            "-DXRT_MODULE_COMPOSITOR=OFF",
            "-DXRT_MODULE_COMPOSITOR_MAIN=OFF",
            "-DXRT_MODULE_COMPOSITOR_NULL=OFF",
            "-DXRT_FEATURE_OPENXR=OFF",
            "-DXRT_FEATURE_SERVICE=OFF",
            "-DXRT_FEATURE_SERVICE_SYSTEMD=OFF",
            "-DXRT_MODULE_MONADO_GUI=OFF",
            "-DXRT_BUILD_SAMPLES=OFF",
            "-DBUILD_TESTING=OFF",
            "-DXRT_HAVE_VULKAN=OFF",
            "-DXRT_HAVE_SDL2=OFF",
            "-DXRT_MODULE_MERCURY_HANDTRACKING=OFF",
            "-DXRT_HAVE_LIBUVC=OFF",
            "-DXRT_HAVE_FFMPEG=OFF",
            "-DXRT_HAVE_GST=OFF",
            "-DXRT_HAVE_PERCETTO=OFF",
            "-DXRT_FEATURE_TRACING=OFF",
            "-DXRT_HAVE_OPENGL=OFF",
            "-DXRT_HAVE_OPENGLES=OFF",
            "-DXRT_HAVE_EGL=OFF",
            "-DXRT_HAVE_WAYLAND=OFF",
            "-DXRT_HAVE_XLIB=OFF",
            "-DXRT_HAVE_XCB=OFF",
            "-DXRT_HAVE_XRANDR=OFF",
            "-DXRT_HAVE_DBUS=OFF",
            "-DXRT_HAVE_SYSTEM_CJSON=OFF",
            "-DXRT_HAVE_JPEG=OFF",
        ]
        _run_checked(cmake_cmd, env=env, timeout=180, label="CMake configure")
        _run_checked(
            [
                tools["cmake"],
                "--build",
                str(build_dir),
                "--target",
                "driver_monado",
                "-j",
                str(jobs),
            ],
            env=env,
            timeout=600,
            label="Ninja build driver_monado",
        )

        candidate = stage / "driver_monado.repaired.so"
        shutil.copyfile(
            build_dir / "steamvr-monado/bin/linux64/driver_monado.so", candidate
        )
        _run_checked(
            [tools["llvm-strip"], "--strip-unneeded", str(candidate)],
            env=env,
            timeout=60,
            label="llvm-strip driver_monado.so",
        )
        candidate.chmod(0o755)

        # Fail cleanly without creating --output unless the exact hardcoded pin matches.
        verified_bytes = _verify_pinned_driver_file(
            candidate, variant, label="Reproduced ARM64 driver_monado.so"
        )
        with resolved_output.open("xb") as out_stream:
            out_stream.write(verified_bytes)
        resolved_output.chmod(0o755)

    size, sha, build_id = _driver_pin(variant)
    return {
        "passed": True,
        "variant": variant,
        "output": str(resolved_output),
        "bytes": size,
        "sha256": sha,
        "elf_build_id": build_id,
        "monado_commit": MONADO_COMMIT,
        "overpressure_commit": OVERPRESSURE_COMMIT,
        "verified_closure_packages": len(manifest.packages),
        "verified_overpressure_files": verified_overpressure_count,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pkg-dir", type=Path, required=True)
    parser.add_argument("--monado-tarball", type=Path, required=True)
    parser.add_argument("--overpressure-tarball", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument(
        "--variant",
        choices=get_args(BuildVariant),
        default="repaired",
    )
    args = parser.parse_args(argv)
    try:
        report = reproduce_repaired_driver(
            pkg_dir=args.pkg_dir,
            monado_tarball=args.monado_tarball,
            overpressure_tarball=args.overpressure_tarball,
            work_dir=args.work_dir,
            output=args.output,
            jobs=args.jobs,
            variant=args.variant,
        )
        print(json.dumps(report))
        return 0
    except (DriverSmokeError, OSError, tarfile.TarError) as exc:
        print(json.dumps({"passed": False, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
