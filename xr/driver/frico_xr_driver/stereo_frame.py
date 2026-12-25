# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Isolated ARM64 XR_KHR_vulkan_enable2 stereo frame render & submission verifier.

Reuses the existing pinned 51-package FOSS Monado + OpenXR + Mesa Lavapipe
closure and isolated bwrap + qemu-aarch64 harness read-only from sibling
``xr/tools/real_monado_service_diag.py`` without duplicating package manifests
or downloading anything at verification time.

Emulation boundaries:
  - Runs genuine ARM64 ``/usr/bin/monado-service`` (``SIMULATED_ENABLE=1``,
    ``XRT_COMPOSITOR_NULL=1``), Holo Core ``libopenxr_loader.so.1.1.53``,
    ``libopenxr_monado.so``, and CPU Mesa Lavapipe (``vulkan-swrast``) inside
    a closed network-free ``bwrap --unshare-all --clearenv`` + ``qemu-aarch64``
    namespace.
  - Lavapipe is restricted strictly to isolated emulation tests and requires an
    explicit ``--allow-software-gpu`` client flag (omitting it must reject CPU
    emulation).
  - Never claims physical PICO 4 Adreno 650 GPU, optical tracking, controller
    hardware, or physical LCD scanout verification.
"""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import ModuleType
from typing import Any

from ._stereo_frame_eval import (
    EXPECTED_SIMULATED_SYSTEM_NAME,
    SUPPORTED_SWAPCHAIN_FORMATS,
    _has_vulkan_failure_evidence,
    evaluate_stereo_frame_outcome,
)
from .smoke import (
    DEFAULT_GLIBC_TARGET,
    DRIVER_DIR,
    REPO_ROOT,
    DriverSmokeError,
    _validate_work_dir,
)

DEFAULT_STEREO_SRC_PATH = DRIVER_DIR / "stereo-frame" / "src" / "main.rs"
DEFAULT_OPENXR_INCLUDE_DIR = Path("/usr/include/openxr")
DEFAULT_VULKAN_INCLUDE_DIR = Path("/usr/include/vulkan")
DEFAULT_QEMU_CPU = "cortex-a76"

__all__ = [
    "DEFAULT_OPENXR_INCLUDE_DIR",
    "DEFAULT_QEMU_CPU",
    "DEFAULT_STEREO_SRC_PATH",
    "DEFAULT_VULKAN_INCLUDE_DIR",
    "EXPECTED_SIMULATED_SYSTEM_NAME",
    "SUPPORTED_SWAPCHAIN_FORMATS",
    "_compile_headless_client",
    "_has_vulkan_failure_evidence",
    "compile_stereo_frame_client",
    "evaluate_stereo_frame_outcome",
    "run_stereo_frame_diagnostic",
    "stereo_frame_contract",
]


def _load_module_readonly(module_name: str, file_path: Path) -> ModuleType:
    """Import a sibling repo Python module read-only without writing bytecode."""
    if not file_path.is_file() or file_path.is_symlink():
        raise DriverSmokeError(
            f"Required helper module missing or symlinked: {file_path}"
        )
    prev = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        tools_dir = str(file_path.parent)
        if tools_dir not in sys.path:
            sys.path.insert(0, tools_dir)
        spec = importlib.util.spec_from_file_location(module_name, file_path)
        if spec is None or spec.loader is None:
            raise DriverSmokeError(f"Failed loading module spec: {file_path}")
        mod = importlib.util.module_from_spec(spec)
        sys.modules[module_name] = mod
        spec.loader.exec_module(mod)
        return mod
    finally:
        sys.dont_write_bytecode = prev


def _load_service_and_client_diag(
    repo_root: Path = REPO_ROOT,
) -> tuple[ModuleType, ModuleType]:
    svc_path = repo_root / "xr/tools/real_monado_service_diag.py"
    cli_path = repo_root / "xr/tools/real_monado_openxr_diag.py"
    client_mod = _load_module_readonly("_frico_oxr_client_diag_ro", cli_path)
    svc_mod = _load_module_readonly("_frico_oxr_svc_diag_ro", svc_path)
    return svc_mod, client_mod


def _stage_isolated_headers(
    hdr_dir: Path,
    *,
    openxr_include_dir: Path,
    vulkan_include_dir: Path | None,
) -> Path:
    if not (openxr_include_dir / "openxr.h").is_file():
        raise DriverSmokeError(
            f"Missing Khronos OpenXR headers: {openxr_include_dir / 'openxr.h'}"
        )
    headers = {"openxr": openxr_include_dir.resolve()}
    if vulkan_include_dir is not None:
        if not (vulkan_include_dir / "vulkan.h").is_file():
            raise DriverSmokeError(
                f"Missing Khronos Vulkan headers: {vulkan_include_dir / 'vulkan.h'}"
            )
        headers["vulkan"] = vulkan_include_dir.resolve()
        vk_video = headers["vulkan"].parent / "vk_video"
        if vk_video.is_dir():
            headers["vk_video"] = vk_video
    hdr_dir.mkdir(parents=True, exist_ok=True)
    for name, path in headers.items():
        link = hdr_dir / name
        if link.is_symlink():
            if link.resolve() != path:
                raise DriverSmokeError(
                    f"Previously staged {name} headers do not match the requested headers"
                )
        elif link.exists():
            raise DriverSmokeError(f"Unexpected existing header stage member: {name}")
        else:
            link.symlink_to(path, target_is_directory=True)
    return hdr_dir


def compile_stereo_frame_client(
    output_bin: Path,
    *,
    src_path: Path = DEFAULT_STEREO_SRC_PATH,
    openxr_include_dir: Path = DEFAULT_OPENXR_INCLUDE_DIR,
    vulkan_include_dir: Path = DEFAULT_VULKAN_INCLUDE_DIR,
    work_dir: Path,
    arch: str = "aarch64",
    glibc_target: str = DEFAULT_GLIBC_TARGET,
    timeout_seconds: int = 60,
    visible_capture: bool = False,
    audio_barrier: bool = False,
) -> Path:
    """Compile the offline Rust client, using Zig only for the ARM64 glibc link."""
    manifest = src_path.parent.parent / "Cargo.toml"
    if (
        src_path.name != "main.rs"
        or not src_path.is_file()
        or not manifest.is_file()
        or src_path.is_symlink()
        or manifest.is_symlink()
    ):
        raise DriverSmokeError(f"Stereo frame client source missing: {src_path}")
    if visible_capture and audio_barrier:
        raise DriverSmokeError(
            "Visible capture and audio barrier are mutually exclusive"
        )
    if visible_capture and (
        arch != "aarch64"
        or glibc_target != DEFAULT_GLIBC_TARGET
        or src_path.resolve() != DEFAULT_STEREO_SRC_PATH.resolve()
    ):
        raise DriverSmokeError(
            "Visible capture requires the shipped ARM64 stereo client"
        )
    if audio_barrier and (
        arch != "aarch64"
        or glibc_target != DEFAULT_GLIBC_TARGET
        or src_path.resolve() != DEFAULT_STEREO_SRC_PATH.resolve()
    ):
        raise DriverSmokeError("Audio barrier requires the shipped ARM64 stereo client")

    return _compile_openxr_client(
        output_bin,
        manifest=manifest,
        bin_name="stereo-frame",
        features=(),
        openxr_include_dir=openxr_include_dir,
        vulkan_include_dir=vulkan_include_dir,
        work_dir=work_dir,
        arch=arch,
        glibc_target=glibc_target,
        timeout_seconds=timeout_seconds,
        visible_capture=visible_capture,
        audio_barrier=audio_barrier,
    )


def _compile_openxr_client(
    output_bin: Path,
    *,
    manifest: Path,
    bin_name: str,
    features: tuple[str, ...],
    openxr_include_dir: Path,
    vulkan_include_dir: Path | None,
    work_dir: Path,
    arch: str,
    glibc_target: str,
    timeout_seconds: int,
    visible_capture: bool = False,
    audio_barrier: bool = False,
) -> Path:
    if arch not in ("aarch64", "host"):
        raise DriverSmokeError(
            f"Unsupported arch {arch!r}; expected 'aarch64' or 'host'"
        )
    if timeout_seconds <= 0:
        raise DriverSmokeError("OpenXR client build timeout must be positive")
    has_visible_capture = visible_capture or any(
        "visible-capture" in token for token in features
    )
    has_audio_barrier = audio_barrier or any(
        "audio-barrier" in token for token in features
    )
    if has_visible_capture and has_audio_barrier:
        raise DriverSmokeError(
            "Visible capture and audio barrier are mutually exclusive"
        )
    hermetic = has_visible_capture or has_audio_barrier
    if hermetic and arch != "aarch64":
        raise DriverSmokeError("Hermetic stereo client requires arch='aarch64'")
    cargo = _system_stereo_tool("cargo") if hermetic else shutil.which("cargo")
    if not cargo:
        raise DriverSmokeError("Cached nightly Cargo is required for the OpenXR client")
    hdr_dir = _stage_isolated_headers(
        work_dir
        / ("oxr_inc_headless" if vulkan_include_dir is None else f"hdr_inc_{arch}"),
        openxr_include_dir=openxr_include_dir,
        vulkan_include_dir=vulkan_include_dir,
    )
    output_bin.parent.mkdir(parents=True, exist_ok=True)
    env = os.environ.copy()
    env["STEREO_FRAME_HEADERS"] = str(hdr_dir.resolve())
    env.pop("CARGO_ENCODED_RUSTFLAGS", None)
    env.pop("CARGO_BUILD_TARGET", None)
    env["RUSTUP_AUTO_INSTALL"] = "0"
    env["RUSTFLAGS"] = "-Zthreads=4"
    env.setdefault("CARGO_BUILD_JOBS", "4")
    deadline = time.monotonic() + timeout_seconds
    with tempfile.TemporaryDirectory(
        prefix=f"stereo-{arch}-", dir=work_dir.resolve()
    ) as temp:
        build = Path(temp)
        cargo_home: Path | None = None
        cargo_registry: Path | None = None
        rustup_home: Path | None = None
        if hermetic:
            # Hermetic guest modes use a fixed compiler, source and output path.
            # Private Cargo state can read the installed dependency cache.
            try:
                account_home = Path(pwd.getpwuid(os.getuid()).pw_dir)
            except KeyError as exc:
                raise DriverSmokeError(
                    "Cannot locate the installed toolchain for the hermetic stereo client"
                ) from exc
            cargo_home = build / "cargo"
            cargo_home.mkdir()
            cargo_registry = account_home / ".cargo/registry"
            rustup_home = account_home / ".rustup"
            (cargo_home / "registry").symlink_to(
                cargo_registry, target_is_directory=True
            )
            env = {
                "PATH": "/usr/bin:/bin",
                "LANG": "C",
                "LC_ALL": "C",
                "HOME": str(build),
                "TMPDIR": str(build),
                "CARGO_HOME": str(cargo_home),
                "RUSTUP_HOME": str(rustup_home),
                "RUSTUP_AUTO_INSTALL": "0",
                "RUSTC": _system_stereo_tool("rustc"),
                "RUSTC_WRAPPER": "",
                "RUSTC_WORKSPACE_WRAPPER": "",
                "STEREO_FRAME_HEADERS": str(hdr_dir.resolve()),
                "CARGO_BUILD_JOBS": "4",
            }
        cmd = [
            cargo,
            "+nightly",
            "build",
            "--release",
            "--locked",
            "--offline",
            "--manifest-path",
            str(manifest.resolve()),
            "--target-dir",
            str(build / "target"),
            "--bin",
            bin_name,
            *features,
        ]
        artifact = build / "target"
        if arch == "aarch64":
            zig = _system_stereo_tool("zig") if hermetic else shutil.which("zig")
            if not zig or not re.fullmatch(
                r"aarch64-linux-gnu(?:\.\d+\.\d+(?:\.\d+)?)?", glibc_target
            ):
                raise DriverSmokeError(
                    "ARM64 stereo frame client requires Zig and an aarch64 Linux glibc target"
                )
            for scope in ("LOCAL", "GLOBAL"):
                zig_cache = build / f"zig-{scope.lower()}"
                zig_cache.mkdir()
                env[f"ZIG_{scope}_CACHE_DIR"] = str(zig_cache)
            linker = build / "link-aarch64"
            linker.write_text(
                "#!/bin/sh\n"
                "# Zig rejects this Rust linker option for affected Cortex-A53 cores.\n"
                'for arg do\n  shift\n  [ "$arg" = "-Wl,--fix-cortex-a53-843419" ] || set -- "$@" "$arg"\ndone\n'
                "exec " + shlex.join([zig, "cc", "-target", glibc_target]) + ' "$@"\n',
                encoding="utf-8",
            )
            linker.chmod(0o700)
            rust_target = "aarch64-unknown-linux-gnu"
            env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = str(linker)
            cmd.extend(("--target", rust_target))
            std_args, sysroot = _stereo_arm64_std(
                cargo, manifest, build, env, arch, deadline, timeout_seconds
            )
            cmd.extend(std_args)
            if hermetic:
                assert (
                    cargo_home is not None
                    and cargo_registry is not None
                    and rustup_home is not None
                )
                env["CARGO_ENCODED_RUSTFLAGS"] = _visible_encoded_rustflags(
                    crate_root=manifest.parent,
                    build_root=build,
                    hdr_root=hdr_dir,
                    cargo_home=cargo_home,
                    cargo_registry=cargo_registry,
                    rustup_home=rustup_home,
                    sysroot=sysroot,
                )
            artifact /= rust_target
        else:
            env["RUSTFLAGS"] += " -Clink-arg=-fuse-ld=mold"
        if visible_capture and not any("visible-capture" in t for t in features):
            cmd.extend(("--features", "visible-capture"))
        elif audio_barrier and not any("audio-barrier" in t for t in features):
            cmd.extend(("--features", "audio-barrier"))
        artifact = artifact / "release" / bin_name
        _run_stereo_build(cmd, env, build, arch, deadline, timeout_seconds)
        if not artifact.is_file() or not 0 < artifact.stat().st_size <= 2 * 1024**2:
            raise DriverSmokeError(
                "Stereo client exceeds its dedicated byte cap or is missing"
            )
        shutil.copyfile(artifact, output_bin)
        output_bin.chmod(0o755)
    return output_bin


def _visible_encoded_rustflags(
    *,
    crate_root: Path,
    build_root: Path,
    hdr_root: Path,
    cargo_home: Path,
    cargo_registry: Path,
    rustup_home: Path,
    sysroot: Path,
) -> str:
    """Encode visible-capture rustc flags with deterministic path remapping."""
    flags = ["-Zthreads=4"]
    seen: set[str] = set()
    # Order general prefixes before more specific ones: rustc applies the last
    # matching --remap-path-prefix rule. CARGO_ENCODED_RUSTFLAGS delimits flags
    # with ASCII 0x1f so build and source paths containing spaces stay intact.
    mappings: tuple[tuple[Path, str], ...] = (
        (rustup_home, "/rustup"),
        (rustup_home.resolve(), "/rustup"),
        (sysroot, "/rust"),
        (sysroot.resolve(), "/rust"),
        (hdr_root, "/include"),
        (hdr_root.resolve(), "/include"),
        (crate_root, "/src"),
        (crate_root.resolve(), "/src"),
        (build_root, "/tmp"),
        (build_root.resolve(), "/tmp"),
        (cargo_registry, "/cargo/registry"),
        (cargo_registry.resolve(), "/cargo/registry"),
        (cargo_home / "registry", "/cargo/registry"),
    )
    for source_root, target_prefix in mappings:
        raw = str(source_root)
        if not raw or raw in seen:
            continue
        if "\x1f" in raw or "\x00" in raw:
            raise DriverSmokeError(
                "Visible stereo build path contains unsupported control characters"
            )
        seen.add(raw)
        flags.append(f"--remap-path-prefix={raw}={target_prefix}")
    return "\x1f".join(flags)


def _system_stereo_tool(name: str) -> str:
    tool = shutil.which(name, path="/usr/bin:/bin")
    if not tool or not Path(tool).resolve().is_relative_to("/usr/bin"):
        raise DriverSmokeError(f"Host system tool missing: {name}")
    return tool


def _stereo_arm64_std(
    cargo: str,
    manifest: Path,
    build: Path,
    env: dict[str, str],
    arch: str,
    deadline: float,
    timeout: int,
) -> tuple[list[str], Path]:
    rustc = env.get("RUSTC") or shutil.which("rustc", path=env.get("PATH"))
    if not rustc:
        raise DriverSmokeError(
            "Cached nightly rustc is required for the ARM64 stereo client"
        )
    sysroot_path = Path(
        _run_stereo_build(
            [rustc, "+nightly", "--print", "sysroot"],
            env,
            build,
            arch,
            deadline,
            timeout,
        ).strip()
    )
    rustlib = sysroot_path / "lib/rustlib"
    if any((rustlib / "aarch64-unknown-linux-gnu/lib").glob("libstd-*.rlib")):
        return [], sysroot_path
    std_vendor = rustlib / "src/rust/library/vendor"
    if not std_vendor.is_dir():
        raise DriverSmokeError(
            "ARM64 GNU Rust std or matching vendored nightly rust-src is required"
        )
    vendor = build / "vendor"
    config = _run_stereo_build(
        [
            cargo,
            "+nightly",
            "vendor",
            "--offline",
            "--locked",
            "--versioned-dirs",
            "--manifest-path",
            str(manifest.resolve()),
            str(vendor),
        ],
        env,
        build,
        arch,
        deadline,
        timeout,
    )
    for dependency in std_vendor.iterdir():
        if dependency.is_dir() and not (vendor / dependency.name).exists():
            (vendor / dependency.name).symlink_to(dependency, target_is_directory=True)
    config_path = build / "vendored-std.toml"
    config_path.write_text(config, encoding="utf-8")
    return [
        "-Z",
        "build-std=std,panic_abort",
        "--config",
        str(config_path),
    ], sysroot_path


def _run_stereo_build(
    cmd: list[str],
    env: dict[str, str],
    cwd: Path,
    arch: str,
    deadline: float,
    timeout: int,
) -> str:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise DriverSmokeError(
            f"Compiling stereo frame client timed out after {timeout}s"
        )
    with subprocess.Popen(
        cmd,
        env=env,
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        start_new_session=True,
    ) as proc:
        try:
            output, diagnostic = proc.communicate(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.communicate()
            raise DriverSmokeError(
                f"Compiling stereo frame client timed out after {timeout}s"
            ) from exc
    if proc.returncode != 0:
        raise DriverSmokeError(
            f"Failed compiling stereo frame client ({arch}, rc={proc.returncode}): {diagnostic.strip()}"
        )
    return output


def _compile_headless_client_arm64(
    output_bin: Path,
    *,
    repo_root: Path,
    openxr_include_dir: Path,
    work_dir: Path,
    glibc_target: str = DEFAULT_GLIBC_TARGET,
    timeout_seconds: int = 60,
) -> Path:
    return _compile_headless_client(
        output_bin,
        work_dir=work_dir,
        arch="aarch64",
        repo_root=repo_root,
        openxr_include_dir=openxr_include_dir,
        glibc_target=glibc_target,
        timeout_seconds=timeout_seconds,
    )


def _compile_headless_client(
    output_bin: Path,
    *,
    work_dir: Path,
    arch: str,
    repo_root: Path = REPO_ROOT,
    openxr_include_dir: Path = DEFAULT_OPENXR_INCLUDE_DIR,
    glibc_target: str = DEFAULT_GLIBC_TARGET,
    timeout_seconds: int = 60,
) -> Path:
    crate = repo_root / "xr/driver/stereo-frame"
    manifest = crate / "Cargo.toml"
    source = crate / "src/headless/main.rs"
    if any(not path.is_file() or path.is_symlink() for path in (manifest, source)):
        raise DriverSmokeError(f"Headless check source missing: {source}")
    return _compile_openxr_client(
        output_bin,
        manifest=manifest,
        bin_name="frico-xr-headless-session-check",
        features=("--no-default-features", "--features", "headless-session"),
        openxr_include_dir=openxr_include_dir,
        vulkan_include_dir=None,
        work_dir=work_dir,
        arch=arch,
        glibc_target=glibc_target,
        timeout_seconds=timeout_seconds,
    )


def stereo_frame_contract(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    """Return compact contract for isolated ARM64 XR_KHR_vulkan_enable2 stereo frame verification."""
    svc_mod, _ = _load_service_and_client_diag(repo_root)
    pins = svc_mod.resolve_service_closure_pins(repo_root)
    return {
        "schema_version": 1,
        "contract_name": "frico-arm64-monado-vulkan-stereo-frame",
        "graphics_extension": "XR_KHR_vulkan_enable2",
        "emulation_boundaries": {
            "simulated_hmd_only": True,
            "null_compositor_only": True,
            "lavapipe_emulation_only": True,
            "software_gpu_requires_explicit_opt_in": True,
            "claims_physical_pico4_gpu_or_display": False,
            "claims_real_tracking_or_input": False,
        },
        "reused_closure": {
            "unique_package_count": pins["unique_package_count"],
            "total_compressed_bytes": pins["total_compressed_bytes"],
            "manifest_references": pins["manifest_references"],
            "conflict_resolutions": list(pins["conflict_resolutions"].keys()),
            "icd_manifest_path": pins["icd_manifest_path"],
        },
        "cases": [
            "stereo_vulkan_render",
            "stereo_negative_no_icd",
            "stereo_negative_software_gpu_rejected",
            "stereo_negative_missing_graphics_req",
            "stereo_negative_lifecycle_order",
            "stereo_negative_no_service",
            "preserved_headless_session_control",
        ],
    }


def _run_client_only_in_bwrap(
    *,
    usr_root: Path,
    etc_root: Path,
    ldso_host: str,
    emu_binds: list[str],
    qemu_cpu: str,
    client_argv: list[str],
    extra_env: dict[str, str],
    timeout_s: int,
) -> dict[str, Any]:
    cmd: list[str] = [
        "bwrap",
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--clearenv",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/run",
        "--ro-bind",
        str(usr_root),
        "/usr",
        "--ro-bind",
        str(etc_root),
        "/etc",
        "--symlink",
        "usr/lib",
        "/lib",
        "--symlink",
        "usr/lib",
        "/lib64",
        "--symlink",
        "usr/bin",
        "/bin",
        "--tmpfs",
        "/home/frico",
        "--setenv",
        "HOME",
        "/home/frico",
        "--setenv",
        "XDG_RUNTIME_DIR",
        "/run",
        "--setenv",
        "XDG_CONFIG_HOME",
        "/home/frico/.config",
        "--setenv",
        "XDG_DATA_HOME",
        "/home/frico/.local/share",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "LC_ALL",
        "C",
        "--setenv",
        "VK_LOADER_LAYERS_DISABLE",
        "~all~",
        *emu_binds,
    ]
    for k, v in sorted(extra_env.items()):
        cmd.extend(["--setenv", k, v])
    cmd.extend(
        [
            ldso_host,
            "--library-path",
            "/host-emu/lib",
            "/host-emu/qemu-aarch64",
            "-cpu",
            qemu_cpu,
            *client_argv,
        ]
    )
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout_s, check=False
        )
    except subprocess.TimeoutExpired as exc:
        raise DriverSmokeError(
            f"Client-only sandbox timed out after {timeout_s}s"
        ) from exc
    return {
        "client_rc": proc.returncode,
        "client_stdout": proc.stdout,
        "client_stderr": proc.stderr,
        "service_log": "",
        "socket_ready": False,
        "supervisor_rc": 0,
        "client_timed_out": False,
        "service_rc": None,
    }


def _parse_json_obj(text: str) -> dict[str, Any] | None:
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        return None


def run_stereo_frame_diagnostic(
    pkg_dir: Path,
    work_dir: Path,
    *,
    frames: int = 2,
    timeout_seconds: int = 60,
    socket_timeout_s: int = 20,
    qemu_cpu: str = DEFAULT_QEMU_CPU,
    openxr_include_dir: Path = DEFAULT_OPENXR_INCLUDE_DIR,
    vulkan_include_dir: Path = DEFAULT_VULKAN_INCLUDE_DIR,
    include_headless_control: bool = True,
    dry_run: bool = False,
    repo_root: Path = REPO_ROOT,
) -> dict[str, Any]:
    """Verify pinned closure, build ARM64 stereo client, and run isolated Monado/Vulkan frame suite."""
    if frames < 1 or frames > 10:
        raise DriverSmokeError(f"frames must be between 1 and 10 (got {frames})")
    if timeout_seconds < 5 or timeout_seconds > 300:
        raise DriverSmokeError(
            f"timeout_seconds must be between 5 and 300 (got {timeout_seconds})"
        )
    if socket_timeout_s < 5 or socket_timeout_s > 120:
        raise DriverSmokeError(
            f"socket_timeout_s must be between 5 and 120 (got {socket_timeout_s})"
        )

    protected = [pkg_dir, DEFAULT_STEREO_SRC_PATH]
    if openxr_include_dir.exists():
        protected.append(openxr_include_dir)
    if vulkan_include_dir.exists():
        protected.append(vulkan_include_dir)
    resolved_work = _validate_work_dir(work_dir, protected)

    svc_mod, client_mod = _load_service_and_client_diag(repo_root)
    pins = svc_mod.resolve_service_closure_pins(repo_root)

    if dry_run:
        with tempfile.TemporaryDirectory(
            prefix="frico-stereo-dry-", dir=str(resolved_work.parent)
        ) as td:
            td_p = Path(td)
            staging_rep = svc_mod.verify_and_stage_service_inputs(
                pkg_dir, td_p / "base", td_p / "icd", repo_root=repo_root
            )
        return {
            "dry_run": True,
            "contract": stereo_frame_contract(repo_root),
            "pkg_dir": str(pkg_dir.resolve()),
            "work_dir": str(resolved_work),
            "staging_verified": staging_rep,
        }

    resolved_work.mkdir(parents=True, exist_ok=True)
    os.chmod(resolved_work, 0o700)

    ldso_host, emu_binds = client_mod._collect_host_qemu_emu_binds()
    icd_path = pins["icd_manifest_path"]

    base_root = resolved_work / "base_root"
    icd_root = resolved_work / "icd_root"
    icd_root.mkdir(parents=True, exist_ok=True)

    staging_report = svc_mod.verify_and_stage_service_inputs(
        pkg_dir, base_root, icd_root, repo_root=repo_root
    )
    (base_root / "usr/bin").mkdir(parents=True, exist_ok=True)
    (base_root / "etc/openxr/1").mkdir(parents=True, exist_ok=True)

    stereo_bin = compile_stereo_frame_client(
        resolved_work / "bin/frico-xr-stereo-frame",
        openxr_include_dir=openxr_include_dir,
        vulkan_include_dir=vulkan_include_dir,
        work_dir=resolved_work,
        arch="aarch64",
    )
    stereo_bytes = client_mod._read_regular_file_bytes(
        stereo_bin,
        max_bytes=client_mod.MAX_EXTRACTED_FILE_BYTES,
        nofollow=True,
        label=str(stereo_bin),
    )
    client_mod._parse_aarch64_elf_info(stereo_bytes, str(stereo_bin))
    (base_root / "usr/bin/frico-xr-stereo-frame").write_bytes(stereo_bytes)
    os.chmod(base_root / "usr/bin/frico-xr-stereo-frame", 0o755)

    if include_headless_control:
        headless_bin = _compile_headless_client_arm64(
            resolved_work / "bin/frico-xr-headless-session-check",
            repo_root=repo_root,
            openxr_include_dir=openxr_include_dir,
            work_dir=resolved_work,
        )
        headless_bytes = client_mod._read_regular_file_bytes(
            headless_bin,
            max_bytes=client_mod.MAX_EXTRACTED_FILE_BYTES,
            nofollow=True,
            label=str(headless_bin),
        )
        client_mod._parse_aarch64_elf_info(headless_bytes, str(headless_bin))
        (base_root / "usr/bin/frico-xr-headless-session-check").write_bytes(
            headless_bytes
        )
        os.chmod(base_root / "usr/bin/frico-xr-headless-session-check", 0o755)

    usr_no_icd = base_root / "usr"
    usr_with_icd = resolved_work / "usr_with_icd"
    svc_mod._build_hardlinked_usr_with_icd(usr_no_icd, icd_root / "usr", usr_with_icd)
    etc_root = base_root / "etc"

    supervisor_bin = resolved_work / "supervisor"
    svc_mod._compile_sandbox_supervisor(supervisor_bin)

    base_svc_env = {
        "XRT_NO_STDIN": "1",
        "IPC_EXIT_ON_DISCONNECT": "1",
        "XRT_COMPOSITOR_NULL": "1",
        "SIMULATED_ENABLE": "1",
        "P_OVERRIDE_ACTIVE_CONFIG": "simulated",
        "SIMULATED_LEFT": "simple",
        "SIMULATED_RIGHT": "simple",
    }
    lavapipe_env = {
        **base_svc_env,
        "VK_DRIVER_FILES": icd_path,
        "VK_ICD_FILENAMES": icd_path,
        "LP_NUM_THREADS": "2",
    }

    all_errors: list[str] = []
    cases: dict[str, Any] = {}

    def _run_and_record(
        case_name: str,
        *,
        usr_root: Path,
        client_argv: list[str],
        extra_env: dict[str, str],
        with_service: bool = True,
    ) -> None:
        if with_service:
            res = svc_mod._run_service_case_in_bwrap(
                usr_root=usr_root,
                etc_root=etc_root,
                supervisor_bin=supervisor_bin,
                ldso_host=ldso_host,
                emu_binds=emu_binds,
                qemu_cpu=qemu_cpu,
                client_argv=client_argv,
                extra_env=extra_env,
                socket_timeout_s=socket_timeout_s,
                client_timeout_s=timeout_seconds,
            )
            exec_errs = svc_mod._service_execution_errors(case_name, res)
        else:
            res = _run_client_only_in_bwrap(
                usr_root=usr_root,
                etc_root=etc_root,
                ldso_host=ldso_host,
                emu_binds=emu_binds,
                qemu_cpu=qemu_cpu,
                client_argv=client_argv,
                extra_env=extra_env,
                timeout_s=timeout_seconds,
            )
            exec_errs = []

        rep = _parse_json_obj(res["client_stdout"])
        _, errs, summary = evaluate_stereo_frame_outcome(
            case_name,
            res["client_rc"],
            rep,
            res["client_stderr"],
            res["service_log"],
            res["socket_ready"],
            expected_frames=frames,
        )
        errs.extend(exec_errs)
        all_errors.extend(errs)
        cases[case_name] = {
            "passed": not errs,
            "errors": errs,
            **summary,
            "service_rc": res["service_rc"],
            "supervisor_rc": res["supervisor_rc"],
            "report": rep,
            "client_stderr_excerpt": res["client_stderr"].splitlines()[:12],
            "service_log_excerpt": res["service_log"].splitlines()[:25],
        }

    # 1. Positive: full XR_KHR_vulkan_enable2 stereo swapchain render, synchronized readback, release & submission
    _run_and_record(
        "stereo_vulkan_render",
        usr_root=usr_with_icd,
        client_argv=[
            "/usr/bin/frico-xr-stereo-frame",
            "--mode",
            "render",
            "--frames",
            str(frames),
            "--allow-software-gpu",
        ],
        extra_env=lavapipe_env,
    )

    # 2. Negative control: no Vulkan ICD available (must fail cleanly, 0 frames submitted)
    _run_and_record(
        "stereo_negative_no_icd",
        usr_root=usr_no_icd,
        client_argv=[
            "/usr/bin/frico-xr-stereo-frame",
            "--mode",
            "render",
            "--allow-software-gpu",
        ],
        extra_env=base_svc_env,
    )

    # 3. Negative control: Lavapipe CPU renderer without explicit --allow-software-gpu (must reject)
    _run_and_record(
        "stereo_negative_software_gpu_rejected",
        usr_root=usr_with_icd,
        client_argv=[
            "/usr/bin/frico-xr-stereo-frame",
            "--mode",
            "render",
            "--require-hardware-gpu",
        ],
        extra_env=lavapipe_env,
    )

    # 4. Negative control: skipping xrGetVulkanGraphicsRequirements2KHR must return XR_ERROR_GRAPHICS_REQUIREMENTS_CALL_MISSING
    _run_and_record(
        "stereo_negative_missing_graphics_req",
        usr_root=usr_with_icd,
        client_argv=[
            "/usr/bin/frico-xr-stereo-frame",
            "--mode",
            "negative-missing-graphics-req",
            "--allow-software-gpu",
        ],
        extra_env=lavapipe_env,
    )

    # 5. Negative control: out-of-order lifecycle/swapchain/frame calls must fail with exact OpenXR error codes
    _run_and_record(
        "stereo_negative_lifecycle_order",
        usr_root=usr_with_icd,
        client_argv=[
            "/usr/bin/frico-xr-stereo-frame",
            "--mode",
            "negative-lifecycle-order",
            "--allow-software-gpu",
        ],
        extra_env=lavapipe_env,
    )

    # 6. Negative control: genuine loader + libopenxr_monado.so without monado-service running
    _run_and_record(
        "stereo_negative_no_service",
        usr_root=usr_with_icd,
        client_argv=[
            "/usr/bin/frico-xr-stereo-frame",
            "--mode",
            "render",
            "--allow-software-gpu",
        ],
        extra_env={"VK_DRIVER_FILES": icd_path, "VK_ICD_FILENAMES": icd_path},
        with_service=False,
    )

    # 7. Preserved XR_MND_headless control (proves current headless path stays intact & differentiated)
    if include_headless_control:
        r_hl = svc_mod._run_service_case_in_bwrap(
            usr_root=usr_with_icd,
            etc_root=etc_root,
            supervisor_bin=supervisor_bin,
            ldso_host=ldso_host,
            emu_binds=emu_binds,
            qemu_cpu=qemu_cpu,
            client_argv=["/usr/bin/frico-xr-headless-session-check"],
            extra_env=lavapipe_env,
            socket_timeout_s=socket_timeout_s,
            client_timeout_s=timeout_seconds,
        )
        rep_hl = _parse_json_obj(r_hl["client_stdout"])
        _, err_hl, sum_hl = svc_mod.evaluate_headless_session_outcome(
            r_hl["client_rc"], rep_hl, r_hl["socket_ready"], expect_simulated_hmd=True
        )
        err_hl.extend(
            svc_mod._service_execution_errors(
                "preserved_headless_session_control", r_hl
            )
        )
        all_errors.extend(err_hl)
        cases["preserved_headless_session_control"] = {
            "passed": not err_hl,
            "errors": err_hl,
            **sum_hl,
            "service_rc": r_hl["service_rc"],
            "supervisor_rc": r_hl["supervisor_rc"],
            "headless_report": rep_hl,
        }

    return {
        "schema_version": 1,
        "diagnostic": "frico-arm64-monado-vulkan-stereo-frame",
        "passed": not all_errors,
        "status": "pass" if not all_errors else "fail",
        "emulation_boundaries": {
            "runner": f"bwrap --unshare-all --clearenv + qemu-aarch64 -cpu {qemu_cpu}",
            "network_access": False,
            "hardware_devices_mounted": False,
            "simulated_hmd_only": True,
            "null_compositor_only": True,
            "lavapipe_emulation_only": True,
            "claims_physical_pico4_gpu_or_display": False,
        },
        "staging": staging_report,
        "cases": cases,
        "errors": all_errors,
    }
