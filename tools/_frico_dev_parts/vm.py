# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline VM prerequisites, XR compilation, and VM launch handoff."""

from __future__ import annotations

from collections.abc import Callable
import io
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from typing import IO, Any, BinaryIO

from .fetch import _canonical_path_for_check
from .policy import (
    MAX_OPENXR_HEADERS_BYTES,
    REPO_ROOT,
    STEAMFRAME_SYSTEMD_MANIFEST_REL,
    TARGET_CATALOG_REL,
    VM_MANIFEST_REL,
    XR_DRIVER_MANIFEST_REL,
    XR_MONADO_BASALT_DELTA_REL,
    XR_MONADO_DIAG_REL,
    DevToolError,
    _load_fixed_json,
    _load_fixed_python_module,
)


def _resolve_input_file(
    inputs_dir: Path, filename: str, subdirs: tuple[str, ...]
) -> Path | None:
    candidates = [inputs_dir / filename] + [
        inputs_dir / sub / filename for sub in subdirs
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def _extract_openxr_headers_from_pkg(
    pkg_path: Path,
    *,
    expected_size: int,
    expected_sha256: str,
    out_openxr_dir: Path,
    scratch_dir: Path | None = None,
) -> Path:
    """Extract headers from a bounded Rust-verified snapshot of the offline input."""
    system_src = str(REPO_ROOT / "system" / "src")
    if system_src not in sys.path:
        sys.path.insert(0, system_src)
    from frico_system._file_integrity import IntegrityError, verified_package_snapshot

    refusal = (
        f"Cannot extract OpenXR headers: pinned verification failed for {pkg_path.name}"
    )
    try:
        # This resolver has always allowed package aliases. Resolve once before
        # asking Rust to no-follow open the target; decoders only get the snapshot.
        with verified_package_snapshot(
            pkg_path.resolve(),
            expected_sha256,
            max_bytes=expected_size,
            directory=scratch_dir or Path(tempfile.gettempdir()),
        ) as (snapshot, (digest, actual_size)):
            if actual_size != expected_size or digest != expected_sha256:
                raise DevToolError(refusal)
            return _extract_openxr_headers(snapshot, pkg_path.name, out_openxr_dir)
    except IntegrityError as exc:
        raise DevToolError(f"{refusal}: {exc}") from exc


def _extract_openxr_headers(
    snapshot: BinaryIO, pkg_name: str, out_openxr_dir: Path
) -> Path:
    out_openxr_dir.mkdir(parents=True, exist_ok=True)
    extracted_bytes = 0
    extracted_files = 0

    def extract_from_tar_stream(raw_stream: IO[bytes] | io.BufferedIOBase) -> None:
        nonlocal extracted_bytes, extracted_files
        with tarfile.open(fileobj=raw_stream, mode="r|") as tf:
            for member in tf:
                norm = member.name.lstrip("./")
                if not norm.startswith("usr/include/openxr/") or not norm.endswith(
                    ".h"
                ):
                    continue
                rel = norm[len("usr/include/openxr/") :]
                if not rel or "/" in rel or rel in (".", ".."):
                    continue
                if not member.isfile():
                    raise DevToolError(
                        f"Unexpected non-regular OpenXR header entry: {member.name!r}"
                    )
                if (
                    member.size < 0
                    or extracted_bytes + member.size > MAX_OPENXR_HEADERS_BYTES
                ):
                    raise DevToolError(
                        "OpenXR header extraction exceeded safety byte cap"
                    )
                stream = tf.extractfile(member)
                if stream is None:
                    raise DevToolError(f"Failed reading tar member {member.name!r}")
                data = stream.read(member.size + 1)
                if len(data) != member.size:
                    raise DevToolError(
                        f"Truncated or oversized tar member {member.name!r}"
                    )
                extracted_bytes += len(data)
                target = out_openxr_dir / rel
                fd = os.open(
                    target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600
                )
                try:
                    os.write(fd, data)
                finally:
                    os.close(fd)
                extracted_files += 1

    py_zstd = None
    if sys.version_info >= (3, 14):
        try:
            from compression import zstd as py_zstd
        except ImportError:
            py_zstd = None

    if py_zstd is not None:
        with py_zstd.open(snapshot, mode="rb") as zf:
            extract_from_tar_stream(zf)
    else:
        zstd_bin = shutil.which("zstd")
        if not zstd_bin:
            raise DevToolError(
                "Missing OpenXR headers in /usr/include/openxr and neither Python compression.zstd "
                "nor `zstd` is available to extract headers from the verified openxr package."
            )
        proc = subprocess.Popen(
            [zstd_bin, "-dc"],
            stdin=snapshot,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert proc.stdout is not None and proc.stderr is not None
        try:
            extract_from_tar_stream(proc.stdout)
        finally:
            proc.stdout.close()
            stderr_bytes = proc.stderr.read()
            proc.stderr.close()
            rc = proc.wait()
        if rc != 0:
            raise DevToolError(
                f"zstd decompression failed for {pkg_name}: {stderr_bytes.decode('utf-8', 'replace').strip()}"
            )

    if extracted_files == 0 or not (out_openxr_dir / "openxr.h").is_file():
        raise DevToolError(
            f"Verified {pkg_name} did not yield usr/include/openxr/openxr.h"
        )
    return out_openxr_dir


def _resolve_openxr_headers(
    *,
    explicit_dir: str | None,
    inputs_dir: Path,
    vm_manifest: dict[str, Any],
    scratch_dir: Path,
) -> Path:
    candidate_raw = explicit_dir or os.environ.get("OPENXR_INCLUDE_DIR")
    if candidate_raw:
        cand = Path(candidate_raw).resolve()
        if not (cand / "openxr.h").is_file():
            raise DevToolError(f"OpenXR header not found at {cand / 'openxr.h'}")
        return cand

    sys_dir = Path("/usr/include/openxr")
    if (sys_dir / "openxr.h").is_file():
        return sys_dir

    xr_pkgs = (vm_manifest.get("xr_profile") or {}).get("packages") or []
    oxr_spec = next(
        (p for p in xr_pkgs if isinstance(p, dict) and p.get("name") == "openxr"), None
    )
    if not isinstance(oxr_spec, dict):
        raise DevToolError(
            "OpenXR headers not found in /usr/include/openxr and manifest lacks openxr pkg"
        )
    pkg_path = _resolve_input_file(
        inputs_dir,
        str(oxr_spec["filename"]),
        ("holo", "packages", "overpressure", "p4", str(oxr_spec.get("repo", "extra"))),
    )
    if pkg_path is None:
        raise DevToolError(
            "OpenXR headers not found in /usr/include/openxr and pinned openxr package is missing in --inputs-dir"
        )
    return _extract_openxr_headers_from_pkg(
        pkg_path,
        expected_size=int(oxr_spec["size"]),
        expected_sha256=str(oxr_spec["sha256"]),
        out_openxr_dir=scratch_dir / "oxr-headers" / "openxr",
        scratch_dir=scratch_dir,
    )


def _check_vm_inputs_present(
    *,
    repo_root: Path,
    vm_manifest: dict[str, Any],
    inputs_dir: Path,
    kernel_profile: str,
    kernel_override: str | None,
    enable_xr: bool,
    steamframe: bool = False,
    require_xr_runtime: bool = False,
) -> list[str]:
    missing: list[str] = []
    seen: set[str] = set()

    def require_file(fname: str, subdirs: tuple[str, ...]) -> None:
        if fname in seen:
            return
        seen.add(fname)
        if _resolve_input_file(inputs_dir, fname, subdirs) is None:
            missing.append(fname)

    if not kernel_override:
        if kernel_profile == "default":
            kspec = vm_manifest.get("kernel")
        else:
            kspec = (vm_manifest.get("alternate_kernels") or {}).get(kernel_profile)
        if not isinstance(kspec, dict):
            raise DevToolError(f"Unknown kernel profile {kernel_profile!r}")
        require_file(str(kspec["filename"]), ("kernel",))

    if not steamframe:
        pkgs = list(vm_manifest.get("packages") or [])
        if enable_xr:
            pkgs.extend((vm_manifest.get("xr_profile") or {}).get("packages") or [])
        for pkg in pkgs:
            fname = str(pkg["filename"])
            repo = str(pkg.get("repo", ""))
            require_file(fname, ("holo", "packages", "overpressure", "p4", repo))
        return missing

    # Joint --root-mode ext4 --steamframe dependency set:
    # 34 files for --no-xr (kernel + 19 Frame systemd pkgs + BusyBox + 12 target pkgs + SHA256SUMS),
    # 37 files for XR (adds openxr, jsoncpp, vulkan-icd-loader). Old Holo bash-5.3.3-2 and
    # filesystem-2025.10.12-1 are intentionally NOT required (Frame Bash & filesystem win).
    sf_data = _load_fixed_json(repo_root, STEAMFRAME_SYSTEMD_MANIFEST_REL)
    for pkg in sf_data.get("packages") or []:
        fname = str(pkg["filename"])
        repo = str(pkg.get("repo", ""))
        require_file(fname, ("holo", "packages", "overpressure", "p4", repo))

    for pkg in vm_manifest.get("packages") or []:
        if pkg.get("name") == "busybox":
            require_file(
                str(pkg["filename"]),
                ("holo", "packages", "overpressure", "p4", str(pkg.get("repo", ""))),
            )

    target_mod = _load_fixed_python_module(
        repo_root, TARGET_CATALOG_REL, "target catalog"
    )
    for pkg in getattr(target_mod, "CURATED_PACKAGES", ()):
        require_file(str(pkg.filename), ("overpressure", "packages", "p4"))
    require_file("SHA256SUMS", ("overpressure", "packages", "p4"))

    if enable_xr:
        for pkg in (vm_manifest.get("xr_profile") or {}).get("packages") or []:
            fname = str(pkg["filename"])
            repo = str(pkg.get("repo", ""))
            require_file(fname, ("holo", "packages", "overpressure", "p4", repo))
        xr_diag_mod = _load_fixed_python_module(
            repo_root, XR_MONADO_DIAG_REL, "xr monado diagnostic"
        )
        vk_pin = getattr(xr_diag_mod, "VULKAN_ICD_LOADER_DELTA_PIN", None)
        if not isinstance(vk_pin, dict) or not vk_pin.get("filename"):
            raise DevToolError(
                "Shipped xr monado diagnostic VULKAN_ICD_LOADER_DELTA_PIN is invalid"
            )
        require_file(
            str(vk_pin["filename"]),
            (
                "holo",
                "packages",
                "overpressure",
                "p4",
                str(vk_pin.get("repo", "extra")),
            ),
        )
        if require_xr_runtime:
            for rel_manifest in (XR_DRIVER_MANIFEST_REL, XR_MONADO_BASALT_DELTA_REL):
                manifest_data = _load_fixed_json(repo_root, rel_manifest)
                for pkg in manifest_data.get("packages") or []:
                    fname = str(pkg["filename"])
                    repo = str(pkg.get("repo", ""))
                    require_file(
                        fname, ("holo", "packages", "overpressure", "p4", repo)
                    )

    return missing


def _compile_xr_artifacts_in_scratch(
    *,
    repo_root: Path,
    scratch_dir: Path,
    openxr_include_dir: Path,
    zig_bin: str,
    make_bin: str,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> tuple[Path, Path]:
    """Cross-compile xr/ ARM64 probe + mock runtime strictly inside `scratch_dir`."""
    xr_dir = (repo_root / "xr").resolve(strict=True)
    xr_out = scratch_dir / "xr-out"
    zig_local = scratch_dir / "zig-local"
    zig_global = scratch_dir / "zig-global"
    xr_out.mkdir(parents=True, exist_ok=True)
    zig_local.mkdir(parents=True, exist_ok=True)
    zig_global.mkdir(parents=True, exist_ok=True)

    build_env = dict(
        os.environ,
        ZIG_LOCAL_CACHE_DIR=str(zig_local),
        ZIG_GLOBAL_CACHE_DIR=str(zig_global),
        CARGO_BUILD_BUILD_DIR=str(xr_out / "cargo"),
        CARGO_NET_OFFLINE="true",
        RUSTUP_AUTO_INSTALL="0",
        TMPDIR=str(scratch_dir),
    )

    oxr_inc_parent = xr_out / "oxr_inc"
    probe_bin = xr_out / "frico-xr-probe-aarch64"
    mock_lib = xr_out / "libfrico_mock_openxr_runtime.so"

    def compile_artifact(command: list[str], label: str) -> None:
        try:
            result = runner(
                command, env=build_env, capture_output=True, text=True, check=False
            )
        except OSError as exc:
            raise DevToolError(
                f"Cannot run {command[0]!r} to cross-compile xr/ ARM64 {label}: {exc}"
            ) from exc
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip()
            raise DevToolError(
                f"Failed cross-compiling xr/ ARM64 {label} (rc={result.returncode}): {detail}"
            )

    compile_artifact(
        [
            make_bin,
            "-C",
            str(xr_dir),
            "linux-arm64",
            f"OUT_DIR={xr_out}",
            f"RUST_OUT={xr_out / 'cargo'}",
            f"OPENXR_INCLUDE_DIR={openxr_include_dir}",
            f"ZIG={zig_bin}",
        ],
        "probe",
    )

    mock_cmd = [
        zig_bin,
        "cc",
        "-target",
        "aarch64-linux-gnu.2.31",
        "-std=c11",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wpedantic",
        "-O2",
        "-shared",
        "-fPIC",
        "-fvisibility=hidden",
        f"-I{oxr_inc_parent}",
        str(xr_dir / "tests" / "mock_openxr_runtime.c"),
        "-o",
        str(mock_lib),
    ]
    compile_artifact(mock_cmd, "mock OpenXR runtime")

    return probe_bin, mock_lib


def run_vm_boot(
    *,
    inputs_dir: Path,
    repo_root: Path = REPO_ROOT,
    kernel_profile: str = "phoenix-7.2-15",
    steamframe: bool = False,
    enable_xr: bool = True,
    verify_only: bool = False,
    output_format: str = "text",
    workdir: Path | None = None,
    openxr_include_dir: str | None = None,
    zig_bin: str | None = None,
    make_bin: str | None = None,
    qemu_bin: str | None = None,
    cpu: str | None = None,
    memory_mb: int | None = None,
    smp: int | None = None,
    timeout: float | None = None,
    probe_mode: str = "normal",
    include_console: bool = False,
    kernel_override: str | None = None,
    allow_unpinned_kernel: bool = False,
    xr_driver_probe_bin: str | None = None,
    runner: Callable[..., subprocess.CompletedProcess[Any]] = subprocess.run,
) -> int:
    """Offline verify/boot the ARM64 system VM (baseline initramfs or joint ext4 --steamframe)."""
    if steamframe:
        if allow_unpinned_kernel:
            raise DevToolError(
                "--allow-unpinned-kernel is not allowed with --steamframe"
            )
        if kernel_profile != "phoenix-7.2-15":
            raise DevToolError(
                "--steamframe requires --kernel-profile phoenix-7.2-15 (generic Debian kernel is not allowed)"
            )

    driver_probe_abs: Path | None = None
    if xr_driver_probe_bin is not None:
        if not (steamframe and enable_xr):
            raise DevToolError(
                "--xr-driver-probe-bin requires --steamframe with XR enabled (omit --no-xr)"
            )
        probe_raw = Path(xr_driver_probe_bin)
        if probe_raw.is_symlink():
            raise DevToolError(f"Refusing symlink --xr-driver-probe-bin: {probe_raw}")
        if not probe_raw.is_file():
            raise DevToolError(f"--xr-driver-probe-bin file not found: {probe_raw}")
        driver_probe_abs = Path(os.path.abspath(str(probe_raw)))

    effective_timeout = (
        timeout if timeout is not None else (60.0 if steamframe else 30.0)
    )
    if (
        not math.isfinite(effective_timeout)
        or effective_timeout < 1.0
        or effective_timeout > 120.0
    ):
        raise DevToolError(
            "--timeout must be a finite number between 1 and 120 seconds"
        )
    if memory_mb is not None and (memory_mb < 128 or memory_mb > 1024):
        raise DevToolError("--memory-mb must be between 128 and 1024")
    if smp is not None and (smp < 1 or smp > 4):
        raise DevToolError("--smp must be between 1 and 4")

    if steamframe and driver_probe_abs is not None:
        fetch_hint = (
            "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            "--steamframe --include xr-runtime"
        )
    elif steamframe:
        fetch_hint = "  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo --steamframe"
    else:
        fetch_hint = (
            f"  python3 tools/frico_dev.py fetch-inputs --dest /path/outside/repo "
            f"--kernel-profile {kernel_profile}"
        )

    if not inputs_dir.is_dir():
        raise DevToolError(
            f"Offline inputs directory not found: {inputs_dir}\n"
            "Supply the pinned FOSS inputs manually, or explicitly run:\n"
            f"{fetch_hint}"
        )

    vm_manifest = _load_fixed_json(repo_root, VM_MANIFEST_REL)
    missing = _check_vm_inputs_present(
        repo_root=repo_root,
        vm_manifest=vm_manifest,
        inputs_dir=inputs_dir,
        kernel_profile=kernel_profile,
        kernel_override=kernel_override,
        enable_xr=enable_xr,
        steamframe=steamframe,
        require_xr_runtime=driver_probe_abs is not None,
    )
    if missing:
        if output_format == "json":
            print(
                json.dumps(
                    {
                        "stage": "verify-inputs",
                        "passed": False,
                        "overall_passed": False,
                        "steamframe": steamframe,
                        "root_mode": "ext4" if steamframe else "initramfs",
                        "kernel_profile": kernel_profile,
                        "enable_xr": enable_xr,
                        "missing_inputs": missing,
                        "errors": [
                            f"Missing pinned offline input {name!r} in {inputs_dir}"
                            for name in missing
                        ],
                    },
                    indent=2,
                )
            )
            return 2
        missing_list = ", ".join(missing)
        raise DevToolError(
            f"Missing pinned offline input(s) in {inputs_dir}: {missing_list}\n"
            "Provide these pinned FOSS files manually, or stage them explicitly into a new private "
            "directory outside the repository:\n"
            f"{fetch_hint}"
        )

    workdir_parent: Path | None = None
    if workdir is not None:
        workdir_parent = Path(os.path.abspath(str(workdir)))
        canonical_repo = repo_root.resolve(strict=True)
        canonical_wd, _anc, _missing = _canonical_path_for_check(workdir_parent)
        if canonical_wd == canonical_repo or canonical_wd.is_relative_to(
            canonical_repo
        ):
            raise DevToolError(
                f"--workdir must be outside the repository tree: {workdir_parent}"
            )
        workdir_parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(
        prefix="frico-vm-boot-", dir=workdir_parent
    ) as tmp_str:
        scratch_dir = Path(tmp_str)
        os.chmod(scratch_dir, 0o700)

        probe_bin: Path | None = None
        mock_lib: Path | None = None
        if enable_xr:
            resolved_zig = zig_bin or shutil.which("zig")
            if not resolved_zig:
                raise DevToolError(
                    "Missing `zig` compiler required to cross-compile xr/ ARM64 probe + mock runtime"
                )
            resolved_make = make_bin or shutil.which("make")
            if not resolved_make:
                raise DevToolError(
                    "Missing `make` required to cross-compile the Rust ARM64 OpenXR "
                    "probe (`make -C xr linux-arm64`)"
                )
            resolved_oxr_dir = _resolve_openxr_headers(
                explicit_dir=openxr_include_dir,
                inputs_dir=inputs_dir,
                vm_manifest=vm_manifest,
                scratch_dir=scratch_dir,
            )
            probe_bin, mock_lib = _compile_xr_artifacts_in_scratch(
                repo_root=repo_root,
                scratch_dir=scratch_dir,
                openxr_include_dir=resolved_oxr_dir,
                zig_bin=resolved_zig,
                make_bin=resolved_make,
                runner=runner,
            )

        vm_work = scratch_dir / "vm-work"
        vm_work.mkdir(mode=0o700, exist_ok=True)

        vm_subcmd = "verify-inputs" if verify_only else "run"
        vm_cmd: list[str] = [
            sys.executable,
            "-m",
            "frico_vm",
            vm_subcmd,
            "--inputs-dir",
            str(inputs_dir),
            "--kernel-profile",
            kernel_profile,
            "--format",
            output_format,
        ]
        if steamframe:
            vm_cmd.extend(["--root-mode", "ext4", "--steamframe"])
        if kernel_override:
            vm_cmd.extend(["--kernel", kernel_override])
        if allow_unpinned_kernel:
            vm_cmd.append("--allow-unpinned-kernel")
        if enable_xr:
            assert probe_bin is not None and mock_lib is not None
            vm_cmd.extend(
                [
                    "--enable-xr",
                    "--xr-probe-bin",
                    str(probe_bin),
                    "--xr-mock-runtime",
                    str(mock_lib),
                ]
            )
            if driver_probe_abs is not None:
                vm_cmd.extend(["--xr-driver-probe-bin", str(driver_probe_abs)])
        if not verify_only:
            vm_cmd.extend(
                [
                    "--workdir",
                    str(vm_work),
                    "--timeout",
                    str(effective_timeout),
                    "--probe-mode",
                    probe_mode,
                ]
            )
            if qemu_bin:
                vm_cmd.extend(["--qemu-bin", qemu_bin])
            if cpu:
                vm_cmd.extend(["--cpu", cpu])
            if memory_mb is not None:
                vm_cmd.extend(["--memory-mb", str(memory_mb)])
            if smp is not None:
                vm_cmd.extend(["--smp", str(smp)])
            if include_console:
                vm_cmd.append("--include-console")

        vm_env = os.environ.copy()
        vm_env["PYTHONPATH"] = str((repo_root / "vm").resolve())
        vm_env["PYTHONDONTWRITEBYTECODE"] = "1"

        res = runner(vm_cmd, cwd=str(repo_root), env=vm_env, check=False)
        return int(res.returncode)
