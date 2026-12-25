# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Closed Monado service supervisor commands and result framing."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
from typing import Any

from _monado_service_inputs import ServiceDiagError

XR_DIR = Path(__file__).resolve().parent.parent


DEFAULT_QEMU_CPU = "cortex-a76"


def _parse_supervisor_output(stdout_text: str) -> dict[str, Any]:
    kv: dict[str, str] = {}
    for line in stdout_text.splitlines():
        for key in (
            "FRICO_SVC_SOCKET_READY",
            "FRICO_SVC_EXITED_EARLY",
            "FRICO_SVC_RC",
            "FRICO_CLI_RC",
            "FRICO_CLI_TIMED_OUT",
        ):
            if line.startswith(key + "="):
                kv[key] = line.split("=", 1)[1].strip()

    def _extract_block(begin_tag: str, end_tag: str) -> str:
        lines = stdout_text.splitlines()
        try:
            i0 = lines.index(begin_tag) + 1
            i1 = lines.index(end_tag, i0)
        except ValueError:
            return ""
        return "\n".join(lines[i0:i1]).strip()

    return {
        "socket_ready": kv.get("FRICO_SVC_SOCKET_READY") == "1",
        "service_exited_early": kv.get("FRICO_SVC_EXITED_EARLY") == "1",
        "service_rc": int(kv.get("FRICO_SVC_RC", "-1")),
        "client_rc": int(kv.get("FRICO_CLI_RC", "-1")),
        "client_timed_out": kv.get("FRICO_CLI_TIMED_OUT") == "1",
        "client_stdout": _extract_block(
            "FRICO_CLI_STDOUT_BEGIN", "FRICO_CLI_STDOUT_END"
        ),
        "client_stderr": _extract_block(
            "FRICO_CLI_STDERR_BEGIN", "FRICO_CLI_STDERR_END"
        ),
        "service_log": _extract_block("FRICO_SVC_LOG_BEGIN", "FRICO_SVC_LOG_END"),
    }


def _compile_sandbox_supervisor(out_path: Path) -> None:
    cargo = shutil.which("cargo", path="/usr/bin:/bin")
    if not cargo or not Path(cargo).resolve().is_relative_to("/usr/bin"):
        raise ServiceDiagError(
            "Installed nightly Cargo required for the sandbox supervisor"
        )
    manifest = XR_DIR / "tests/sandbox-exec/Cargo.toml"
    env = os.environ.copy()
    for key in (
        "CARGO_ENCODED_RUSTFLAGS",
        "CARGO_BUILD_TARGET",
        "RUSTC",
        "RUSTC_WRAPPER",
    ):
        env.pop(key, None)
    env["RUSTUP_AUTO_INSTALL"] = "0"
    env["RUSTFLAGS"] = "-Zthreads=4 -Clink-arg=-fuse-ld=mold"
    env.setdefault("CARGO_BUILD_JOBS", "4")
    with tempfile.TemporaryDirectory(
        prefix="sandbox-exec-", dir=out_path.resolve().parent
    ) as work:
        build = Path(work)
        command = [
            cargo,
            "+nightly",
            "build",
            "--offline",
            "--locked",
            "--release",
            "--manifest-path",
            str(manifest),
            "--target-dir",
            str(build),
            "--bin",
            "frico-xr-sandbox-exec",
        ]
        with subprocess.Popen(
            command,
            cwd=build,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        ) as process:
            try:
                _, error = process.communicate(timeout=30)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.communicate()
                raise ServiceDiagError(
                    "Compiling in-sandbox supervisor timed out after 30s"
                ) from exc
        if process.returncode != 0:
            raise ServiceDiagError(
                f"Failed compiling in-sandbox supervisor: {error.strip()}"
            )
        shutil.copyfile(build / "release/frico-xr-sandbox-exec", out_path)
    os.chmod(out_path, 0o755)


def _build_hardlinked_usr_with_icd(
    base_usr: Path, icd_usr: Path, out_usr: Path
) -> None:
    """Create a read-only-ready usr/ tree hardlinking base_usr + icd_usr (zero duplicate bytes)."""
    for src_root in (base_usr, icd_usr):
        if not src_root.is_dir():
            continue
        for dirpath, dirnames, filenames in os.walk(src_root):
            rel_dir = Path(dirpath).relative_to(src_root)
            dst_dir = out_usr / rel_dir
            dst_dir.mkdir(parents=True, exist_ok=True)
            for name in list(dirnames) + list(filenames):
                src = Path(dirpath) / name
                dst = dst_dir / name
                if src.is_symlink():
                    if not (dst.exists() or dst.is_symlink()):
                        dst.symlink_to(os.readlink(src))
                    if name in dirnames:
                        dirnames.remove(name)
                elif src.is_file() and not (dst.exists() or dst.is_symlink()):
                    os.link(src, dst)


def _run_service_case_in_bwrap(
    *,
    usr_root: Path,
    etc_root: Path,
    supervisor_bin: Path,
    ldso_host: str,
    emu_binds: list[str],
    qemu_cpu: str,
    client_argv: list[str],
    extra_env: dict[str, str],
    socket_timeout_s: int,
    client_timeout_s: int,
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
    ]
    cmd.extend(
        [
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--symlink",
            "usr/bin",
            "/bin",
            *emu_binds,
            "--ro-bind",
            str(supervisor_bin),
            "/host-emu/supervisor",
            "--setenv",
            "PATH",
            "/usr/bin:/bin",
            "--setenv",
            "HOME",
            "/tmp/empty_home",
            "--setenv",
            "XDG_RUNTIME_DIR",
            "/run",
            "--setenv",
            "XDG_CACHE_HOME",
            "/tmp/empty_cache",
            "--setenv",
            "XDG_CONFIG_HOME",
            "/tmp/empty_cfg",
            "--setenv",
            "XDG_CONFIG_DIRS",
            "/tmp/empty_cfg",
            "--setenv",
            "XDG_DATA_HOME",
            "/tmp/empty_data",
            "--setenv",
            "XDG_DATA_DIRS",
            "/tmp/empty_data",
            "--setenv",
            "XR_API_LAYER_PATH",
            "/tmp/empty_layers",
            "--setenv",
            "VK_LOADER_LAYERS_DISABLE",
            "~all~",
        ]
    )
    for k, v in extra_env.items():
        cmd.extend(["--setenv", k, v])

    svc_cmd = [
        ldso_host,
        "--library-path",
        "/host-emu/lib",
        "/host-emu/qemu-aarch64",
        "-cpu",
        qemu_cpu,
        "/usr/bin/monado-service",
    ]
    cli_cmd = [
        ldso_host,
        "--library-path",
        "/host-emu/lib",
        "/host-emu/qemu-aarch64",
        "-cpu",
        qemu_cpu,
        *client_argv,
    ]
    cmd.extend(
        [
            ldso_host,
            "--library-path",
            "/host-emu/lib",
            "/host-emu/supervisor",
            "/run/monado_comp_ipc",
            str(socket_timeout_s),
            str(client_timeout_s),
            *svc_cmd,
            "--",
            *cli_cmd,
        ]
    )

    outer_timeout = socket_timeout_s + client_timeout_s + 15
    proc = subprocess.run(
        cmd, capture_output=True, text=True, check=False, timeout=outer_timeout
    )
    parsed = _parse_supervisor_output(proc.stdout)
    parsed["supervisor_rc"] = proc.returncode
    parsed["supervisor_stderr"] = proc.stderr.strip()
    return parsed
