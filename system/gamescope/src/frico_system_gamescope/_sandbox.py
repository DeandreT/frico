# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Closed QEMU userspace probes for validated Gamescope inputs."""

from __future__ import annotations

from collections.abc import Callable, Sequence
import json
import os
from pathlib import Path
import shutil
import subprocess
from typing import Any

from ._contracts import GamescopeVerifyError

_SANDBOX_RTLD_NOW_PY = (
    "import ctypes, json, os, sys\n"
    "libc = ctypes.CDLL('libc.so.6')\n"
    "libc.dlopen.argtypes = [ctypes.c_char_p, ctypes.c_int]\n"
    "libc.dlopen.restype = ctypes.c_void_p\n"
    "libc.dlerror.argtypes = []\n"
    "libc.dlerror.restype = ctypes.c_char_p\n"
    "libc.dlclose.argtypes = [ctypes.c_void_p]\n"
    "libc.dlclose.restype = ctypes.c_int\n"
    "flags = getattr(os, 'RTLD_NOW', 2) | getattr(os, 'RTLD_LOCAL', 0)\n"
    "out = {}\n"
    "for lib in sys.argv[1:]:\n"
    "    libc.dlerror()\n"
    "    h = libc.dlopen(lib.encode('utf-8'), flags)\n"
    "    if h:\n"
    "        libc.dlclose(h)\n"
    "        out[lib] = {'ok': True, 'error': None}\n"
    "    else:\n"
    "        err = libc.dlerror()\n"
    "        out[lib] = {'ok': False, 'error': err.decode('utf-8', 'replace') if err else 'dlopen failed'}\n"
    "print(json.dumps(out, sort_keys=True))\n"
    "sys.exit(0 if all(v['ok'] for v in out.values()) else 1)\n"
)


def _parse_sandbox_rtld_now_probe(
    probe: dict[str, Any],
    expected_libs: Sequence[str],
) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Validate structured JSON output from the confined ARM64 dlopen(RTLD_NOW) probe."""
    errs: list[str] = []
    parsed: dict[str, dict[str, Any]] = {}
    stdout = str(probe.get("stdout") or "").strip()
    if not stdout:
        detail = str(probe.get("stderr") or "").strip()
        errs.append(
            f"dlopen_rtld_now produced empty stdout (rc={probe.get('returncode')}): {detail[:200]}"
        )
        return parsed, errs
    try:
        raw = json.loads(stdout)
    except json.JSONDecodeError as exc:
        errs.append(
            f"dlopen_rtld_now emitted invalid JSON (rc={probe.get('returncode')}): {exc}"
        )
        return parsed, errs
    if not isinstance(raw, dict):
        errs.append("dlopen_rtld_now payload must be a JSON object")
        return parsed, errs

    for lib in expected_libs:
        rec = raw.get(lib)
        if not isinstance(rec, dict) or type(rec.get("ok")) is not bool:
            parsed[lib] = {"ok": False, "error": "missing probe result"}
            errs.append(f"dlopen(RTLD_NOW) missing result for {lib}")
            continue
        ok_flag = rec["ok"]
        err_msg = rec.get("error")
        parsed[lib] = {
            "ok": ok_flag,
            "error": str(err_msg) if err_msg is not None else None,
        }
        if not ok_flag:
            errs.append(
                f"dlopen(RTLD_NOW) failed for {lib}: {err_msg or 'unknown error'}"
            )
    if probe.get("returncode") != 0 and not errs:
        errs.append(f"dlopen_rtld_now exited with rc={probe.get('returncode')}")
    return parsed, errs


def _closed_runner(
    timeout: int,
    bwrap_bin: str,
    qemu_bin: str,
    qemu_cpu: str,
    import_xr_driver: Callable[[], Any],
) -> Callable[[Path, list[str]], dict[str, Any]]:
    """Only use after checking the private tree against its shipped digest."""
    xr_smoke = import_xr_driver()
    bwrap_path = shutil.which(bwrap_bin)
    qemu_found = shutil.which(qemu_bin)
    if not bwrap_path or not qemu_found:
        raise GamescopeVerifyError(
            f"Closed sandbox verification requires bwrap ({bwrap_path!r}) and qemu-aarch64 ({qemu_found!r})"
        )
    qemu_path = Path(qemu_found).resolve()
    interp, emu_libs = xr_smoke._resolve_qemu_host_libs(qemu_path)

    def _run_closed(root_dir: Path, target_argv: list[str]) -> dict[str, Any]:
        cmd: list[str] = [
            bwrap_path,
            "--unshare-all",
            "--clearenv",
            "--die-with-parent",
            "--ro-bind",
            str(root_dir / "usr"),
            "/usr",
            "--ro-bind",
            str(root_dir / "etc"),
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
            "--symlink",
            "usr/bin",
            "/sbin",
            "--tmpfs",
            "/tmp",
            "--tmpfs",
            "/run",
            "--tmpfs",
            "/home",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--ro-bind",
            str(qemu_path),
            "/_emu/qemu-aarch64",
            "--ro-bind",
            str(interp),
            f"/_emu/{interp.name}",
        ]
        for soname, host_lib in sorted(emu_libs.items()):
            cmd.extend(["--ro-bind", str(host_lib), f"/_emu/lib/{soname}"])
        cmd.extend(
            [
                "--setenv",
                "PATH",
                "/usr/bin:/bin",
                "--setenv",
                "LC_ALL",
                "C",
                f"/_emu/{interp.name}",
                "--library-path",
                "/_emu/lib",
                "/_emu/qemu-aarch64",
                "-cpu",
                qemu_cpu,
                *target_argv,
            ]
        )
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, check=False
        )
        return {
            "argv": target_argv,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }

    return _run_closed


def _run_verified_sandbox(
    merged: Path,
    resolved_tgt: Path | None,
    *,
    timeout: int,
    bwrap_bin: str,
    qemu_bin: str,
    qemu_cpu: str,
    import_xr_driver: Callable[[], Any],
    import_xr_session: Callable[[], Any],
    trusted_composed_sha: str,
    rtld_probe_source: str,
    rtld_libs: Sequence[str],
    openvr_markers: Sequence[str],
    parse_rtld_probe: Callable[
        [dict[str, Any], Sequence[str]], tuple[dict[str, dict[str, Any]], list[str]]
    ],
) -> dict[str, Any]:
    _run_closed = _closed_runner(
        timeout, bwrap_bin, qemu_bin, qemu_cpu, import_xr_driver
    )
    probes = {
        "ld_list_gamescope": _run_closed(
            merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/bin/gamescope"]
        ),
        "gamescope_version": _run_closed(merged, ["/usr/bin/gamescope", "--version"]),
        "gamescope_help": _run_closed(merged, ["/usr/bin/gamescope", "--help"]),
        "ld_list_xwayland": _run_closed(
            merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/bin/Xwayland"]
        ),
        "xwayland_version": _run_closed(merged, ["/usr/bin/Xwayland", "-version"]),
        "ld_list_xkbcomp": _run_closed(
            merged, ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/bin/xkbcomp"]
        ),
        "xkbcomp_version": _run_closed(merged, ["/usr/bin/xkbcomp", "-version"]),
        "ld_list_libgallium": _run_closed(
            merged,
            [
                "/usr/lib/ld-linux-aarch64.so.1",
                "--list",
                "/usr/lib/libgallium-26.3.0-devel.so",
            ],
        ),
        "ld_list_dri_gbm": _run_closed(
            merged,
            ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/gbm/dri_gbm.so"],
        ),
        "ld_list_libEGL_mesa": _run_closed(
            merged,
            ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/libEGL_mesa.so.0"],
        ),
        "ld_list_libGLX_mesa": _run_closed(
            merged,
            ["/usr/lib/ld-linux-aarch64.so.1", "--list", "/usr/lib/libGLX_mesa.so.0"],
        ),
        "dlopen_rtld_now": _run_closed(
            merged,
            [
                "/usr/bin/python3",
                "-I",
                "-S",
                "-c",
                rtld_probe_source,
                *rtld_libs,
            ],
        ),
    }

    errors: list[str] = []
    ld_list_keys = (
        "ld_list_gamescope",
        "ld_list_xwayland",
        "ld_list_xkbcomp",
        "ld_list_libgallium",
        "ld_list_dri_gbm",
        "ld_list_libEGL_mesa",
        "ld_list_libGLX_mesa",
    )
    for pname, pres in probes.items():
        if pname == "dlopen_rtld_now":
            continue
        if pres["returncode"] != 0:
            errors.append(f"{pname} exited with rc={pres['returncode']}")
        if pname.startswith("ld_list_") and "not found" in (
            pres["stdout"] + pres["stderr"]
        ):
            errors.append(f"{pname} reported missing shared libraries")

    rtld_now_results, rtld_now_errors = parse_rtld_probe(
        probes["dlopen_rtld_now"], rtld_libs
    )
    errors.extend(rtld_now_errors)

    legacy_dri_stubs_absent = not os.path.lexists(merged / "usr/lib/dri")
    if not legacy_dri_stubs_absent:
        errors.append(
            "Composed base unexpectedly contains /usr/lib/dri (legacy DRIL/swrast stubs must stay absent)"
        )

    help_text = (
        probes["gamescope_help"]["stdout"] + "\n" + probes["gamescope_help"]["stderr"]
    )
    openvr_flags_observed = {m: (m in help_text) for m in openvr_markers}
    if not all(openvr_flags_observed.values()):
        missing_m = [k for k, v in openvr_flags_observed.items() if not v]
        errors.append(
            f"gamescope --help missing OpenVR markers: {', '.join(missing_m)}"
        )

    xw_out = (
        probes["xwayland_version"]["stdout"]
        + "\n"
        + probes["xwayland_version"]["stderr"]
    ).strip()
    if "Xwayland" not in xw_out and "X.Org" not in xw_out:
        errors.append("Xwayland -version output did not identify Xwayland/X.Org")

    session_audit: dict[str, Any] | None = None
    if resolved_tgt is not None:
        xrs = import_xr_session()
        session_audit = xrs.inspect_session_prerequisites(
            merged,
            resolved_tgt,
            verify_target_manifest=False,  # This private stage passed full target verification.
            redact_paths=True,
        )
        if session_audit["foss_integration_status"] != "ready":
            errors.append(
                f"xr/session audit foss_integration_status={session_audit['foss_integration_status']}"
            )
    return {
        "schema_version": 1,
        "verified": len(errors) == 0,
        "inputs_verified_before_exec": True,
        "trusted_shipped_digest_verified": True,
        "trusted_composed_base_tree_sha256": trusted_composed_sha,
        "isolation": f"bwrap --unshare-all --clearenv --die-with-parent + ro /_emu/qemu-aarch64 -cpu {qemu_cpu} + synthetic /dev + empty tmpfs /home /tmp /run (no display, no D-Bus, no network, no SteamVR)",
        "qemu_cpu": qemu_cpu,
        "compositor_started": False,
        "steamvr_started": False,
        "hardware_touched": False,
        "gamescope_version_line": (
            probes["gamescope_version"]["stdout"]
            or probes["gamescope_version"]["stderr"]
        ).splitlines()[:2],
        "gamescope_openvr_help_markers": openvr_flags_observed,
        "xwayland_version_lines": xw_out.splitlines()[:4],
        "xkbcomp_version_line": (
            probes["xkbcomp_version"]["stdout"] or probes["xkbcomp_version"]["stderr"]
        ).splitlines()[:2],
        "ld_list_clean": {
            k: (
                probes[k]["returncode"] == 0
                and "not found" not in (probes[k]["stdout"] + probes[k]["stderr"])
            )
            for k in ld_list_keys
        },
        "rtld_now_checks": rtld_now_results,
        "rtld_now_all_loaded": bool(rtld_now_results)
        and all(v["ok"] for v in rtld_now_results.values()),
        "legacy_dri_stubs_absent": legacy_dri_stubs_absent,
        "xr_session_audit": (
            {
                "overall_status": session_audit["overall_status"],
                "foss_integration_status": session_audit["foss_integration_status"],
                "owner_steamvr_status": session_audit["owner_steamvr_status"],
                "foss_error_count": len(session_audit["foss_errors"]),
                "owner_prerequisite_codes": [
                    g["code"] for g in session_audit["owner_prerequisites"]
                ],
            }
            if session_audit is not None
            else None
        ),
        "errors": errors,
        "boot_ready": False,
        "flashable_image": False,
    }
