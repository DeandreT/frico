# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Opt-in unprivileged standalone open Monado (Basalt 6DoF) session assets and validators.

Produces two minimal, original MIT-licensed files staged ONLY when explicitly
requested via ``--include-standalone-session`` / ``include_standalone_session=True``:
  - ``/usr/libexec/frico/pico4-monado-standalone`` (0755): strict read-only preflight
    and unprivileged launcher delegating via ``exec`` to upstream
    ``/usr/libexec/pico4/monado-service`` with the FOSS Basalt SLAM backend
    (``PICO4_SLAM_BACKEND=basalt``) and pinned Mesa Turnip ICD, refusing launch
    unless cooling fan and battery protection prerequisites are also observed.
  - ``/usr/lib/systemd/user/frico-pico4-monado.service`` (0644): disabled-by-default
    unprivileged systemd user unit with no ``[Install]`` section, ``Restart=no``,
    ``NoNewPrivileges=yes``, and explicit conflicts against SteamVR/gamescope.

Important honesty boundaries:
  - Preflight observes static/host-visible prerequisites and daemon telemetry only;
    it does NOT prove Vulkan rendering, DSI/DSC panel scanout, refresh rate (sysfs
    ``modes`` lists resolution only), live QRTR IMU streaming, Basalt 6DoF
    convergence, or actual physical thermal/fan/battery safety on hardware.
  - Upstream ``pico4-monado`` (Monado v25.1.0 built with ``XRT_BUILD_DRIVER_SIMULATED=ON``)
    retains an unconditional fallback ``simulated_create_auto_prober`` when
    ``pico4_create_auto_prober`` returns zero devices. Setting ``SIMULATED_ENABLE=false``
    and ``QWERTY_ENABLE=false`` disables explicit simulated/qwerty builders and
    overrides, but cannot guarantee upstream will never fall back at runtime if
    hardware probing fails after launch.
"""

from __future__ import annotations

import ast
import configparser
import json
import re

from .catalog import ADRENO_650_FIRMWARE_CONTRACT

STANDALONE_HELPER_REL = "usr/libexec/frico/pico4-monado-standalone"
STANDALONE_UNIT_REL = "usr/lib/systemd/user/frico-pico4-monado.service"
STANDALONE_SESSION_PATHS: frozenset[str] = frozenset(
    {STANDALONE_HELPER_REL, STANDALONE_UNIT_REL}
)
STANDALONE_REQUIRED_PACKAGES: frozenset[str] = frozenset(
    {"pico4-monado", "pico4-basalt", "pico4-session", "pico4-power"}
)
STANDALONE_REQUIRED_POWER_FILES: tuple[str, ...] = (
    "usr/bin/pico4-fan",
    "usr/libexec/pico4/battery-guard",
)

_FORBIDDEN_UNIT_KEYS: frozenset[str] = frozenset(
    {
        "user",
        "group",
        "pamname",
        "ambientcapabilities",
        "capabilityboundingset",
        "wants",
        "requires",
        "bindsto",
        "wantedby",
        "requiredby",
        "also",
        "execstartpre",
        "execstartpost",
        "execstoppost",
    }
)

_FORBIDDEN_HELPER_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"/usr/libexec/overpressure/lib\.sh"), "references unshipped overpressure/lib.sh"),
    (re.compile(r"\bpkexec\b"), "invokes pkexec"),
    (re.compile(r"(?:^|[;&|]\s*)sudo\s+"), "invokes sudo"),
    (re.compile(r"/opt/steamvr"), "references proprietary /opt/steamvr"),
    (re.compile(r"pico4-slamd"), "references proprietary bionic pico4-slamd"),
    (re.compile(r"--sandbox-root"), "exposes unsafe CLI --sandbox-root flag"),
    (re.compile(r"\.sandbox-arch"), "reads untrusted .sandbox-arch marker"),
    (
        re.compile(r'systemctl[^#\n]*\b(?:enable|disable|start|stop|restart|reload|mask|unmask)\b'),
        "mutates systemd units",
    ),
)

_STANDALONE_UNIT_TEXT = """\
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
#
# OPT-IN, DISABLED-BY-DEFAULT unprivileged systemd user unit for standalone
# open-source Monado (Basalt 6DoF backend) on compatible ARM64 PICO 4 Linux.
#
# Intentionally omits [Install] so presets and automatic enablement never start
# it. Start explicitly as an ordinary user only after an operator has
# provisioned firmware, SLPI/hexagonrpcd sensors, factory calibration, panel
# probing, live pico4-fan & pico4-battery-guard services, and device-node
# access outside this offline overlay.
[Unit]
Description=Frico PICO 4 Standalone OpenXR Runtime (Monado + Basalt, Opt-In User Session)
ConditionArchitecture=arm64
ConditionPathExists=/proc/device-tree/compatible
ConditionPathExists=/usr/libexec/frico/pico4-monado-standalone
ConditionPathExists=/usr/libexec/pico4/monado-service
ConditionPathExists=/usr/lib/libbasalt.so
ConditionPathExists=/usr/share/pico4-basalt/pico4-vio.json
ConditionPathExists=/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json
ConditionPathExists=/usr/bin/pico4-fan
ConditionPathExists=/usr/libexec/pico4/battery-guard
Conflicts=steamvr.service gamescope-session.service

[Service]
Type=simple
ExecStart=/usr/libexec/frico/pico4-monado-standalone
Restart=no
TimeoutStopSec=10
NoNewPrivileges=yes
"""

_STANDALONE_HELPER_TEMPLATE = r'''#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Unprivileged preflight and launcher for standalone PICO 4 Monado (Basalt 6DoF).

Runs strictly read-only prerequisite checks against '/' before exec'ing upstream
``/usr/libexec/pico4/monado-service`` with ``PICO4_SLAM_BACKEND=basalt`` and
the pinned Mesa Turnip ICD (``/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json``).
Refuses launch unless cooling fan (``pico4-fan.service``) and battery protection
(``pico4-battery-guard.service``) prerequisites and telemetry are also verified.

Scope & limits:
  - Verifies static/host-visible prerequisites and daemon telemetry only; passing
    preflight does NOT prove Vulkan rendering, DSI/DSC scanout, refresh rate
    (sysfs ``modes`` lists resolution only), live IMU streaming, Basalt 6DoF
    convergence, or actual physical thermal/fan/battery safety on hardware.
  - Disallows simulated/mocked environment overrides and sets
    ``SIMULATED_ENABLE=false`` and ``QWERTY_ENABLE=false`` to disable explicit
    simulated/qwerty builders, but upstream ``pico4-monado`` (built with
    ``XRT_BUILD_DRIVER_SIMULATED=ON``) retains its fallback ``simulated_prober``
    if hardware probing fails at runtime.
  - Never elevates privileges, never enables/starts services, never opens
    ``/dev/ttyHS1``, never writes sysfs/clocks/sensors, never touches ``$HOME``,
    never executes from caller-supplied paths, and never launches proprietary
    Steam or SteamVR components.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
import subprocess
import sys
import time
from typing import Any

REQUIRED_DT_COMPATIBLES = ("pico,phoenix", "qcom,sm8250")
FORBIDDEN_DT_SUBSTRINGS = (
    "qemu",
    "virt",
    "dummy-virt",
    "sm8650",
    "deckard",
    "kona-mtp",
    "goldfish",
    "ranchu",
)
HYPERVISOR_MARKERS = (
    "qemu",
    "kvm",
    "bochs",
    "vmware",
    "virtualbox",
    "hypervisor",
    "bhyve",
    "xen",
)
COMPETING_PROCESS_NAMES = frozenset(
    {
        "monado-service",
        "vrserver",
        "vrcompositor",
        "vrdashboard",
        "steamvr",
    }
)
REQUIRED_DSI_MODE = "4320x2160"
DEFAULT_CALIBRATION_DIR = "/usr/share/qcom/pico4/calibration"
PINNED_VIO_CONFIG = "/usr/share/pico4-basalt/pico4-vio.json"
PINNED_BASALT_SO = "/usr/lib/libbasalt.so"
PINNED_OPENXR_JSON = "/usr/share/openxr/1/openxr_monado.json"
PINNED_ACTIVE_OPENXR = "/etc/openxr/1/active_runtime.json"
PINNED_TURNIP_ICD = "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json"
UPSTREAM_MONADO_WRAPPER = "/usr/libexec/pico4/monado-service"
UPSTREAM_MONADO_BIN = "/usr/bin/monado-service"

# Pinned upstream pico4-power (2026.12.4-1) contracts and verbatim thresholds
PINNED_FAN_BIN = "/usr/bin/pico4-fan"
PINNED_BATTERY_GUARD_BIN = "/usr/libexec/pico4/battery-guard"
FAN_SERVICE_UNIT = "pico4-fan.service"
BATTERY_GUARD_SERVICE_UNIT = "pico4-battery-guard.service"
ALLOWED_SYSTEM_UNITS = frozenset({FAN_SERVICE_UNIT, BATTERY_GUARD_SERVICE_UNIT})
FAN_STATE_PATH = "/run/pico4-fan/state.json"
FAN_DEFAULT_DEVICE = "/dev/ttyHS1"
FAN_DEFAULT_THERMAL = "/sys/class/thermal"
SYSTEMCTL_BIN = "/usr/bin/systemctl"
SYSTEMCTL_TIMEOUT_S = 2.0
SYSTEMCTL_MAX_STDOUT_BYTES = 4096

EXPECTED_MAINLINE_FAN_ZONES = frozenset(
    {
        "cpu0-thermal",
        "cpu1-thermal",
        "cpu2-thermal",
        "cpu3-thermal",
        "cpu4-top-thermal",
        "cpu5-top-thermal",
        "cpu6-top-thermal",
        "cpu7-top-thermal",
        "cpu4-bottom-thermal",
        "cpu5-bottom-thermal",
        "cpu6-bottom-thermal",
        "cpu7-bottom-thermal",
        "gpu-top-thermal",
        "gpu-bottom-thermal",
    }
)
FAN_VALID_MC = (1, 110000)  # pico4-fan VALID range (mdegC)
FAN_OVERHEAT_MC = 95100  # pico4-fan OVERHEAT threshold (95.1 C)
FAN_STATE_STALE_S = 5.0  # pico4-fan STATE_STALE window (+/- 5.0 s)
FAN_STALL_DUTY = 30  # pico4-fan STALL_DUTY threshold (%)
FAN_DISALLOWED_REASONS = frozenset({"sleep", "failsafe"})

BATTERY_EMPTY_PCT = 1  # battery-guard EMPTY (%)
BATTERY_SCREEN_OFF_PCT = 4  # battery-guard SCREEN_OFF_LEVEL (%)
BATTERY_TEMP_MIN_PLAUSIBLE_DC = -500  # Frico battery telemetry validity floor (0.1 C)
BATTERY_HOT_NOTICE_DC = 580  # battery-guard HOT_NOTICE (58.0 C in 0.1 C)
BATTERY_HOT_SHUTDOWN_DC = 590  # battery-guard HOT_SHUTDOWN (59.0 C in 0.1 C)
VALID_POWER_SUPPLY_STATUSES = frozenset({"Charging", "Discharging", "Not charging", "Full"})

_PYTHON_BIN_RE = re.compile(r"^python(?:3(?:\.\d+)?)?$")
_PYTHON_SAFE_FLAG_CHARS = frozenset("BEIOPSsduvqx")
_TRUTHY_STRS = frozenset({"1", "true", "yes", "on"})
_FALSY_STRS = frozenset({"0", "false", "no", "off"})
_MAX_SYMLINK_HOPS = 16


def _normalize_abs_posix(raw_path: str) -> str | None:
    """Normalize an absolute POSIX path without resolving host symlinks; reject '..' escape."""
    if not raw_path or not raw_path.startswith("/") or "\x00" in raw_path:
        return None
    parts: list[str] = []
    for seg in raw_path.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            if not parts:
                return None
            parts.pop()
        else:
            parts.append(seg)
    return "/" + "/".join(parts)


def _resolve_in_root_detailed(
    root: Path,
    target_abs_path: str,
    *,
    max_hops: int = _MAX_SYMLINK_HOPS,
) -> tuple[Path | None, str | None, str, str | None]:
    """Safely resolve ``target_abs_path`` strictly inside ``root`` (following in-root symlinks).

    Returns ``(host_path, canonical_in_root_abs_path, status, error_message)``, where
    ``status`` is ``"ok"``, ``"missing"``, ``"dangling_symlink"``, ``"escaping_symlink"``,
    ``"symlink_loop"``, or ``"invalid_symlink"``.
    Never allows relative or absolute symlinks to escape ``root`` or dereference host files.
    Uses ``lstat``/``readlink`` only; never calls ``open()`` on the target.
    """
    norm = _normalize_abs_posix(target_abs_path)
    if norm is None:
        return None, None, "escaping_symlink", f"unsafe non-absolute or escaping path {target_abs_path!r}"

    root_real = root.resolve()
    pending = [seg for seg in norm.split("/") if seg]
    resolved_parts: list[str] = []
    hops = 0

    while pending:
        seg = pending.pop(0)
        if seg == "" or seg == ".":
            continue
        if seg == "..":
            if not resolved_parts:
                return None, None, "escaping_symlink", f"path escapes root while resolving {target_abs_path!r}"
            resolved_parts.pop()
            continue

        cand = root_real.joinpath(*resolved_parts, seg)
        try:
            st = os.lstat(cand)
        except OSError:
            err_status = "dangling_symlink" if hops > 0 else "missing"
            return None, None, err_status, f"missing path /{'/'.join(resolved_parts + [seg])}"

        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > max_hops:
                return None, None, "symlink_loop", f"symlink loop while resolving {target_abs_path!r}"
            try:
                link_target = os.readlink(cand)
            except OSError as exc:
                return None, None, "invalid_symlink", f"cannot readlink /{'/'.join(resolved_parts + [seg])}: {exc}"
            if not link_target or "\x00" in link_target:
                return None, None, "invalid_symlink", f"invalid symlink target {link_target!r}"
            link_segs = [s for s in link_target.split("/") if s and s != "."]
            if link_target.startswith("/"):
                resolved_parts = []
                pending = link_segs + pending
            else:
                pending = link_segs + pending
            continue

        if pending and not stat.S_ISDIR(st.st_mode):
            err_status = "dangling_symlink" if hops > 0 else "missing"
            return None, None, err_status, f"non-directory ancestor /{'/'.join(resolved_parts + [seg])}"

        resolved_parts.append(seg)

    final_host = root_real.joinpath(*resolved_parts)
    if final_host != root_real and root_real not in final_host.parents:
        return None, None, "escaping_symlink", f"resolved path escapes root: {target_abs_path!r}"
    canonical_in_root = "/" + "/".join(resolved_parts)
    return final_host, canonical_in_root, "ok", None


def _resolve_in_root(
    root: Path,
    target_abs_path: str,
    *,
    max_hops: int = _MAX_SYMLINK_HOPS,
) -> tuple[Path | None, str | None, str | None]:
    """Safely resolve ``target_abs_path`` strictly inside ``root`` (following in-root symlinks)."""
    host_path, canonical, _, err = _resolve_in_root_detailed(
        root, target_abs_path, max_hops=max_hops
    )
    return host_path, canonical, err


def _probe_firmware_file_in_root(root: Path, rel_path: str) -> tuple[str, str | None, str | None]:
    """Inspect ``rel_path`` strictly inside ``root`` for a readable regular firmware file.

    Follows safe in-root symlinks only, never escapes ``root``, and uses ``lstat``/``access``
    only (never calls ``open()`` or validates firmware contents/signatures).
    """
    host_path, canonical, status, detail = _resolve_in_root_detailed(
        root, "/" + rel_path.lstrip("/")
    )
    if status != "ok" or host_path is None or canonical is None:
        return status, None, detail
    try:
        st = os.lstat(host_path)
    except OSError as exc:
        return "missing", None, str(exc)
    if not stat.S_ISREG(st.st_mode):
        return "not_regular_file", canonical, f"expected regular file at {canonical}"
    if not os.access(host_path, os.R_OK):
        return "unreadable", canonical, f"{canonical} is not readable"
    return "present", canonical, None


# Canonical Adreno 650 firmware lookup contract injected deterministically from frico_target.catalog.
ADRENO_650_FIRMWARE_CONTRACT: dict[str, str] = __FRICO_ADRENO_650_FIRMWARE_CONTRACT__


def _check_adreno650_firmware(root: Path) -> tuple[list[str], str | None, str | None, str | None]:
    """Check DT zap + latched qcom/legacy SQE & GMU presence strictly inside ``root``.

    Mirrors ``frico_target.catalog.evaluate_adreno650_firmware_paths`` against the injected
    ``ADRENO_650_FIRMWARE_CONTRACT`` without importing ``frico_target`` at runtime.
    """
    c = ADRENO_650_FIRMWARE_CONTRACT
    zap_rel, zap_flat_rel = c["zap_mdt_rel"], c["zap_legacy_flat_rel"]
    sqe_q, sqe_f = c["sqe_preferred_rel"], c["sqe_legacy_rel"]
    gmu_q, gmu_f = c["gmu_preferred_rel"], c["gmu_legacy_rel"]
    errs: list[str] = []

    def _fmt_bad(rel: str, status: str, detail: str | None) -> str:
        return f"invalid /{rel}: {status}" + (f" ({detail})" if detail else "")

    # 1. Zap shader: strict DT firmware-name path (no flat fallback; unsplit .mdt permitted).
    z_st, _, z_det = _probe_firmware_file_in_root(root, zap_rel)
    if z_st == "missing":
        if _probe_firmware_file_in_root(root, zap_flat_rel)[0] == "present":
            errs.append(
                f"missing owner-supplied /{zap_rel} (found stale flat /{zap_flat_rel}, "
                "but PICO 4 DT firmware-name bypasses flat fallback)"
            )
        else:
            errs.append(f"missing owner-supplied /{zap_rel} (DT zap-shader firmware-name)")
    elif z_st != "present":
        errs.append(_fmt_bad(zap_rel, z_st, z_det))

    # 2. SQE loads first and latches adreno_gpu->fwloc (qcom preferred, legacy flat fallback).
    ucode_mode: str | None = None
    sqe_path: str | None = None
    gmu_path: str | None = None
    sq_st, _, sq_det = _probe_firmware_file_in_root(root, sqe_q)
    if sq_st == "present":
        ucode_mode, sqe_path = "qcom", "/" + sqe_q
    elif sq_st == "missing":
        sf_st, _, sf_det = _probe_firmware_file_in_root(root, sqe_f)
        if sf_st == "present":
            ucode_mode, sqe_path = "legacy_flat", "/" + sqe_f
        elif sf_st == "missing":
            errs.append(f"missing owner-supplied /{sqe_q} (or co-located legacy fallback /{sqe_f})")
        else:
            errs.append(_fmt_bad(sqe_f, sf_st, sf_det))
    else:
        errs.append(_fmt_bad(sqe_q, sq_st, sq_det))

    # 3. GMU must resolve under the same fwloc directory latched by SQE.
    if ucode_mode is not None:
        gq_st, _, gq_det = _probe_firmware_file_in_root(root, gmu_q)
        if ucode_mode == "legacy_flat" and gq_st in ("escaping_symlink", "symlink_loop"):
            errs.append(_fmt_bad(gmu_q, gq_st, gq_det))
        else:
            req_rel, alt_rel, tag = (gmu_q, gmu_f, "qcom") if ucode_mode == "qcom" else (gmu_f, gmu_q, "legacy")
            req_st, _, req_det = (gq_st, None, gq_det) if ucode_mode == "qcom" else _probe_firmware_file_in_root(root, gmu_f)
            if req_st == "present":
                gmu_path = "/" + req_rel
            elif req_st == "missing":
                alt_st = _probe_firmware_file_in_root(root, alt_rel)[0] if ucode_mode == "qcom" else gq_st
                if alt_st == "present":
                    errs.append(
                        f"missing /{req_rel} ({sqe_path} latched kernel fwloc={tag}; /{alt_rel} will not be used)"
                    )
                else:
                    errs.append(f"missing owner-supplied /{req_rel} (required alongside {sqe_path})")
            else:
                errs.append(_fmt_bad(req_rel, req_st, req_det))
    else:
        gq_st, _, gq_det = _probe_firmware_file_in_root(root, gmu_q)
        if gq_st == "missing":
            gf_st, _, gf_det = _probe_firmware_file_in_root(root, gmu_f)
            if gf_st == "missing":
                errs.append(f"missing owner-supplied /{gmu_q} (or co-located legacy fallback /{gmu_f})")
            elif gf_st != "present":
                errs.append(_fmt_bad(gmu_f, gf_st, gf_det))
        elif gq_st != "present":
            errs.append(_fmt_bad(gmu_q, gq_st, gq_det))

    return errs, ucode_mode, sqe_path, gmu_path


def _open_no_symlink_ancestors(root: Path, target_abs_path: str) -> tuple[Path | None, str | None]:
    """Verify every component of ``target_abs_path`` inside ``root`` is non-symlink."""
    if not target_abs_path or not target_abs_path.startswith("/") or "\x00" in target_abs_path:
        return None, f"invalid absolute path {target_abs_path!r}"
    raw_segs = [s for s in target_abs_path.split("/") if s]
    if any(s in (".", "..") for s in raw_segs):
        return None, f"non-canonical path containing '.' or '..': {target_abs_path!r}"

    root_real = root.resolve()
    cur = root_real
    for seg in raw_segs:
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except OSError:
            return None, f"missing path {target_abs_path!r}"
        if stat.S_ISLNK(st.st_mode):
            return None, f"refusing symlink component at {cur.name!r} in {target_abs_path!r}"
    return cur, None


def _check_regular_executable_no_symlinks(root: Path, target_abs_path: str) -> str | None:
    """Confirm ``target_abs_path`` inside ``root`` is a non-symlink readable/executable regular file."""
    cand, err = _open_no_symlink_ancestors(root, target_abs_path)
    if err is not None or cand is None:
        return f"missing or invalid {target_abs_path} ({err})"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(cand, flags)
    except OSError as exc:
        return f"cannot open {target_abs_path}: {exc}"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return f"{target_abs_path} is not a regular file"
    finally:
        os.close(fd)
    if not os.access(cand, os.R_OK | os.X_OK):
        return f"{target_abs_path} is not readable/executable"
    return None


def _read_bytes_nofollow_regular(
    path: Path,
    max_bytes: int = 65536,
    *,
    allow_prefix: bool = False,
) -> tuple[bytes | None, str | None]:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        return None, str(exc)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "not a regular file"
        if not allow_prefix and st.st_size > max_bytes:
            return None, f"file exceeds size limit ({st.st_size} > {max_bytes} bytes)"
        with os.fdopen(fd, "rb", closefd=False) as fh:
            data = fh.read(max_bytes if allow_prefix else (max_bytes + 1))
        if not allow_prefix and len(data) > max_bytes:
            return None, f"file exceeded {max_bytes} byte limit while reading"
        return data, None
    except OSError as exc:
        return None, str(exc)
    finally:
        os.close(fd)


def _read_text_sysfs(path: Path, max_bytes: int = 65536, *, allow_prefix: bool = True) -> str | None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(max_bytes if allow_prefix else max_bytes + 1)
        if len(raw) > max_bytes:
            return None
        return raw.decode("utf-8", errors="replace")
    except OSError:
        return None
    finally:
        os.close(fd)


def _read_bytes_sysfs(path: Path, max_bytes: int = 65536) -> bytes | None:
    try:
        fd = os.open(path, os.O_RDONLY)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(max_bytes)
    except OSError:
        return None
    finally:
        os.close(fd)


def _parse_int_strict(text: str | None) -> int | None:
    if text is None:
        return None
    stripped = text.strip(" \t\r\n\v\f")
    if not re.fullmatch(r"-?[0-9]+", stripped):
        return None
    try:
        return int(stripped, 10)
    except ValueError:
        return None


def _check_elf64_aarch64_shared(path: Path, label: str) -> str | None:
    """Verify readable regular file has an ELF64 little-endian ET_DYN EM_AARCH64 header."""
    if not os.access(path, os.R_OK):
        return f"{label} is not readable"
    hdr, err = _read_bytes_nofollow_regular(path, max_bytes=24, allow_prefix=True)
    if err is not None or hdr is None:
        return f"{label} cannot be opened as a regular file ({err})"
    if len(hdr) < 20 or hdr[:4] != b"\x7fELF":
        return f"{label} is not an ELF shared object"
    ei_class, ei_data = hdr[4], hdr[5]
    e_type, e_machine = struct.unpack("<HH", hdr[16:20])
    if ei_class != 2 or ei_data != 1 or e_type != 3 or e_machine != 183:
        return (
            f"{label} expected ELF64 LE ET_DYN EM_AARCH64 (2/1/3/183), "
            f"got ({ei_class}/{ei_data}/{e_type}/{e_machine})"
        )
    return None


def _is_accessible(path: Path, flags: int) -> bool:
    """Uses stat/access only (never calls open() on device nodes)."""
    return os.path.exists(path) and os.access(path, flags)


def _check_result(
    name: str,
    ok: bool,
    detail: str,
    remediation: str | None = None,
) -> dict[str, Any]:
    rec: dict[str, Any] = {"check": name, "ok": ok, "detail": detail}
    if not ok and remediation:
        rec["remediation"] = remediation
    return rec


def _extract_script_args(argv: list[str], expected_script: str) -> list[str] | None:
    """Return script arguments iff argv invokes expected_script directly or via Python."""
    if not argv:
        return None
    if argv[0] == expected_script:
        return argv[1:]
    base = os.path.basename(argv[0])
    if not _PYTHON_BIN_RE.fullmatch(base):
        return None
    idx = 1
    while idx < len(argv):
        arg = argv[idx]
        if arg == expected_script:
            return argv[idx + 1 :]
        if arg.startswith("-") and len(arg) >= 2 and not arg.startswith("--"):
            if all(ch in _PYTHON_SAFE_FLAG_CHARS for ch in arg[1:]):
                idx += 1
                continue
        return None
    return None


def _classify_pico4_fan_argv(argv: list[str]) -> tuple[bool, str]:
    """Validate upstream ExecStart=/usr/bin/pico4-fan run without --dry-run/--no-state/redirection."""
    script_args = _extract_script_args(argv, PINNED_FAN_BIN)
    if script_args is None:
        return False, f"cmdline does not invoke {PINNED_FAN_BIN} ({argv!r})"
    idx = 0
    while idx < len(script_args):
        arg = script_args[idx]
        if arg in ("--device", "--thermal"):
            if idx + 1 >= len(script_args):
                return False, f"pico4-fan global option {arg!r} missing value"
            val = script_args[idx + 1]
            expected_val = FAN_DEFAULT_DEVICE if arg == "--device" else FAN_DEFAULT_THERMAL
            if val != expected_val:
                return False, f"pico4-fan overrides {arg}={val!r} (expected {expected_val!r})"
            idx += 2
            continue
        if arg.startswith("--device="):
            val = arg.split("=", 1)[1]
            if val != FAN_DEFAULT_DEVICE:
                return False, f"pico4-fan overrides --device={val!r} (expected {FAN_DEFAULT_DEVICE!r})"
            idx += 1
            continue
        if arg.startswith("--thermal="):
            val = arg.split("=", 1)[1]
            if val != FAN_DEFAULT_THERMAL:
                return False, f"pico4-fan overrides --thermal={val!r} (expected {FAN_DEFAULT_THERMAL!r})"
            idx += 1
            continue
        break
    if idx >= len(script_args):
        return False, "pico4-fan cmdline missing 'run' subcommand"
    subcmd = script_args[idx]
    if subcmd != "run":
        return False, f"pico4-fan subcommand is {subcmd!r}, expected 'run'"
    run_args = script_args[idx + 1 :]
    if "--dry-run" in run_args:
        return False, "pico4-fan is running in --dry-run mode (MCU control inactive)"
    if "--no-state" in run_args:
        return False, "pico4-fan is running with --no-state (state heartbeat disabled)"
    return True, "ok"


def _classify_battery_guard_argv(argv: list[str]) -> tuple[bool, str]:
    """Validate upstream ExecStart=/usr/libexec/pico4/battery-guard without --dry-run."""
    script_args = _extract_script_args(argv, PINNED_BATTERY_GUARD_BIN)
    if script_args is None:
        return False, f"cmdline does not invoke {PINNED_BATTERY_GUARD_BIN} ({argv!r})"
    if "--dry-run" in script_args:
        return False, "battery-guard is running in --dry-run mode (shutdown guard inactive)"
    if script_args:
        return False, f"battery-guard has unexpected arguments ({script_args!r})"
    return True, "ok"


def _proc_in_system_unit_cgroup(root: Path, pid: int, unit_name: str) -> bool:
    """Confirm /proc/<pid>/cgroup places pid inside system.slice/<unit_name> (not user.slice)."""
    cg_text = _read_text_sysfs(root / f"proc/{pid}/cgroup", max_bytes=4096)
    if not cg_text:
        return False
    expected_suffix = f"/system.slice/{unit_name}"
    for line in cg_text.splitlines():
        parts = line.split(":", 2)
        if len(parts) != 3:
            continue
        cg_path = parts[2].strip()
        if "/user.slice/" in cg_path:
            continue
        if cg_path == expected_suffix or cg_path.endswith(expected_suffix):
            return True
    return False


def _proc_is_zombie_or_dead(root: Path, pid: int) -> bool:
    """Return True iff /proc/<pid>/status explicitly reports zombie (Z) or dead (X) state."""
    st_text = _read_text_sysfs(root / f"proc/{pid}/status", max_bytes=4096)
    if not st_text:
        return False
    for line in st_text.splitlines():
        if line.startswith("State:"):
            val = line.split(":", 1)[1].strip()
            return bool(val) and val[0] in ("Z", "X", "x")
    return False


def _read_proc_argv(root: Path, pid: int) -> list[str] | None:
    raw = _read_bytes_sysfs(root / f"proc/{pid}/cmdline", max_bytes=4096)
    if not raw:
        return None
    return [p.decode("utf-8", errors="replace") for p in raw.split(b"\x00") if p]


def _parse_systemctl_show_properties(text: str) -> dict[str, str]:
    props: dict[str, str] = {}
    for line in text.splitlines():
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        props[k.strip()] = v.strip()
    return props


def _query_real_systemd_unit(unit_name: str) -> tuple[dict[str, str] | None, str | None]:
    """Fixed read-only ``systemctl show`` query for the real installed ARM64 PICO 4 session only.

    Uses hardcoded ``/usr/bin/systemctl`` with a minimal sanitized environment (never
    routed by user env vars) and tight timeout/output bounds. Never mutates unit state.
    """
    if unit_name not in ALLOWED_SYSTEM_UNITS:
        return None, f"unit {unit_name!r} is not in allowlisted system services"
    if not os.path.isfile(SYSTEMCTL_BIN) or not os.access(SYSTEMCTL_BIN, os.X_OK):
        return None, f"{SYSTEMCTL_BIN} is unavailable"
    cmd = [
        SYSTEMCTL_BIN,
        "--system",
        "--no-pager",
        "show",
        unit_name,
        "--property=LoadState,ActiveState,SubState,MainPID,ExecMainPID",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SYSTEMCTL_TIMEOUT_S,
            env={"PATH": "/usr/bin", "LC_ALL": "C"},
            stdin=subprocess.DEVNULL,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return None, f"systemctl show {unit_name} failed: {exc}"
    if proc.returncode != 0:
        err_snip = (proc.stderr or "").strip()[:160]
        return None, f"systemctl show {unit_name} exited {proc.returncode}" + (f" ({err_snip})" if err_snip else "")
    if len(proc.stdout) > SYSTEMCTL_MAX_STDOUT_BYTES:
        return None, f"systemctl show {unit_name} output exceeded {SYSTEMCTL_MAX_STDOUT_BYTES} bytes"
    return _parse_systemctl_show_properties(proc.stdout), None


def _validate_systemd_unit_properties(unit_name: str, props: dict[str, Any]) -> tuple[int | None, str | None]:
    """Validate read-only systemd unit properties and return verified MainPID."""
    load_state = str(props.get("LoadState", "")).strip()
    active_state = str(props.get("ActiveState", "")).strip()
    sub_state = str(props.get("SubState", "")).strip()
    main_pid = _parse_int_strict(str(props.get("MainPID", "")))
    exec_main_pid = _parse_int_strict(str(props.get("ExecMainPID", "")))

    if load_state != "loaded":
        return None, f"{unit_name} LoadState is {load_state!r} (expected 'loaded')"
    if active_state != "active" or sub_state != "running":
        return None, f"{unit_name} is not active/running (ActiveState={active_state!r}, SubState={sub_state!r})"
    if main_pid is None or main_pid <= 1:
        return None, f"{unit_name} reports invalid MainPID={props.get('MainPID')!r}"
    if exec_main_pid is not None and exec_main_pid > 0 and exec_main_pid != main_pid:
        return None, f"{unit_name} MainPID={main_pid} mismatches ExecMainPID={exec_main_pid}"
    return main_pid, None


def _observe_system_service_main_pid(
    *,
    root: Path,
    unit_name: str,
    expected_script: str,
    argv_classifier: Callable[[list[str]], tuple[bool, str]],
    allow_live_host_systemctl: bool,
    unit_observer: Callable[[str], dict[str, Any] | None] | None,
) -> tuple[int | None, str | None]:
    """Confirm system-managed ``unit_name`` is active with a verified live main process.

    - In the real installed ARM64 PICO 4 session (``allow_live_host_systemctl=True``),
      queries fixed ``/usr/bin/systemctl show`` and cross-checks ``/proc/<MainPID>``.
    - In offline fixtures (``root != Path("/")``), NEVER invokes host ``systemctl``;
      uses ``unit_observer`` if supplied by a unit test, otherwise confirms the live
      non-zombie process in ``<root>/proc/<pid>/cgroup`` (``system.slice/<unit_name>``)
      and ``cmdline``.
    """
    if unit_name not in ALLOWED_SYSTEM_UNITS:
        return None, f"disallowed unit {unit_name!r}"

    queried_pid: int | None = None
    if unit_observer is not None:
        try:
            props = unit_observer(unit_name)
        except Exception as exc:
            return None, f"{unit_name} observer failed: {exc}"
        if not isinstance(props, dict):
            return None, f"{unit_name} unit status unavailable or ambiguous"
        queried_pid, prop_err = _validate_systemd_unit_properties(unit_name, props)
        if prop_err or queried_pid is None:
            return None, prop_err
    elif allow_live_host_systemctl:
        props, q_err = _query_real_systemd_unit(unit_name)
        if q_err or props is None:
            return None, q_err
        queried_pid, prop_err = _validate_systemd_unit_properties(unit_name, props)
        if prop_err or queried_pid is None:
            return None, prop_err

    if queried_pid is not None:
        if _proc_is_zombie_or_dead(root, queried_pid):
            return None, f"{unit_name} MainPID {queried_pid} is zombie/dead"
        argv = _read_proc_argv(root, queried_pid)
        if argv is None:
            return None, f"{unit_name} MainPID {queried_pid} cmdline unreadable in /proc"
        ok_cmd, reason = argv_classifier(argv)
        if not ok_cmd:
            return None, f"{unit_name} MainPID {queried_pid}: {reason}"
        if not _proc_in_system_unit_cgroup(root, queried_pid, unit_name):
            return None, f"{unit_name} MainPID {queried_pid} is not confirmed in system.slice/{unit_name}"
        return queried_pid, None

    # Offline/fixture read-only /proc observation (never contacts host systemd)
    proc_dir = root / "proc"
    if not proc_dir.is_dir():
        return None, f"cannot confirm {unit_name}: missing /proc"

    matched_valid: list[int] = []
    rejected_notes: list[str] = []
    try:
        entries = sorted(os.scandir(proc_dir), key=lambda e: e.name)
    except OSError as exc:
        return None, f"cannot scan /proc for {unit_name}: {exc}"

    for ent in entries:
        if not ent.name.isdigit():
            continue
        pid = int(ent.name)
        argv = _read_proc_argv(root, pid)
        if argv is None:
            continue
        if _extract_script_args(argv, expected_script) is None:
            continue
        if _proc_is_zombie_or_dead(root, pid):
            rejected_notes.append(f"pid {pid} is zombie/dead")
            continue
        ok_cmd, reason = argv_classifier(argv)
        if not ok_cmd:
            rejected_notes.append(f"pid {pid}: {reason}")
            continue
        if not _proc_in_system_unit_cgroup(root, pid, unit_name):
            rejected_notes.append(f"pid {pid} is not in system.slice/{unit_name} (not confirmed system-managed)")
            continue
        matched_valid.append(pid)

    if len(matched_valid) == 1:
        return matched_valid[0], None
    if len(matched_valid) > 1:
        return None, f"ambiguous multiple live processes for {unit_name}: {matched_valid}"
    if rejected_notes:
        return None, f"{unit_name} not verified active ({'; '.join(rejected_notes)})"
    return None, f"no verified active system-managed {unit_name} main process ({expected_script}) found"


def run_preflight(
    *,
    root: Path = Path("/"),
    env: dict[str, str] | None = None,
    euid: int | None = None,
    machine: str | None = None,
    self_pid: int | None = None,
    now: float | None = None,
    unit_observer: Callable[[str], dict[str, Any] | None] | None = None,
) -> dict[str, Any]:
    """Run strictly read-only prerequisite checks for standalone PICO 4 Monado + Basalt.

    Never executes untrusted programs, never enables/starts services, never opens
    ``/dev/ttyHS1``, never mutates sysfs/permissions/clocks, and never reads or
    writes ``$HOME``. Passing preflight verifies static/host-visible prerequisites
    and daemon telemetry only—not live rendering, scanout, refresh rate, tracking,
    or physical thermal/battery safety.
    """
    cur_env = dict(os.environ if env is None else env)
    root_dir = root.resolve()
    cur_euid = os.geteuid() if euid is None else euid
    cur_machine = os.uname().machine if machine is None else machine
    cur_pid = os.getpid() if self_pid is None else self_pid
    eval_now = time.time() if now is None else float(now)
    if not math.isfinite(eval_now):
        raise ValueError("now must be a finite Unix timestamp")

    checks: list[dict[str, Any]] = []
    warnings: list[str] = []

    # 1. Ordinary unprivileged user only (never root)
    if cur_euid == 0:
        checks.append(
            _check_result(
                "ordinary_user",
                False,
                "Refusing to run standalone user session as root (euid=0).",
                "Run as an ordinary unprivileged user with operator-provisioned XR device access.",
            )
        )
    else:
        checks.append(
            _check_result("ordinary_user", True, f"Running as unprivileged user (euid={cur_euid}).")
        )

    # 2. Native ARM64 architecture
    arch_ok = cur_machine == "aarch64"
    if not arch_ok:
        checks.append(
            _check_result(
                "architecture",
                False,
                f"Unsupported CPU architecture {cur_machine!r}; requires native 'aarch64'.",
                "Run only on a native ARM64 PICO 4 Linux guest.",
            )
        )
    else:
        checks.append(_check_result("architecture", True, "Native aarch64 architecture verified."))

    # 3. Disallow simulated/mocked/non-Basalt/arbitrary-ICD/override caller environment variables
    env_override_errs: list[str] = []
    for sim_var in ("SIMULATED_ENABLE", "SIMULATED_ROTATE", "QWERTY_ENABLE", "QWERTY_COMBINE"):
        val = cur_env.get(sim_var, "").strip().lower()
        if val and val not in _FALSY_STRS:
            env_override_errs.append(f"{sim_var}={cur_env[sim_var]!r} requests simulated/qwerty driver")
    slam_val = cur_env.get("PICO4_SLAM", "").strip().lower()
    if slam_val and slam_val in _FALSY_STRS:
        env_override_errs.append(f"PICO4_SLAM={cur_env['PICO4_SLAM']!r} disables 6DoF SLAM")
    backend_val = cur_env.get("PICO4_SLAM_BACKEND", "").strip()
    if backend_val and backend_val != "basalt":
        env_override_errs.append(
            f"PICO4_SLAM_BACKEND={backend_val!r} is not allowed (standalone session requires 'basalt')"
        )
    for icd_var in ("VK_DRIVER_FILES", "VK_ICD_FILENAMES"):
        icd_override = cur_env.get(icd_var, "").strip()
        if icd_override and icd_override != PINNED_TURNIP_ICD:
            env_override_errs.append(
                f"{icd_var}={icd_override!r} overrides pinned Turnip ICD ({PINNED_TURNIP_ICD})"
            )
    for extra_vk_var in ("VK_ADD_DRIVER_FILES", "VK_LOADER_DRIVERS_SELECT", "VK_LOADER_DRIVERS_DISABLE"):
        extra_vk_val = cur_env.get(extra_vk_var, "").strip()
        if extra_vk_val:
            env_override_errs.append(
                f"{extra_vk_var}={extra_vk_val!r} is disallowed (standalone session pins Turnip ICD only)"
            )
    for pinned_var, pinned_expected in (
        ("XR_RUNTIME_JSON", PINNED_OPENXR_JSON),
        ("VIT_SYSTEM_LIBRARY_PATH", PINNED_BASALT_SO),
        ("PICO4_SLAM_VIO_CONFIG", PINNED_VIO_CONFIG),
    ):
        pinned_val = cur_env.get(pinned_var, "").strip()
        if pinned_val and pinned_val != pinned_expected:
            env_override_errs.append(
                f"{pinned_var}={pinned_val!r} overrides pinned path ({pinned_expected})"
            )

    if env_override_errs:
        checks.append(
            _check_result(
                "environment_policy",
                False,
                "; ".join(env_override_errs),
                "Unset simulated/qwerty/non-Basalt/arbitrary Vulkan ICD overrides before launching.",
            )
        )
    else:
        checks.append(
            _check_result(
                "environment_policy",
                True,
                "No simulated, non-Basalt, or non-Turnip environment overrides set.",
            )
        )

    # 4. Exact PICO 4 SM8250 Device Tree board identity & anti-QEMU/hypervisor check
    board_identity_ok = False
    compat_path = root_dir / "proc/device-tree/compatible"
    compat_raw = _read_bytes_sysfs(compat_path, max_bytes=4096)
    if not compat_raw:
        checks.append(
            _check_result(
                "board_identity",
                False,
                f"Cannot read Device Tree compatible at {compat_path}; refusing ambiguous host/board.",
                "Boot a mainline/phoenix SM8250 ARM64 kernel with sm8250-pico4-phoenix.dtb.",
            )
        )
    else:
        tokens = [
            tok.decode("utf-8", errors="replace").strip()
            for tok in compat_raw.split(b"\x00")
            if tok.strip()
        ]
        token_set = set(tokens)
        lower_tokens = [t.lower() for t in tokens]
        missing_req = [r for r in REQUIRED_DT_COMPATIBLES if r not in token_set]
        bad_dt = [
            t
            for t in lower_tokens
            if any(sub in t for sub in FORBIDDEN_DT_SUBSTRINGS)
        ]

        hv_hits: list[str] = []
        for probe_rel in (
            "proc/device-tree/model",
            "sys/class/dmi/id/sys_vendor",
            "sys/class/dmi/id/product_name",
            "proc/cpuinfo",
        ):
            txt = _read_text_sysfs(root_dir / probe_rel, max_bytes=32768)
            if not txt:
                continue
            low = txt.lower()
            for marker in HYPERVISOR_MARKERS:
                if marker in low:
                    hv_hits.append(f"{probe_rel}:{marker}")

        if missing_req or bad_dt or hv_hits:
            reasons: list[str] = []
            if missing_req:
                reasons.append(f"missing required DT compatible {missing_req} (found {tokens})")
            if bad_dt:
                reasons.append(f"forbidden/ambiguous DT compatible {bad_dt}")
            if hv_hits:
                reasons.append(f"virtualized/QEMU marker detected ({', '.join(hv_hits)})")
            checks.append(
                _check_result(
                    "board_identity",
                    False,
                    "; ".join(reasons),
                    "Refusing launch on non-PICO-4, downstream Android 4.19, or QEMU/VM environment.",
                )
            )
        else:
            board_identity_ok = True
            checks.append(
                _check_result(
                    "board_identity",
                    True,
                    f"Verified PICO 4 SM8250 DT compatible ({', '.join(tokens)}).",
                )
            )

    # Gate real host system-manager queries strictly to genuine installed ARM64 PICO 4 ('/')
    allow_live_host_systemctl = root_dir == Path("/") and arch_ok and board_identity_ok
    skip_non_pico_live_host = root_dir == Path("/") and not (arch_ok and board_identity_ok)

    # 5. Private XDG_RUNTIME_DIR: canonical non-symlink path, owner euid, EXACT mode 0700 (owner rwx)
    xdg_raw = cur_env.get("XDG_RUNTIME_DIR", "").strip()
    xdg_norm = _normalize_abs_posix(xdg_raw)
    xdg_host: Path | None = None
    if not xdg_raw or xdg_norm is None:
        checks.append(
            _check_result(
                "runtime_dir",
                False,
                "XDG_RUNTIME_DIR is unset or not a canonical absolute path.",
                "Start inside a valid user session with a private mode-0700 XDG_RUNTIME_DIR.",
            )
        )
    elif xdg_norm in ("/", "/run/pico4-monado"):
        checks.append(
            _check_result(
                "runtime_dir",
                False,
                f"XDG_RUNTIME_DIR ({xdg_norm}) is forbidden for unprivileged user sessions.",
                "Use an unprivileged per-user mode-0700 XDG_RUNTIME_DIR (e.g. /run/user/<uid>).",
            )
        )
    else:
        xdg_cand, xdg_err = _open_no_symlink_ancestors(root_dir, xdg_raw)
        if xdg_err is not None or xdg_cand is None:
            checks.append(
                _check_result(
                    "runtime_dir",
                    False,
                    f"XDG_RUNTIME_DIR ({xdg_raw!r}) failed confinement/symlink check: {xdg_err}.",
                    "Ensure XDG_RUNTIME_DIR is a real, non-symlink directory inside the target runtime.",
                )
            )
        else:
            xdg_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
            xdg_fd: int | None = None
            try:
                xdg_fd = os.open(xdg_cand, xdg_flags)
                st = os.fstat(xdg_fd)
            except OSError as exc:
                checks.append(
                    _check_result(
                        "runtime_dir",
                        False,
                        f"XDG_RUNTIME_DIR ({xdg_raw!r}) cannot be opened as a real directory: {exc}.",
                        "Ensure user runtime directory exists as a mode-0700 directory before starting.",
                    )
                )
            else:
                xdg_host = xdg_cand
                mode = stat.S_IMODE(st.st_mode)
                if (
                    not stat.S_ISDIR(st.st_mode)
                    or st.st_uid != cur_euid
                    or mode != 0o700
                    or not os.access(xdg_host, os.R_OK | os.W_OK | os.X_OK)
                ):
                    checks.append(
                        _check_result(
                            "runtime_dir",
                            False,
                            f"XDG_RUNTIME_DIR ({xdg_raw}) must be owned by uid {cur_euid} with exact mode 0700 (owner rwx); "
                            f"got uid={st.st_uid}, mode={mode:04o}.",
                            "Set XDG_RUNTIME_DIR ownership to the invoking user and mode 0700.",
                        )
                    )
                else:
                    checks.append(
                        _check_result(
                            "runtime_dir",
                            True,
                            f"Private mode-0700 user XDG_RUNTIME_DIR verified ({xdg_raw}).",
                        )
                    )
            finally:
                if xdg_fd is not None:
                    os.close(xdg_fd)

    # 6. Exclusive runtime check (avoid competing with SteamVR or another Monado runtime)
    conflicts: list[str] = []
    if xdg_host is not None and os.path.lexists(xdg_host / "monado_comp_ipc"):
        conflicts.append(f"existing user IPC socket {xdg_raw}/monado_comp_ipc")
    sys_monado_sock = root_dir / "run/pico4-monado/monado_comp_ipc"
    if os.path.lexists(sys_monado_sock):
        conflicts.append("system Monado socket present at /run/pico4-monado/monado_comp_ipc")

    proc_dir = root_dir / "proc"
    if proc_dir.is_dir():
        try:
            for ent in os.scandir(proc_dir):
                if not ent.name.isdigit():
                    continue
                pid = int(ent.name)
                if pid == cur_pid:
                    continue
                comm = _read_text_sysfs(Path(ent.path) / "comm", max_bytes=256)
                if comm is None:
                    continue
                cname = comm.strip()
                if cname in COMPETING_PROCESS_NAMES:
                    conflicts.append(f"running process {cname!r} (pid {pid})")
        except OSError:
            pass

    if conflicts:
        checks.append(
            _check_result(
                "exclusive_runtime",
                False,
                "Competing XR runtime detected: " + "; ".join(sorted(conflicts)),
                "Stop SteamVR or any existing Monado instance before starting standalone Monado.",
            )
        )
    else:
        checks.append(
            _check_result("exclusive_runtime", True, "No competing Monado or SteamVR runtime detected.")
        )

    # 7. Staged Monado wrapper, active OpenXR link, Basalt VIO, pinned Turnip ICD, and power helpers
    rt_errs: list[str] = []

    wrapper_host, _, wrapper_err = _resolve_in_root(root_dir, UPSTREAM_MONADO_WRAPPER)
    if wrapper_err or wrapper_host is None or not _is_accessible(wrapper_host, os.R_OK | os.X_OK):
        rt_errs.append(f"missing or non-executable {UPSTREAM_MONADO_WRAPPER}")

    monado_bin_host, _, monado_bin_err = _resolve_in_root(root_dir, UPSTREAM_MONADO_BIN)
    if monado_bin_err or monado_bin_host is None or not _is_accessible(monado_bin_host, os.R_OK | os.X_OK):
        rt_errs.append(f"missing or non-executable {UPSTREAM_MONADO_BIN}")

    # Active OpenXR link MUST resolve strictly within target root to /usr/share/openxr/1/openxr_monado.json
    active_host, active_canon, active_err = _resolve_in_root(root_dir, PINNED_ACTIVE_OPENXR)
    if active_err or active_host is None:
        rt_errs.append(f"active OpenXR link {PINNED_ACTIVE_OPENXR} invalid or dangling ({active_err})")
    elif active_canon != PINNED_OPENXR_JSON:
        rt_errs.append(
            f"active OpenXR link {PINNED_ACTIVE_OPENXR} resolves to {active_canon!r}, expected {PINNED_OPENXR_JSON!r}"
        )
    else:
        oxr_raw, oxr_read_err = _read_bytes_nofollow_regular(active_host, max_bytes=262144)
        if oxr_read_err or oxr_raw is None:
            rt_errs.append(f"cannot read {PINNED_OPENXR_JSON} ({oxr_read_err})")
        else:
            try:
                oxr_doc = json.loads(oxr_raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                rt_errs.append(f"invalid JSON in {PINNED_OPENXR_JSON}: {exc}")
            else:
                rt_sec = oxr_doc.get("runtime") if isinstance(oxr_doc, dict) else None
                oxr_lib_raw = rt_sec.get("library_path") if isinstance(rt_sec, dict) else None
                if not isinstance(oxr_doc, dict) or oxr_doc.get("file_format_version") != "1.0.0":
                    rt_errs.append(f"{PINNED_OPENXR_JSON}: expected file_format_version '1.0.0'")
                if not isinstance(oxr_lib_raw, str) or not oxr_lib_raw.strip():
                    rt_errs.append(f"{PINNED_OPENXR_JSON}: missing runtime.library_path")
                else:
                    if oxr_lib_raw.startswith("/"):
                        oxr_lib_abs = oxr_lib_raw
                    elif "/" not in oxr_lib_raw:
                        oxr_lib_abs = f"/usr/lib/{oxr_lib_raw}"
                    else:
                        oxr_lib_abs = str(PurePosixPath(PINNED_OPENXR_JSON).parent / oxr_lib_raw)
                    oxr_lib_host, oxr_lib_canon, oxr_lib_err = _resolve_in_root(root_dir, oxr_lib_abs)
                    if oxr_lib_err or oxr_lib_host is None or oxr_lib_canon is None:
                        rt_errs.append(f"{PINNED_OPENXR_JSON} library_path {oxr_lib_raw!r} unresolvable ({oxr_lib_err})")
                    else:
                        oxr_base = PurePosixPath(oxr_lib_canon).name
                        if (
                            (oxr_base != "libopenxr_monado.so" and not oxr_base.startswith("libopenxr_monado.so."))
                            or not oxr_lib_canon.startswith(("/usr/lib/", "/lib/"))
                        ):
                            rt_errs.append(
                                f"{PINNED_OPENXR_JSON} library_path resolves to {oxr_lib_canon!r}, expected /usr/lib/libopenxr_monado.so*"
                            )
                        else:
                            elf_err = _check_elf64_aarch64_shared(oxr_lib_host, oxr_lib_canon)
                            if elf_err:
                                rt_errs.append(elf_err)

    # Basalt VIO shared library (AArch64 ELF ET_DYN) & JSON config
    basalt_host, basalt_canon, basalt_err = _resolve_in_root(root_dir, PINNED_BASALT_SO)
    if basalt_err or basalt_host is None or basalt_canon is None:
        rt_errs.append(f"missing or unresolvable {PINNED_BASALT_SO} ({basalt_err})")
    else:
        basalt_base = PurePosixPath(basalt_canon).name
        if (
            (basalt_base != "libbasalt.so" and not basalt_base.startswith("libbasalt.so."))
            or not basalt_canon.startswith(("/usr/lib/", "/lib/"))
        ):
            rt_errs.append(f"{PINNED_BASALT_SO} resolves to unexpected path {basalt_canon!r}")
        else:
            b_elf_err = _check_elf64_aarch64_shared(basalt_host, basalt_canon)
            if b_elf_err:
                rt_errs.append(b_elf_err)

    vio_host, _, vio_err = _resolve_in_root(root_dir, PINNED_VIO_CONFIG)
    if vio_err or vio_host is None:
        rt_errs.append(f"missing {PINNED_VIO_CONFIG} ({vio_err})")
    else:
        vio_raw, vio_read_err = _read_bytes_nofollow_regular(vio_host, max_bytes=262144)
        if vio_read_err or vio_raw is None:
            rt_errs.append(f"cannot read {PINNED_VIO_CONFIG} ({vio_read_err})")
        else:
            try:
                vio_doc = json.loads(vio_raw.decode("utf-8"))
                if not isinstance(vio_doc, dict):
                    rt_errs.append(f"{PINNED_VIO_CONFIG}: root JSON must be an object")
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                rt_errs.append(f"invalid JSON in {PINNED_VIO_CONFIG}: {exc}")

    # Pinned Mesa Turnip Vulkan ICD JSON + resolved AArch64 libvulkan_freedreno.so ELF check
    icd_host, _, icd_err = _resolve_in_root(root_dir, PINNED_TURNIP_ICD)
    if icd_err or icd_host is None:
        rt_errs.append(f"missing pinned Turnip ICD {PINNED_TURNIP_ICD} ({icd_err})")
    else:
        icd_raw, icd_read_err = _read_bytes_nofollow_regular(icd_host, max_bytes=65536)
        if icd_read_err or icd_raw is None:
            rt_errs.append(f"cannot read {PINNED_TURNIP_ICD} ({icd_read_err})")
        else:
            try:
                icd_doc = json.loads(icd_raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                rt_errs.append(f"invalid JSON in {PINNED_TURNIP_ICD}: {exc}")
            else:
                if not isinstance(icd_doc, dict):
                    rt_errs.append(f"{PINNED_TURNIP_ICD}: root JSON must be an object")
                else:
                    ffv = icd_doc.get("file_format_version")
                    if not isinstance(ffv, str) or not ffv.startswith("1.0."):
                        rt_errs.append(f"{PINNED_TURNIP_ICD}: expected file_format_version '1.0.x', got {ffv!r}")
                    icd_sec = icd_doc.get("ICD")
                    if not isinstance(icd_sec, dict):
                        rt_errs.append(f"{PINNED_TURNIP_ICD}: missing 'ICD' object")
                    else:
                        lib_arch = icd_sec.get("library_arch")
                        if lib_arch is not None and str(lib_arch) != "64":
                            rt_errs.append(f"{PINNED_TURNIP_ICD}: expected library_arch '64', got {lib_arch!r}")
                        lib_path_raw = icd_sec.get("library_path")
                        if not isinstance(lib_path_raw, str) or not lib_path_raw.strip():
                            rt_errs.append(f"{PINNED_TURNIP_ICD}: missing ICD.library_path")
                        else:
                            if lib_path_raw.startswith("/"):
                                lib_abs = lib_path_raw
                            elif "/" not in lib_path_raw:
                                lib_abs = f"/usr/lib/{lib_path_raw}"
                            else:
                                lib_abs = str(PurePosixPath(PINNED_TURNIP_ICD).parent / lib_path_raw)
                            lib_host, lib_canon, lib_err = _resolve_in_root(root_dir, lib_abs)
                            if lib_err or lib_host is None or lib_canon is None:
                                rt_errs.append(
                                    f"{PINNED_TURNIP_ICD} ICD.library_path {lib_path_raw!r} unresolvable ({lib_err})"
                                )
                            else:
                                lib_base = PurePosixPath(lib_canon).name
                                if (
                                    (lib_base != "libvulkan_freedreno.so" and not lib_base.startswith("libvulkan_freedreno.so."))
                                    or not lib_canon.startswith(("/usr/lib/", "/lib/"))
                                ):
                                    rt_errs.append(
                                        f"{PINNED_TURNIP_ICD} points to {lib_canon!r}, expected /usr/lib/libvulkan_freedreno.so*"
                                    )
                                else:
                                    t_elf_err = _check_elf64_aarch64_shared(lib_host, lib_canon)
                                    if t_elf_err:
                                        rt_errs.append(t_elf_err)

    for pwr_bin in (PINNED_FAN_BIN, PINNED_BATTERY_GUARD_BIN):
        pwr_err = _check_regular_executable_no_symlinks(root_dir, pwr_bin)
        if pwr_err:
            rt_errs.append(pwr_err)

    if rt_errs:
        checks.append(
            _check_result(
                "runtime_files",
                False,
                "; ".join(rt_errs),
                "Assemble an ARM64 rootfs with Mesa Turnip (/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json + AArch64 libvulkan_freedreno.so) plus Frico's pico4-monado, pico4-basalt, pico4-session, and pico4-power overlay.",
            )
        )
    else:
        checks.append(
            _check_result(
                "runtime_files",
                True,
                "Monado wrapper, active OpenXR link -> Monado, AArch64 libbasalt.so + pico4-vio.json, pinned Turnip ICD -> AArch64 libvulkan_freedreno.so, and pico4-power helpers present (file/ELF checks only; does not prove runtime rendering).",
            )
        )

    # 8. SLPI Sensor DSP prerequisite (prerequisite check only; does not prove QRTR IMU streaming)
    slpi_fw, _, slpi_fw_err = _resolve_in_root(root_dir, "/usr/lib/firmware/slpi.mdt")
    slpi_state: str | None = None
    rproc_dir = root_dir / "sys/class/remoteproc"
    if rproc_dir.is_dir():
        try:
            for ent in sorted(os.scandir(rproc_dir), key=lambda e: e.name):
                name_txt = _read_text_sysfs(Path(ent.path) / "name", max_bytes=128)
                if name_txt and name_txt.strip() == "slpi":
                    st_txt = _read_text_sysfs(Path(ent.path) / "state", max_bytes=128)
                    slpi_state = st_txt.strip() if st_txt else "unknown"
                    break
        except OSError:
            pass

    slpi_errs: list[str] = []
    if slpi_fw_err or slpi_fw is None or not _is_accessible(slpi_fw, os.R_OK):
        slpi_errs.append("missing owner-supplied /usr/lib/firmware/slpi.mdt")
    if slpi_state != "running":
        slpi_errs.append(f"SLPI remoteproc state is {slpi_state!r} (expected 'running')")

    if slpi_errs:
        checks.append(
            _check_result(
                "slpi_sensor_dsp",
                False,
                "; ".join(slpi_errs),
                "Outside this unprivileged session, supply SLPI firmware and start SLPI remoteproc + hexagonrpcd (sensorspd) before launching.",
            )
        )
    else:
        checks.append(
            _check_result(
                "slpi_sensor_dsp",
                True,
                "SLPI firmware present and remoteproc slpi reports 'running' (prerequisite check only; does not prove live QRTR IMU streaming or prevent upstream Monado simulated_prober fallback on runtime probe failure).",
            )
        )

    # 9. Adreno 650 GPU firmware (DT zap + kernel SQE/GMU lookup), user DRM access, and DSI panel
    gpu_errs, adreno_ucode_mode, adreno_sqe_path, adreno_gmu_path = _check_adreno650_firmware(root_dir)

    dri_dir = root_dir / "dev/dri"
    cards = sorted(dri_dir.glob("card[0-9]*")) if dri_dir.is_dir() else []
    renders = sorted(dri_dir.glob("renderD[0-9]*")) if dri_dir.is_dir() else []
    if not cards or not any(_is_accessible(c, os.R_OK | os.W_OK) for c in cards):
        gpu_errs.append("no readable/writable /dev/dri/card* node for current user")
    if not renders or not any(_is_accessible(r, os.R_OK | os.W_OK) for r in renders):
        gpu_errs.append("no readable/writable /dev/dri/renderD* node for current user")

    drm_sys = root_dir / "sys/class/drm"
    dsi_dirs = sorted(p for p in (drm_sys.glob("card*-DSI-*") if drm_sys.is_dir() else []) if p.is_dir())
    dsi_ready_name: str | None = None
    observed_dsi: list[str] = []
    for dsi_dir in dsi_dirs:
        st_txt = _read_text_sysfs(dsi_dir / "status", max_bytes=64)
        status_val = st_txt.strip() if st_txt else "unreadable"
        modes_txt = _read_text_sysfs(dsi_dir / "modes", max_bytes=4096)
        modes_list = [ln.strip() for ln in (modes_txt or "").splitlines() if ln.strip()]
        has_4320 = REQUIRED_DSI_MODE in modes_list
        observed_dsi.append(f"{dsi_dir.name}:status={status_val},modes={modes_list or ['<none>']}")
        if status_val == "connected" and has_4320:
            dsi_ready_name = dsi_dir.name

    if dsi_ready_name is None:
        gpu_errs.append(
            f"no connected DSI connector advertising {REQUIRED_DSI_MODE!r} in /sys/class/drm/card*-DSI-*/modes"
            + (f" ({'; '.join(observed_dsi)})" if observed_dsi else "")
        )

    if gpu_errs:
        checks.append(
            _check_result(
                "gpu_and_panel",
                False,
                "; ".join(gpu_errs),
                "Outside this session, supply Adreno 650 firmware at /usr/lib/firmware/qcom/sm8250/pico/phoenix/a650_zap.mdt (plus sibling .bNN segments if split) and co-located a650_sqe.fw + a650_gmu.bin under /usr/lib/firmware/qcom/ (or legacy flat /usr/lib/firmware/), grant user video/DRM access, and probe the bonded DSI panel so status='connected' and modes lists '4320x2160'.",
            )
        )
    else:
        checks.append(
            _check_result(
                "gpu_and_panel",
                True,
                (
                    f"Adreno 650 firmware presence (zap=/{ADRENO_650_FIRMWARE_CONTRACT['zap_mdt_rel']}, "
                    f"ucode={adreno_ucode_mode} "
                    f"[{adreno_sqe_path}, {adreno_gmu_path}]; "
                    "presence only, contents/split segments/signatures not validated), "
                    f"user DRM access, and connected DSI connector {dsi_ready_name} advertising "
                    f"{REQUIRED_DSI_MODE} verified in sysfs (resolution only; does not verify refresh rate, rendering, or scanout)."
                ),
            )
        )

    # 10. Basalt 6DoF factory calibration & user-accessible tracking hardware (never calls open() on /dev/ttyHS1)
    calib_raw = cur_env.get("PICO4_CALIBRATION_DIR", DEFAULT_CALIBRATION_DIR).strip() or DEFAULT_CALIBRATION_DIR
    calib_norm = _normalize_abs_posix(calib_raw)
    hw_errs: list[str] = []
    if calib_norm is None:
        hw_errs.append(f"invalid PICO4_CALIBRATION_DIR {calib_raw!r}")
    else:
        missing_cams: list[str] = []
        for cam_idx in range(4):
            cam_rel = f"{calib_norm.rstrip('/')}/pvr/mav0/cam{cam_idx}/sensor.yaml"
            cam_host, _, cam_err = _resolve_in_root(root_dir, cam_rel)
            if cam_err or cam_host is None or not _is_accessible(cam_host, os.R_OK):
                missing_cams.append(f"cam{cam_idx}/sensor.yaml")
        if missing_cams:
            hw_errs.append(
                f"missing readable camera calibration under {calib_norm}/pvr/mav0 ({', '.join(missing_cams)})"
            )

    for dev_node, desc in (
        ("/dev/spidev0.0", "nRF52832 station / camera sync"),
        ("/dev/ttyHS1", "GD32 IPD/backlight MCU"),
    ):
        dev_host, _, dev_err = _resolve_in_root(root_dir, dev_node)
        if dev_err or dev_host is None or not _is_accessible(dev_host, os.R_OK | os.W_OK):
            hw_errs.append(f"missing or inaccessible {dev_node} ({desc})")

    dev_dir = root_dir / "dev"
    rw_videos = [
        p for p in (sorted(dev_dir.glob("video[0-9]*")) if dev_dir.is_dir() else [])
        if _is_accessible(p, os.R_OK | os.W_OK)
    ]
    rw_media = [
        p for p in (sorted(dev_dir.glob("media[0-9]*")) if dev_dir.is_dir() else [])
        if _is_accessible(p, os.R_OK | os.W_OK)
    ]
    if len(rw_videos) < 4:
        hw_errs.append(f"need >=4 readable/writable /dev/video* tracking camera nodes (found {len(rw_videos)})")
    if len(rw_media) < 1:
        hw_errs.append("need >=1 readable/writable /dev/media* CAMSS graph node (found 0)")

    if hw_errs:
        checks.append(
            _check_result(
                "basalt_6dof_hardware",
                False,
                "; ".join(hw_errs),
                "Outside this session, mount/link read-only factory /mnt/vendor/persist/pvr calibration and grant ordinary-user device access to spidev0.0, ttyHS1, video*, and media*.",
            )
        )
    else:
        checks.append(
            _check_result(
                "basalt_6dof_hardware",
                True,
                f"Basalt 4-camera calibration ({calib_norm}), spidev0.0, ttyHS1, {len(rw_videos)} video nodes, and {len(rw_media)} media node(s) accessible (prerequisite check only; does not prove 6DoF tracking).",
            )
        )

    # 11. Thermal zones (exact 14 CPU/GPU TSENS sensors watched by pico4-fan)
    thermal_dir = root_dir / "sys/class/thermal"
    matched_zones: dict[str, int] = {}
    invalid_zones: list[str] = []
    overheating_zones: list[str] = []
    if thermal_dir.is_dir():
        try:
            zone_dirs = sorted(thermal_dir.glob("thermal_zone*"))
        except OSError:
            zone_dirs = []
        for zone in zone_dirs:
            ztype = (_read_text_sysfs(zone / "type", max_bytes=256) or "").strip()
            if ztype not in EXPECTED_MAINLINE_FAN_ZONES:
                continue
            temp_val = _parse_int_strict(_read_text_sysfs(zone / "temp", max_bytes=64))
            if temp_val is None or not (FAN_VALID_MC[0] <= temp_val <= FAN_VALID_MC[1]):
                invalid_zones.append(f"{ztype}={temp_val}")
            else:
                matched_zones[ztype] = temp_val
                if temp_val >= FAN_OVERHEAT_MC:
                    overheating_zones.append(f"{ztype}={temp_val / 1000:.1f} C")

    thermal_errs: list[str] = []
    missing_zones = sorted(EXPECTED_MAINLINE_FAN_ZONES - set(matched_zones))
    if missing_zones:
        thermal_errs.append(
            f"missing or unreadable CPU/GPU TSENS zone(s) ({len(matched_zones)}/14 readable; missing: {', '.join(missing_zones[:4])}{'...' if len(missing_zones) > 4 else ''})"
        )
    if invalid_zones:
        thermal_errs.append(f"out-of-range/unreadable TSENS zone(s): {', '.join(invalid_zones)}")
    if overheating_zones:
        thermal_errs.append(
            f"CPU/GPU sensor at/above upstream overheat threshold (95.1 C): {', '.join(overheating_zones)}"
        )

    if thermal_errs:
        checks.append(
            _check_result(
                "thermal_zones",
                False,
                "; ".join(thermal_errs),
                "Verify qcom-tsens exposes all 14 CPU/GPU thermal zones in 1..110000 mdegC below 95.1 C.",
            )
        )
    else:
        hottest_zone = max(matched_zones, key=lambda k: matched_zones[k])
        checks.append(
            _check_result(
                "thermal_zones",
                True,
                f"All 14 CPU/GPU TSENS zones readable below 95.1 C (hottest {hottest_zone}={matched_zones[hottest_zone] / 1000:.1f} C).",
            )
        )

    # 12. Active cooling fan protection (pico4-fan.service + fresh state.json + ttyHS1 existence without open)
    fan_errs: list[str] = []
    if not os.path.exists(root_dir / "sys/class/tty/ttyHS1"):
        fan_errs.append("missing /sys/class/tty/ttyHS1 (GD32 MCU UART1 not bound)")
    # Observe /dev/ttyHS1 existence via lstat/readlink only; NEVER open the serial device node.
    tty_host, _, tty_err = _resolve_in_root(root_dir, FAN_DEFAULT_DEVICE)
    if tty_err or tty_host is None:
        fan_errs.append(f"missing {FAN_DEFAULT_DEVICE} ({tty_err})")

    fan_pid: int | None = None
    if skip_non_pico_live_host and unit_observer is None:
        fan_errs.append(f"skipped host {FAN_SERVICE_UNIT} query on non-PICO-4 or non-aarch64 host")
    else:
        fan_pid, fan_svc_err = _observe_system_service_main_pid(
            root=root_dir,
            unit_name=FAN_SERVICE_UNIT,
            expected_script=PINNED_FAN_BIN,
            argv_classifier=_classify_pico4_fan_argv,
            allow_live_host_systemctl=allow_live_host_systemctl,
            unit_observer=unit_observer,
        )
        if fan_svc_err or fan_pid is None:
            fan_errs.append(fan_svc_err or f"{FAN_SERVICE_UNIT} not verified active")

    # Read /run/pico4-fan/state.json strictly read-only, bounded, non-symlink
    state_cand, state_anc_err = _open_no_symlink_ancestors(root_dir, FAN_STATE_PATH)
    fstate: dict[str, Any] | None = None
    if state_anc_err or state_cand is None:
        fan_errs.append(f"missing or unsafe {FAN_STATE_PATH} ({state_anc_err})")
    else:
        state_bytes, state_read_err = _read_bytes_nofollow_regular(state_cand, max_bytes=32768)
        if state_read_err or state_bytes is None:
            fan_errs.append(f"unreadable {FAN_STATE_PATH} ({state_read_err})")
        else:
            try:
                parsed_state = json.loads(state_bytes.decode("utf-8"))
                if not isinstance(parsed_state, dict):
                    fan_errs.append(f"{FAN_STATE_PATH} root JSON must be an object")
                else:
                    fstate = parsed_state
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                fan_errs.append(f"invalid JSON in {FAN_STATE_PATH}: {exc}")

    if fstate is not None:
        written = fstate.get("time")
        if type(written) not in (int, float) or not math.isfinite(written):
            fan_errs.append("state.json missing finite numeric 'time' timestamp")
        elif not (eval_now - FAN_STATE_STALE_S <= written <= eval_now + FAN_STATE_STALE_S):
            fan_errs.append(
                f"state.json timestamp {written} outside +/-{FAN_STATE_STALE_S:.1f} s freshness window"
            )

        state_pid = fstate.get("pid")
        if type(state_pid) is not int or state_pid <= 0:
            fan_errs.append(f"state.json has invalid pid={state_pid!r}")
        elif fan_pid is not None and state_pid != fan_pid:
            fan_errs.append(f"state.json pid={state_pid} does not match live {FAN_SERVICE_UNIT} pid={fan_pid}")

        if "sleep" not in fstate:
            fan_errs.append("state.json missing required 'sleep' field (expected false)")
        elif fstate["sleep"] is not False:
            fan_errs.append(f"state.json must report sleep=false (got {fstate['sleep']!r})")

        if "error" not in fstate:
            fan_errs.append("state.json missing required 'error' field (expected null)")
        elif fstate["error"] is not None:
            fan_errs.append(f"pico4-fan reports MCU/UART error: {fstate['error']!r}")

        duty = fstate.get("duty")
        if type(duty) is not int or not (0 <= duty <= 100):
            fan_errs.append(f"state.json has invalid acknowledged duty={duty!r} (expected int 0..100)")

        if "rpm" not in fstate:
            fan_errs.append("state.json missing required 'rpm' field")
        else:
            rpm = fstate["rpm"]
            if rpm is not None and (type(rpm) is not int or rpm < 0):
                fan_errs.append(f"state.json has invalid rpm={rpm!r}")
            elif type(duty) is int and duty >= FAN_STALL_DUTY:
                if type(rpm) is not int or rpm <= 0:
                    fan_errs.append(
                        f"fan stall or missing positive rpm at duty={duty}% (>= {FAN_STALL_DUTY}%): rpm={rpm!r}"
                    )

        # Validate additional daemon fields when present
        if "target" in fstate and fstate["target"] is not None:
            tgt = fstate["target"]
            if type(tgt) is not int or not (0 <= tgt <= 100):
                fan_errs.append(f"state.json has invalid target duty={tgt!r}")
        if "boost" in fstate and type(fstate["boost"]) is not bool:
            fan_errs.append(f"state.json has non-boolean boost={fstate['boost']!r}")
        if "profile" in fstate and (not isinstance(fstate["profile"], str) or not fstate["profile"].strip()):
            fan_errs.append(f"state.json has invalid profile={fstate['profile']!r}")
        if "reason" in fstate:
            rsn = fstate["reason"]
            if not isinstance(rsn, str) or not rsn.strip():
                fan_errs.append(f"state.json has invalid reason={rsn!r}")
            elif rsn.strip() in FAN_DISALLOWED_REASONS:
                fan_errs.append(f"pico4-fan is in non-normal state reason={rsn!r}")

    if fan_errs:
        checks.append(
            _check_result(
                "cooling_fan_protection",
                False,
                "; ".join(fan_errs),
                "Outside this unprivileged session, ensure system-managed pico4-fan.service runs /usr/bin/pico4-fan run (no --dry-run/--no-state) with fresh /run/pico4-fan/state.json, error=null, sleep=false, valid duty 0..100, and positive rpm when duty>=30%.",
            )
        )
    else:
        assert fstate is not None
        checks.append(
            _check_result(
                "cooling_fan_protection",
                True,
                f"Observed active {FAN_SERVICE_UNIT} (pid={fan_pid}), fresh state.json (duty={fstate['duty']}%, rpm={fstate['rpm']}, error=null, sleep=false), and ttyHS1 presence without opening serial node (observation only; does not prove physical airflow/cooling).",
            )
        )

    # 13. Active battery protection (pico4-battery-guard.service + independent PM8150B telemetry)
    batt_errs: list[str] = []
    bg_pid: int | None = None
    if skip_non_pico_live_host and unit_observer is None:
        batt_errs.append(f"skipped host {BATTERY_GUARD_SERVICE_UNIT} query on non-PICO-4 or non-aarch64 host")
    else:
        bg_pid, bg_svc_err = _observe_system_service_main_pid(
            root=root_dir,
            unit_name=BATTERY_GUARD_SERVICE_UNIT,
            expected_script=PINNED_BATTERY_GUARD_BIN,
            argv_classifier=_classify_battery_guard_argv,
            allow_live_host_systemctl=allow_live_host_systemctl,
            unit_observer=unit_observer,
        )
        if bg_svc_err or bg_pid is None:
            batt_errs.append(bg_svc_err or f"{BATTERY_GUARD_SERVICE_UNIT} not verified active")

    batt_dir = root_dir / "sys/class/power_supply/battery"
    cap_val = _parse_int_strict(_read_text_sysfs(batt_dir / "capacity", max_bytes=64, allow_prefix=False))
    status_raw = _read_text_sysfs(batt_dir / "status", max_bytes=64, allow_prefix=False)
    status_val = status_raw.strip() if status_raw is not None and status_raw.strip() else None
    temp_val = _parse_int_strict(_read_text_sysfs(batt_dir / "temp", max_bytes=64, allow_prefix=False))

    if cap_val is None or not (0 <= cap_val <= 100):
        batt_errs.append(f"missing or invalid /sys/class/power_supply/battery/capacity ({cap_val!r})")
    elif cap_val < BATTERY_EMPTY_PCT:
        batt_errs.append(
            f"battery capacity {cap_val}% < upstream empty shutdown threshold ({BATTERY_EMPTY_PCT}%, applies even while charging)"
        )

    if status_val not in VALID_POWER_SUPPLY_STATUSES:
        batt_errs.append(f"missing or invalid /sys/class/power_supply/battery/status ({status_val!r})")

    if temp_val is None:
        batt_errs.append(
            "missing or invalid /sys/class/power_supply/battery/temp (upstream battery-guard silently skips >59.0 C shutdown when temp is absent)"
        )
    elif temp_val < BATTERY_TEMP_MIN_PLAUSIBLE_DC:
        batt_errs.append(
            f"battery temp {temp_val / 10:.1f} C is below the plausible minimum ({BATTERY_TEMP_MIN_PLAUSIBLE_DC / 10:.1f} C)"
        )
    elif temp_val > BATTERY_HOT_SHUTDOWN_DC:
        batt_errs.append(
            f"battery temp {temp_val / 10:.1f} C > upstream overheat shutdown threshold ({BATTERY_HOT_SHUTDOWN_DC / 10:.1f} C, applies even while charging)"
        )
    elif temp_val >= BATTERY_HOT_NOTICE_DC:
        warnings.append(
            f"Battery temp {temp_val / 10:.1f} C reached upstream hot notice threshold ({BATTERY_HOT_NOTICE_DC / 10:.1f} C; shutdown above {BATTERY_HOT_SHUTDOWN_DC / 10:.1f} C)."
        )

    bl_raw = _read_text_sysfs(root_dir / "sys/class/backlight/pico4-panel/bl_power", max_bytes=64)
    bl_val = bl_raw.strip() if bl_raw is not None else None
    screen_on = bl_val in (None, "0")
    if bl_val is None:
        warnings.append(
            "Missing /sys/class/backlight/pico4-panel/bl_power (upstream battery-guard treats panel as on)."
        )
    if (
        cap_val is not None
        and cap_val <= BATTERY_SCREEN_OFF_PCT
        and status_val in VALID_POWER_SUPPLY_STATUSES
        and status_val != "Charging"
    ):
        if not screen_on:
            batt_errs.append(
                f"battery capacity {cap_val}% <= {BATTERY_SCREEN_OFF_PCT}% with screen off (bl_power={bl_val!r}) and status={status_val!r}"
            )
        else:
            warnings.append(
                f"Battery capacity {cap_val}% is at/below {BATTERY_SCREEN_OFF_PCT}% while not charging (upstream battery-guard shuts down if screen turns off)."
            )

    if batt_errs:
        checks.append(
            _check_result(
                "battery_protection",
                False,
                "; ".join(batt_errs),
                "Outside this unprivileged session, ensure system-managed pico4-battery-guard.service runs /usr/libexec/pico4/battery-guard (no --dry-run) and PM8150B battery capacity (1..100%), status, and temp (-50.0 to 59.0 C) are readable.",
            )
        )
    else:
        assert temp_val is not None
        checks.append(
            _check_result(
                "battery_protection",
                True,
                f"Observed active {BATTERY_GUARD_SERVICE_UNIT} (pid={bg_pid}) and battery telemetry (capacity={cap_val}%, status={status_val}, temp={temp_val / 10:.1f} C) (observation only; does not prove physical battery safety).",
            )
        )

    ready = all(c["ok"] for c in checks)

    # Construct clean unprivileged exec environment (strictly target paths; never passes $HOME)
    launch_env: dict[str, str] = {}
    for keep in ("PATH", "DBUS_SESSION_BUS_ADDRESS", "LANG", "LC_ALL", "PICO4_LOG"):
        if keep in cur_env and cur_env[keep]:
            launch_env[keep] = cur_env[keep]
    if xdg_norm:
        launch_env["XDG_RUNTIME_DIR"] = xdg_norm
    if "PATH" not in launch_env:
        launch_env["PATH"] = "/usr/local/bin:/usr/bin"

    launch_env.update(
        {
            "VK_DRIVER_FILES": PINNED_TURNIP_ICD,
            "PICO4_SLAM": "1",
            "PICO4_SLAM_BACKEND": "basalt",
            "PICO4_SLAM_VIO_CONFIG": PINNED_VIO_CONFIG,
            "VIT_SYSTEM_LIBRARY_PATH": PINNED_BASALT_SO,
            "PICO4_CALIBRATION_DIR": calib_norm or DEFAULT_CALIBRATION_DIR,
            "XR_RUNTIME_JSON": PINNED_OPENXR_JSON,
            "SIMULATED_ENABLE": "false",
            "QWERTY_ENABLE": "false",
            "XRT_NO_STDIN": "1",
        }
    )

    return {
        "schema_version": 1,
        "ready": ready,
        "proves_runtime_rendering_or_tracking": False,
        "proves_physical_thermal_or_battery_safety": False,
        "upstream_simulated_fallback_note": (
            "SIMULATED_ENABLE=false and QWERTY_ENABLE=false disable explicit simulated/qwerty "
            "builders, but released pico4-monado (built with XRT_BUILD_DRIVER_SIMULATED=ON) "
            "retains an unconditional fallback simulated_prober if PICO 4 probing fails at runtime."
        ),
        "exec_wrapper": UPSTREAM_MONADO_WRAPPER,
        "launch_env": launch_env,
        "checks": checks,
        "warnings": warnings,
    }


def build_exec_spec(
    report: dict[str, Any],
    extra_args: list[str] | None = None,
) -> tuple[str, list[str], dict[str, str]]:
    """Return ``(UPSTREAM_MONADO_WRAPPER, argv, env)`` strictly for verified preflight reports."""
    if not report.get("ready"):
        raise RuntimeError("Refusing to build exec spec from failed preflight report")
    forwarded = list(extra_args or [])
    return UPSTREAM_MONADO_WRAPPER, [UPSTREAM_MONADO_WRAPPER, *forwarded], dict(report["launch_env"])


def _render_preflight_text(report: dict[str, Any]) -> str:
    status = "READY (prerequisites only)" if report["ready"] else "BLOCKED"
    lines = [f"Frico PICO 4 Standalone Monado (Basalt) Preflight: {status}"]
    for item in report["checks"]:
        mark = "OK  " if item["ok"] else "FAIL"
        lines.append(f"  [{mark}] {item['check']}: {item['detail']}")
        if not item["ok"] and item.get("remediation"):
            lines.append(f"         -> {item['remediation']}")
    for warn in report.get("warnings", []):
        lines.append(f"  [WARN] {warn}")
    lines.append(f"  Note: {report['upstream_simulated_fallback_note']}")
    if report["ready"]:
        lines.append(f"  Exec wrapper: {report['exec_wrapper']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pico4-monado-standalone",
        description="Unprivileged preflight and standalone launcher for PICO 4 open Monado (Basalt 6DoF).",
    )
    parser.add_argument("--check", action="store_true", help="Run read-only prerequisite checks and exit without launching")
    parser.add_argument("--dry-run", action="store_true", help="Run prerequisite checks and print launch command/env without exec")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "extra_args",
        nargs=argparse.REMAINDER,
        help="Optional arguments forwarded to /usr/libexec/pico4/monado-service (after '--')",
    )
    args = parser.parse_args(argv)

    forwarded = list(args.extra_args)
    if forwarded and forwarded[0] == "--":
        forwarded = forwarded[1:]

    # Installed CLI ALWAYS inspects real '/' and ONLY execs hardcoded UPSTREAM_MONADO_WRAPPER.
    report = run_preflight(root=Path("/"))

    if args.check or args.dry_run:
        if args.format == "json":
            out = dict(report)
            out["forwarded_args"] = forwarded
            print(json.dumps(out, indent=2))
        else:
            print(_render_preflight_text(report))
            if args.dry_run and report["ready"]:
                print(f"  Dry-run command: {report['exec_wrapper']} {' '.join(forwarded)}".rstrip())
        return 0 if report["ready"] else 2

    if not report["ready"]:
        print(_render_preflight_text(report), file=sys.stderr)
        return 2

    wrapper, exec_argv, exec_env = build_exec_spec(report, forwarded)
    try:
        os.execve(wrapper, exec_argv, exec_env)
    except OSError as exc:
        print(f"ERROR: failed to exec {wrapper}: {exc}", file=sys.stderr)
        return 126
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
'''


def _build_standalone_helper_text() -> str:
    if not all(
        isinstance(k, str) and isinstance(v, str)
        for k, v in ADRENO_650_FIRMWARE_CONTRACT.items()
    ):
        raise TypeError("ADRENO_650_FIRMWARE_CONTRACT keys and values must all be strings")
    contract_src = json.dumps(
        ADRENO_650_FIRMWARE_CONTRACT,
        indent=4,
        sort_keys=True,
        ensure_ascii=True,
    )
    rendered = _STANDALONE_HELPER_TEMPLATE.replace(
        "__FRICO_ADRENO_650_FIRMWARE_CONTRACT__", contract_src, 1
    )
    if "__FRICO_ADRENO_650_" in rendered:
        raise RuntimeError("Unresolved Adreno firmware template placeholder in standalone helper")
    return rendered


_STANDALONE_HELPER_TEXT = _build_standalone_helper_text()


def render_standalone_user_unit() -> str:
    """Return the MIT-licensed disabled-by-default systemd user unit text."""
    return _STANDALONE_UNIT_TEXT


def render_standalone_helper() -> str:
    """Return the MIT-licensed standalone Monado (Basalt) preflight & launcher script."""
    return _STANDALONE_HELPER_TEXT


def validate_standalone_unit_content(text: str) -> list[str]:
    """Validate that ``frico-pico4-monado.service`` strictly obeys opt-in unprivileged safety."""
    errors: list[str] = []
    if "SPDX-License-Identifier: MIT" not in text:
        errors.append(f"/{STANDALONE_UNIT_REL}: missing MIT SPDX license header")

    cp = configparser.ConfigParser(interpolation=None, strict=False)
    cp.optionxform = str  # preserve case
    try:
        cp.read_string(text)
    except configparser.Error as exc:
        return [f"/{STANDALONE_UNIT_REL}: invalid systemd unit syntax: {exc}"]

    if "Install" in cp.sections():
        errors.append(f"/{STANDALONE_UNIT_REL}: must NOT contain an [Install] section (must stay disabled by default)")
    for req_sec in ("Unit", "Service"):
        if req_sec not in cp.sections():
            errors.append(f"/{STANDALONE_UNIT_REL}: missing required [{req_sec}] section")
    if errors:
        return errors

    for sec in cp.sections():
        for key in cp[sec]:
            if key.lower() in _FORBIDDEN_UNIT_KEYS:
                errors.append(f"/{STANDALONE_UNIT_REL}: forbidden systemd directive {key!r} in [{sec}]")

    unit_sec = cp["Unit"]
    svc_sec = cp["Service"]

    if unit_sec.get("ConditionArchitecture") != "arm64":
        errors.append(f"/{STANDALONE_UNIT_REL}: [Unit] must set ConditionArchitecture=arm64")
    conflicts_val = unit_sec.get("Conflicts", "")
    for req_conflict in ("steamvr.service", "gamescope-session.service"):
        if req_conflict not in conflicts_val.split():
            errors.append(f"/{STANDALONE_UNIT_REL}: [Unit] Conflicts must include {req_conflict!r}")

    if svc_sec.get("ExecStart") != "/" + STANDALONE_HELPER_REL:
        errors.append(
            f"/{STANDALONE_UNIT_REL}: [Service] ExecStart must be '/{STANDALONE_HELPER_REL}'"
        )
    if svc_sec.get("Restart") != "no":
        errors.append(f"/{STANDALONE_UNIT_REL}: [Service] must set Restart=no")
    if svc_sec.get("NoNewPrivileges") != "yes":
        errors.append(f"/{STANDALONE_UNIT_REL}: [Service] must set NoNewPrivileges=yes")

    return errors


def validate_standalone_helper_content(text: str) -> list[str]:
    """Statically validate syntax and safety invariants of ``pico4-monado-standalone``."""
    errors: list[str] = []
    if not text.startswith("#!/usr/bin/env python3\n"):
        errors.append(f"/{STANDALONE_HELPER_REL}: expected '#!/usr/bin/env python3' shebang")
    if "SPDX-License-Identifier: MIT" not in text:
        errors.append(f"/{STANDALONE_HELPER_REL}: missing MIT SPDX license header")
    try:
        ast.parse(text)
    except SyntaxError as exc:
        errors.append(f"/{STANDALONE_HELPER_REL}: Python syntax error: {exc}")

    for required_token in (
        "PICO4_SLAM_BACKEND",
        '"basalt"',
        "/usr/libexec/pico4/monado-service",
        "/usr/share/vulkan/icd.d/freedreno_icd.aarch64.json",
        "libvulkan_freedreno.so",
        "4320x2160",
        "0o700",
        "pico,phoenix",
        "qcom,sm8250",
        "SIMULATED_ENABLE",
        "pico4-fan.service",
        "pico4-battery-guard.service",
        "/run/pico4-fan/state.json",
        "95100",
        "590",
        "qcom/sm8250/pico/phoenix/a650_zap.mdt",
        "qcom/a650_sqe.fw",
        "qcom/a650_gmu.bin",
        "ADRENO_650_FIRMWARE_CONTRACT",
        "_check_adreno650_firmware",
    ):
        if required_token not in text:
            errors.append(f"/{STANDALONE_HELPER_REL}: missing required runtime guard/token {required_token!r}")

    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for pat, reason in _FORBIDDEN_HELPER_PATTERNS:
            if pat.search(stripped):
                errors.append(f"/{STANDALONE_HELPER_REL}: {reason} ({stripped!r})")
    return errors
