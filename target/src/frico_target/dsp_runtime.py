#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Manual, disabled-by-default PICO 4 SM8250 DSP/SLPI/audio runtime helper.

Reusable as ``frico_target.dsp_runtime`` or as a standalone Python 3.13+
stdlib-only script (zero external or broader package imports).
Never boots DSPs, writes sysfs, activates services, alters permissions,
provisions firmware, or runs subprocesses. Reports use fixed labels/counts only
and never claim live hardware verification.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import struct
import sys
from typing import Any

REQUIRED_DT_COMPATIBLE = "pico,phoenix"
SM8250_SOC_COMPATIBLE = "qcom,sm8250"

# Verified PICO 4 (phoenix / SM8250) stock socinfo translations; unknowns refused.
SOCINFO_PLATFORM_NAMES = {"8": "MTP"}
SOCINFO_SUBTYPE_NAMES = {"0": "Unknown"}
SOCINFO_MACHINE_NAMES = {"356": "KONA"}
SOCINFO_OUTPUT_FILES = (
    "hw_platform",
    "platform_subtype",
    "platform_subtype_id",
    "platform_version",
    "machine",
    "soc_id",
    "revision",
)
# Mainline drivers/soc/qcom/socinfo.c: platform_version is decimal u32; revision is "%u.%u" (two u16).
_U32_RE = re.compile(r"^[0-9]{1,10}$")
_SOC_REV_RE = re.compile(r"^([0-9]{1,5})\.([0-9]{1,5})$")

# Exact 4 SLPI resources served by hexagonrpcd (rpcd_builder.c + audiopd patch).
SLPI_SENSOR_LINKS: tuple[tuple[str, str, str], ...] = (
    ("config", "usr/share/qcom/pico4/sensors/config", "sensor_dir"),
    ("sns_reg.conf", "usr/share/qcom/pico4/sensors/sns_reg.conf", "file"),
    ("registry", "usr/share/qcom/pico4/sensors/registry", "persist_dir"),
    ("sns_reg_version", "usr/share/qcom/pico4/sensors/sns_reg_version", "persist_file"),
)
SLPI_PERSIST_TARGETS: dict[str, str] = {
    "usr/share/qcom/pico4/sensors/registry": "mnt/vendor/persist/sensors/registry/registry",
    "usr/share/qcom/pico4/sensors/sns_reg_version": "mnt/vendor/persist/sensors/registry/sns_reg_version",
}

SLPI_STATIC_SPECS: tuple[tuple[str, str, str], ...] = (
    ("hexagonrpcd_binary", "usr/bin/hexagonrpcd", "exec"),
    ("slpi_firmware_mdt", "usr/lib/firmware/slpi.mdt", "file"),
    *((f"slpi_sensor_{n.replace('.', '_')}", rel, kind) for n, rel, kind in SLPI_SENSOR_LINKS),
)
SLPI_CONDITIONAL_SPECS: tuple[tuple[str, str, str], ...] = (
    ("slpi_firmware_b00", "usr/lib/firmware/slpi.b00", "file"),
    ("slpi_pd_map_slpir", "usr/lib/firmware/slpir.jsn", "file"),
    ("slpi_pd_map_slpius", "usr/lib/firmware/slpius.jsn", "file"),
    ("pico4_imu_cli", "usr/bin/pico4-imu", "exec"),
)
ADSP_STATIC_SPECS: tuple[tuple[str, str, str], ...] = (
    ("hexagonrpcd_binary", "usr/bin/hexagonrpcd", "exec"),
    ("pico4_audiocal_binary", "usr/bin/pico4-audiocal", "exec"),
    ("alsa_ucm2_pico4_conf", "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf", "file"),
    ("alsa_ucm2_pico4_hifi_conf", "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf", "file"),
    ("adsp_firmware_mdt", "usr/lib/firmware/adsp.mdt", "file"),
    ("audiopd_avs_config", "usr/share/qcom/pico4-audio/acdb/adsp_avs_config.acdb", "file"),
    ("audiopd_dsp_libs", "usr/share/qcom/pico4-audio/dsp/adsp", "dir"),
    ("pico4_acdb_database", "usr/lib/pico4-audio/acdb", "acdb_dir"),
)
ADSP_CONDITIONAL_SPECS: tuple[tuple[str, str, str], ...] = (
    ("adsp_firmware_b00", "usr/lib/firmware/adsp.b00", "file"),
    ("adsp_pd_map_adspr", "usr/lib/firmware/adspr.jsn", "file"),
    ("adsp_pd_map_adspua", "usr/lib/firmware/adspua.jsn", "file"),
    ("sami_audio_config", "usr/share/qcom/pico4-audio/dsp/adsp/sami_audio_config.json", "file"),
    ("persist_audiotype", "mnt/vendor/persist/picoconfig/audiotype", "audiotype"),
    ("exported_audio_calibration_bin", "usr/lib/firmware/qcom/sm8250/pico4/audio-calibration.bin", "p4ac"),
    ("samivolume_helper", "usr/libexec/pico4/samivolume", "exec"),
    ("micmute_helper", "usr/libexec/pico4/micmute", "exec"),
)

MAX_SYMLINK_DEPTH = 16
MAX_SYSFS_BYTES = 4096
MAX_P4AC_BYTES = 1 * 1024 * 1024
MAX_SCAN_ENTRIES = 512
MAX_SENSOR_SCAN_ENTRIES = 4096
MAX_PLATFORM_DEVICES = 4096
_KNOWN_RPROC_STATES = frozenset({"running", "offline", "suspended", "crashed", "deleted", "attached", "detached"})
_AUDIOTYPE_LABELS = {
    "S0": "sami_s0_default_10002",
    "S1": "sami_s1_default_10002",
    "S2": "sami_s2_10003",
}
_PROTECTED_RUN_SUBPATHS = ("run/pico4/firmware",)
ACDB_MAGIC = b"QCMSNDDB"
P4AC_MAGIC = b"P4AC"
P4AC_VERSION = 2
P4AC_EXPECTED_PORTS = frozenset({(0xB000, 1), (0xB037, 2)})
_HONESTY_FLAGS: dict[str, Any] = {
    "hardware_verified": False,
    "dsp_boot_performed": False,
    "sysfs_writes_performed": False,
    "services_activated": False,
    "live_imu_or_audio_verified": False,
}


class DspRuntimeError(ValueError):
    """Raised when inputs, confinement, board identity, or output guards fail."""


def _is_within(candidate: Path, base: Path) -> bool:
    return candidate == base or base in candidate.parents


def _item(item_id: str, category: str, logical_path: str, ok: bool, status: str, count: int | None = None) -> dict[str, Any]:
    rec: dict[str, Any] = {"item_id": item_id, "category": category, "logical_path": logical_path, "ok": ok, "status": status}
    if count is not None:
        rec["count"] = count
    return rec


def _resolve_in_root_status(root_real: Path, rel_path: str, *, expect_kind: str = "any") -> tuple[str, Path | None]:
    """Resolve ``rel_path`` strictly inside ``root_real`` (remapping absolute links in-root)."""
    if not rel_path or "\x00" in rel_path or rel_path.startswith("//"):
        return "blocked", None
    pending = [p for p in PurePosixPath(rel_path.lstrip("/")).parts if p not in ("", ".")]
    current, hops, symlink_parts = root_real, 0, 0
    while pending:
        part = pending.pop(0)
        from_symlink = symlink_parts > 0
        if from_symlink:
            symlink_parts -= 1
        if part == "..":
            if current == root_real:
                return "blocked", None
            current = current.parent
            continue
        nxt = current / part
        try:
            st = os.lstat(nxt)
        except FileNotFoundError:
            return ("dangling_symlink" if from_symlink else "absent"), None
        except NotADirectoryError:
            return "wrong_kind", None
        except OSError:
            return "unreadable", None
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > MAX_SYMLINK_DEPTH:
                return "blocked", None
            try:
                raw_target = os.readlink(nxt)
            except OSError:
                return "unreadable", None
            if not raw_target or "\x00" in raw_target or raw_target.startswith("//"):
                return "blocked", None
            if raw_target.startswith("/"):
                current = root_real
            tparts = [p for p in PurePosixPath(raw_target.lstrip("/") if raw_target.startswith("/") else raw_target).parts if p not in ("", ".")]
            pending = tparts + pending
            symlink_parts += len(tparts)
            continue
        if pending and not stat.S_ISDIR(st.st_mode):
            return "wrong_kind", None
        current = nxt
    if not _is_within(current, root_real):
        return "blocked", None
    try:
        fst = os.lstat(current)
    except FileNotFoundError:
        return "absent", None
    except OSError:
        return "unreadable", None
    if expect_kind == "dir":
        return ("ok", current) if stat.S_ISDIR(fst.st_mode) else ("wrong_kind", None)
    if expect_kind == "file":
        return ("ok", current) if stat.S_ISREG(fst.st_mode) else ("wrong_kind", None)
    return "ok", current


def _read_regular_bytes(path: Path, max_bytes: int, *, prefix_only: bool = False) -> tuple[bytes | None, str]:
    """Read up to ``max_bytes`` (+1 when checking bounds) from a regular file using actual bytes returned."""
    try:
        lst = os.lstat(path)
    except OSError:
        return None, "unreadable"
    if not stat.S_ISREG(lst.st_mode):
        return None, "wrong_kind"
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None, "unreadable"
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, "wrong_kind"
        want = max_bytes if prefix_only else max_bytes + 1
        chunks: list[bytes] = []
        total = 0
        while total < want:
            chunk = os.read(fd, min(want - total, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
        if not raw:
            return b"", "empty_file"
        if not prefix_only and len(raw) > max_bytes:
            return None, "oversized"
        return raw, "ok"
    except OSError:
        return None, "unreadable"
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _read_small_text(root_real: Path, rel: str, max_bytes: int = MAX_SYSFS_BYTES) -> tuple[str | None, str]:
    st, path = _resolve_in_root_status(root_real, rel, expect_kind="file")
    if st != "ok" or path is None:
        return None, st
    raw, r_st = _read_regular_bytes(path, max_bytes)
    if r_st != "ok" or raw is None:
        return None, r_st
    try:
        return raw.decode("utf-8"), "ok"
    except UnicodeDecodeError:
        return None, "invalid_encoding"


def _check_resolved_file(resolved: Path, *, executable: bool = False) -> str:
    try:
        fst = os.lstat(resolved)
    except OSError:
        return "unreadable"
    if not stat.S_ISREG(fst.st_mode):
        return "wrong_kind"
    if executable and (stat.S_IMODE(fst.st_mode) & 0o111) == 0:
        return "not_executable"
    hdr, h_st = _read_regular_bytes(resolved, 1, prefix_only=True)
    return "ok" if (h_st == "ok" and hdr) else h_st


def _list_dir_names_capped(directory: Path, limit: int) -> tuple[str, list[str]]:
    """Enumerate directory entry names up to ``limit`` before sorting; fail closed on overflow."""
    names: list[str] = []
    try:
        with os.scandir(directory) as it:
            for entry in it:
                if len(names) >= limit:
                    return "too_many_entries", []
                names.append(entry.name)
    except OSError:
        return "unreadable", []
    names.sort()
    return "ok", names


def _scan_confined_dir(
    root_real: Path, rel_dir: str, resolved: Path, *, limit: int | None = None
) -> tuple[str, list[tuple[str, Path]]]:
    """Scan a flat confined directory with a hard pre-sort cap, failing closed on truncation or escapes."""
    l_st, names = _list_dir_names_capped(resolved, MAX_SCAN_ENTRIES if limit is None else limit)
    if l_st != "ok":
        return l_st, []
    prefix = rel_dir.strip("/")
    out: list[tuple[str, Path]] = []
    for name in names:
        cst, cpath = _resolve_in_root_status(root_real, f"{prefix}/{name}", expect_kind="any")
        if cst == "blocked":
            return "blocked", []
        if cst == "ok" and cpath is not None:
            out.append((name, cpath))
    return "ok", out


def _inspect_flat_dir(
    root_real: Path, rel_dir: str, resolved: Path | None = None, *, limit: int | None = None
) -> tuple[str, Path | None, int | None]:
    if resolved is None:
        st, resolved = _resolve_in_root_status(root_real, rel_dir, expect_kind="dir")
        if st != "ok" or resolved is None:
            return st, None, None
    s_st, items = _scan_confined_dir(root_real, rel_dir, resolved, limit=limit)
    if s_st != "ok":
        return s_st, None, None
    count = sum(1 for _, p in items if _check_resolved_file(p) == "ok")
    return ("ok", resolved, count) if count > 0 else ("empty_dir", resolved, None)


def _inspect_persist_bound(root_real: Path, rel: str, *, expect_dir: bool) -> tuple[str, Path | None, int | None]:
    kind = "dir" if expect_dir else "file"
    st, resolved = _resolve_in_root_status(root_real, rel, expect_kind=kind)
    if st != "ok" or resolved is None:
        return st, None, None
    p_st, p_resolved = _resolve_in_root_status(root_real, SLPI_PERSIST_TARGETS[rel], expect_kind=kind)
    if p_st == "blocked":
        return "blocked", None, None
    if p_st != "ok" or p_resolved is None or resolved != p_resolved:
        return "wrong_persist_target", None, None
    if expect_dir:
        return _inspect_flat_dir(root_real, rel, resolved, limit=MAX_SENSOR_SCAN_ENTRIES)
    f_st = _check_resolved_file(resolved)
    return (f_st, resolved, None) if f_st == "ok" else (f_st, None, None)


def _inspect_acdb_dir(root_real: Path, rel_dir: str) -> tuple[str, int | None]:
    st, resolved = _resolve_in_root_status(root_real, rel_dir, expect_kind="dir")
    if st != "ok" or resolved is None:
        return st, None
    s_st, items = _scan_confined_dir(root_real, rel_dir, resolved)
    if s_st != "ok":
        return s_st, None
    valid, has_gcdb, has_avdb = 0, False, False
    for name, cpath in items:
        if not name.endswith(".acdb"):
            continue
        hdr, h_st = _read_regular_bytes(cpath, 32, prefix_only=True)
        if h_st == "ok" and hdr is not None and len(hdr) >= 32 and hdr[:8] == ACDB_MAGIC:
            tag = hdr[16:20]
            if tag in (b"GCDB", b"AVDB"):
                valid += 1
                has_gcdb |= tag == b"GCDB"
                has_avdb |= tag == b"AVDB"
    if valid == 0:
        return "no_valid_acdb_files", None
    if not has_gcdb:
        return "missing_global_gcdb", valid
    if not has_avdb:
        return "missing_device_avdb", valid
    return "ok", valid


def _inspect_p4ac_export(root_real: Path, rel: str) -> tuple[str, bool]:
    """Validate pinned ``pico4-audiocal`` / ``q6calibration-pico4`` P4AC v2 binary framing."""
    st, resolved = _resolve_in_root_status(root_real, rel, expect_kind="file")
    if st == "dangling_symlink":
        return "not_exported_dangling_link", False
    if st != "ok" or resolved is None:
        return st, False
    raw, r_st = _read_regular_bytes(resolved, MAX_P4AC_BYTES)
    if r_st != "ok" or raw is None or len(raw) < 16 or raw[:4] != P4AC_MAGIC:
        return "invalid_p4ac_file", False
    version, topo_size, npaths = struct.unpack_from("<III", raw, 4)
    if version != P4AC_VERSION or topo_size == 0 or npaths != len(P4AC_EXPECTED_PORTS) or topo_size > len(raw) - 16:
        return "invalid_p4ac_file", False
    off = 16 + ((topo_size + 3) & ~3)
    seen: set[tuple[int, int]] = set()
    for _ in range(npaths):
        if off > len(raw) or len(raw) - off < 16:
            return "invalid_p4ac_file", False
        port, path_id, _, _, psize = struct.unpack_from("<HHIII", raw, off)
        off += 16
        if psize > len(raw) - off:
            return "invalid_p4ac_file", False
        seen.add((port, path_id))
        off += (psize + 3) & ~3
    return ("exported_valid_p4ac_v2", True) if (off == len(raw) and seen == P4AC_EXPECTED_PORTS) else ("invalid_p4ac_file", False)


def _inspect_board_identity(root_real: Path) -> tuple[str, bool, str]:
    for rel in ("proc/device-tree/compatible", "sys/firmware/devicetree/base/compatible"):
        st, path = _resolve_in_root_status(root_real, rel, expect_kind="file")
        if st == "absent":
            continue
        label = "/" + rel
        if st != "ok" or path is None:
            return st, False, label
        raw, r_st = _read_regular_bytes(path, MAX_SYSFS_BYTES)
        if r_st != "ok" or raw is None:
            return r_st, False, label
        tokens = {t.decode("utf-8", errors="ignore").strip() for t in raw.split(b"\x00") if t.strip()}
        if not tokens:
            return "empty_file", False, label
        return ("pico_phoenix_sm8250", True, label) if {REQUIRED_DT_COMPATIBLE, SM8250_SOC_COMPATIBLE} <= tokens else ("unsupported_board", False, label)
    return "absent", False, "/proc/device-tree/compatible"


def _read_and_translate_socinfo(root_real: Path) -> tuple[str, dict[str, str] | None]:
    """Read mainline ``qcom_socinfo``/``soc0`` files and strictly translate for PICO 4 SM8250."""
    reads = [
        _read_small_text(root_real, rel, 64)
        for rel in (
            "sys/kernel/debug/qcom_socinfo/hardware_platform",
            "sys/kernel/debug/qcom_socinfo/hardware_platform_subtype",
            "sys/kernel/debug/qcom_socinfo/platform_version",
            "sys/devices/soc0/soc_id",
            "sys/devices/soc0/revision",
        )
    ]
    statuses = [st for _, st in reads]
    for err in ("blocked", "unreadable", "oversized", "empty_file"):
        if err in statuses:
            return err, None
    if any(st != "ok" for st in statuses):
        return "missing_inputs", None
    plat, sub, ver, soc, rev = ((txt or "").strip() for txt, _ in reads)
    hw_plat, plat_sub, machine = SOCINFO_PLATFORM_NAMES.get(plat), SOCINFO_SUBTYPE_NAMES.get(sub), SOCINFO_MACHINE_NAMES.get(soc)
    if hw_plat is None or plat_sub is None or machine is None:
        return "unsupported_hardware_values", None
    rev_m = _SOC_REV_RE.match(rev)
    if not _U32_RE.match(ver) or int(ver) > 0xFFFFFFFF or rev_m is None or int(rev_m.group(1)) > 0xFFFF or int(rev_m.group(2)) > 0xFFFF:
        return "invalid_version_format", None
    return "matched_pico4_sm8250", {
        "hw_platform": f"{hw_plat}\n",
        "platform_subtype": f"{plat_sub}\n",
        "platform_subtype_id": f"{sub}\n",
        "platform_version": f"{ver}\n",
        "machine": f"{machine}\n",
        "soc_id": f"{soc}\n",
        "revision": f"{rev}\n",
    }


def _parse_rproc_recovery(txt: str | None, st: str) -> str:
    if st != "ok":
        return st
    val = (txt or "").strip()
    return val if val in ("enabled", "disabled") else "other"


def _inspect_remoteproc(root_real: Path, target_name: str) -> tuple[str, str, str]:
    sysfs_label = "/sys/class/remoteproc/*/recovery"
    debugfs_label = "/sys/kernel/debug/remoteproc/*/recovery"
    st, rdir = _resolve_in_root_status(root_real, "sys/class/remoteproc", expect_kind="dir")
    if st != "ok" or rdir is None:
        return ("absent" if st == "absent" else st), "absent", sysfs_label
    l_st, names = _list_dir_names_capped(rdir, MAX_SCAN_ENTRIES)
    if l_st != "ok":
        return l_st, l_st, sysfs_label
    for name in names:
        ntxt, nst = _read_small_text(root_real, f"sys/class/remoteproc/{name}/name", 128)
        if nst != "ok" or (ntxt or "").strip() != target_name:
            continue
        stxt, sst = _read_small_text(root_real, f"sys/class/remoteproc/{name}/state", 128)
        r_state = sst if sst != "ok" else ((stxt or "").strip() if (stxt or "").strip() in _KNOWN_RPROC_STATES else "other")
        rtxt, rst = _read_small_text(root_real, f"sys/class/remoteproc/{name}/recovery", 128)
        if rst in ("absent", "dangling_symlink", "unreadable"):
            dtxt, dst = _read_small_text(root_real, f"sys/kernel/debug/remoteproc/{name}/recovery", 128)
            if dst != "absent" and not (rst == "unreadable" and dst == "unreadable"):
                return r_state, _parse_rproc_recovery(dtxt, dst), debugfs_label
        return r_state, _parse_rproc_recovery(rtxt, rst), sysfs_label
    return "absent", "absent", sysfs_label


def _inspect_fastrpc_node(root_real: Path, rel: str) -> tuple[str, bool]:
    st, path = _resolve_in_root_status(root_real, rel, expect_kind="any")
    if st != "ok" or path is None:
        return st, False
    try:
        mode = os.lstat(path).st_mode
    except OSError:
        return "unreadable", False
    if stat.S_ISCHR(mode):
        return "present_char_device", True
    if root_real != Path("/") and stat.S_ISREG(mode):
        return "present_synthetic_placeholder", True
    return "wrong_kind", False


def _inspect_platform_binding(root_real: Path, rel_dev: str) -> tuple[str, bool]:
    st, _ = _resolve_in_root_status(root_real, rel_dev, expect_kind="dir")
    if st != "ok":
        return ("device_absent" if st == "absent" else st), False
    drv_st, _ = _resolve_in_root_status(root_real, f"{rel_dev}/driver", expect_kind="any")
    if drv_st == "ok":
        return "bound", True
    return ("unbound_reprobe_required", False) if drv_st in ("absent", "dangling_symlink") else (drv_st, False)


def _inspect_calibration_binding(root_real: Path) -> tuple[str, bool]:
    st, pdir = _resolve_in_root_status(root_real, "sys/bus/platform/devices", expect_kind="dir")
    if st != "ok" or pdir is None:
        return ("device_absent" if st == "absent" else st), False
    matches: list[str] = []
    scanned = 0
    try:
        with os.scandir(pdir) as it:
            for entry in it:
                if scanned >= MAX_PLATFORM_DEVICES:
                    return "too_many_entries", False
                scanned += 1
                if entry.name.endswith(":calibration"):
                    if len(matches) >= 32:
                        return "too_many_entries", False
                    matches.append(entry.name)
    except OSError:
        return "unreadable", False
    if not matches:
        return "device_absent", False
    matches.sort()
    for name in matches:
        b_st, ok = _inspect_platform_binding(root_real, f"sys/bus/platform/devices/{name}")
        if not ok:
            return b_st, False
    return "bound", True


def _eval_spec(root_real: Path, category: str, spec: tuple[str, str, str]) -> tuple[dict[str, Any], Path | None]:
    item_id, rel, kind = spec
    resolved: Path | None = None
    count: int | None = None
    if kind in ("file", "exec"):
        st, path = _resolve_in_root_status(root_real, rel, expect_kind="file")
        if st == "ok" and path is not None:
            st = _check_resolved_file(path, executable=(kind == "exec"))
            resolved = path if st == "ok" else None
        ok = st == "ok"
    elif kind in ("dir", "sensor_dir"):
        limit = MAX_SENSOR_SCAN_ENTRIES if kind == "sensor_dir" else MAX_SCAN_ENTRIES
        st, resolved, count = _inspect_flat_dir(root_real, rel, limit=limit)
        ok = st == "ok"
    elif kind in ("persist_dir", "persist_file"):
        st, resolved, count = _inspect_persist_bound(root_real, rel, expect_dir=(kind == "persist_dir"))
        ok = st == "ok"
    elif kind == "acdb_dir":
        st, count = _inspect_acdb_dir(root_real, rel)
        ok = st == "ok"
    elif kind == "p4ac":
        st, ok = _inspect_p4ac_export(root_real, rel)
    elif kind == "audiotype":
        txt, r_st = _read_small_text(root_real, rel, 64)
        st = "blocked" if r_st == "blocked" else ("absent_default_10002" if r_st == "absent" else ("unreadable_default_10002" if r_st != "ok" else _AUDIOTYPE_LABELS.get((txt or "").strip(), "other_default_10002")))
        ok = st in _AUDIOTYPE_LABELS.values()
    else:
        raise DspRuntimeError(f"Unknown spec kind: {kind!r}")
    return _item(item_id, category, "/" + rel, ok, st, count), (resolved if ok else None)


def _validate_root_dir(root: Path | str) -> Path:
    raw = str(root)
    if not raw or "\x00" in raw or raw.startswith("//"):
        raise DspRuntimeError("Root path must be non-empty without leading '//' or NUL bytes.")
    try:
        st = os.stat(raw)
    except OSError as exc:
        raise DspRuntimeError(f"Root path inaccessible: {exc.strerror or type(exc).__name__}") from exc
    if not stat.S_ISDIR(st.st_mode):
        raise DspRuntimeError("Root path must be an existing directory.")
    return Path(os.path.realpath(raw))


def _rproc_and_fastrpc_items(root_real: Path, prefix: str, rproc_name: str, dev_rel: str) -> list[dict[str, Any]]:
    r_st, rec_st, rec_label = _inspect_remoteproc(root_real, rproc_name)
    rpc_st, rpc_ok = _inspect_fastrpc_node(root_real, dev_rel)
    return [
        _item(f"{prefix}_remoteproc_state", "operating_state", "/sys/class/remoteproc/*/state", r_st == "running", r_st),
        _item(f"{prefix}_remoteproc_recovery", "operating_state", rec_label, rec_st == "enabled", rec_st),
        _item(f"{prefix}_fastrpc_node", "operating_state", "/" + dev_rel, rpc_ok, rpc_st),
    ]


def _build_slpi_report(root_real: Path, *, board: tuple[str, bool, str] | None = None) -> tuple[dict[str, Any], dict[str, Path]]:
    sensor_ids = {f"slpi_sensor_{n.replace('.', '_')}": n for n, _, _ in SLPI_SENSOR_LINKS}
    targets: dict[str, Path] = {}
    req: list[dict[str, Any]] = []
    for spec in SLPI_STATIC_SPECS:
        rec, res = _eval_spec(root_real, "required_static", spec)
        req.append(rec)
        if spec[0] in sensor_ids and res is not None:
            targets[sensor_ids[spec[0]]] = res
    cond = [_eval_spec(root_real, "conditional_input", s)[0] for s in SLPI_CONDITIONAL_SPECS]
    board_st, board_ok, board_path = board if board is not None else _inspect_board_identity(root_real)
    soc_st, _ = _read_and_translate_socinfo(root_real)
    op = [
        _item("board_dt_compatible", "operating_state", board_path, board_ok, board_st),
        _item("slpi_socinfo_inputs", "operating_state", "/sys/kernel/debug/qcom_socinfo", soc_st == "matched_pico4_sm8250", soc_st),
        *_rproc_and_fastrpc_items(root_real, "slpi", "slpi", "dev/fastrpc-sdsp"),
    ]
    return (
        {
            "static_requirements_met": all(i["ok"] for i in req),
            "sensors_root_preparable": board_ok and soc_st == "matched_pico4_sm8250" and len(targets) == len(SLPI_SENSOR_LINKS),
            "operating_state_active": board_ok and all(i["ok"] for i in op),
            "board_identity": board_st,
            "socinfo_status": soc_st,
            "required_static": req,
            "conditional_inputs": cond,
            "operating_state": op,
        },
        targets,
    )


def _build_adsp_report(root_real: Path, *, board: tuple[str, bool, str] | None = None) -> dict[str, Any]:
    req = [_eval_spec(root_real, "required_static", s)[0] for s in ADSP_STATIC_SPECS]
    cond = [_eval_spec(root_real, "conditional_input", s)[0] for s in ADSP_CONDITIONAL_SPECS]
    p4ac_ok = next(i["ok"] for i in cond if i["item_id"] == "exported_audio_calibration_bin")
    board_st, board_ok, board_path = board if board is not None else _inspect_board_identity(root_real)
    va_st, va_ok = _inspect_platform_binding(root_real, "sys/bus/platform/devices/3370000.codec")
    q6_st, q6_ok = _inspect_calibration_binding(root_real)
    card_st, _ = _resolve_in_root_status(root_real, "proc/asound/PICO4", expect_kind="any")
    op = [
        _item("board_dt_compatible", "operating_state", board_path, board_ok, board_st),
        *_rproc_and_fastrpc_items(root_real, "adsp", "adsp", "dev/fastrpc-adsp"),
        _item("lpass_va_macro_binding", "operating_state", "/sys/bus/platform/devices/3370000.codec", va_ok, va_st),
        _item("q6calibration_binding", "operating_state", "/sys/bus/platform/devices/*:calibration", q6_ok, q6_st),
        _item("alsa_pico4_card", "operating_state", "/proc/asound/PICO4", card_st == "ok", "present" if card_st == "ok" else card_st),
    ]
    return {
        "static_requirements_met": all(i["ok"] for i in req),
        "calibration_export_ready": p4ac_ok,
        "operating_state_active": board_ok and all(i["ok"] for i in op) and p4ac_ok,
        "board_identity": board_st,
        "required_static": req,
        "conditional_inputs": cond,
        "operating_state": op,
    }


def check_dsp_runtime(root: Path | str = "/", *, subsystem: str = "all") -> dict[str, Any]:
    """Run strictly read-only DSP/SLPI/audio checks (zero writes, fixed labels only)."""
    if subsystem not in ("all", "slpi", "adsp"):
        raise DspRuntimeError(f"Unsupported subsystem selector: {subsystem!r}")
    root_real = _validate_root_dir(root)
    board = _inspect_board_identity(root_real)
    board_st, board_ok, _ = board
    slpi = _build_slpi_report(root_real, board=board)[0] if subsystem in ("all", "slpi") else None
    adsp = _build_adsp_report(root_real, board=board) if subsystem in ("all", "adsp") else None
    sections = [s for s in (slpi, adsp) if s is not None]
    report: dict[str, Any] = {
        "schema_version": 1,
        "mode": "read_only_check",
        "subsystem": subsystem,
        "confined_synthetic_root": root_real != Path("/"),
        "board_identity": board_st,
        "static_requirements_met": all(s["static_requirements_met"] for s in sections) and board_st not in ("unsupported_board", "blocked"),
        "sensors_root_preparable": bool(slpi["sensors_root_preparable"]) if slpi is not None else False,
        "operating_state_signals_active": board_ok and all(s["operating_state_active"] for s in sections),
        **_HONESTY_FLAGS,
        "honesty_note": "Read-only check inspects static files, headers, and kernel state nodes only; never boots DSPs or proves live hardware.",
    }
    if slpi is not None:
        report["slpi_sensors"] = slpi
    if adsp is not None:
        report["adsp_audio"] = adsp
    return report


def _validate_fresh_output_path(output: Path | str, root_real: Path, protected: list[Path]) -> tuple[Path, list[Path]]:
    raw = str(output)
    if not raw or "\x00" in raw or not raw.startswith("/") or raw.startswith("//"):
        raise DspRuntimeError("Output must be an absolute path starting with a single '/' and no NUL bytes.")
    parts = PurePosixPath(raw).parts
    if parts[0] != "/" or ".." in parts or len(parts) < 2:
        raise DspRuntimeError("Output path contains invalid root or '..' traversal.")
    out_path = Path(*parts)
    current, missing = Path("/"), []
    for idx, part in enumerate(parts[1:], start=1):
        current = current / part
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            missing.append(current)
            continue
        except OSError as exc:
            raise DspRuntimeError(f"Cannot inspect output path: {exc.strerror or type(exc).__name__}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise DspRuntimeError("Refusing output path with a symlinked component or destination.")
        if idx == len(parts) - 1:
            raise DspRuntimeError("Refusing existing output destination; destination must be fresh.")
        if not stat.S_ISDIR(st.st_mode):
            raise DspRuntimeError("Output parent path contains a non-directory component.")
    if not missing:
        raise DspRuntimeError("Refusing existing output destination; destination must be fresh.")
    run_base = root_real / "run"
    if not _is_within(out_path, run_base) or out_path == run_base:
        raise DspRuntimeError("Output must be a fresh directory strictly under <root>/run/.")
    for rel in _PROTECTED_RUN_SUBPATHS:
        blocked = root_real / rel
        if _is_within(out_path, blocked) or _is_within(blocked, out_path):
            raise DspRuntimeError("Output collides with protected <root>/run/pico4/firmware tree.")
    if any(_is_within(out_path, t) or _is_within(t, out_path) for t in protected):
        raise DspRuntimeError("Output overlaps an input sensor resource.")
    return out_path, missing


def prepare_sensors_root(output: Path | str, *, root: Path | str = "/") -> dict[str, Any]:
    """Prepare a fresh ``0700`` SLPI sensors runtime root under ``<root>/run/`` for ``hexagonrpcd``."""
    root_real = _validate_root_dir(root)
    is_synthetic = root_real != Path("/")
    board = _inspect_board_identity(root_real)
    board_st, board_ok, _ = board
    if not board_ok:
        raise DspRuntimeError(f"Refusing prepare: board identity is {board_st} (requires {REQUIRED_DT_COMPATIBLE}).")
    soc_st, soc_files = _read_and_translate_socinfo(root_real)
    if soc_st != "matched_pico4_sm8250" or soc_files is None:
        raise DspRuntimeError(f"Refusing prepare: socinfo status is {soc_st} (never synthesizes unknown values).")
    slpi_rep, targets = _build_slpi_report(root_real, board=board)
    if len(targets) != len(SLPI_SENSOR_LINKS):
        missing = [i["item_id"] for i in slpi_rep["required_static"] if i["item_id"].startswith("slpi_sensor_") and not i["ok"]]
        raise DspRuntimeError(f"Refusing prepare: incomplete SLPI sensor resources ({', '.join(missing)}).")

    protected = list(targets.values())
    q_st, q_path = _resolve_in_root_status(root_real, "usr/share/qcom/pico4", expect_kind="dir")
    if q_st == "ok" and q_path is not None:
        protected.append(q_path)
    out_path, missing_dirs = _validate_fresh_output_path(output, root_real, protected)

    sensors_dir = out_path / "sensors"
    max_up = len(sensors_dir.relative_to(root_real).parts)
    links: list[tuple[str, str]] = []
    for name, _, _ in SLPI_SENSOR_LINKS:
        resolved = targets[name]
        if not _is_within(resolved, root_real):
            raise DspRuntimeError("Internal confinement failure: target escaped root.")
        if is_synthetic:
            rel_t = os.path.relpath(resolved, sensors_dir)
            if rel_t.startswith("/") or sum(1 for p in PurePosixPath(rel_t).parts if p == "..") > max_up:
                raise DspRuntimeError("Internal confinement failure: relative target escaped synthetic root.")
            links.append((name, rel_t))
        else:
            links.append((name, str(resolved)))

    created_any = False
    try:
        for d in missing_dirs:
            os.mkdir(d, 0o700)
            os.chmod(d, 0o700)
            created_any = True
        for sub in (out_path / "socinfo", sensors_dir):
            os.mkdir(sub, 0o700)
            os.chmod(sub, 0o700)
        for fname in SOCINFO_OUTPUT_FILES:
            fd = os.open(out_path / "socinfo" / fname, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, soc_files[fname].encode("utf-8"))
            finally:
                os.close(fd)
        for name, target in links:
            os.symlink(target, sensors_dir / name)
    except BaseException as exc:
        if created_any:
            shutil.rmtree(missing_dirs[0], ignore_errors=True)
        if isinstance(exc, DspRuntimeError):
            raise
        raise DspRuntimeError(f"Failed preparing sensors root: {getattr(exc, 'strerror', None) or type(exc).__name__}") from exc

    return {
        "schema_version": 1,
        "mode": "prepare_sensors_root",
        "prepared": True,
        "confined_synthetic_root": is_synthetic,
        "board_identity": board_st,
        "socinfo_status": soc_st,
        "output_mode": "0700",
        "link_mode": "relative_in_root" if is_synthetic else "canonical_in_root",
        "socinfo_files_written": [f"socinfo/{f}" for f in SOCINFO_OUTPUT_FILES],
        "sensor_links_created": [f"sensors/{n}" for n, _ in links],
        "vendor_data_copied": False,
        **_HONESTY_FLAGS,
        "honesty_note": "Prepared private SLPI runtime root with translated socinfo files and confined sensor symlinks only.",
    }


def _format_check_text(report: dict[str, Any]) -> str:
    lines = [
        f"PICO 4 DSP Runtime Check (subsystem={report['subsystem']}, synthetic_root={report['confined_synthetic_root']})",
        f"  board={report['board_identity']} static_ok={report['static_requirements_met']} "
        f"preparable={report['sensors_root_preparable']} operating_active={report['operating_state_signals_active']} "
        f"hardware_verified={report['hardware_verified']}",
    ]
    for key, label in (("slpi_sensors", "SLPI/Sensors"), ("adsp_audio", "ADSP/Audio")):
        sec = report.get(key)
        if isinstance(sec, dict):
            lines.append(f"[{label}]")
            for bucket in ("required_static", "conditional_inputs", "operating_state"):
                for i in sec[bucket]:
                    cnt = f" count={i['count']}" if "count" in i else ""
                    lines.append(f"  [{bucket}] {'OK' if i['ok'] else 'NO'} {i['item_id']}: {i['status']} ({i['logical_path']}{cnt})")
    lines.append(f"Note: {report['honesty_note']}")
    return "\n".join(lines)


def _format_prepare_text(res: dict[str, Any]) -> str:
    return (
        f"Prepared SLPI sensors root (mode={res['output_mode']}, link_mode={res['link_mode']}, "
        f"socinfo={len(res['socinfo_files_written'])}, links={len(res['sensor_links_created'])}, "
        f"vendor_data_copied={res['vendor_data_copied']}, hardware_verified={res['hardware_verified']})\n"
        f"Note: {res['honesty_note']}"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pico4-dsp-runtime", description="Manual PICO 4 SLPI/ADSP checker and sensors-root preparer.")
    sub = parser.add_subparsers(dest="command", required=True)
    for name, help_txt in (("check", "Read-only DSP/SLPI/audio check."), ("prepare-sensors-root", "Prepare fresh private SLPI sensors root.")):
        p = sub.add_parser(name, help=help_txt)
        p.add_argument("--root", default="/")
        p.add_argument("--format", choices=("text", "json"), default="text")
        if name == "check":
            p.add_argument("--subsystem", choices=("all", "slpi", "adsp"), default="all")
        else:
            p.add_argument("--output", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            rep = check_dsp_runtime(args.root, subsystem=args.subsystem)
            print(json.dumps(rep, indent=2, sort_keys=True) if args.format == "json" else _format_check_text(rep))
            return 0 if rep["static_requirements_met"] else 2
        res = prepare_sensors_root(args.output, root=args.root)
        print(json.dumps(res, indent=2, sort_keys=True) if args.format == "json" else _format_prepare_text(res))
        return 0
    except (DspRuntimeError, OSError) as exc:
        msg = str(exc) if isinstance(exc, DspRuntimeError) else (exc.strerror or type(exc).__name__)
        if args.format == "json":
            print(json.dumps({"error": msg, "ok": False, "hardware_verified": False}, indent=2, sort_keys=True))
        else:
            print(f"error: {msg}", file=sys.stderr)
        return 1 if isinstance(exc, OSError) and exc.errno == errno.EINVAL else 2


if __name__ == "__main__":
    raise SystemExit(main())
