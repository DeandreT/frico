# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Parse native guest console output and evaluate the offline boot evidence."""

from __future__ import annotations

import importlib
import re
import sys
from types import ModuleType
from typing import Any

from ._native_boot_contract import (
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_SYSTEMD_PATH,
    NativeBootError,
    ParsedNativeConsole,
    _repo_root,
)
from ._native_boot_services import (
    evaluate_ephemeral_overlay_services,
    evaluate_standalone_check_output,
)
from .runner import MAX_MONADO_STDERR_CHARS, _try_parse_json_object

_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]"
)


def _import_frico_xr_monado_diag() -> ModuleType:
    xr_tools = _repo_root() / "xr" / "tools"
    if not (xr_tools / "real_monado_openxr_diag.py").is_file():
        raise NativeBootError(
            f"Sibling xr/tools/real_monado_openxr_diag.py not found under {xr_tools}"
        )
    src_str = str(xr_tools)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("real_monado_openxr_diag")
    except Exception as exc:
        raise NativeBootError(
            f"Failed importing real_monado_openxr_diag: {exc}"
        ) from exc


def _import_frico_xr_driver_smoke() -> ModuleType:
    drv_root = _repo_root() / "xr" / "driver"
    if not (drv_root / "frico_xr_driver" / "smoke.py").is_file():
        raise NativeBootError(
            f"Sibling xr/driver/frico_xr_driver/smoke.py not found under {drv_root}"
        )
    src_str = str(drv_root)
    if src_str not in sys.path:
        sys.path.insert(0, src_str)
    try:
        return importlib.import_module("frico_xr_driver.smoke")
    except Exception as exc:
        raise NativeBootError(f"Failed importing frico_xr_driver.smoke: {exc}") from exc


def parse_native_boot_console(
    console_text: str, *, truncated: bool = False
) -> ParsedNativeConsole:
    """Parse structured FRICO_NATIVE_* / FRICO_VM_* markers, ld.so blocks, and systemd messages."""
    fields: dict[str, str] = {}
    ld_stdout_map: dict[str, list[str]] = {}
    ld_stderr_map: dict[str, list[str]] = {}
    failed_units: list[str] = []
    monado_json_lines: list[str] = []
    monado_stderr_lines: list[str] = []
    driver_json_lines: list[str] = []
    vit_json_lines: list[str] = []
    standalone_json_lines: list[str] = []
    standalone_stderr_lines: list[str] = []
    dbus_list_lines: list[str] = []

    systemd_banner_seen = False
    steamos_welcome_seen = False
    missing_machine_id_ro_logged = False
    power_down_seen = False

    mode: str | None = None
    cur_ld_target: str | None = None

    for raw_line in console_text.splitlines():
        clean = _ANSI_RE.sub("", raw_line).replace("\r", "").strip()
        if not clean:
            continue

        if "systemd 257.7-2.2-arch running in system mode" in clean:
            systemd_banner_seen = True
        if "Welcome to SteamOS!" in clean:
            steamos_welcome_seen = True
        if "Missing /etc/machine-id and /etc is mounted read-only" in clean:
            missing_machine_id_ro_logged = True
        if "reboot: Power down" in clean:
            power_down_seen = True

        if clean.startswith("FRICO_NATIVE_LD_BEGIN "):
            cur_ld_target = clean[len("FRICO_NATIVE_LD_BEGIN ") :].strip()
            ld_stdout_map[cur_ld_target] = []
            mode = "ld_stdout"
            continue
        if clean.startswith("FRICO_NATIVE_LD_END "):
            mode = None
            cur_ld_target = None
            continue
        if clean.startswith("FRICO_NATIVE_LD_STDERR_BEGIN "):
            cur_ld_target = clean[len("FRICO_NATIVE_LD_STDERR_BEGIN ") :].strip()
            ld_stderr_map[cur_ld_target] = []
            mode = "ld_stderr"
            continue
        if clean.startswith("FRICO_NATIVE_LD_STDERR_END "):
            mode = None
            cur_ld_target = None
            continue

        if clean == "FRICO_NATIVE_FAILED_UNITS_BEGIN":
            mode = "failed_units"
            continue
        if clean == "FRICO_NATIVE_FAILED_UNITS_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_MONADO_JSON_BEGIN":
            mode = "monado_json"
            continue
        if clean == "FRICO_VM_XR_MONADO_JSON_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_MONADO_STDERR_BEGIN":
            mode = "monado_stderr"
            continue
        if clean == "FRICO_VM_XR_MONADO_STDERR_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_DRIVER_JSON_BEGIN":
            mode = "driver_json"
            continue
        if clean == "FRICO_VM_XR_DRIVER_JSON_END":
            mode = None
            continue
        if clean == "FRICO_VM_XR_VIT_JSON_BEGIN":
            mode = "vit_json"
            continue
        if clean == "FRICO_VM_XR_VIT_JSON_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_JSON_BEGIN":
            mode = "standalone_json"
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_JSON_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_BEGIN":
            mode = "standalone_framed_json"
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_FRAMED_JSON_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_STDERR_BEGIN":
            mode = "standalone_stderr"
            continue
        if clean == "FRICO_NATIVE_STANDALONE_CHECK_STDERR_END":
            mode = None
            continue
        if clean == "FRICO_NATIVE_DBUS_LIST_NAMES_BEGIN":
            mode = "dbus_list"
            continue
        if clean == "FRICO_NATIVE_DBUS_LIST_NAMES_END":
            mode = None
            continue

        if mode == "ld_stdout" and cur_ld_target is not None:
            ld_stdout_map[cur_ld_target].append(clean)
            continue
        if mode == "ld_stderr" and cur_ld_target is not None:
            ld_stderr_map[cur_ld_target].append(clean)
            continue
        if mode == "failed_units":
            tok = clean.split()[0] if clean.split() else ""
            if tok and tok not in failed_units:
                failed_units.append(tok)
            continue
        if mode == "monado_json":
            monado_json_lines.append(clean)
            continue
        if mode == "monado_stderr":
            monado_stderr_lines.append(clean)
            continue
        if mode == "driver_json":
            driver_json_lines.append(clean)
            continue
        if mode == "vit_json":
            vit_json_lines.append(clean)
            continue
        if mode == "standalone_json":
            standalone_json_lines.append(clean)
            continue
        if mode == "standalone_framed_json":
            prefix = "FRICO_NATIVE_STANDALONE_CHECK_JSON_LINE="
            if clean.startswith(prefix):
                standalone_json_lines.append(clean[len(prefix) :])
            continue
        if mode == "standalone_stderr":
            standalone_stderr_lines.append(clean)
            continue
        if mode == "dbus_list":
            dbus_list_lines.append(clean)
            continue

        for prefix in ("FRICO_NATIVE_", "FRICO_VM_"):
            idx = clean.find(prefix)
            if idx != -1:
                sub = clean[idx:]
                if "=" in sub:
                    k, v = sub.split("=", 1)
                    fields[k] = v
                break

    ld_outputs: dict[str, tuple[str, str]] = {}
    for target in set(ld_stdout_map) | set(ld_stderr_map):
        out_s = "\n".join(ld_stdout_map.get(target, []))
        err_s = "\n".join(ld_stderr_map.get(target, []))[:MAX_MONADO_STDERR_CHARS]
        ld_outputs[target] = (out_s, err_s)

    monado_stderr_raw = (
        "\n".join(monado_stderr_lines)[:MAX_MONADO_STDERR_CHARS]
        if monado_stderr_lines
        else None
    )
    standalone_stderr_raw = (
        "\n".join(standalone_stderr_lines)[:MAX_MONADO_STDERR_CHARS]
        if standalone_stderr_lines
        else None
    )
    return ParsedNativeConsole(
        fields=fields,
        ld_list_outputs=ld_outputs,
        failed_units=tuple(sorted(failed_units)),
        xr_monado_json_raw="\n".join(monado_json_lines) if monado_json_lines else None,
        xr_monado_stderr_raw=monado_stderr_raw,
        xr_driver_json_raw="\n".join(driver_json_lines) if driver_json_lines else None,
        xr_vit_json_raw="\n".join(vit_json_lines) if vit_json_lines else None,
        standalone_check_json_raw="\n".join(standalone_json_lines)
        if standalone_json_lines
        else None,
        standalone_check_stderr_raw=standalone_stderr_raw,
        dbus_list_names_raw="\n".join(dbus_list_lines) if dbus_list_lines else None,
        systemd_banner_seen=systemd_banner_seen,
        steamos_welcome_seen=steamos_welcome_seen,
        missing_machine_id_ro_logged=missing_machine_id_ro_logged,
        power_down_seen=power_down_seen,
        truncated=truncated,
    )


def evaluate_native_boot_console(
    console_text: str,
    *,
    truncated: bool = False,
    nonce: str,
    handshake_sent: bool,
    qemu_exit_code: int | None,
    timed_out: bool,
    ext4_sha256_before: str,
    ext4_sha256_after: str,
    ext4_size_before: int,
    ext4_size_after: int,
    profile_capabilities: dict[str, Any],
    expected_guest_digests: dict[str, str],
    ld_list_targets: tuple[str, ...],
    static_profile_gaps: tuple[dict[str, str], ...] = (),
    external_probe_digests: dict[str, str] | None = None,
    expect_external_xr_probe: bool = False,
    expect_external_driver_probe: bool = False,
    ephemeral_overlay: bool = False,
    vendor_default: bool = False,
    xr_diag_mod: ModuleType | None = None,
    driver_smoke_mod: ModuleType | None = None,
    gpt_root: bool = False,
    usb_root: bool = False,
) -> tuple[
    ParsedNativeConsole,
    dict[str, bool],
    tuple[str, ...],
    tuple[dict[str, str], ...],
    tuple[str, ...],
    dict[str, dict[str, Any]],
    dict[str, Any] | None,
    dict[str, Any] | None,
]:
    """Evaluate unmodified native filesystem boot console against strict invariants."""
    if type(usb_root) is not bool or (
        usb_root and (not ephemeral_overlay or not vendor_default or gpt_root)
    ):
        raise NativeBootError("USB requires the vendor whole-disk overlay")
    if type(gpt_root) is not bool:
        raise NativeBootError("GPT root selection must be a bool")
    if gpt_root and (
        ephemeral_overlay
        or expect_external_xr_probe
        or expect_external_driver_probe
        or profile_capabilities.get("has_standalone_session")
    ):
        raise NativeBootError("GPT root requires the strict native boot profile")

    parsed = parse_native_boot_console(console_text, truncated=truncated)
    f = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []
    observed_gaps: list[dict[str, str]] = [dict(g) for g in static_profile_gaps]

    def record(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    # 1. Bootstrap switch_root & genuine native systemd PID 1 (no test substitute)
    record(
        "bootstrap_switch_root_ran",
        f.get("FRICO_NATIVE_BOOTSTRAP_START") == "1"
        and f.get("FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT") == "1"
        and "FRICO_NATIVE_BOOTSTRAP_ERROR" not in f,
        f"start={f.get('FRICO_NATIVE_BOOTSTRAP_START')!r}, switch_root={f.get('FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT')!r}, err={f.get('FRICO_NATIVE_BOOTSTRAP_ERROR')!r}",
    )
    record(
        "native_systemd_pid1_from_disk",
        parsed.systemd_banner_seen
        and f.get("FRICO_NATIVE_PID1_COMM") == "systemd"
        and f.get("FRICO_NATIVE_PID1_EXE") == NATIVE_SYSTEMD_PATH
        and "257.7-2.2" in f.get("FRICO_NATIVE_SYSTEMCTL_VERSION", "")
        and bool(f.get("FRICO_NATIVE_SYSTEMD_INVOCATION_ID")),
        f"banner={parsed.systemd_banner_seen}, comm={f.get('FRICO_NATIVE_PID1_COMM')!r}, "
        f"exe={f.get('FRICO_NATIVE_PID1_EXE')!r}, ver={f.get('FRICO_NATIVE_SYSTEMCTL_VERSION')!r}",
    )

    if vendor_default:
        for key, expected in (
            ("BOOTSTRAP_INIT", "/sbin/init"),
            ("DEFAULT_TARGET", "graphical.target"),
            ("GRAPHICAL", "active"),
            ("MULTI_USER", "active"),
            ("UDEV", "active"),
            ("JOURNAL", "active"),
            ("DBUSBROKER", "active"),
            ("LOGIND", "active"),
        ):
            actual = f.get(f"FRICO_NATIVE_{key}")
            record(f"vendor_{key.lower()}", actual == expected, f"observed {actual!r}")

    # 2. Pinned PICO 4 kernel release & ARM64 4K ABI
    uname_r = f.get("FRICO_NATIVE_UNAME_R", "")
    proc_ver = f.get("FRICO_NATIVE_PROC_VERSION", "")
    record(
        "pinned_pico4_kernel_release",
        f.get("FRICO_NATIVE_UNAME_S") == "Linux"
        and f.get("FRICO_NATIVE_UNAME_M") == "aarch64"
        and uname_r == "7.2.0-pico4"
        and "7.2.0-pico4" in proc_ver
        and f.get("FRICO_NATIVE_PAGESIZE") == "4096"
        and f.get("FRICO_NATIVE_LONG_BIT") == "64"
        and f.get("FRICO_NATIVE_GLIBC_CONF", "").startswith("glibc 2.42"),
        f"uname={f.get('FRICO_NATIVE_UNAME_S')!r}/{uname_r!r}/{f.get('FRICO_NATIVE_UNAME_M')!r}, "
        f"pagesize={f.get('FRICO_NATIVE_PAGESIZE')!r}, glibc={f.get('FRICO_NATIVE_GLIBC_CONF')!r}",
    )

    # 3. Genuine Steam Frame OS identity & real GNU bash + coreutils (no BusyBox on /)
    record(
        "steamos_holo_identity",
        parsed.steamos_welcome_seen
        and f.get("FRICO_NATIVE_OS_ID") == "steamos"
        and f.get("FRICO_NATIVE_OS_CODENAME") == "holo"
        and f.get("FRICO_NATIVE_OS_RELEASE_LINK") == "../usr/lib/os-release",
        f"welcome={parsed.steamos_welcome_seen}, id={f.get('FRICO_NATIVE_OS_ID')!r}, "
        f"codename={f.get('FRICO_NATIVE_OS_CODENAME')!r}, link={f.get('FRICO_NATIVE_OS_RELEASE_LINK')!r}",
    )
    record(
        "real_gnu_bash_and_coreutils",
        "5.3.3" in f.get("FRICO_NATIVE_BASH_VERSION", "")
        and "GNU coreutils" in f.get("FRICO_NATIVE_COREUTILS_VERSION", ""),
        f"bash={f.get('FRICO_NATIVE_BASH_VERSION')!r}, coreutils={f.get('FRICO_NATIVE_COREUTILS_VERSION')!r}",
    )
    record(
        "guest_clean_no_vm_artifacts_on_root",
        f.get("FRICO_NATIVE_ROOT_CLEAN") == "1",
        f"clean={f.get('FRICO_NATIVE_ROOT_CLEAN')!r}, dirty={f.get('FRICO_NATIVE_ROOT_DIRTY_PATHS')!r}",
    )

    # 4. Root filesystem & ephemeral overlay / service checks
    if ephemeral_overlay:
        ov_checks, ov_failures, services = evaluate_ephemeral_overlay_services(
            parsed, profile_capabilities, usb_root=usb_root
        )
        if usb_root:
            from ._native_boot_services import usb_witness

            record(
                "usb_root",
                usb_witness(console_text, nonce),
                "Missing or conflicting USB root evidence",
            )
        checks.update(ov_checks)
        failures.extend(ov_failures)
        untested = [
            query["bus_name"]
            for query in services["system_dbus_service_queries"].values()
            if query["status"] == "untested"
        ]
        if untested:
            observed_gaps.append(
                {
                    "gap": "system_dbus_services_untested",
                    "detail": "No upstream policy and no verified owned system-bus name for: "
                    + ", ".join(untested),
                }
            )
    else:
        expected_device = "nvme0n1p2" if gpt_root else "nvme0n1"
        root_opts_tokens = [
            tok.strip()
            for tok in f.get("FRICO_NATIVE_ROOT_OPTS", "").split(",")
            if tok.strip()
        ]
        has_ro = "ro" in root_opts_tokens and "rw" not in root_opts_tokens
        has_noload = "norecovery" in root_opts_tokens or "noload" in root_opts_tokens
        # Legacy direct receipts prove the whole device through the sysfs block name.
        record(
            "direct_ro_nvme_ext4_root",
            f.get("FRICO_NATIVE_ROOT_FSTYPE") == "ext4"
            and (not gpt_root or f.get("FRICO_NATIVE_ROOT_SOURCE") == "/dev/nvme0n1p2")
            and f.get("FRICO_NATIVE_ROOT_BLOCK_DEV") == expected_device
            and has_ro
            and has_noload
            and f.get("FRICO_NATIVE_RUN_FSTYPE") == "tmpfs",
            f"expected=/dev/{expected_device}, source={f.get('FRICO_NATIVE_ROOT_SOURCE')!r}, "
            f"fstype={f.get('FRICO_NATIVE_ROOT_FSTYPE')!r}, blk={f.get('FRICO_NATIVE_ROOT_BLOCK_DEV')!r}, "
            f"opts={f.get('FRICO_NATIVE_ROOT_OPTS')!r}, run={f.get('FRICO_NATIVE_RUN_FSTYPE')!r}",
        )
        record(
            "ro_root_write_blocked",
            f.get("FRICO_NATIVE_ROOT_WRITE_RC", "0") not in ("", "0"),
            f"write_rc={f.get('FRICO_NATIVE_ROOT_WRITE_RC')!r} (expected nonzero EROFS)",
        )

    # 5. In-guest SHA-256 verification of key unmodified native files vs verified ext4 manifest
    digest_mismatches: list[str] = []
    field_by_rel = {rel: fld for rel, fld, _ in NATIVE_KEY_DIGEST_CHECKS}
    for rel, exp_sha in sorted(expected_guest_digests.items()):
        fld = field_by_rel.get(rel)
        if not fld:
            continue
        got_sha = f.get(fld, "")
        if got_sha != exp_sha:
            digest_mismatches.append(f"/{rel}({got_sha!r}!={exp_sha!r})")
    record(
        "native_file_digests_match_manifest",
        len(expected_guest_digests) > 0 and len(digest_mismatches) == 0,
        "; ".join(digest_mismatches) if digest_mismatches else "ok",
    )
    record(
        "target_openxr_active_symlink_preserved",
        f.get("FRICO_NATIVE_OPENXR_ACTIVE_LINK")
        == "/usr/share/openxr/1/openxr_monado.json",
        f"active_runtime_link={f.get('FRICO_NATIVE_OPENXR_ACTIVE_LINK')!r}",
    )

    # 6. Genuine systemd unit execution (positive + deliberate negative control)
    record(
        "native_systemd_ok_service",
        f.get("FRICO_NATIVE_OK_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_OK_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_OK_RESULT") == "success"
        and f.get("FRICO_NATIVE_OK_EXIT_STATUS") == "0",
        f"state={f.get('FRICO_NATIVE_OK_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_OK_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_OK_RESULT')!r}/{f.get('FRICO_NATIVE_OK_EXIT_STATUS')!r}",
    )
    record(
        "native_systemd_deliberate_fail_service",
        f.get("FRICO_NATIVE_FAIL_ACTIVE_STATE") == "failed"
        and f.get("FRICO_NATIVE_FAIL_SUB_STATE") == "failed"
        and f.get("FRICO_NATIVE_FAIL_RESULT") == "exit-code"
        and f.get("FRICO_NATIVE_FAIL_EXIT_STATUS") == "42",
        f"state={f.get('FRICO_NATIVE_FAIL_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_FAIL_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_FAIL_RESULT')!r}/{f.get('FRICO_NATIVE_FAIL_EXIT_STATUS')!r}",
    )

    # 7. Honest classification of systemd failed units (known profile gaps vs unexpected failures)
    if ephemeral_overlay:
        # Zero upstream systemd unit failures are masked in --ephemeral-overlay mode.
        allowed_known_gap_units: set[str] = {
            "frico-native-deliberate-fail.service",
        }
    else:
        allowed_known_gap_units = {
            "frico-native-deliberate-fail.service",
            "systemd-random-seed.service",  # strictly RO /var/lib/systemd
        }
        if not profile_capabilities.get("has_mount_binary"):
            allowed_known_gap_units.update(
                {
                    "dev-hugepages.mount",
                    "dev-mqueue.mount",
                    "sys-kernel-debug.mount",
                    "sys-kernel-tracing.mount",
                    "tmp.mount",
                }
            )
        if not profile_capabilities.get("has_ld_so_cache"):
            allowed_known_gap_units.add("ldconfig.service")

    unexpected_failed = tuple(
        sorted(
            u
            for u in parsed.failed_units
            if u not in allowed_known_gap_units
            and not (
                f.get("FRICO_VM_PROBE_MODE") == "force-fail"
                and u == "frico-native-probe.service"
            )
        )
    )
    record(
        "unexpected_failed_units_absent",
        len(unexpected_failed) == 0
        and (not ephemeral_overlay or f.get("FRICO_NATIVE_FAILED_UNITS_RC") == "0"),
        f"unexpected failed units: {list(unexpected_failed)}, "
        f"failed-unit list rc={f.get('FRICO_NATIVE_FAILED_UNITS_RC')!r}",
    )

    # Tighten automatically when a future profile ships an empty /etc/machine-id mountpoint
    if profile_capabilities.get("has_empty_machine_id_mountpoint"):
        record(
            "machine_id_ro_mountpoint_initialized",
            not parsed.missing_machine_id_ro_logged
            and f.get("FRICO_NATIVE_ETC_MACHINE_ID_PRESENT") == "1"
            and f.get("FRICO_NATIVE_ETC_MACHINE_ID_LEN") == "32",
            f"ro_err_logged={parsed.missing_machine_id_ro_logged}, present={f.get('FRICO_NATIVE_ETC_MACHINE_ID_PRESENT')!r}, len={f.get('FRICO_NATIVE_ETC_MACHINE_ID_LEN')!r}",
        )

    if parsed.missing_machine_id_ro_logged:
        observed_gaps.append(
            {
                "gap": "runtime_systemd_missing_machine_id_on_ro_etc",
                "detail": (
                    "Genuine systemd 257 logged 'Missing /etc/machine-id and /etc is mounted read-only'; "
                    "add an empty 0-byte /etc/machine-id regular file to system/base so systemd bind-mounts "
                    "a transient /run/machine-id cleanly on read-only boots."
                ),
            }
        )
    ro_failed_units = [
        u
        for u in parsed.failed_units
        if u != "frico-native-deliberate-fail.service" and u in allowed_known_gap_units
    ]
    if ro_failed_units:
        observed_gaps.append(
            {
                "gap": "runtime_ro_profile_failed_units",
                "detail": "Upstream units failed due to missing profile binaries/RO paths: "
                + ", ".join(ro_failed_units),
            }
        )

    # 8. Real native XR/userspace dynamic loader checks (LD_WARN=yes LD_BIND_NOW=yes ld.so --list, no activation)
    drv_mod = (
        driver_smoke_mod
        if driver_smoke_mod is not None
        else _import_frico_xr_driver_smoke()
    )
    ld_results: dict[str, dict[str, Any]] = {}
    ld_issues: list[str] = []
    for idx, target in enumerate(ld_list_targets):
        rc_val = f.get(f"FRICO_NATIVE_LD_RC_{idx}")
        out_s, err_s = parsed.ld_list_outputs.get(target, ("", ""))
        lp = drv_mod.parse_ld_list_output(out_s, err_s)
        ok_t = (
            rc_val == "0"
            and lp["resolved_count"] > 0
            and not lp["not_found"]
            and not lp["undefined_symbols"]
            and not lp["non_sysroot_paths"]
        )
        ld_results[target] = {
            "returncode": rc_val,
            "resolved_count": lp["resolved_count"],
            "not_found": lp["not_found"],
            "undefined_symbols": lp["undefined_symbols"][:5],
            "non_sysroot_paths": lp["non_sysroot_paths"],
            "ok": ok_t,
            "executed": False,
        }
        if not ok_t:
            ld_issues.append(
                f"{target}(rc={rc_val!r}, resolved={lp['resolved_count']}, nf={lp['not_found']}, "
                f"undef={len(lp['undefined_symbols'])}, non_sysroot={lp['non_sysroot_paths']})"
            )
    record(
        "native_xr_userspace_ld_list_clean",
        len(ld_list_targets) > 0 and len(ld_issues) == 0,
        "; ".join(ld_issues) if ld_issues else "ok",
    )

    # 8b. Verified standalone launcher offline check (ONLY when verified standalone pair is present)
    if profile_capabilities.get("has_standalone_session"):
        sc_ok, sc_issues, _ = evaluate_standalone_check_output(
            f.get("FRICO_NATIVE_STANDALONE_CHECK_RC"),
            parsed.standalone_check_json_raw,
            require_unprivileged_and_runtime_dir=ephemeral_overlay,
        )
        record(
            "standalone_helper_check_blocked",
            sc_ok,
            "; ".join(sc_issues) if sc_issues else "ok",
        )

    # 9. Optional external ephemeral real-ABI probes (strictly in /run tmpfs, ZERO mock runtime!)
    ext_monado_report: dict[str, Any] | None = None
    if expect_external_xr_probe:
        exp_xr_sha = (external_probe_digests or {}).get(
            "run/frico-native-check/bin/frico-xr-probe", ""
        )
        got_xr_sha = f.get("FRICO_NATIVE_EXT_XR_PROBE_SHA256", "")
        xr_diag = (
            xr_diag_mod if xr_diag_mod is not None else _import_frico_xr_monado_diag()
        )
        monado_json, monado_err = _try_parse_json_object(parsed.xr_monado_json_raw)
        monado_rc_raw = f.get("FRICO_VM_XR_MONADO_RC", "")
        try:
            monado_rc_int = int(monado_rc_raw)
        except ValueError:
            monado_rc_int = -1
        monado_issues: list[str] = []
        if not exp_xr_sha or got_xr_sha != exp_xr_sha:
            monado_issues.append(f"probe SHA mismatch ({got_xr_sha!r}!={exp_xr_sha!r})")
        if (
            f.get("FRICO_VM_XR_MONADO_SCOPE")
            != "client_abi_only_no_service_or_hardware"
        ):
            monado_issues.append(
                f"unexpected scope {f.get('FRICO_VM_XR_MONADO_SCOPE')!r}"
            )
        outcome_summary: dict[str, Any] = {}
        if monado_err is not None or monado_json is None:
            monado_issues.append(f"invalid JSON: {monado_err or 'missing'}")
        else:
            eval_ok, eval_errors, outcome_summary = xr_diag.evaluate_probe_outcome(
                "monado_active_runtime",
                monado_rc_int,
                monado_json,
                parsed.xr_monado_stderr_raw or "",
            )
            if not eval_ok:
                monado_issues.extend(eval_errors or ["real_monado_openxr_diag failed"])
        record(
            "external_monado_openxr_client_abi",
            len(monado_issues) == 0,
            "; ".join(monado_issues) if monado_issues else "ok",
        )
        exts_obj = (
            monado_json.get("extensions", {}) if isinstance(monado_json, dict) else {}
        )
        rt_obj = monado_json.get("runtime", {}) if isinstance(monado_json, dict) else {}
        ext_monado_report = {
            "scope": "client_abi_only_no_service_or_hardware",
            "probe_location": "/run/frico-native-check/bin/frico-xr-probe (ephemeral tmpfs, not on ext4)",
            "mock_runtime_present": False,
            "monado_service_started": False,
            "classification": outcome_summary.get("classification")
            if isinstance(outcome_summary, dict)
            else None,
            "exit_code": monado_rc_int,
            "extension_count": exts_obj.get("total_count")
            if isinstance(exts_obj, dict)
            else None,
            "enumerate_extensions_result": rt_obj.get("enumerate_extensions_result")
            if isinstance(rt_obj, dict)
            else None,
            "create_instance_result": rt_obj.get("create_instance_result")
            if isinstance(rt_obj, dict)
            else None,
            "live_instance_created": bool(rt_obj.get("available"))
            if isinstance(rt_obj, dict)
            else False,
        }

    ext_driver_report: dict[str, Any] | None = None
    if expect_external_driver_probe:
        drv_manifest = drv_mod.load_manifest()
        delta = drv_mod.load_service_basalt_delta()
        exp_drv_sha = (external_probe_digests or {}).get(
            "run/frico-native-check/bin/frico-driver-smoke", ""
        )
        got_drv_sha = f.get("FRICO_NATIVE_EXT_DRIVER_PROBE_SHA256", "")

        drv_json, drv_err = _try_parse_json_object(parsed.xr_driver_json_raw)
        drv_issues: list[str] = []
        if not exp_drv_sha or got_drv_sha != exp_drv_sha:
            drv_issues.append(f"probe SHA mismatch ({got_drv_sha!r}!={exp_drv_sha!r})")
        if f.get("FRICO_VM_XR_DRIVER_RC") != "0":
            drv_issues.append(f"rc={f.get('FRICO_VM_XR_DRIVER_RC')!r}")
        if drv_err is not None or drv_json is None:
            drv_issues.append(f"driver JSON invalid: {drv_err or 'missing'}")
        else:
            drv_issues.extend(
                drv_mod.validate_smoke_output(
                    drv_manifest, drv_json, allow_empty_mnt=True
                )
            )
            exp_ifaces = drv_manifest.expected_smoke_facts.get(
                "expected_interface_versions", []
            )
            got_ifaces = drv_json.get("reported_interface_versions")
            if not isinstance(got_ifaces, list) or len(got_ifaces) != len(exp_ifaces):
                drv_issues.append(
                    f"expected {len(exp_ifaces)} OpenVR interface versions"
                )
        record(
            "external_driver_monado_abi",
            len(drv_issues) == 0,
            "; ".join(drv_issues) if drv_issues else "ok",
        )

        vit_json, vit_err = _try_parse_json_object(parsed.xr_vit_json_raw)
        vit_issues: list[str] = []
        if f.get("FRICO_VM_XR_VIT_RC") != "0":
            vit_issues.append(f"rc={f.get('FRICO_VM_XR_VIT_RC')!r}")
        if vit_err is not None or vit_json is None:
            vit_issues.append(f"VIT JSON invalid: {vit_err or 'missing'}")
        else:
            vit_issues.extend(
                drv_mod.validate_vit_smoke_output(delta, vit_json, allow_empty_mnt=True)
            )
            exp_exp = delta.expected_linkage_facts.get("basalt", {}).get(
                "required_vit_exports", []
            )
            got_exp = vit_json.get("found_vit_exports")
            if not isinstance(got_exp, list) or len(got_exp) != len(exp_exp):
                vit_issues.append(f"expected {len(exp_exp)} Basalt VIT exports")
        record(
            "external_basalt_vit_smoke",
            len(vit_issues) == 0,
            "; ".join(vit_issues) if vit_issues else "ok",
        )

        ext_driver_report = {
            "scope": "abi_only_no_init_or_tracking",
            "probe_location": "/run/frico-native-check/bin/frico-driver-smoke (ephemeral tmpfs, not on ext4)",
            "driver_monado_abi": {
                "ok": bool(drv_json.get("ok")) if isinstance(drv_json, dict) else False,
                "init_called": drv_json.get("init_called")
                if isinstance(drv_json, dict)
                else None,
                "reported_interface_count": (
                    len(drv_json.get("reported_interface_versions") or [])
                    if isinstance(drv_json, dict)
                    else 0
                ),
                "unsupported_rc": drv_json.get("unsupported_rc")
                if isinstance(drv_json, dict)
                else None,
                "loaded_object_count": (
                    len(drv_json.get("loaded_objects") or [])
                    if isinstance(drv_json, dict)
                    else 0
                ),
            },
            "basalt_vit": {
                "ok": bool(vit_json.get("ok")) if isinstance(vit_json, dict) else False,
                "tracking_api_called": vit_json.get("tracking_api_called")
                if isinstance(vit_json, dict)
                else None,
                "vit_version": vit_json.get("vit_version")
                if isinstance(vit_json, dict)
                else None,
                "found_vit_export_count": (
                    len(vit_json.get("found_vit_exports") or [])
                    if isinstance(vit_json, dict)
                    else 0
                ),
                "loaded_object_count": (
                    len(vit_json.get("loaded_objects") or [])
                    if isinstance(vit_json, dict)
                    else 0
                ),
            },
        }

    # 10. Bidirectional serial handshake, guest probe result, clean shutdown, & ext4 byte-identity
    record(
        "serial_handshake_verified",
        handshake_sent and f.get("FRICO_VM_HANDSHAKE_PONG") == nonce,
        f"sent={handshake_sent}, pong={f.get('FRICO_VM_HANDSHAKE_PONG')!r}, expected={nonce!r}",
    )
    record(
        "guest_probe_result_pass",
        f.get("FRICO_VM_RESULT") == "PASS"
        and f.get("FRICO_NATIVE_PROBE_RAN") == "1"
        and f.get("FRICO_VM_FORCED_FAILURE") != "1",
        f"result={f.get('FRICO_VM_RESULT')!r}, ran={f.get('FRICO_NATIVE_PROBE_RAN')!r}, "
        f"forced_fail={f.get('FRICO_VM_FORCED_FAILURE')!r}",
    )
    record(
        "clean_systemd_poweroff",
        f.get("FRICO_NATIVE_REPORT_COMPLETE") == "1"
        and f.get("FRICO_NATIVE_SHUTDOWN_REQUEST") == "1"
        and parsed.power_down_seen,
        f"report={f.get('FRICO_NATIVE_REPORT_COMPLETE')!r}, shutdown={f.get('FRICO_NATIVE_SHUTDOWN_REQUEST')!r}, "
        f"power_down={parsed.power_down_seen}",
    )
    record(
        "qemu_clean_exit",
        (not timed_out) and qemu_exit_code == 0 and (not parsed.truncated),
        f"exit={qemu_exit_code}, timed_out={timed_out}, truncated={parsed.truncated}",
    )
    record(
        "native_ext4_byte_identical_after_boot",
        ext4_sha256_before == ext4_sha256_after and ext4_size_before == ext4_size_after,
        f"before={ext4_sha256_before} ({ext4_size_before}B), after={ext4_sha256_after} ({ext4_size_after}B)",
    )

    return (
        parsed,
        checks,
        tuple(failures),
        tuple(observed_gaps),
        unexpected_failed,
        ld_results,
        ext_monado_report,
        ext_driver_report,
    )
