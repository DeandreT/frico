# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Evaluate standalone and ephemeral system service evidence from native boot."""

from __future__ import annotations

import re
from typing import Any

from ._native_boot_contract import (
    LOGIND_UNIT,
    STANDALONE_HELPER_REL,
    SYSTEMD_BUS_NAMES,
    ParsedNativeConsole,
    _has_systemd_bus_policy,
)
from .runner import _try_parse_json_object


def evaluate_standalone_check_output(
    rc_raw: str | None,
    json_raw: str | None,
    *,
    require_unprivileged_and_runtime_dir: bool = False,
) -> tuple[bool, list[str], dict[str, Any]]:
    """Strictly evaluate in-guest ``pico4-monado-standalone --check --format json`` under QEMU.

    Requires exit code ``2`` with valid schema v1 JSON reporting ``ready: false`` and
    ``board_identity`` check ``ok: false`` (no launch/daemon/hardware access). Missing
    interpreter (rc 127), empty/garbage stdout, or malformed JSON fail closed.
    When ``require_unprivileged_and_runtime_dir=True`` (``--ephemeral-overlay`` mode),
    also requires ``ordinary_user`` and ``runtime_dir`` checks to report ``ok: true``.
    Emits only compact summary fields.
    """
    issues: list[str] = []
    if rc_raw != "2":
        issues.append(f"rc={rc_raw!r} (expected '2')")

    sc_json, sc_err = _try_parse_json_object(json_raw)
    board_id_ok: bool | None = None
    ordinary_user_ok: bool | None = None
    runtime_dir_ok: bool | None = None
    passed_count = 0
    failed_names: list[str] = []
    checks_total = 0

    if sc_err is not None or sc_json is None:
        issues.append(f"standalone --check JSON invalid: {sc_err or 'missing'}")
    else:
        sv = sc_json.get("schema_version")
        if type(sv) is not int or sv != 1:
            issues.append(f"unexpected schema_version={sv!r} (expected 1)")
        if sc_json.get("ready") is not False:
            issues.append(
                f"expected ready=false under QEMU, got {sc_json.get('ready')!r}"
            )
        if sc_json.get("proves_runtime_rendering_or_tracking") is not False:
            issues.append("proves_runtime_rendering_or_tracking must be false")
        if sc_json.get("proves_physical_thermal_or_battery_safety") is not False:
            issues.append("proves_physical_thermal_or_battery_safety must be false")
        if sc_json.get("exec_wrapper") != "/usr/libexec/pico4/monado-service":
            issues.append(f"unexpected exec_wrapper={sc_json.get('exec_wrapper')!r}")

        raw_checks = sc_json.get("checks")
        if not isinstance(raw_checks, list) or not raw_checks:
            issues.append("standalone --check JSON missing non-empty 'checks' list")
        else:
            checks_total = len(raw_checks)
            for idx, item in enumerate(raw_checks):
                if (
                    not isinstance(item, dict)
                    or not isinstance(item.get("check"), str)
                    or not item["check"]
                    or type(item.get("ok")) is not bool
                ):
                    issues.append(f"malformed checks[{idx}] entry")
                    continue
                cname = item["check"]
                cok = item["ok"]
                if cok:
                    passed_count += 1
                else:
                    failed_names.append(cname)
                if cname == "board_identity":
                    board_id_ok = cok
                elif cname == "ordinary_user":
                    ordinary_user_ok = cok
                elif cname == "runtime_dir":
                    runtime_dir_ok = cok
            if board_id_ok is not False:
                issues.append(
                    f"expected board_identity ok=false under QEMU, got {board_id_ok!r}"
                )
            if require_unprivileged_and_runtime_dir:
                if ordinary_user_ok is not True:
                    issues.append(
                        f"expected ordinary_user ok=true under DynamicUser, got {ordinary_user_ok!r}"
                    )
                if runtime_dir_ok is not True:
                    issues.append(
                        f"expected runtime_dir ok=true with private 0700 XDG_RUNTIME_DIR, got {runtime_dir_ok!r}"
                    )
            if not failed_names:
                issues.append(
                    "expected at least one failed preflight check consistent with ready=false"
                )

    summary = {
        "helper_path": "/" + STANDALONE_HELPER_REL,
        "returncode": rc_raw,
        "schema_version": sc_json.get("schema_version")
        if isinstance(sc_json, dict)
        else None,
        "ready": sc_json.get("ready") if isinstance(sc_json, dict) else None,
        "board_identity_ok": board_id_ok,
        "ordinary_user_ok": ordinary_user_ok,
        "runtime_dir_ok": runtime_dir_ok,
        "checks_total": checks_total,
        "checks_passed": passed_count,
        "checks_failed": len(failed_names),
        "failed_check_names": failed_names,
        "launched": False,
    }
    return len(issues) == 0, issues, summary


_DBUS_STRING_RE = re.compile(r'string\s+"([^"]+)"')


def parse_dbus_list_names(raw: str | None) -> dict[str, Any]:
    """Parse the guest's filtered ListNames reply (or a legacy raw reply)."""
    if not raw:
        return {
            "method_return": False,
            "well_known_names": (),
            "unique_connection_count": 0,
        }
    method_return = any(
        line.strip().startswith("method return") for line in raw.splitlines()
    )
    well_known: list[str] = []
    unique_count = 0
    for m in _DBUS_STRING_RE.finditer(raw):
        name = m.group(1).strip()
        if name.startswith(":"):
            unique_count += 1
        elif (
            name in ("org.freedesktop.DBus", *SYSTEMD_BUS_NAMES)
            and name not in well_known
        ):
            well_known.append(name)
    count = re.search(r"^unique connections: (\d{1,9})$", raw, re.MULTILINE)
    if count:
        unique_count = int(count.group(1))
    well_known.sort()
    return {
        "method_return": method_return,
        "well_known_names": tuple(well_known),
        "unique_connection_count": unique_count,
    }


def _parse_nonneg_int(raw: str | None) -> int:
    if raw is None:
        return -1
    try:
        val = int(raw.strip())
    except ValueError:
        return -1
    return val if val >= 0 else -1


def usb_witness(console: str, nonce: str) -> bool:
    lines = console.splitlines()
    start = "FRICO_NATIVE_USB_ROOT=FRICO-USB-ROOT-1 8:0 xhci_hcd usb-storage 08:06:50 removable ro"
    live = f"FRICO_NATIVE_USB_LIVE={nonce} 8:0 tmpfs"
    pong = f"FRICO_VM_HANDSHAKE_PONG={nonce}"
    switch = "FRICO_NATIVE_BOOTSTRAP_SWITCH_ROOT=1"
    end = "FRICO_VM_RESULT=PASS"
    return (
        [line for line in lines if "FRICO_NATIVE_USB_" in line] == [start, live]
        and all(lines.count(line) == 1 for line in (switch, pong, end))
        and lines.index(start)
        < lines.index(switch)
        < lines.index(pong)
        < lines.index(live)
        < lines.index(end)
        and all(
            console.count(f"FRICO_NATIVE_{field}=") == 1
            for field in (
                "LOWER_SOURCE",
                "LOWER_DEV_MAJMIN",
                "LOWER_BLOCK_DEV",
                "LOWER_FSTYPE",
                "LOWER_OPTS",
                "LOWER_WRITE_RC",
                "OVERLAY_UPPER_EMPTY",
                "OVERLAY_WRITE_RC",
                "ROOT_FSTYPE",
                "ROOT_OPTS",
            )
        )
    )


def evaluate_ephemeral_overlay_services(
    parsed: ParsedNativeConsole,
    profile_capabilities: dict[str, Any],
    *,
    usb_root: bool = False,
) -> tuple[dict[str, bool], list[str], dict[str, Any]]:
    """Evaluate --ephemeral-overlay mount invariants, real SteamOS system services, and D-Bus."""
    f = parsed.fields
    checks: dict[str, bool] = {}
    failures: list[str] = []

    def rec(name: str, ok: bool, detail: str) -> None:
        checks[name] = ok
        if not ok:
            failures.append(f"{name}: {detail}")

    root_opts_tokens = [
        tok.strip()
        for tok in f.get("FRICO_NATIVE_ROOT_OPTS", "").split(",")
        if tok.strip()
    ]
    lower_opts_tokens = [
        tok.strip()
        for tok in f.get("FRICO_NATIVE_LOWER_OPTS", "").split(",")
        if tok.strip()
    ]
    lower_has_ro = "ro" in lower_opts_tokens and "rw" not in lower_opts_tokens
    lower_has_noload = (
        "norecovery" in lower_opts_tokens or "noload" in lower_opts_tokens
    )
    overlay_rw = "rw" in root_opts_tokens

    rec(
        "ephemeral_overlay_and_lower_ro_ext4",
        f.get("FRICO_NATIVE_BOOTSTRAP_OVERLAY") == "1"
        and f.get("FRICO_NATIVE_OVERLAY_UPPER_EMPTY") == "1"
        and f.get("FRICO_NATIVE_ROOT_FSTYPE") == "overlay"
        and overlay_rw
        and f.get("FRICO_NATIVE_LOWER_FSTYPE") == "ext4"
        and f.get("FRICO_NATIVE_LOWER_BLOCK_DEV") == ("sda" if usb_root else "nvme0n1")
        and (
            not usb_root
            or (
                f.get("FRICO_NATIVE_LOWER_SOURCE") == "/dev/sda"
                and f.get("FRICO_NATIVE_LOWER_DEV_MAJMIN") == "8:0"
                and "ro" not in root_opts_tokens
                and "lowerdir=/run/frico-native-lower" in root_opts_tokens
                and "upperdir=/ephemeral-state/upper" in root_opts_tokens
                and "workdir=/ephemeral-state/work" in root_opts_tokens
            )
        )
        and lower_has_ro
        and lower_has_noload
        and f.get("FRICO_NATIVE_RUN_FSTYPE") == "tmpfs",
        f"overlay_boot={f.get('FRICO_NATIVE_BOOTSTRAP_OVERLAY')!r}, upper_empty={f.get('FRICO_NATIVE_OVERLAY_UPPER_EMPTY')!r}, "
        f"root={f.get('FRICO_NATIVE_ROOT_FSTYPE')!r}({f.get('FRICO_NATIVE_ROOT_OPTS')!r}), "
        f"lower={f.get('FRICO_NATIVE_LOWER_FSTYPE')!r}/{f.get('FRICO_NATIVE_LOWER_BLOCK_DEV')!r}({f.get('FRICO_NATIVE_LOWER_OPTS')!r}), "
        f"run={f.get('FRICO_NATIVE_RUN_FSTYPE')!r}",
    )
    lower_write_blocked = f.get("FRICO_NATIVE_LOWER_WRITE_RC", "0") not in ("", "0")
    rec(
        "lower_ro_disk_write_blocked",
        lower_write_blocked,
        f"lower_write_rc={f.get('FRICO_NATIVE_LOWER_WRITE_RC')!r} (expected nonzero EROFS)",
    )
    overlay_ram_writable = f.get("FRICO_NATIVE_OVERLAY_WRITE_RC") == "0"
    rec(
        "ephemeral_overlay_ram_writable",
        overlay_ram_writable,
        f"overlay_write_rc={f.get('FRICO_NATIVE_OVERLAY_WRITE_RC')!r} (expected '0')",
    )

    # Real upstream systemd services exercised on the empty RAM overlay
    sysusers_ok = (
        f.get("FRICO_NATIVE_SYSUSERS_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_SYSUSERS_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_SYSUSERS_RESULT") == "success"
        and f.get("FRICO_NATIVE_SYSUSERS_EXIT_STATUS") == "0"
        and f.get("FRICO_NATIVE_SYSUSERS_DBUS_PRESENT") == "1"
    )
    rec(
        "systemd_sysusers_active",
        sysusers_ok,
        f"state={f.get('FRICO_NATIVE_SYSUSERS_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_SYSUSERS_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_SYSUSERS_RESULT')!r}/{f.get('FRICO_NATIVE_SYSUSERS_EXIT_STATUS')!r}, "
        f"dbus_user={f.get('FRICO_NATIVE_SYSUSERS_DBUS_PRESENT')!r}",
    )

    ld_cache_bytes = _parse_nonneg_int(f.get("FRICO_NATIVE_LD_SO_CACHE_SIZE"))
    ldconfig_ok = (
        f.get("FRICO_NATIVE_LDCONFIG_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_LDCONFIG_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_LDCONFIG_RESULT") == "success"
        and f.get("FRICO_NATIVE_LDCONFIG_EXIT_STATUS") == "0"
        and ld_cache_bytes > 0
    )
    rec(
        "ldconfig_cache_generated",
        ldconfig_ok,
        f"state={f.get('FRICO_NATIVE_LDCONFIG_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_LDCONFIG_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_LDCONFIG_RESULT')!r}/{f.get('FRICO_NATIVE_LDCONFIG_EXIT_STATUS')!r}, "
        f"cache_bytes={ld_cache_bytes}",
    )

    rseed_bytes = _parse_nonneg_int(f.get("FRICO_NATIVE_RANDOM_SEED_SIZE"))
    random_seed_ok = (
        f.get("FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_RANDOMSEED_SUB_STATE") == "exited"
        and f.get("FRICO_NATIVE_RANDOMSEED_RESULT") == "success"
        and f.get("FRICO_NATIVE_RANDOMSEED_EXIT_STATUS") == "0"
        and rseed_bytes > 0
    )
    rec(
        "systemd_random_seed_active",
        random_seed_ok,
        f"state={f.get('FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_RANDOMSEED_SUB_STATE')!r}/"
        f"{f.get('FRICO_NATIVE_RANDOMSEED_RESULT')!r}/{f.get('FRICO_NATIVE_RANDOMSEED_EXIT_STATUS')!r}, "
        f"seed_bytes={rseed_bytes}",
    )

    dbus_parsed = parse_dbus_list_names(parsed.dbus_list_names_raw)
    well_known = dbus_parsed["well_known_names"]
    list_rc = f.get("FRICO_NATIVE_DBUS_LIST_NAMES_RC")
    list_ok = list_rc == "0" and dbus_parsed["method_return"]
    has_org_dbus = list_ok and "org.freedesktop.DBus" in well_known
    dbus_ok = (
        f.get("FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_DBUSSOCK_SUB_STATE") in ("running", "listening")
        and f.get("FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE") == "active"
        and f.get("FRICO_NATIVE_DBUSBROKER_SUB_STATE") == "running"
        and f.get("FRICO_NATIVE_DBUS_SOCKET_PRESENT") == "1"
        and has_org_dbus
    )
    rec(
        "system_dbus_method_verified",
        dbus_ok,
        f"sock={f.get('FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_DBUSSOCK_SUB_STATE')!r}, "
        f"broker={f.get('FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_DBUSBROKER_SUB_STATE')!r}, "
        f"socket_file={f.get('FRICO_NATIVE_DBUS_SOCKET_PRESENT')!r}, "
        f"list_rc={list_rc!r}, "
        f"method_return={dbus_parsed['method_return']}, names={list(well_known)}",
    )

    service_queries: dict[str, dict[str, Any]] = {}
    for service, prop in (("systemd1", "Architecture"), ("login1", "IdleHint")):
        name = f"org.freedesktop.{service}"
        policy_present = _has_systemd_bus_policy(profile_capabilities, name)
        name_present = list_ok and name in well_known
        query_rc = f.get(f"FRICO_NATIVE_{service.upper()}_QUERY_RC")
        reply_valid = f.get(f"FRICO_NATIVE_{service.upper()}_REPLY_VALID") == "1"
        verified = dbus_ok and name_present and query_rc == "0" and reply_valid
        status = "untested"
        if policy_present or name_present:
            status = "verified" if verified else "failed"
            rec(
                f"system_dbus_{service}_query_verified",
                verified,
                f"{name}.Manager.{prop}: name present={name_present}, "
                f"query rc={query_rc!r}, valid reply={reply_valid}",
            )
        service_queries[service] = {
            "bus_name": name,
            "bus_name_present": name_present,
            "policy_present": policy_present,
            "property": prop,
            "returncode": query_rc,
            "reply_valid": reply_valid,
            "status": status,
        }

    login1 = service_queries["login1"]
    logind_state = {
        "active_state": f.get("FRICO_NATIVE_LOGIND_ACTIVE_STATE"),
        "sub_state": f.get("FRICO_NATIVE_LOGIND_SUB_STATE"),
        "result": f.get("FRICO_NATIVE_LOGIND_RESULT"),
        "exit_status": f.get("FRICO_NATIVE_LOGIND_EXIT_STATUS"),
    }
    logind_healthy = (
        logind_state["active_state"] == "active"
        and logind_state["sub_state"] == "running"
        and logind_state["result"] == "success"
        and logind_state["exit_status"] == "0"
        and LOGIND_UNIT not in parsed.failed_units
    )
    if login1["status"] != "untested":
        rec("systemd_logind_healthy", logind_healthy, f"{LOGIND_UNIT}: {logind_state}")

    unpriv_sa_report: dict[str, Any] | None = None
    if profile_capabilities.get("has_standalone_session"):
        unpriv_ok = (
            f.get("FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE") == "active"
            and f.get("FRICO_NATIVE_UNPRIVSA_SUB_STATE") == "exited"
            and f.get("FRICO_NATIVE_UNPRIVSA_RESULT") == "success"
            and f.get("FRICO_NATIVE_UNPRIVSA_EXIT_STATUS") == "0"
            and f.get("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO") == "1"
            and f.get("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE") == "700"
            and f.get("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK") == "0"
        )
        rec(
            "unprivileged_standalone_service_ran",
            unpriv_ok,
            f"state={f.get('FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE')!r}/{f.get('FRICO_NATIVE_UNPRIVSA_SUB_STATE')!r}/"
            f"{f.get('FRICO_NATIVE_UNPRIVSA_RESULT')!r}/{f.get('FRICO_NATIVE_UNPRIVSA_EXIT_STATUS')!r}, "
            f"euid_nonzero={f.get('FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO')!r}, "
            f"xdg_mode={f.get('FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE')!r}, "
            f"xdg_symlink={f.get('FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK')!r}",
        )
        unpriv_sa_report = {
            "service": "frico-native-standalone-unpriv.service",
            "dynamic_user": True,
            "active_state": f.get("FRICO_NATIVE_UNPRIVSA_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_UNPRIVSA_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_UNPRIVSA_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_UNPRIVSA_EXIT_STATUS"),
            "euid_nonzero": f.get("FRICO_NATIVE_STANDALONE_UNPRIV_EUID_NONZERO") == "1",
            "xdg_runtime_mode": f.get("FRICO_NATIVE_STANDALONE_UNPRIV_XDG_MODE"),
            "xdg_runtime_is_symlink": f.get(
                "FRICO_NATIVE_STANDALONE_UNPRIV_XDG_IS_SYMLINK"
            )
            == "1",
        }

    summary: dict[str, Any] = {
        "overlay_mode": "empty_ram_tmpfs_upper_over_ro_usb_bot_ext4"
        if usb_root
        else "empty_ram_tmpfs_upper_over_ro_nvme_ext4",
        "upper_started_empty": f.get("FRICO_NATIVE_OVERLAY_UPPER_EMPTY") == "1",
        "overlay_ram_writable": overlay_ram_writable,
        "lower_mount": {
            "path": "/run/frico-native-lower",
            "fstype": f.get("FRICO_NATIVE_LOWER_FSTYPE"),
            "block_dev": f.get("FRICO_NATIVE_LOWER_BLOCK_DEV"),
            "opts": f.get("FRICO_NATIVE_LOWER_OPTS"),
            "write_blocked": lower_write_blocked,
        },
        "systemd_sysusers": {
            "active_state": f.get("FRICO_NATIVE_SYSUSERS_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_SYSUSERS_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_SYSUSERS_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_SYSUSERS_EXIT_STATUS"),
            "dbus_user_present": f.get("FRICO_NATIVE_SYSUSERS_DBUS_PRESENT") == "1",
        },
        "ldconfig": {
            "active_state": f.get("FRICO_NATIVE_LDCONFIG_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_LDCONFIG_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_LDCONFIG_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_LDCONFIG_EXIT_STATUS"),
            "ld_so_cache_bytes": max(ld_cache_bytes, 0),
        },
        "systemd_random_seed": {
            "active_state": f.get("FRICO_NATIVE_RANDOMSEED_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_RANDOMSEED_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_RANDOMSEED_RESULT"),
            "exit_status": f.get("FRICO_NATIVE_RANDOMSEED_EXIT_STATUS"),
            "random_seed_bytes": max(rseed_bytes, 0),
        },
        "dbus_socket": {
            "active_state": f.get("FRICO_NATIVE_DBUSSOCK_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_DBUSSOCK_SUB_STATE"),
            "socket_present": f.get("FRICO_NATIVE_DBUS_SOCKET_PRESENT") == "1",
        },
        "dbus_broker": {
            "active_state": f.get("FRICO_NATIVE_DBUSBROKER_ACTIVE_STATE"),
            "sub_state": f.get("FRICO_NATIVE_DBUSBROKER_SUB_STATE"),
            "result": f.get("FRICO_NATIVE_DBUSBROKER_RESULT"),
        },
        "dbus_list_names": {
            "returncode": list_rc,
            "method_return": dbus_parsed["method_return"],
            "well_known_names": list(well_known),
            "unique_connection_count": dbus_parsed["unique_connection_count"],
            "has_org_freedesktop_dbus": has_org_dbus,
            "has_org_freedesktop_systemd1": service_queries["systemd1"][
                "bus_name_present"
            ],
            "has_org_freedesktop_login1": login1["bus_name_present"],
        },
        "systemd_logind": {
            **logind_state,
            "healthy": logind_healthy,
            "requested_by_target": login1["policy_present"],
            "dbus_policy_present": login1["policy_present"],
        },
        "systemd1_bus_name_present": service_queries["systemd1"]["bus_name_present"],
        "login1_bus_name_present": login1["bus_name_present"],
        "systemd_dbus_policies_present": bool(
            profile_capabilities.get("has_systemd_dbus_policies")
        ),
        "system_dbus_service_queries": service_queries,
        "unprivileged_standalone_service": unpriv_sa_report,
    }
    return checks, failures, summary
