# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Render transient systemd units and bounded Rust probe arguments."""

from __future__ import annotations

from ._native_boot_contract import (
    DSP_HELPER_REL,
    IDENTITY_REL,
    LOGIND_UNIT,
    NATIVE_BOOT_TARGET,
    NATIVE_KEY_DIGEST_CHECKS,
    NATIVE_LD_LIST_BASE_TARGETS,
    NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
    STANDALONE_HELPER_REL,
    STANDALONE_UNIT_REL,
    NativeBootError,
)

NATIVE_GUEST_PROBE_PATH = "/run/frico-native-check/probe"
NATIVE_GUEST_REPORT_PATH = "/run/frico-native-check/report"
NATIVE_GUEST_STANDALONE_CHECK_PATH = "/run/frico-native-check/standalone-unpriv"

_DIGEST_BIT_BY_REL: dict[str, int] = {
    rel: idx for idx, (rel, _, _) in enumerate(NATIVE_KEY_DIGEST_CHECKS)
}
_LD_TARGETS_ORDERED: tuple[str, ...] = (
    *NATIVE_LD_LIST_BASE_TARGETS,
    *NATIVE_LD_LIST_XR_EXTENDED_TARGETS,
)
_LD_BIT_BY_TARGET: dict[str, int] = {
    target: idx for idx, target in enumerate(_LD_TARGETS_ORDERED)
}


def build_native_probe_args(
    *,
    expected_digest_paths: tuple[str, ...] = (),
    ld_list_targets: tuple[str, ...] = (),
    has_xr_probe: bool = False,
    has_driver_probe: bool = False,
    has_standalone_session: bool = False,
    has_dsp_runtime_helper: bool = False,
    ephemeral_overlay: bool = False,
) -> list[str]:
    """Encode verified probe selections into fixed, bounded Rust probe arguments."""
    digest_mask = 0
    for rel in expected_digest_paths:
        bit = _DIGEST_BIT_BY_REL.get(rel)
        if bit is None:
            raise NativeBootError(f"Unknown native probe digest target: {rel!r}")
        if (
            rel in (STANDALONE_HELPER_REL, STANDALONE_UNIT_REL, IDENTITY_REL)
            and not has_standalone_session
        ):
            raise NativeBootError(
                f"Standalone digest target {rel!r} requires has_standalone_session=True"
            )
        if rel == DSP_HELPER_REL and not has_dsp_runtime_helper:
            raise NativeBootError(
                f"DSP digest target {rel!r} requires has_dsp_runtime_helper=True"
            )
        digest_mask |= 1 << bit

    ld_mask = 0
    last_bit = -1
    for target in ld_list_targets:
        bit = _LD_BIT_BY_TARGET.get(target)
        if bit is None:
            raise NativeBootError(f"Unknown native probe ld.so target: {target!r}")
        if bit <= last_bit:
            raise NativeBootError(
                f"Out-of-order or duplicate native probe ld.so target: {target!r}"
            )
        last_bit = bit
        ld_mask |= 1 << bit

    args = [
        "overlay" if ephemeral_overlay else "strict",
        f"--digests={digest_mask:04x}",
        f"--ld={ld_mask:03x}",
    ]
    if has_standalone_session:
        args.append("--standalone")
    if has_dsp_runtime_helper:
        args.append("--dsp")
    if has_xr_probe:
        args.append("--ext-xr")
    if has_driver_probe:
        args.append("--ext-driver")
    return args


def _render_ephemeral_systemd_units(
    *,
    ephemeral_overlay: bool = False,
    has_standalone_session: bool = False,
    has_dsp_runtime_helper: bool = False,
    has_xr_probe: bool = False,
    has_driver_probe: bool = False,
    expected_digest_paths: tuple[str, ...] = (),
    ld_list_targets: tuple[str, ...] = (),
    request_logind: bool = False,
    vendor_default: bool = False,
) -> dict[str, str]:
    target_wants = [
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
        "frico-native-probe.service",
        "frico-native-report.service",
    ]
    probe_after = [
        "basic.target",
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
    ]
    report_deps = [
        "frico-native-ok.service",
        "frico-native-deliberate-fail.service",
        "frico-native-probe.service",
    ]
    probe_args = build_native_probe_args(
        expected_digest_paths=expected_digest_paths,
        ld_list_targets=ld_list_targets,
        has_xr_probe=has_xr_probe,
        has_driver_probe=has_driver_probe,
        has_standalone_session=has_standalone_session,
        has_dsp_runtime_helper=has_dsp_runtime_helper,
        ephemeral_overlay=ephemeral_overlay,
    )
    report_args = ["overlay" if ephemeral_overlay else "strict"]
    if ephemeral_overlay:
        bus_units = ["dbus.socket", "dbus.service"]
        if request_logind:
            bus_units.append(LOGIND_UNIT)
            report_args.append("--logind")
        target_wants = bus_units + target_wants
        if vendor_default:
            # Observe the vendor transaction without pulling in the bus or logind.
            probe_after.append("graphical.target")
        else:
            probe_after.extend(bus_units)
            report_deps = bus_units + report_deps
        if has_standalone_session:
            target_wants.append("frico-native-standalone-unpriv.service")
            probe_after.append("frico-native-standalone-unpriv.service")
            report_deps.append("frico-native-standalone-unpriv.service")
            report_args.append("--standalone")

    units = {
        NATIVE_BOOT_TARGET: f"""# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Unmodified Native Filesystem Boot Check Target
Requires=basic.target
After=basic.target
Wants={" ".join(target_wants)}
AllowIsolate=yes
""",
        "frico-native-ok.service": """# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Native Systemd Success Control Service
After=basic.target
Before=frico-native-probe.service frico-native-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/true
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
        "frico-native-deliberate-fail.service": """# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Native Systemd Deliberate Failure Control Service
After=basic.target
Before=frico-native-probe.service frico-native-report.service

[Service]
Type=oneshot
ExecStart=/usr/bin/bash -c 'exit 42'
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
        "frico-native-probe.service": f"""# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Unmodified Native Userspace and XR Linkage Probe
After={" ".join(probe_after)}
Before=frico-native-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart={NATIVE_GUEST_PROBE_PATH} {" ".join(probe_args)}
StandardInput=tty
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
        "frico-native-report.service": f"""# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Native Systemd Report and Clean Poweroff
After={"graphical.target" if vendor_default else "basic.target"} {" ".join(report_deps)}
Wants={" ".join(report_deps)}
SuccessAction=poweroff
FailureAction=poweroff

[Service]
Type=oneshot
ExecStart={NATIVE_GUEST_REPORT_PATH} {" ".join(report_args)}
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
""",
    }
    if ephemeral_overlay and has_standalone_session:
        units[
            "frico-native-standalone-unpriv.service"
        ] = f"""# SPDX-License-Identifier: MIT
[Unit]
Description=Frico Ephemeral Unprivileged Standalone Preflight Check (DynamicUser, No Launch)
After=basic.target dbus.socket dbus.service frico-native-ok.service frico-native-deliberate-fail.service
Before=frico-native-probe.service frico-native-report.service

[Service]
Type=oneshot
RemainAfterExit=yes
DynamicUser=yes
RuntimeDirectory=frico-standalone-xdg
RuntimeDirectoryMode=0700
ExecStart={NATIVE_GUEST_STANDALONE_CHECK_PATH} check
StandardOutput=tty
StandardError=tty
TTYPath=/dev/console
"""
    if vendor_default:
        del units[NATIVE_BOOT_TARGET]
    return units
