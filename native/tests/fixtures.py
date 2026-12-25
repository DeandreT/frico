# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Original MIT synthetic fixtures for offline ``frico_native`` tests.

All fixtures live strictly outside ``target/``, never execute any supplied or
base binaries, never touch real user homes or host OS trees, and rely solely
on the Python standard library + optional system ``dtc``/``zstd``.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys
from typing import Any

from frico_native._imports import (
    import_frico_target,
    import_system_audio,
    import_system_network,
    import_system_power,
    repo_root,
)
from frico_native.pins import KernelPinSpec

try:
    from _fixture_builders import (
        build_synthetic_arch_pkg,
        build_synthetic_kernel_dir,
        build_synthetic_target_pkg_dir,
        compile_board_model_dtb,
        load_xr_contract_blobs,
        make_minimal_elf64,
        make_synthetic_arm64_image_gz,
        populate_minimal_steamframe_base,
        render_resolved_pico4_config,
    )
except ModuleNotFoundError:
    _tests_dir = str(Path(__file__).resolve().parent)
    _added_tests_dir = _tests_dir not in sys.path
    if _added_tests_dir:
        sys.path.insert(0, _tests_dir)
    try:
        from _fixture_builders import (
            build_synthetic_arch_pkg,
            build_synthetic_kernel_dir,
            build_synthetic_target_pkg_dir,
            compile_board_model_dtb,
            load_xr_contract_blobs,
            make_minimal_elf64,
            make_synthetic_arm64_image_gz,
            populate_minimal_steamframe_base,
            render_resolved_pico4_config,
        )
    finally:
        if _added_tests_dir and _tests_dir in sys.path:
            sys.path.remove(_tests_dir)

__all__ = [
    "build_complete_integration_kernel_dir",
    "build_full_integration_target_pkg_dir",
    "build_synthetic_arch_pkg",
    "build_synthetic_kernel_dir",
    "build_synthetic_target_pkg_dir",
    "compile_board_model_dtb",
    "load_xr_contract_blobs",
    "make_minimal_elf64",
    "make_synthetic_arm64_image_gz",
    "populate_full_pico4_runtime_base",
    "populate_minimal_steamframe_base",
    "render_resolved_pico4_config",
    "write_complete_pico4_dts",
]


def write_complete_pico4_dts(
    dest_path: Path,
    *,
    drop_jeita: bool = False,
    drop_qca_bt: bool = False,
) -> Path:
    """Create a synthetic MIT PICO 4 DTS satisfying board, power/thermal, and QCA6390 checks."""
    power_mod = import_system_power()
    base_dts = (
        repo_root() / "board" / "tests" / "fixtures" / "pico4_linux72_model.dts"
    ).read_text(encoding="utf-8")
    if drop_qca_bt:
        base_dts = base_dts.replace(
            'bt-uart6 {\n\t\t\tcompatible = "qcom,qca6390-bt";\n\t\t\tstatus = "okay";\n\t\t};',
            "",
        )

    tz_blocks: list[str] = []
    for z in power_mod.UPSTREAM_EXPECTED_MAINLINE_FAN_ZONES:
        tz_blocks.append(
            f"""
        {z} {{
            trips {{
                trip-point0 {{ temperature = <90000>; type = "passive"; }};
                cpu-crit {{ temperature = <110000>; type = "critical"; }};
            }};
        }};"""
        )
    for idx, z in enumerate(power_mod.UPSTREAM_STEP_THROTTLE_ZONES):
        lbl = f"trip_step_{idx}"
        tz_blocks.append(
            f"""
        {z} {{
            trips {{
                {lbl}: trip-step {{ temperature = <100000>; type = "passive"; }};
            }};
            cooling-maps {{
                map-step {{ trip = <&{lbl}>; }};
            }};
        }};"""
        )
    for z in power_mod.UPSTREAM_EXPECTED_PMIC_ZONES:
        tz_blocks.append(
            f"""
        {z} {{
            trips {{
                trip0 {{ temperature = <95000>; type = "passive"; }};
                trip1 {{ temperature = <115000>; type = "hot"; }};
                trip2 {{ temperature = <145000>; type = "critical"; }};
            }};
        }};"""
        )

    batt_props = [
        'compatible = "pico,phoenix-pm8150b-battery";',
        "reg = <0x4000>, <0x1000>, <0x1300>, <0x4300>;",
        "qcom,jeita-hard-thresholds = <0x58cd 0x1c22>;",
        "qcom,jeita-soft-thresholds = <0x4ccc 0x20b8>;",
        "qcom,jeita-soft-hys-thresholds = <0x48d4 0x23c0>;",
        "qcom,jeita-fv-ranges = <0 100 4400000>, <101 200 4400000>, <201 450 4400000>, <451 500 4200000>;",
        "qcom,jeita-soft-fv-uv = <4400000 4200000>;",
        "pico,float-voltage-max-uv = <4350000>;",
        "qcom,chg-term-src = <1>;",
        "qcom,chg-term-current-ma = <(-200)>;",
        "qcom,auto-recharge-soc = <98>;",
        'status = "okay";',
    ]
    if drop_jeita:
        batt_props = [p for p in batt_props if not p.startswith("qcom,jeita-")]

    old_batt = '\t\tbattery-pm8150b {\n\t\t\tcompatible = "pico,phoenix-pm8150b-battery";\n\t\t\tstatus = "okay";\n\t\t};'
    new_batt = (
        "\t\tbattery@4000 {\n\t\t\t"
        + "\n\t\t\t".join(batt_props)
        + "\n\t\t};\n"
        + "\t\ttypec@1500 {\n"
        + '\t\t\tcompatible = "qcom,pm8150b-typec";\n'
        + '\t\t\tstatus = "okay";\n'
        + "\t\t\tconnector {\n"
        + '\t\t\t\tcompatible = "usb-c-connector";\n'
        + "\t\t\t\tcapabilities {\n"
        + "\t\t\t\t\tcaps-0 { op-sink-microwatt = <15000000>; };\n"
        + "\t\t\t\t\tcaps-1 { op-sink-microwatt = <15000000>; };\n"
        + "\t\t\t\t};\n"
        + "\t\t\t};\n"
        + "\t\t};"
    )
    assert old_batt in base_dts, "Expected battery-pm8150b node in board fixture DTS"
    extended = base_dts.replace(old_batt, new_batt, 1)

    tz_section = f"\n\tthermal-zones {{{''.join(tz_blocks)}\n\t}};\n"
    idx = extended.rfind("};")
    assert idx != -1
    extended = extended[:idx] + tz_section + extended[idx:]
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    dest_path.write_text(extended, encoding="utf-8")
    return dest_path


def build_complete_integration_kernel_dir(
    kernel_dir: Path,
    *,
    image_filename: str = "Image.gz",
    config_overrides: dict[str, str | None] | None = None,
    drop_jeita: bool = False,
    drop_qca_bt: bool = False,
) -> KernelPinSpec:
    """Create a synthetic kernel dir passing board, Steam Frame, power/thermal, and QCA6390 checks."""
    power_mod = import_system_power()
    net_mod = import_system_network()
    dts_path = kernel_dir.parent / f"_synth_{kernel_dir.name}.dts"
    write_complete_pico4_dts(dts_path, drop_jeita=drop_jeita, drop_qca_bt=drop_qca_bt)

    merged_overrides: dict[str, str | None] = {
        "CONFIG_THERMAL_EMERGENCY_POWEROFF_DELAY_MS": "30000",
        "CONFIG_CPU_FREQ_DEFAULT_GOV_PERFORMANCE": "y",
        "CONFIG_SENSORS_PWM_FAN": "y",
    }
    for syms in power_mod.REQUIRED_KERNEL_KCONFIGS.values():
        for sym in syms:
            merged_overrides[sym] = "y"
    for sym in net_mod.REQUIRED_QCA6390_KCONFIGS:
        merged_overrides[sym] = "y"
    if config_overrides:
        merged_overrides.update(config_overrides)

    return build_synthetic_kernel_dir(
        kernel_dir,
        image_filename=image_filename,
        dts_source=dts_path,
        config_overrides=merged_overrides,
    )


def build_full_integration_target_pkg_dir(
    pkg_dir: Path,
    *,
    include_power: bool = True,
    include_wifi_files: bool = True,
    include_audio_pkg: bool = True,
    include_audio_configs: bool = True,
    include_camera_exclusion: bool = True,
) -> tuple[list[Any], Path, str, bytes]:
    """Create synthetic curated FOSS packages exercising standalone session, Wi-Fi, and audio opt-ins."""
    target_catalog, _, _ = import_frico_target()
    PackageSelection = target_catalog.PackageSelection
    blobs = load_xr_contract_blobs()

    p_monado, sha_monado = build_synthetic_arch_pkg(
        pkg_dir / "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst",
        pkgname="pico4-monado",
        pkgver="25.1.0-41",
        arch="aarch64",
        licenses=["BSL-1.0"],
        entries=[
            {
                "name": "etc/openxr/1/active_runtime.json",
                "kind": "symlink",
                "target": "/usr/share/openxr/1/openxr_monado.json",
            },
            {
                "name": "usr/share/openxr/1/openxr_monado.json",
                "kind": "file",
                "data": blobs["openxr_manifest"],
            },
            {
                "name": "usr/bin/monado-service",
                "kind": "file",
                "data": make_minimal_elf64(extra=b"MONADO-SVC"),
                "mode": 0o755,
            },
            {
                "name": "usr/lib/libopenxr_monado.so",
                "kind": "file",
                "data": make_minimal_elf64(extra=b"OPENXR-SO"),
                "mode": 0o755,
            },
            {
                "name": "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                "kind": "file",
                "data": make_minimal_elf64(extra=b"DRV-MONADO"),
                "mode": 0o755,
            },
            {
                "name": "usr/share/steamvr-monado/driver.vrdrivermanifest",
                "kind": "file",
                "data": blobs["driver_manifest"],
            },
            {
                "name": "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
                "kind": "symlink",
                "target": "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
            },
            {
                "name": "usr/share/steamvr-monado/resources/input/pico4_controller_profile.json",
                "kind": "file",
                "data": blobs["profile"],
            },
            {
                "name": "usr/share/steamvr-monado/resources/input/pico4_vrcompositor_bindings.json",
                "kind": "file",
                "data": blobs["bindings"],
            },
            {
                "name": "usr/share/steamvr-monado/resources/input/pico4_vrlink_bindings.json",
                "kind": "file",
                "data": blobs["bindings"],
            },
            {
                "name": "usr/share/steamvr-monado/resources/input/pico4_hmd_profile.json",
                "kind": "file",
                "data": blobs["hmd_profile"],
            },
            {
                "name": "usr/share/steamvr-monado/resources/input/pico4_hmd_vrcompositor_bindings.json",
                "kind": "file",
                "data": blobs["hmd_bindings"],
            },
            {
                "name": "usr/share/licenses/pico4-monado/BSL-1.0.txt",
                "kind": "file",
                "data": b"Boost Software License 1.0\n",
            },
            {
                "name": "usr/lib/systemd/system/pico4-monado.service",
                "kind": "file",
                "data": b"[Unit]\nDescription=Omit\n",
            },
        ],
    )
    p_session, sha_session = build_synthetic_arch_pkg(
        pkg_dir / "pico4-session-2026.12.7-1-any.pkg.tar.zst",
        pkgname="pico4-session",
        pkgver="2026.12.7-1",
        arch="any",
        licenses=["Unlicense"],
        entries=[
            {
                "name": "usr/share/pico4/openvrpaths.vrpath",
                "kind": "file",
                "data": blobs["openvrpaths"],
            },
            {
                "name": "usr/share/pico4/steamvr.vrsettings",
                "kind": "file",
                "data": blobs["vrsettings"],
            },
            {
                "name": "usr/share/pico4/frame-controller-remapping.json",
                "kind": "file",
                "data": blobs["remapping"],
            },
            {
                "name": "usr/bin/displays_turn_off_drm_master",
                "kind": "file",
                "data": b"#!/bin/sh\nexit 0\n",
                "mode": 0o755,
            },
            {
                "name": "usr/libexec/pico4/monado-service",
                "kind": "file",
                "data": b'#!/bin/sh\nexec /usr/bin/monado-service "$@"\n',
                "mode": 0o755,
            },
        ],
    )
    p_basalt, sha_basalt = build_synthetic_arch_pkg(
        pkg_dir / "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst",
        pkgname="pico4-basalt",
        pkgver="2.0.1-3",
        arch="aarch64",
        licenses=["BSD-3-Clause"],
        entries=[
            {
                "name": "usr/lib/libbasalt.so.2.0.1",
                "kind": "file",
                "data": make_minimal_elf64(extra=b"BASALT-201"),
                "mode": 0o755,
            },
            {
                "name": "usr/lib/libbasalt.so.2",
                "kind": "symlink",
                "target": "libbasalt.so.2.0.1",
            },
            {
                "name": "usr/lib/libbasalt.so",
                "kind": "symlink",
                "target": "libbasalt.so.2",
            },
            {
                "name": "usr/share/pico4-basalt/pico4-vio.json",
                "kind": "file",
                "data": b'{"config":{"optical_flow_type":"frame_to_frame"}}\n',
            },
        ],
    )

    base_entries: list[dict[str, Any]] = [
        {
            "name": "etc/iwd/main.conf",
            "kind": "file",
            "data": b"[DriverQuirks]\nDefaultInterface=ath11k_pci\n",
        },
        {
            "name": "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
            "kind": "file",
            "data": b"[zram0]\ncompression-algorithm = zstd\n",
        },
        {
            "name": "usr/local/bin/vrdevice_path",
            "kind": "file",
            "data": b"#!/bin/sh\necho /dev/video32\n",
            "mode": 0o755,
        },
    ]
    base_allow = [
        "etc/iwd/main.conf",
        "usr/lib/systemd/zram-generator.conf.d/50-pico4.conf",
        "usr/local/bin/vrdevice_path",
    ]
    if include_wifi_files:
        base_entries.extend(
            [
                {
                    "name": "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
                    "kind": "file",
                    "data": b"[connection]\nwifi.cloned-mac-address=preserve\n",
                },
                {
                    "name": "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
                    "kind": "file",
                    "data": b"[device]\nwifi.iwd.autoconnect=false\n",
                },
                {
                    "name": "usr/lib/systemd/network/10-pico4-wlan.link",
                    "kind": "file",
                    "data": b"[Match]\nOriginalName=wlan0\n\n[Link]\nNamePolicy=\nMACAddressPolicy=none\n",
                },
            ]
        )
        base_allow.extend(
            [
                "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
                "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
                "usr/lib/systemd/network/10-pico4-wlan.link",
            ]
        )
    p_base, sha_base = build_synthetic_arch_pkg(
        pkg_dir / "pico4-base-2026.12.4-1-any.pkg.tar.zst",
        pkgname="pico4-base",
        pkgver="2026.12.4-1",
        arch="any",
        licenses=["Unlicense"],
        entries=base_entries,
    )

    sums_lines = [
        f"{sha_monado}  {p_monado.name}",
        f"{sha_session}  {p_session.name}",
        f"{sha_basalt}  {p_basalt.name}",
        f"{sha_base}  {p_base.name}",
    ]
    selections = [
        PackageSelection(
            pkgname="pico4-monado",
            filename=p_monado.name,
            sha256=sha_monado,
            repo_layer="overpressure-phoenix",
            arch="aarch64",
            upstream_license="BSL-1.0",
            subsystem="xr",
            purpose="Synthetic Monado XR",
            allow_exact=(
                "etc/openxr/1/active_runtime.json",
                "usr/share/openxr/1/openxr_monado.json",
                "usr/bin/monado-service",
                "usr/lib/libopenxr_monado.so",
                "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
                "usr/share/steamvr-monado/driver.vrdrivermanifest",
                "usr/share/licenses/pico4-monado/BSL-1.0.txt",
            ),
            allow_prefixes=("usr/share/steamvr-monado/resources/",),
            required_paths=(
                "etc/openxr/1/active_runtime.json",
                "usr/bin/monado-service",
            ),
        ),
        PackageSelection(
            pkgname="pico4-session",
            filename=p_session.name,
            sha256=sha_session,
            repo_layer="overpressure-phoenix",
            arch="any",
            upstream_license="Unlicense",
            subsystem="session-config",
            purpose="Synthetic Session profiles",
            allow_exact=(
                "usr/share/pico4/openvrpaths.vrpath",
                "usr/share/pico4/steamvr.vrsettings",
                "usr/share/pico4/frame-controller-remapping.json",
                "usr/bin/displays_turn_off_drm_master",
                "usr/libexec/pico4/monado-service",
            ),
            required_paths=(
                "usr/share/pico4/openvrpaths.vrpath",
                "usr/share/pico4/steamvr.vrsettings",
                "usr/libexec/pico4/monado-service",
            ),
        ),
        PackageSelection(
            pkgname="pico4-basalt",
            filename=p_basalt.name,
            sha256=sha_basalt,
            repo_layer="overpressure-phoenix",
            arch="aarch64",
            upstream_license="BSD-3-Clause",
            subsystem="xr-slam",
            purpose="Synthetic Basalt SLAM library",
            allow_exact=(
                "usr/lib/libbasalt.so",
                "usr/lib/libbasalt.so.2",
                "usr/lib/libbasalt.so.2.0.1",
                "usr/share/pico4-basalt/pico4-vio.json",
            ),
            required_paths=(
                "usr/lib/libbasalt.so",
                "usr/share/pico4-basalt/pico4-vio.json",
            ),
        ),
        PackageSelection(
            pkgname="pico4-base",
            filename=p_base.name,
            sha256=sha_base,
            repo_layer="overpressure-phoenix",
            arch="any",
            upstream_license="Unlicense",
            subsystem="network-base",
            purpose="Synthetic Base network/zram config",
            allow_exact=tuple(base_allow),
            required_paths=("etc/iwd/main.conf",),
        ),
    ]

    if include_power:
        p_power, sha_power = build_synthetic_arch_pkg(
            pkg_dir / "pico4-power-2026.12.4-1-any.pkg.tar.zst",
            pkgname="pico4-power",
            pkgver="2026.12.4-1",
            arch="any",
            licenses=["Unlicense"],
            entries=[
                {
                    "name": "usr/bin/pico4-fan",
                    "kind": "file",
                    "data": b"#!/usr/bin/env python3\n# synth fan\n",
                    "mode": 0o755,
                },
                {
                    "name": "usr/libexec/pico4/battery-guard",
                    "kind": "file",
                    "data": b"#!/usr/bin/env python3\n# synth batt\n",
                    "mode": 0o755,
                },
                {
                    "name": "usr/libexec/pico4/powerkey",
                    "kind": "file",
                    "data": b"#!/usr/bin/env python3\n# synth pkey\n",
                    "mode": 0o755,
                },
                {
                    "name": "usr/libexec/pico4/status-led",
                    "kind": "file",
                    "data": b"#!/usr/bin/env python3\n# synth led\n",
                    "mode": 0o755,
                },
                # Privileged files that frico_target curation must omit:
                {
                    "name": "usr/lib/systemd/system/pico4-fan.service",
                    "kind": "file",
                    "data": b"[Unit]\nDescription=Omit\n",
                },
                {
                    "name": "usr/lib/systemd/logind.conf.d/50-pico4-power-key.conf",
                    "kind": "file",
                    "data": b"[Login]\nHandlePowerKey=ignore\n",
                },
            ],
        )
        sums_lines.append(f"{sha_power}  {p_power.name}")
        selections.append(
            PackageSelection(
                pkgname="pico4-power",
                filename=p_power.name,
                sha256=sha_power,
                repo_layer="overpressure-phoenix",
                arch="any",
                upstream_license="Unlicense",
                subsystem="power",
                purpose="Synthetic Power helpers",
                allow_exact=(
                    "usr/bin/pico4-fan",
                    "usr/libexec/pico4/battery-guard",
                    "usr/libexec/pico4/powerkey",
                    "usr/libexec/pico4/status-led",
                ),
                required_paths=("usr/bin/pico4-fan", "usr/libexec/pico4/battery-guard"),
            )
        )

    patched_spa_bytes = make_minimal_elf64(extra=b"PATCHED-OVERPRESSURE-SPA-ALSA-168")
    if include_audio_pkg:
        p_spa, sha_spa = build_synthetic_arch_pkg(
            pkg_dir / "overpressure-spa-alsa-1.6.8-1-aarch64.pkg.tar.zst",
            pkgname="overpressure-spa-alsa",
            pkgver="1.6.8-1",
            arch="aarch64",
            licenses=["LGPL-2.1-or-later"],
            entries=[
                {
                    "name": "usr/lib/overpressure-spa-alsa/libspa-alsa.so",
                    "kind": "file",
                    "data": patched_spa_bytes,
                    "mode": 0o755,
                },
                {
                    "name": "usr/share/libalpm/hooks/overpressure-spa-alsa.hook",
                    "kind": "file",
                    "data": b"[Trigger]\nOperation=Install\n",
                },
            ],
        )
        sums_lines.append(f"{sha_spa}  {p_spa.name}")
        selections.append(
            PackageSelection(
                pkgname="overpressure-spa-alsa",
                filename=p_spa.name,
                sha256=sha_spa,
                repo_layer="overpressure-phoenix",
                arch="aarch64",
                upstream_license="LGPL-2.1-or-later",
                subsystem="audio",
                purpose="Synthetic patched SPA-ALSA 1.6.8 plugin",
                allow_exact=("usr/lib/overpressure-spa-alsa/libspa-alsa.so",),
                required_paths=("usr/lib/overpressure-spa-alsa/libspa-alsa.so",),
            )
        )

    if include_audio_configs:
        p_aud, sha_aud = build_synthetic_arch_pkg(
            pkg_dir / "pico4-audio-2026.12.10-1-any.pkg.tar.zst",
            pkgname="pico4-audio",
            pkgver="2026.12.10-1",
            arch="any",
            licenses=["Unlicense"],
            entries=[
                {
                    "name": "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
                    "kind": "file",
                    "data": b"context.properties = { default.clock.min-quantum = 1024 }\n",
                },
                {
                    "name": "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
                    "kind": "file",
                    "data": b"monitor.alsa.rules = [ ]\n",
                },
                {
                    "name": "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
                    "kind": "file",
                    "data": b"Syntax 4\n",
                },
                {
                    "name": "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
                    "kind": "file",
                    "data": b"SectionVerb { }\n",
                },
            ],
        )
        sums_lines.append(f"{sha_aud}  {p_aud.name}")
        selections.append(
            PackageSelection(
                pkgname="pico4-audio",
                filename=p_aud.name,
                sha256=sha_aud,
                repo_layer="overpressure-phoenix",
                arch="any",
                upstream_license="Unlicense",
                subsystem="audio",
                purpose="Synthetic PICO 4 audio configs",
                allow_exact=(
                    "etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",
                    "etc/wireplumber/wireplumber.conf.d/51-pico4-sound-card.conf",
                    "usr/share/alsa/ucm2/conf.d/sm8250/PICO4.conf",
                    "usr/share/alsa/ucm2/conf.d/sm8250/PICO4-HiFi.conf",
                ),
                required_paths=("etc/pipewire/pipewire.conf.d/51-pico4-quantum.conf",),
            )
        )

    if include_camera_exclusion:
        p_xr, sha_xr = build_synthetic_arch_pkg(
            pkg_dir / "pico4-xr-2026.11.25-2-any.pkg.tar.zst",
            pkgname="pico4-xr",
            pkgver="2026.11.25-2",
            arch="any",
            licenses=["Unlicense"],
            entries=[
                {
                    "name": "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
                    "kind": "file",
                    "data": b"wireplumber.profiles = { main = { monitor.v4l2 = disabled } }\n",
                },
            ],
        )
        sums_lines.append(f"{sha_xr}  {p_xr.name}")
        selections.append(
            PackageSelection(
                pkgname="pico4-xr",
                filename=p_xr.name,
                sha256=sha_xr,
                repo_layer="overpressure-phoenix",
                arch="any",
                upstream_license="Unlicense",
                subsystem="xr",
                purpose="Synthetic PICO 4 XR camera exclusion",
                allow_exact=(
                    "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
                ),
                required_paths=(
                    "etc/wireplumber/wireplumber.conf.d/50-pico4-no-cameras.conf",
                ),
            )
        )

    sums_path = pkg_dir / "SHA256SUMS"
    sums_bytes = ("\n".join(sums_lines) + "\n").encode("utf-8")
    sums_path.write_bytes(sums_bytes)
    sums_sha = hashlib.sha256(sums_bytes).hexdigest()
    return selections, sums_path, sums_sha, patched_spa_bytes


def populate_full_pico4_runtime_base(
    base_dir: Path,
    *,
    pw_soname: str = "libpipewire-0.3.so.0.1608.0",
    include_turnip: bool = True,
    include_openxr_loader: bool = True,
    include_basalt_libs: bool = True,
    include_python3: bool = True,
    python3_symlink: bool = True,
    include_env: bool = True,
    include_nm_iwd: bool = True,
    include_bluetoothd: bool = True,
    include_steamos_nm_defaults: bool = True,
    include_wireplumber_template: bool = True,
    shared_lib_mode: int = 0o644,
) -> tuple[Path, bytes]:
    """Create a clean, pristine ARM64 runtime base supporting Turnip, Basalt, PipeWire 1:1.6.8, and NM/iwd."""
    populate_minimal_steamframe_base(base_dir)

    def _w(rel: str, data: bytes, mode: int = 0o644) -> None:
        p = base_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
        os.chmod(p, mode)

    if not include_turnip:
        (base_dir / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").unlink()
        (base_dir / "usr/lib/libvulkan_freedreno.so").unlink()
    if not include_openxr_loader:
        (base_dir / "usr/lib/libopenxr_loader.so.1").unlink()
    else:
        os.chmod(base_dir / "usr/lib/libopenxr_loader.so.1", shared_lib_mode)

    _w("usr/bin/systemctl", make_minimal_elf64(extra=b"SYSTEMCTL"), 0o755)
    if include_env:
        _w("usr/bin/env", make_minimal_elf64(extra=b"ENV-AARCH64"), 0o755)
    if include_python3:
        if python3_symlink:
            _w(
                "usr/bin/python3.13",
                make_minimal_elf64(extra=b"PYTHON313-AARCH64"),
                0o755,
            )
            py_link = base_dir / "usr/bin/python3"
            if not os.path.lexists(py_link):
                os.symlink("python3.13", py_link)
        else:
            _w("usr/bin/python3", make_minimal_elf64(extra=b"PYTHON3-AARCH64"), 0o755)

    if include_basalt_libs:
        basalt_delta = json.loads(
            (
                repo_root() / "xr/driver/manifests/pico4_monado_basalt_delta.json"
            ).read_text(encoding="utf-8")
        )
        for soname in basalt_delta["expected_linkage_facts"]["basalt"][
            "required_resolved_sonames"
        ]:
            _w(
                f"usr/lib/{soname}",
                make_minimal_elf64(extra=soname.encode("ascii")),
                shared_lib_mode,
            )

    # Pristine PipeWire + WirePlumber + ALSA stock stack
    audio_mod = import_system_audio()
    stock_spa_bytes = make_minimal_elf64(extra=b"STOCK-PIPEWIRE-SPA-ALSA-168")
    _w(
        f"usr/lib/{pw_soname}",
        make_minimal_elf64(extra=pw_soname.encode("ascii")),
        0o755,
    )
    pw_link = base_dir / "usr/lib/libpipewire-0.3.so.0"
    if not os.path.lexists(pw_link):
        os.symlink(pw_soname, pw_link)
    _w("usr/lib/libasound.so.2.0.0", make_minimal_elf64(extra=b"LIBASOUND"), 0o755)
    _w("usr/bin/pipewire", make_minimal_elf64(extra=b"PIPEWIRE-BIN"), 0o755)
    _w("usr/bin/wireplumber", make_minimal_elf64(extra=b"WIREPLUMBER-BIN"), 0o755)
    _w(audio_mod.STOCK_SPA_ALSA_REL, stock_spa_bytes, 0o755)
    _w(
        audio_mod.STOCK_SPA_SUPPORT_REL,
        make_minimal_elf64(extra=b"STOCK-SPA-SUPPORT"),
        0o755,
    )
    _w(
        "usr/share/pipewire/pipewire.conf",
        b"context.spa-libs = {\n    api.alsa.* = alsa/libspa-alsa\n}\n",
    )
    _w(
        "usr/share/wireplumber/wireplumber.conf",
        b"context.spa-libs = {\n    api.alsa.* = alsa/libspa-alsa\n}\n",
    )
    _w("usr/lib/systemd/user/pipewire.service", b"[Unit]\nDescription=PipeWire\n")
    _w("usr/lib/systemd/user/wireplumber.service", b"[Unit]\nDescription=WirePlumber\n")
    if include_wireplumber_template:
        _w(
            "usr/lib/systemd/user/wireplumber@.service",
            b"[Unit]\nDescription=WirePlumber %i\n",
        )

    if include_nm_iwd:
        _w("usr/bin/NetworkManager", make_minimal_elf64(extra=b"NM-DAEMON"), 0o755)
        _w("usr/lib/iwd/iwd", make_minimal_elf64(extra=b"IWD-DAEMON"), 0o755)
        _w(
            "usr/lib/systemd/network/80-iwd.link",
            b"[Match]\nType=wlan\n\n[Link]\nNamePolicy=keep kernel\n",
        )
        _w(
            "usr/lib/systemd/network/99-default.link",
            b"[Match]\nOriginalName=*\n\n[Link]\nNamePolicy=kernel database onboard slot path\n",
        )
        if include_steamos_nm_defaults:
            _w(
                "usr/lib/NetworkManager/conf.d/10-steamos-defaults.conf",
                (
                    b"[main]\ndns=systemd-resolved\niwd-config-path=auto\n"
                    b"[connection]\nipv6.ip6-privacy=2\nwifi.powersave=2\n"
                    b"[device]\n# wifi.backend=iwd\n"
                ),
            )
    if include_bluetoothd:
        _w(
            "usr/lib/bluetooth/bluetoothd",
            make_minimal_elf64(extra=b"BLUETOOTHD"),
            0o755,
        )
        _w(
            "etc/bluetooth/main.conf",
            b"[General]\nPrivacy = device\nFastConnectable = true\n",
        )
        _w("etc/bluetooth/input.conf", b"[General]\nClassicBondedOnly = true\n")

    return base_dir, stock_spa_bytes
