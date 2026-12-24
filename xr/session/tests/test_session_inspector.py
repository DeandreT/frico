# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline positive and negative tests for ARM64 SteamVR + Gamescope session inspector."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import getpass
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import tempfile
import unittest
from unittest import mock

from frico_xr_session.handoff import (
    RECOMMENDED_STEAMVR_USER_ENV,
    REQUIRED_BASALT_VIT_EXPORTS,
    STEAMVR_USER_ENV_DROPIN_REL,
    parse_systemd_env_dropin,
    render_inert_steamvr_env_dropin,
)
from frico_xr_session.inspector import (
    DEFAULT_EVIDENCE_PATH,
    REPO_ROOT,
    REQUIRED_DRIVER_SONAMES,
    REQUIRED_EGL_GLX_DISPATCH_SONAMES,
    REQUIRED_GRAPHICS_SONAMES,
    SessionAuditError,
    TwoLayerRoot,
    _render_text,
    inspect_elf64_aarch64_bytes,
    inspect_session_prerequisites,
    load_session_reference,
    main as cli_main,
    seed_user_config,
)

UPSTREAM_FIXTURES = REPO_ROOT / "xr" / "tests" / "fixtures" / "overpressure-2026.12.6"


def _make_synthetic_elf64(
    *,
    e_machine: int = 183,
    e_type: int = 3,
    dt_needed: list[str] | None = None,
    dt_rpath: str | None = None,
    exported_symbols: list[str] | None = None,
    extra_strings: list[bytes] | None = None,
) -> bytes:
    """Build a minimal structurally loadable ELF64 LSB binary with PT_LOAD and .dynstr/.dynamic/.dynsym."""
    needed = dt_needed or []
    exports = exported_symbols or []

    # Build .dynstr
    strtab = bytearray(b"\x00")
    offsets: dict[str, int] = {}
    all_strs = [*needed, *exports]
    if dt_rpath:
        all_strs.append(dt_rpath)
    for s in all_strs:
        if s not in offsets:
            offsets[s] = len(strtab)
            strtab.extend(s.encode("utf-8") + b"\x00")

    # Build .dynamic entries (DT_NEEDED=1, DT_RUNPATH=29, DT_NULL=0)
    dynamic = bytearray()
    for s in needed:
        dynamic.extend(struct.pack("<qQ", 1, offsets[s]))
    if dt_rpath:
        dynamic.extend(struct.pack("<qQ", 29, offsets[dt_rpath]))
    dynamic.extend(struct.pack("<qQ", 0, 0))

    # Build .dynsym entries (STN_UNDEF + STB_GLOBAL defined symbols)
    dynsym = bytearray(struct.pack("<IBBHQQ", 0, 0, 0, 0, 0, 0))
    for sym in exports:
        # st_info = (STB_GLOBAL=1 << 4) | STT_FUNC=2, st_shndx=1
        dynsym.extend(struct.pack("<IBBHQQ", offsets[sym], (1 << 4) | 2, 0, 1, 0, 0))

    payload = b"".join(extra_strings or [])

    # Layout: [64B ELF header][56B PT_LOAD Phdr][strtab][dynamic][dynsym][payload][4 Shdrs * 64B]
    off_ph = 64
    off_str = off_ph + 56
    off_dyn = off_str + len(strtab)
    off_sym = off_dyn + len(dynamic)
    off_pay = off_sym + len(dynsym)
    off_sh = off_pay + len(payload)
    total_size = off_sh + 4 * 64

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        e_type,
        e_machine,
        1,
        0,
        off_ph,
        off_sh,
        0,
        64,
        56,
        1,
        64,
        4,
        0,
    )
    # Program header 0: PT_LOAD (1), PF_R|PF_X (5), spans the full file image
    ph0 = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total_size, total_size, 0x1000)
    # Section 0: SHT_NULL
    sh0 = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    # Section 1: SHT_STRTAB (3)
    sh1 = struct.pack("<IIQQQQIIQQ", 0, 3, 0, 0, off_str, len(strtab), 0, 0, 1, 0)
    # Section 2: SHT_DYNAMIC (6), sh_link=1
    sh2 = struct.pack("<IIQQQQIIQQ", 0, 6, 0, 0, off_dyn, len(dynamic), 1, 0, 8, 16)
    # Section 3: SHT_DYNSYM (11), sh_link=1
    sh3 = struct.pack("<IIQQQQIIQQ", 0, 11, 0, 0, off_sym, len(dynsym), 1, 0, 8, 24)

    return ehdr + ph0 + bytes(strtab) + bytes(dynamic) + bytes(dynsym) + payload + sh0 + sh1 + sh2 + sh3


def _populate_complete_two_layer_fixture(
    base_root: Path,
    target_overlay: Path,
    *,
    include_owner_steamvr: bool = True,
    include_active_user_config: bool | None = None,
    gamescope_with_openvr: bool = True,
    include_sdl3: bool = True,
    include_egl_glx_zink: bool = True,
    gbm_mode: str = "split_dri_gbm_plugin",
) -> None:
    """Create a realistic two-layer offline ARM64 base + staged PICO 4 overlay using upstream JSONs.

    Mirrors verified ARM64 deckard-mesa-linux-aarch64 26.3 + libglvnd 1.7.0 layout:
    libEGL_mesa.so.0, libGLX_mesa.so.0, and split usr/lib/gbm/dri_gbm.so directly link
    libgallium-26.3.0-devel.so (which links libsensors.so.5), with no legacy usr/lib/dri/zink_dri.so
    or libdril_dri.so required. Also populates FOSS pico4-basalt (+ runtime deps),
    VkLayer_PICO4_swapchain_usage manifest + DSO, and executable session helpers.
    """
    if include_active_user_config is None:
        include_active_user_config = include_owner_steamvr
    aarch64_so = _make_synthetic_elf64(e_machine=183, e_type=3)
    aarch64_exe = _make_synthetic_elf64(e_machine=183, e_type=3)

    # 1. ARM64 base libraries (driver + Basalt deps + nested graphics + sdl2-compat/sdl3 + Turnip ICD)
    (base_root / "usr/lib").mkdir(parents=True, exist_ok=True)
    (base_root / "usr/bin").mkdir(parents=True, exist_ok=True)
    (base_root / "usr/share/vulkan/icd.d").mkdir(parents=True, exist_ok=True)

    basalt_runtime_deps = (
        "libopencv_features2d.so.412",
        "libopencv_flann.so.412",
        "libopencv_imgproc.so.412",
        "libtbb.so.12",
        "libfmt.so.12",
    )
    for so in (*REQUIRED_DRIVER_SONAMES, *basalt_runtime_deps, *REQUIRED_GRAPHICS_SONAMES):
        if so == "libSDL2-2.0.so.0":
            # Simulate sdl2-compat referencing libSDL3.so.0
            (base_root / "usr/lib" / so).write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, extra_strings=[b"libSDL3.so.0\x00"])
            )
        else:
            (base_root / "usr/lib" / so).write_bytes(aarch64_so)

    if include_sdl3:
        (base_root / "usr/lib/libSDL3.so.0").write_bytes(aarch64_so)

    # GLVND dispatchers + Wayland-EGL/XCB-GLX + Mesa 26.3 direct-linked Gallium/Zink & GBM
    if include_egl_glx_zink:
        gallium_soname = "libgallium-26.3.0-devel.so"
        (base_root / "usr/share/glvnd/egl_vendor.d").mkdir(parents=True, exist_ok=True)

        # GLVND dispatchers with versioned symlink chains matching libglvnd 1.7.0
        glvnd_specs: tuple[tuple[str, str, list[str]], ...] = (
            ("libGLdispatch.so.0", "libGLdispatch.so.0.0.0", ["libc.so.6", "ld-linux-aarch64.so.1"]),
            ("libEGL.so.1", "libEGL.so.1.1.0", ["libGLdispatch.so.0", "libc.so.6", "ld-linux-aarch64.so.1"]),
            ("libGLESv2.so.2", "libGLESv2.so.2.1.0", ["libGLdispatch.so.0", "libc.so.6"]),
            ("libOpenGL.so.0", "libOpenGL.so.0.0.0", ["libGLdispatch.so.0", "libc.so.6"]),
            ("libGLX.so.0", "libGLX.so.0.0.0", ["libGLdispatch.so.0", "libX11.so.6", "libc.so.6", "ld-linux-aarch64.so.1"]),
            ("libGL.so.1", "libGL.so.1.7.0", ["libGLdispatch.so.0", "libGLX.so.0", "libc.so.6"]),
        )
        for link_name, real_name, deps in glvnd_specs:
            (base_root / "usr/lib" / real_name).write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=deps)
            )
            os.symlink(real_name, base_root / "usr/lib" / link_name)

        (base_root / "usr/lib/libwayland-egl.so.1").write_bytes(
            _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libc.so.6"])
        )
        (base_root / "usr/lib/libxcb-glx.so.0").write_bytes(
            _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libc.so.6"])
        )

        # Gallium DSO + its required runtime dependency (libsensors.so.5)
        (base_root / "usr/lib/libsensors.so.5").write_bytes(aarch64_so)
        (base_root / "usr/lib" / gallium_soname).write_bytes(
            _make_synthetic_elf64(
                e_machine=183,
                e_type=3,
                dt_needed=["libsensors.so.5", "libdrm.so.2", "libc.so.6", "ld-linux-aarch64.so.1"],
            )
        )

        # Mesa EGL & GLX providers directly linking libgallium-26.3.0-devel.so
        (base_root / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(
            _make_synthetic_elf64(
                e_machine=183,
                e_type=3,
                dt_needed=[gallium_soname, "libgbm.so.1", "libdrm.so.2", "libwayland-client.so.0", "libc.so.6"],
            )
        )
        os.symlink("libEGL_mesa.so.0.0.0", base_root / "usr/lib/libEGL_mesa.so.0")
        (base_root / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
            json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": "libEGL_mesa.so.0"}}, indent=4) + "\n",
            encoding="utf-8",
        )

        (base_root / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(
            _make_synthetic_elf64(
                e_machine=183,
                e_type=3,
                dt_needed=[gallium_soname, "libdrm.so.2", "libX11.so.6", "libxcb-glx.so.0", "libc.so.6"],
            )
        )
        os.symlink("libGLX_mesa.so.0.0.0", base_root / "usr/lib/libGLX_mesa.so.0")

        # GBM: split stub libgbm.so.1 + usr/lib/gbm/dri_gbm.so (default Mesa 26.3) OR built-in Gallium libgbm.so.1
        if gbm_mode == "builtin_gallium":
            (base_root / "usr/lib/libgbm.so.1.0.0").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=[gallium_soname, "libdrm.so.2", "libc.so.6", "ld-linux-aarch64.so.1"],
                )
            )
            os.symlink("libgbm.so.1.0.0", base_root / "usr/lib/libgbm.so.1")
        else:
            (base_root / "usr/lib/libgbm.so.1.0.0").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libdrm.so.2", "libc.so.6", "ld-linux-aarch64.so.1"],
                )
            )
            os.symlink("libgbm.so.1.0.0", base_root / "usr/lib/libgbm.so.1")
            (base_root / "usr/lib/gbm").mkdir(parents=True, exist_ok=True)
            (base_root / "usr/lib/gbm/dri_gbm.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=[gallium_soname, "libdrm.so.2", "libc.so.6", "ld-linux-aarch64.so.1"],
                )
            )

    # Turnip ICD
    (base_root / "usr/lib/libvulkan_freedreno.so").write_bytes(aarch64_so)
    (base_root / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").write_text(
        json.dumps(
            {
                "file_format_version": "1.0.0",
                "ICD": {"library_path": "/usr/lib/libvulkan_freedreno.so", "api_version": "1.4.359"},
            }
        ),
        encoding="utf-8",
    )

    # Gamescope & Xwayland (executable ELF64 AArch64 binaries)
    gs_markers = (
        [b"COpenVRBackend\x00--backend\x00openvr\x00vr-overlay-key\x00"]
        if gamescope_with_openvr
        else [b"--backend\x00drm\x00wayland\x00"]
    )
    gs_path = base_root / "usr/bin/gamescope"
    gs_path.write_bytes(_make_synthetic_elf64(e_machine=183, e_type=3, extra_strings=gs_markers))
    os.chmod(gs_path, 0o755)
    xw_path = base_root / "usr/bin/Xwayland"
    xw_path.write_bytes(aarch64_exe)
    os.chmod(xw_path, 0o755)

    # Optional owner SteamVR runtime in /opt/steamvr (executable ELF64 AArch64 + core DT_NEEDED)
    if include_owner_steamvr:
        (base_root / "opt/steamvr/bin/linuxarm64").mkdir(parents=True, exist_ok=True)
        (base_root / "opt/steamvr/resources/input").mkdir(parents=True, exist_ok=True)
        vrserver_bin = _make_synthetic_elf64(
            e_machine=183,
            e_type=3,
            dt_needed=["libc.so.6", "libstdc++.so.6", "libm.so.6", "libgcc_s.so.1", "ld-linux-aarch64.so.1"],
        )
        vrcomp_bin = _make_synthetic_elf64(
            e_machine=183,
            e_type=3,
            dt_needed=[
                "libc.so.6",
                "libstdc++.so.6",
                "libm.so.6",
                "libgcc_s.so.1",
                "libvulkan.so.1",
                "ld-linux-aarch64.so.1",
            ],
        )
        vrs_path = base_root / "opt/steamvr/bin/linuxarm64/vrserver"
        vrc_path = base_root / "opt/steamvr/bin/linuxarm64/vrcompositor"
        vrs_path.write_bytes(vrserver_bin)
        vrc_path.write_bytes(vrcomp_bin)
        os.chmod(vrs_path, 0o755)
        os.chmod(vrc_path, 0o755)
        launcher = base_root / "opt/steamvr/bin/vrstartup.sh"
        launcher.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        launcher.chmod(0o755)
        user_units = base_root / "usr/lib/systemd/user"
        user_units.mkdir(parents=True)
        (user_units / "steamvr.service").write_text(
            "[Service]\nExecStart=/opt/steamvr/bin/vrstartup.sh\n", encoding="utf-8"
        )
        (user_units / "gamescope-session.service").write_text(
            "[Service]\nExecStart=/usr/bin/gamescope --backend openvr\n", encoding="utf-8"
        )
        frame_remap_doc = json.loads((UPSTREAM_FIXTURES / "frame-controller-remapping.json").read_text(encoding="utf-8"))
        (base_root / "opt/steamvr/resources/input/default_pico_controller_remapping.json").write_text(
            json.dumps(
                {
                    "layouts": [
                        {
                            "from_controller_type": "oculus_touch",
                            "priority": 90,
                            "autoremappings": [
                                {"from": "/user/hand/right/input/a", "to": "/user/hand/right/input/a"},
                                {"from": "/user/hand/left/input/thumbstick", "to": "/user/hand/left/input/joystick"},
                            ],
                        },
                        frame_remap_doc,
                    ]
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    # Optional active effective user SteamVR config in /home/steamos (never created in FOSS-only fixtures)
    if include_active_user_config:
        (base_root / "home/steamos/.config/openvr").mkdir(parents=True, exist_ok=True)
        (base_root / "home/steamos/.local/share/Steam/config").mkdir(parents=True, exist_ok=True)
        (base_root / "home/steamos/.local/share/Steam/logs").mkdir(parents=True, exist_ok=True)
        (base_root / "home/steamos/.steam").mkdir(parents=True, exist_ok=True)
        dropin_parent = (base_root / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL).parent
        dropin_parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(
            UPSTREAM_FIXTURES / "openvrpaths.vrpath",
            base_root / "home/steamos/.config/openvr/openvrpaths.vrpath",
        )
        shutil.copyfile(
            UPSTREAM_FIXTURES / "steamvr.vrsettings",
            base_root / "home/steamos/.local/share/Steam/config/steamvr.vrsettings",
        )
        os.symlink("../.local/share/Steam", base_root / "home/steamos/.steam/steam")
        os.symlink("../.local/share/Steam", base_root / "home/steamos/.steam/root")
        (base_root / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL).write_bytes(render_inert_steamvr_env_dropin())

    # 2. Target overlay (using authentic upstream 2026.12.6 JSON fixtures)
    for rel_dir in (
        "usr/share/steamvr-monado/bin/linuxarm64",
        "usr/share/steamvr-monado/resources/input",
        "usr/share/openxr/1",
        "etc/openxr/1",
        "usr/share/pico4",
        "usr/share/pico4-basalt",
        "usr/share/vulkan/implicit_layer.d",
        "usr/lib",
        "usr/lib/systemd/user/gamescope-session.service.d",
        "usr/bin",
        "usr/libexec/pico4",
    ):
        (target_overlay / rel_dir).mkdir(parents=True, exist_ok=True)

    driver_bytes = _make_synthetic_elf64(
        e_machine=183,
        e_type=3,
        dt_needed=list(REQUIRED_DRIVER_SONAMES),
        exported_symbols=["HmdDriverFactory"],
    )
    (target_overlay / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so").write_bytes(driver_bytes)

    # FOSS pico4-basalt: versioned relative symlinks, 9 VIT exports, real direct DT_NEEDED, and pico4-vio.json
    basalt_bytes = _make_synthetic_elf64(
        e_machine=183,
        e_type=3,
        dt_needed=[
            "libopencv_features2d.so.412",
            "libopencv_flann.so.412",
            "libopencv_imgproc.so.412",
            "libopencv_core.so.412",
            "libtbb.so.12",
            "libfmt.so.12",
            "libstdc++.so.6",
            "libc.so.6",
        ],
        exported_symbols=list(REQUIRED_BASALT_VIT_EXPORTS),
    )
    (target_overlay / "usr/lib/libbasalt.so.2.0.1").write_bytes(basalt_bytes)
    os.symlink("libbasalt.so.2.0.1", target_overlay / "usr/lib/libbasalt.so.2")
    os.symlink("libbasalt.so.2", target_overlay / "usr/lib/libbasalt.so")
    (target_overlay / "usr/share/pico4-basalt/pico4-vio.json").write_text(
        json.dumps({"config": {"optical_flow_type": "frame_to_frame", "vio_max_states": 3}}, indent=2) + "\n",
        encoding="utf-8",
    )

    # FOSS pico4-swapchain-usage: implicit Vulkan layer JSON + AArch64 DSO with negotiate export
    (target_overlay / "usr/lib/libVkLayer_PICO4_swapchain_usage.so").write_bytes(
        _make_synthetic_elf64(
            e_machine=183,
            e_type=3,
            dt_needed=["libc.so.6", "ld-linux-aarch64.so.1"],
            exported_symbols=["pico4_swapchain_usage_negotiate"],
        )
    )
    (target_overlay / "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json").write_text(
        json.dumps(
            {
                "file_format_version": "1.1.2",
                "layer": {
                    "name": "VK_LAYER_PICO4_swapchain_usage",
                    "type": "GLOBAL",
                    "library_path": "/usr/lib/libVkLayer_PICO4_swapchain_usage.so",
                    "api_version": "1.3.0",
                    "implementation_version": "1",
                    "description": "SteamVR's compositor's swapchains without the storage usage it never uses",
                    "functions": {
                        "vkNegotiateLoaderLayerInterfaceVersion": "pico4_swapchain_usage_negotiate"
                    },
                    "disable_environment": {"PICO4_SWAPCHAIN_USAGE_DISABLE": "1"},
                },
            },
            indent=4,
        )
        + "\n",
        encoding="utf-8",
    )

    shutil.copyfile(
        UPSTREAM_FIXTURES / "driver.vrdrivermanifest",
        target_overlay / "usr/share/steamvr-monado/driver.vrdrivermanifest",
    )
    shutil.copyfile(
        UPSTREAM_FIXTURES / "openxr_monado.json",
        target_overlay / "usr/share/openxr/1/openxr_monado.json",
    )
    os.symlink(
        "/usr/share/openxr/1/openxr_monado.json",
        target_overlay / "etc/openxr/1/active_runtime.json",
    )
    shutil.copyfile(
        UPSTREAM_FIXTURES / "openvrpaths.vrpath",
        target_overlay / "usr/share/pico4/openvrpaths.vrpath",
    )
    shutil.copyfile(
        UPSTREAM_FIXTURES / "steamvr.vrsettings",
        target_overlay / "usr/share/pico4/steamvr.vrsettings",
    )
    shutil.copyfile(
        UPSTREAM_FIXTURES / "frame-controller-remapping.json",
        target_overlay / "usr/share/pico4/frame-controller-remapping.json",
    )
    for fname in (
        "pico4_controller_profile.json",
        "pico4_vrcompositor_bindings.json",
        "pico4_vrlink_bindings.json",
        "pico4_hmd_profile.json",
        "pico4_hmd_vrcompositor_bindings.json",
    ):
        shutil.copyfile(
            UPSTREAM_FIXTURES / fname,
            target_overlay / "usr/share/steamvr-monado/resources/input" / fname,
        )
    os.symlink(
        "/opt/steamvr/resources/input/default_pico_controller_remapping.json",
        target_overlay / "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
    )

    (target_overlay / "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf").write_text(
        "[Service]\nEnvironment=WLR_LIBINPUT_NO_DEVICES=1\nEnvironment=MESA_LOADER_DRIVER_OVERRIDE=zink\n",
        encoding="utf-8",
    )
    drm_helper = target_overlay / "usr/bin/displays_turn_off_drm_master"
    drm_helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(drm_helper, 0o755)
    monado_wrap = target_overlay / "usr/libexec/pico4/monado-service"
    monado_wrap.write_text("#!/bin/sh\nexec /usr/bin/monado-service\n", encoding="utf-8")
    os.chmod(monado_wrap, 0o755)


class TestXrSessionInspector(unittest.TestCase):
    def test_reference_metadata_and_elf_parser(self) -> None:
        ref = load_session_reference(DEFAULT_EVIDENCE_PATH)
        self.assertEqual(ref["schema_version"], 1)
        self.assertFalse(ref["scope_boundaries"]["proprietary_or_eula_artifacts"])
        self.assertFalse(ref["scope_boundaries"]["live_session_executed"])
        gs_names = {g["name"] for g in ref["foss_arm64_gamescope_packages"]}
        self.assertIn("overpressure-gamescope", gs_names)
        self.assertIn("gamescope", gs_names)

        arm64_elf = _make_synthetic_elf64(
            e_machine=183, e_type=3, dt_needed=["libopencv_core.so.412"], exported_symbols=["HmdDriverFactory"]
        )
        parsed = inspect_elf64_aarch64_bytes(arm64_elf, expect_shared_object=True)
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["dt_needed"], ["libopencv_core.so.412"])
        self.assertTrue(parsed["has_hmd_driver_factory"])

        x86_elf = _make_synthetic_elf64(e_machine=62, e_type=3)
        bad = inspect_elf64_aarch64_bytes(x86_elf, expect_shared_object=True)
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["code"], "wrong_elf_arch")
        self.assertEqual(bad["machine"], "x86_64")

    def test_positive_full_and_foss_only_pending_owner_steamvr_with_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-pos-") as tmpdir:
            tmp = Path(tmpdir)
            base = tmp / "arm64-base"
            stage = tmp / "target-stage"
            _populate_complete_two_layer_fixture(base, stage, include_owner_steamvr=True)

            rep = inspect_session_prerequisites(base, stage, redact_paths=True)
            self.assertEqual(rep["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertEqual(rep["foss_integration_status"], "ready")
            self.assertEqual(rep["owner_steamvr_status"], "present_aarch64")
            self.assertTrue(rep["scope_boundaries"]["offline_prerequisite_only"])
            self.assertFalse(rep["scope_boundaries"]["session_executed"])
            self.assertFalse(rep["scope_boundaries"]["hardware_tested"])
            self.assertEqual(rep["foss_errors"], [])
            self.assertEqual(rep["owner_prerequisites"], [])
            self.assertEqual(rep["systemd_user_session"]["steamvr_env_dropins"]["launch_status"], "ok")
            self.assertEqual(rep["systemd_user_session"]["gamescope_launch_units"]["status"], "ok")
            self.assertIsNone(rep["systemd_user_session"]["gamescope_launch_units"]["target"])
            self.assertFalse((base / "usr/lib/dri/zink_dri.so").exists())
            self.assertFalse((base / "usr/lib/dri/libdril_dri.so").exists())
            glz = rep["nested_compositor_and_graphics"]["opengl_egl_zink"]
            self.assertEqual(glz["egl_vendor"]["status"], "ok_aarch64")
            self.assertEqual(glz["glx_mesa"]["status"], "ok_aarch64")
            self.assertEqual(glz["gbm_backend"]["mode"], "split_dri_gbm_plugin")
            self.assertEqual(glz["zink_backing"]["mode"], "direct_linked_gallium")
            self.assertFalse(glz["zink_backing"]["legacy_dri_required"])
            self.assertIn("libgallium-26.3.0-devel.so", glz["gallium_libraries"])
            self.assertEqual(
                glz["gallium_libraries"]["libgallium-26.3.0-devel.so"]["dependencies"]["libsensors.so.5"]["status"],
                "ok_aarch64",
            )
            self.assertEqual(
                rep["driver_monado"]["controller_remapping"]["status"],
                "resolved_valid_layouts_with_frame_merge",
            )
            self.assertTrue(rep["driver_monado"]["controller_remapping"]["frame_controller_remap_merged"])
            self.assertEqual(rep["template_contracts"]["status"], "ok")
            self.assertEqual(rep["active_user_config"]["status"], "ok")
            self.assertEqual(rep["basalt_slam"]["status"], "ok_aarch64")
            self.assertEqual(
                rep["nested_compositor_and_graphics"]["swapchain_usage_layer"]["status"],
                "ok_aarch64",
            )
            self.assertTrue(rep["scope_boundaries"]["staged_configuration_only"])
            self.assertFalse(rep["scope_boundaries"]["live_runtime_proven"])

            # Redaction proof: host temp path and host username must not appear in serialized report
            raw_json = json.dumps(rep)
            self.assertNotIn(str(tmp), raw_json)
            user = getpass.getuser()
            if user not in ("root", "steamos"):
                self.assertNotIn(f"/home/{user}", raw_json)

            # FOSS-only base (owner /opt/steamvr absent) cleanly distinguishes owner prerequisite gap
            base_no_svr = tmp / "arm64-base-no-svr"
            stage2 = tmp / "target-stage-2"
            _populate_complete_two_layer_fixture(base_no_svr, stage2, include_owner_steamvr=False)
            rep2 = inspect_session_prerequisites(base_no_svr, stage2, redact_paths=True)
            self.assertEqual(rep2["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(rep2["foss_integration_status"], "ready")
            self.assertEqual(rep2["owner_steamvr_status"], "absent_owner_prerequisite")
            self.assertEqual(rep2["systemd_user_session"]["steamvr_env_dropins"]["launch_status"], "missing")
            self.assertEqual(rep2["systemd_user_session"]["gamescope_launch_units"]["status"], "missing")
            self.assertEqual(
                rep2["driver_monado"]["controller_remapping"]["status"],
                "missing_remap_destination_owner_steamvr",
            )

    def test_effective_launch_units_require_more_than_environment_dropins(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-units-") as scratch:
            root = Path(scratch)
            base, stage = root / "base", root / "stage"
            _populate_complete_two_layer_fixture(base, stage, include_owner_steamvr=True)
            vendor = base / "usr/lib/systemd/user"
            local = base / "etc/systemd/user"
            local.mkdir(parents=True)
            home = base / "home/steamos/.config/systemd/user"

            steamvr = vendor / "steamvr.service"
            valid_steamvr = steamvr.read_bytes()
            steamvr.unlink()
            for payload, expected in (
                (None, "missing"),
                (b"", "masked"),
                (b"[Service]\nEnvironment=TOKEN=PRIVATE-SENTINEL\n", "missing_exec_start"),
                (b"[Service]\nExecStart=/no/PRIVATE-SENTINEL\n", "unusable_exec_start"),
                (b"[Service]\nExecStart='PRIVATE-SENTINEL\n", "invalid_exec_start"),
                (b"[Service]\n\xff", "malformed"),
            ):
                with self.subTest(steamvr=expected):
                    if payload is not None:
                        steamvr.write_bytes(payload)
                    report = inspect_session_prerequisites(base, stage)
                    self.assertEqual(report["overall_status"], "blocked")
                    self.assertEqual(report["owner_steamvr_status"], "present_aarch64")
                    self.assertEqual(report["systemd_user_session"]["steamvr_env_dropins"]["launch_status"], expected)
                    self.assertIn(f"steamvr_service_{expected}", [g["code"] for g in report["owner_prerequisites"]])
                    self.assertNotIn("PRIVATE-SENTINEL", json.dumps(report))
                    steamvr.unlink(missing_ok=True)
            steamvr.write_bytes(valid_steamvr)

            # The higher-precedence file wins even when it is not usable.
            override = local / "steamvr.service"
            override.mkdir()
            report = inspect_session_prerequisites(base, stage)
            observed = report["systemd_user_session"]["steamvr_env_dropins"]["winning_unit"]
            self.assertEqual((observed["tier"], observed["status"]), ("system_etc", "directory_decoy"))
            self.assertEqual(report["overall_status"], "blocked")
            override.rmdir()
            override.symlink_to("/no/staged-service")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertEqual(report["systemd_user_session"]["steamvr_env_dropins"]["launch_status"], "unresolved_symlink")
            override.unlink()
            override.symlink_to("/dev/null")
            (home / "steamvr.service").write_bytes(valid_steamvr)
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertEqual(report["systemd_user_session"]["steamvr_env_dropins"]["winning_unit"]["tier"], "user_home")

            dropin = home / "steamvr.service.d/90-launch.conf"
            dropin.write_text("[Service]\nExecStart=\n", encoding="utf-8")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertEqual(report["systemd_user_session"]["steamvr_env_dropins"]["launch_status"], "missing_exec_start")
            dropin.write_bytes(b"[Service]\nExecStart=\n" + valid_steamvr.splitlines(keepends=True)[1])
            self.assertEqual(inspect_session_prerequisites(base, stage)["overall_status"], "prerequisites-ready-for-owner-bringup")

            gamescope = vendor / "gamescope-session.service"
            gamescope.unlink()
            (vendor / "gamescope-session.target").write_text("[Unit]\nDescription=Fixture\n", encoding="utf-8")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertIn("gamescope_service_missing", [g["code"] for g in report["owner_prerequisites"]])
            local_gamescope = local / "gamescope-session.service"
            local_gamescope.write_text("[Service]\nExecStart=/usr/bin/gamescope --backend openvr\n", encoding="utf-8")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertEqual(report["systemd_user_session"]["gamescope_launch_units"]["service"]["tier"], "system_etc")
            (home / "gamescope-session.service").symlink_to("/dev/null")
            report = inspect_session_prerequisites(base, stage)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertIn("gamescope_service_masked", [g["code"] for g in report["owner_prerequisites"]])
            (home / "gamescope-session.service").unlink()

            seed = root / "private-seed"
            seed_user_config(stage, seed, base_root=base)
            (seed / "home/steamos/.config/systemd/user/gamescope-session.service").write_bytes(local_gamescope.read_bytes())
            report = inspect_session_prerequisites(base, stage, user_config_dir=seed)
            self.assertEqual(report["overall_status"], "blocked")
            self.assertIn("gamescope_seed_override_forbidden", [e["code"] for e in report["foss_errors"]])

    def test_unsafe_effective_gamescope_launch_paths_block_with_or_without_steamvr(self) -> None:
        unit = "gamescope-session.service"
        with tempfile.TemporaryDirectory(prefix="frico-xrs-gamescope-paths-") as scratch:
            for owner in (False, True):
                root = Path(scratch) / str(owner)
                base, stage = root / "base", root / "stage"
                _populate_complete_two_layer_fixture(base, stage, include_owner_steamvr=owner)
                local = base / "etc/systemd/user"
                local.mkdir(parents=True)
                service = local / unit
                dropin_dir = local / f"{unit}.d"
                expected_ready = (
                    "prerequisites-ready-for-owner-bringup" if owner else "foss-ready-pending-owner-steamvr"
                )

                report = inspect_session_prerequisites(base, stage)
                self.assertEqual(report["overall_status"], expected_ready)
                if not owner:
                    self.assertEqual(report["systemd_user_session"]["gamescope_launch_units"]["status"], "missing")
                service.symlink_to("/dev/null")
                report = inspect_session_prerequisites(base, stage)
                service.unlink()
                self.assertEqual(report["systemd_user_session"]["gamescope_launch_units"]["status"], "masked")
                self.assertEqual(report["foss_integration_status"], "ready")
                self.assertEqual(report["overall_status"], "blocked" if owner else expected_ready)

                # The no-owner fixture has no main unit. Its effective drop-ins must
                # still be inspected, because the staged FOSS layer already has them.
                for kind in ("service", "directory", "dropin"):
                    if kind == "dropin":
                        dropin_dir.mkdir()
                    path = {
                        "service": service,
                        "directory": dropin_dir,
                        "dropin": dropin_dir / "90-private-sentinel.conf",
                    }[kind]
                    for target, status in (
                        ("../../../../../../private-sentinel", "escaping_symlink"),
                        (path.name, "symlink_loop"),
                    ):
                        with self.subTest(owner=owner, kind=kind, status=status):
                            path.symlink_to(target)
                            try:
                                report = inspect_session_prerequisites(base, stage)
                            finally:
                                path.unlink()
                            launch = report["systemd_user_session"]["gamescope_launch_units"]
                            self.assertEqual(launch["status"], status)
                            self.assertTrue(launch["unsafe"])
                            self.assertEqual(report["foss_integration_status"], "incompatible")
                            self.assertEqual(report["overall_status"], "blocked")
                            self.assertIn(f"gamescope_service_{status}", [e["code"] for e in report["foss_errors"]])
                            self.assertNotIn("private-sentinel", json.dumps(report))

                # A same-name drop-in masked in /etc makes a bad vendor link ineffective.
                vendor = base / f"usr/lib/systemd/user/{unit}.d"
                vendor.mkdir(parents=True, exist_ok=True)
                (vendor / "90-extra.conf").symlink_to("../../../../../../private-sentinel")
                (dropin_dir / "90-extra.conf").symlink_to("/dev/null")
                report = inspect_session_prerequisites(base, stage)
                self.assertEqual(report["overall_status"], expected_ready)
                self.assertFalse(report["systemd_user_session"]["gamescope_launch_units"]["unsafe"])

    def test_negative_wrong_arch_decoys_symlinks_missing_remap_and_incompatible_gamescope(self) -> None:
        x86_elf = _make_synthetic_elf64(e_machine=62, e_type=3)
        with tempfile.TemporaryDirectory(prefix="frico-xrs-neg-") as tmpdir:
            tmp = Path(tmpdir)

            # Case 1: wrong ELF arch (x86_64 driver_monado.so & x86_64 vrserver)
            b1, s1 = tmp / "b1", tmp / "s1"
            _populate_complete_two_layer_fixture(b1, s1, include_owner_steamvr=True)
            (s1 / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so").write_bytes(x86_elf)
            (b1 / "opt/steamvr/bin/linuxarm64/vrserver").write_bytes(x86_elf)
            r1 = inspect_session_prerequisites(b1, s1)
            self.assertEqual(r1["overall_status"], "blocked")
            self.assertEqual(r1["foss_integration_status"], "incompatible")
            self.assertEqual(r1["driver_monado"]["binary"]["status"], "wrong_elf_arch")
            self.assertEqual(r1["owner_steamvr_status"], "incompatible")
            self.assertEqual(r1["owner_steamvr_runtime"]["vrserver"]["status"], "wrong_elf_arch")

            # Case 2: directory-only decoys (empty /opt/steamvr and empty /usr/share/vulkan/icd.d)
            b2, s2 = tmp / "b2", tmp / "s2"
            _populate_complete_two_layer_fixture(b2, s2, include_owner_steamvr=False)
            (b2 / "opt/steamvr").mkdir(parents=True)
            shutil.rmtree(b2 / "usr/share/vulkan/icd.d")
            (b2 / "usr/share/vulkan/icd.d").mkdir(parents=True)
            r2 = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r2["owner_steamvr_status"], "directory_decoy")
            self.assertEqual(r2["nested_compositor_and_graphics"]["vulkan_icd"]["icd_dir_status"], "directory_decoy")
            self.assertIn("vulkan_icd_directory_decoy", [e["code"] for e in r2["foss_errors"]])

            # Case 3: unresolved symlink & missing controller remap destination inside present /opt/steamvr
            b3, s3 = tmp / "b3", tmp / "s3"
            _populate_complete_two_layer_fixture(b3, s3, include_owner_steamvr=True)
            (b3 / "usr/lib/libopencv_core.so.412").unlink()
            os.symlink("libopencv_core.so.412.missing", b3 / "usr/lib/libopencv_core.so.412")
            (b3 / "opt/steamvr/resources/input/default_pico_controller_remapping.json").unlink()
            r3 = inspect_session_prerequisites(b3, s3)
            self.assertEqual(
                r3["driver_monado"]["dependencies"]["libopencv_core.so.412"]["status"],
                "unresolved_symlink",
            )
            self.assertEqual(
                r3["driver_monado"]["controller_remapping"]["status"],
                "missing_remap_destination_in_steamvr",
            )
            self.assertEqual(r3["owner_steamvr_status"], "incompatible")

            # Case 4: Gamescope built WITHOUT OpenVR backend + sdl2-compat missing libSDL3.so.0
            b4, s4 = tmp / "b4", tmp / "s4"
            _populate_complete_two_layer_fixture(
                b4, s4, include_owner_steamvr=False, gamescope_with_openvr=False, include_sdl3=False
            )
            r4 = inspect_session_prerequisites(b4, s4)
            codes4 = {e["code"] for e in r4["foss_errors"]}
            self.assertEqual(r4["foss_integration_status"], "incompatible")
            self.assertIn("gamescope_missing_openvr_backend", codes4)
            self.assertIn("sdl2_compat_missing_libSDL3", codes4)

            # Case 5: conflicting Steam Frame driver enabled + forbidden PAM file staged
            b5, s5 = tmp / "b5", tmp / "s5"
            _populate_complete_two_layer_fixture(b5, s5, include_owner_steamvr=False)
            vrset = json.loads((s5 / "usr/share/pico4/steamvr.vrsettings").read_text(encoding="utf-8"))
            vrset["driver_cv"]["enable"] = True
            (s5 / "usr/share/pico4/steamvr.vrsettings").write_text(json.dumps(vrset), encoding="utf-8")
            (s5 / "etc/pam.d").mkdir(parents=True)
            (s5 / "etc/pam.d/pico4-session").write_text("auth sufficient pam_permit.so\n", encoding="utf-8")
            r5 = inspect_session_prerequisites(b5, s5)
            codes5 = {e["code"] for e in r5["foss_errors"]}
            self.assertIn("steamvr_contract_error", codes5)
            self.assertIn("forbidden_privilege_or_tuning_staged", codes5)

    def test_safe_opt_in_seed_user_config_and_path_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-seed-") as tmpdir:
            tmp = Path(tmpdir)
            base = tmp / "base"
            stage = tmp / "stage"
            _populate_complete_two_layer_fixture(base, stage, include_owner_steamvr=False)

            # Positive fresh private seed directory outside base, stage, $HOME, and repo
            seed_dir = tmp / "private-seed"
            res = seed_user_config(stage, seed_dir, base_root=base, redact_paths=True)
            self.assertTrue(res["seeded"])
            self.assertEqual(res["output_dir"], "<SEED_DIR>")
            self.assertEqual(stat.S_IMODE(seed_dir.stat().st_mode), 0o700)
            self.assertTrue((seed_dir / "home/steamos/.config/openvr/openvrpaths.vrpath").is_file())
            self.assertTrue((seed_dir / "home/steamos/.local/share/Steam/config/steamvr.vrsettings").is_file())
            self.assertTrue((seed_dir / "home/steamos/.local/share/Steam/logs").is_dir())
            self.assertTrue((seed_dir / "home/steamos/.steam/steam").is_symlink())
            self.assertTrue((seed_dir / "home/steamos/.steam/root").is_symlink())
            self.assertEqual(os.readlink(seed_dir / "home/steamos/.steam/steam"), "../.local/share/Steam")
            self.assertEqual(os.readlink(seed_dir / "home/steamos/.steam/root"), "../.local/share/Steam")
            dropin_file = seed_dir / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            self.assertTrue(dropin_file.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(dropin_file).st_mode), 0o644)
            dropin_txt = dropin_file.read_text(encoding="utf-8")
            parsed_dropin = parse_systemd_env_dropin(dropin_txt, require_inert_env_only=True)
            self.assertTrue(parsed_dropin["inert_env_only"], parsed_dropin["violations"])
            self.assertEqual(parsed_dropin["env"], RECOMMENDED_STEAMVR_USER_ENV)
            self.assertNotIn("Exec", dropin_txt)
            self.assertNotIn("[Install]", dropin_txt)
            self.assertTrue(res["scope_boundaries"]["inert_env_only_dropin"])
            self.assertFalse(res["scope_boundaries"]["auto_activation_staged"])
            # Confirm base & stage untouched
            self.assertFalse((base / "home").exists())
            self.assertFalse((stage / "home").exists())

            # Negative: refuse reusing existing seed_dir (non-empty or pre-existing empty; never overwrite/chmod!)
            with self.assertRaisesRegex(SessionAuditError, "already exists"):
                seed_user_config(stage, seed_dir, base_root=base)

            preexisting_empty = tmp / "preexisting-empty"
            preexisting_empty.mkdir()
            os.chmod(preexisting_empty, 0o755)
            with self.assertRaisesRegex(SessionAuditError, "already exists"):
                seed_user_config(stage, preexisting_empty, base_root=base)
            self.assertEqual(stat.S_IMODE(preexisting_empty.stat().st_mode), 0o755)
            self.assertEqual(list(preexisting_empty.iterdir()), [])

            # Negative: refuse non-default user_home_rel without leaking username or mutating authentic fixture
            orig_vrpath_bytes = (stage / "usr/share/pico4/openvrpaths.vrpath").read_bytes()
            non_default_out = tmp / "non-default-seed"
            with self.assertRaises(SessionAuditError) as ctx:
                seed_user_config(stage, non_default_out, user_home_rel="home/fixture-owner", base_root=base)
            self.assertNotIn("fixture-owner", str(ctx.exception))
            self.assertFalse(non_default_out.exists())
            self.assertEqual((stage / "usr/share/pico4/openvrpaths.vrpath").read_bytes(), orig_vrpath_bytes)

            err_home = io.StringIO()
            with redirect_stderr(err_home):
                rc_home = cli_main(
                    [
                        "seed-user-config",
                        "--target-stage",
                        str(stage),
                        "--base-root",
                        str(base),
                        "--output-dir",
                        str(non_default_out),
                        "--user-home-rel",
                        "home/fixture-owner",
                    ]
                )
            self.assertEqual(rc_home, 2)
            self.assertNotIn("fixture-owner", err_home.getvalue())
            self.assertFalse(non_default_out.exists())

            # Short-write resilience: chunked partial os.write completes exact files; 0-byte stall fails closed
            real_write = os.write

            def _chunked_write(fd: int, data: bytes | memoryview) -> int:
                return real_write(fd, bytes(data)[:19])

            chunked_dir = tmp / "chunked-seed"
            with mock.patch("os.write", side_effect=_chunked_write):
                res_chunked = seed_user_config(stage, chunked_dir, base_root=base, redact_paths=True)
            self.assertTrue(res_chunked["seeded"])
            self.assertEqual(
                (chunked_dir / "home/steamos/.config/openvr/openvrpaths.vrpath").read_bytes(),
                (seed_dir / "home/steamos/.config/openvr/openvrpaths.vrpath").read_bytes(),
            )
            self.assertEqual(
                (chunked_dir / "home/steamos/.local/share/Steam/config/steamvr.vrsettings").read_bytes(),
                (seed_dir / "home/steamos/.local/share/Steam/config/steamvr.vrsettings").read_bytes(),
            )

            calls = {"n": 0}

            def _stalled_write(fd: int, data: bytes | memoryview) -> int:
                calls["n"] += 1
                if calls["n"] == 1:
                    return real_write(fd, bytes(data)[:10])
                return 0

            stalled_dir = tmp / "stalled-seed"
            with mock.patch("os.write", side_effect=_stalled_write):
                with self.assertRaisesRegex(SessionAuditError, "short write"):
                    seed_user_config(stage, stalled_dir, base_root=base, redact_paths=True)
            self.assertFalse(stalled_dir.exists())

            # Negative: refuse writing inside base_root, target_stage, live $HOME, repo, or symlink
            with self.assertRaises(SessionAuditError):
                seed_user_config(stage, base / "sub", base_root=base)
            with self.assertRaises(SessionAuditError):
                seed_user_config(stage, stage / "sub", base_root=base)
            fake_home = tmp / "fake-home"
            fake_home.mkdir()
            with (
                mock.patch.dict(os.environ, {"HOME": str(fake_home)}),
                mock.patch.object(Path, "home", return_value=fake_home),
            ):
                with self.assertRaisesRegex(SessionAuditError, "HOME"):
                    seed_user_config(stage, fake_home / "frico-must-never-write", base_root=base)
                self.assertFalse((fake_home / "frico-must-never-write").exists())
            with self.assertRaisesRegex(SessionAuditError, "repository"):
                seed_user_config(stage, REPO_ROOT / "xr/session/must-never-write", base_root=base)

            real_empty = tmp / "real-empty"
            real_empty.mkdir()
            sym = tmp / "sym-seed"
            sym.symlink_to(real_empty)
            with self.assertRaisesRegex(SessionAuditError, "symlink"):
                seed_user_config(stage, sym, base_root=base)

            # Negative: refuse seeding from a tampered frico_target stage with invalid manifest.json
            tampered_stage = tmp / "tampered-stage"
            shutil.copytree(stage, tampered_stage / "overlay", symlinks=True)
            (tampered_stage / "manifest.json").write_text('{"schema_version": 1, "entries": []}\n', encoding="utf-8")
            with self.assertRaisesRegex(SessionAuditError, "unverified|verification"):
                seed_user_config(tampered_stage, tmp / "tampered-seed-out", base_root=base)
            self.assertFalse((tmp / "tampered-seed-out").exists())

    def test_cli_reference_and_inspect_exit_codes(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["reference", "--format", "json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(len(doc["foss_arm64_gamescope_packages"]), 3)

        with tempfile.TemporaryDirectory(prefix="frico-xrs-cli-") as tmpdir:
            tmp = Path(tmpdir)
            base, stage = tmp / "base", tmp / "stage"
            _populate_complete_two_layer_fixture(base, stage, include_owner_steamvr=False)
            out = io.StringIO()
            with redirect_stdout(out):
                rc_ok = cli_main(
                    ["inspect", "--base-root", str(base), "--target-stage", str(stage), "--format", "json"]
                )
            self.assertEqual(rc_ok, 0)
            rep = json.loads(out.getvalue())
            self.assertEqual(rep["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertNotIn(str(tmp), out.getvalue())

            err = io.StringIO()
            missing_base = tmp / "missing-secret-base"
            with redirect_stderr(err):
                rc_err = cli_main(
                    ["inspect", "--base-root", str(missing_base), "--target-stage", str(stage)]
                )
            self.assertEqual(rc_err, 2)
            self.assertIn("error:", err.getvalue())
            self.assertNotIn(str(tmp), err.getvalue())

    def test_negative_execute_bits_truncated_elf_and_owner_steamvr_dependencies(self) -> None:
        # Header-only 64-byte ELF64 AArch64 without program headers must fail structural check
        header_only = struct.pack(
            "<16sHHIQQQIHHHHHH",
            b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
            3,
            183,
            1,
            0,
            0,
            0,
            0,
            64,
            0,
            0,
            0,
            0,
            0,
        )
        hdr_res = inspect_elf64_aarch64_bytes(header_only)
        self.assertFalse(hdr_res["ok"])
        self.assertEqual(hdr_res["code"], "invalid_elf_structure")

        with tempfile.TemporaryDirectory(prefix="frico-xrs-exec-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Non-executable vrserver (chmod 0600) must NOT report ready
            b1, s1 = tmp / "b1", tmp / "s1"
            _populate_complete_two_layer_fixture(b1, s1, include_owner_steamvr=True)
            os.chmod(b1 / "opt/steamvr/bin/linuxarm64/vrserver", 0o600)
            r1 = inspect_session_prerequisites(b1, s1)
            self.assertEqual(r1["overall_status"], "blocked")
            self.assertEqual(r1["owner_steamvr_status"], "incompatible")
            self.assertEqual(r1["owner_steamvr_runtime"]["vrserver"]["status"], "not_executable")

            # 2. Truncate vrserver to 64 bytes AND mid-segment truncation must fail
            b2, s2 = tmp / "b2", tmp / "s2"
            _populate_complete_two_layer_fixture(b2, s2, include_owner_steamvr=True)
            vrs2 = b2 / "opt/steamvr/bin/linuxarm64/vrserver"
            orig_vrs = vrs2.read_bytes()
            vrs2.write_bytes(orig_vrs[:64])
            os.chmod(vrs2, 0o755)
            r2 = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r2["overall_status"], "blocked")
            self.assertEqual(r2["owner_steamvr_status"], "incompatible")
            self.assertEqual(r2["owner_steamvr_runtime"]["vrserver"]["status"], "truncated_elf")

            # Mid-segment truncation (header + Phdr intact, segment/section cut short)
            vrs2.write_bytes(orig_vrs[:-16])
            os.chmod(vrs2, 0o755)
            r2b = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r2b["overall_status"], "blocked")
            self.assertEqual(r2b["owner_steamvr_runtime"]["vrserver"]["status"], "truncated_elf")

            # 3. Non-executable gamescope, Xwayland, and vrcompositor must fail
            for rel_bin, section_key, bin_key in (
                ("usr/bin/gamescope", "nested_compositor_and_graphics", "gamescope"),
                ("usr/bin/Xwayland", "nested_compositor_and_graphics", "xwayland"),
                ("opt/steamvr/bin/linuxarm64/vrcompositor", "owner_steamvr_runtime", "vrcompositor"),
            ):
                bx, sx = tmp / f"b-{bin_key}", tmp / f"s-{bin_key}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=True)
                os.chmod(bx / rel_bin, 0o600)
                rx = inspect_session_prerequisites(bx, sx)
                self.assertEqual(rx["overall_status"], "blocked")
                self.assertEqual(rx[section_key][bin_key]["status"], "not_executable")

            # 4. Owner vrserver missing direct DT_NEEDED dependency must fail; valid $ORIGIN RPATH dep passes
            b4, s4 = tmp / "b4", tmp / "s4"
            _populate_complete_two_layer_fixture(b4, s4, include_owner_steamvr=True)
            vrs4 = b4 / "opt/steamvr/bin/linuxarm64/vrserver"
            vrs4.write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libc.so.6", "libsteamvr_private_core.so"],
                    dt_rpath="$ORIGIN/../lib/linuxarm64",
                )
            )
            os.chmod(vrs4, 0o755)
            r4_missing = inspect_session_prerequisites(b4, s4)
            self.assertEqual(r4_missing["overall_status"], "blocked")
            self.assertEqual(r4_missing["owner_steamvr_status"], "incompatible")
            self.assertIn(
                "owner_steamvr_dependencies_incompatible",
                [g["code"] for g in r4_missing["owner_prerequisites"]],
            )

            (b4 / "opt/steamvr/lib/linuxarm64").mkdir(parents=True, exist_ok=True)
            (b4 / "opt/steamvr/lib/linuxarm64/libsteamvr_private_core.so").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3)
            )
            r4_ok = inspect_session_prerequisites(b4, s4)
            self.assertEqual(r4_ok["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertEqual(
                r4_ok["owner_steamvr_runtime"]["dependencies"]["vrserver"]["libsteamvr_private_core.so"]["status"],
                "ok_aarch64",
            )

    def test_egl_glx_glvnd_gbm_gallium_zink_gates_and_cli(self) -> None:
        x86_so = _make_synthetic_elf64(e_machine=62, e_type=3)
        empty_aarch64_so = _make_synthetic_elf64(e_machine=183, e_type=3)

        with tempfile.TemporaryDirectory(prefix="frico-xrs-glz-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Positive: modern Mesa 26.3 direct-linked Gallium + split dri_gbm.so (NO usr/lib/dri/zink_dri.so or libdril_dri.so)
            b_mod, s_mod = tmp / "b-mod", tmp / "s-mod"
            _populate_complete_two_layer_fixture(b_mod, s_mod, include_owner_steamvr=False)
            self.assertFalse((b_mod / "usr/lib/dri").exists())
            out_txt = io.StringIO()
            with redirect_stdout(out_txt):
                rc_mod = cli_main(
                    ["inspect", "--base-root", str(b_mod), "--target-stage", str(s_mod), "--format", "text"]
                )
            self.assertEqual(rc_mod, 0)
            self.assertIn("Overall Status      : foss-ready-pending-owner-steamvr", out_txt.getvalue())
            self.assertIn("gbm=split_dri_gbm_plugin zink=direct_linked_gallium", out_txt.getvalue())

            # 2. Positive supported alternative: built-in Gallium libgbm.so.1 (NO dri_gbm.so, NO dri/zink_dri.so)
            b_bi, s_bi = tmp / "b-bi", tmp / "s-bi"
            _populate_complete_two_layer_fixture(
                b_bi, s_bi, include_owner_steamvr=False, gbm_mode="builtin_gallium"
            )
            self.assertFalse((b_bi / "usr/lib/gbm").exists())
            r_bi = inspect_session_prerequisites(b_bi, s_bi)
            self.assertEqual(r_bi["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(
                r_bi["nested_compositor_and_graphics"]["opengl_egl_zink"]["gbm_backend"]["mode"],
                "builtin_gallium",
            )
            self.assertEqual(
                r_bi["nested_compositor_and_graphics"]["opengl_egl_zink"]["zink_backing"]["mode"],
                "direct_linked_gallium",
            )

            # 3. Positive supported alternative: legacy non-stub usr/lib/dri/zink_dri.so when providers do not link libgallium
            b_leg, s_leg = tmp / "b-leg", tmp / "s-leg"
            _populate_complete_two_layer_fixture(b_leg, s_leg, include_owner_steamvr=False)
            (b_leg / "usr/lib/libgallium-26.3.0-devel.so").unlink()
            (b_leg / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libgbm.so.1", "libdrm.so.2", "libc.so.6"])
            )
            (b_leg / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libdrm.so.2", "libxcb-glx.so.0", "libc.so.6"])
            )
            (b_leg / "usr/lib/gbm/dri_gbm.so").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libdrm.so.2", "libc.so.6"])
            )
            (b_leg / "usr/lib/dri").mkdir(parents=True, exist_ok=True)
            (b_leg / "usr/lib/dri/zink_dri.so").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libdrm.so.2", "libvulkan.so.1", "libc.so.6"])
            )
            r_leg = inspect_session_prerequisites(b_leg, s_leg)
            self.assertEqual(r_leg["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(
                r_leg["nested_compositor_and_graphics"]["opengl_egl_zink"]["zink_backing"]["mode"],
                "legacy_dri_zink",
            )

            # 4. Negative regression: completely missing EGL/GLX/GLVND/GBM/Gallium MUST block (FOSS-only AND with SteamVR!)
            for include_svr in (False, True):
                b_none, s_none = tmp / f"b-none-{include_svr}", tmp / f"s-none-{include_svr}"
                _populate_complete_two_layer_fixture(
                    b_none, s_none, include_owner_steamvr=include_svr, include_egl_glx_zink=False
                )
                r_none = inspect_session_prerequisites(b_none, s_none)
                self.assertEqual(r_none["overall_status"], "blocked")
                self.assertEqual(r_none["foss_integration_status"], "incomplete")
                codes = {e["code"] for e in r_none["foss_errors"]}
                self.assertIn("glvnd_dispatch_missing", codes)
                self.assertIn("egl_vendor_dir_missing", codes)
                self.assertIn("mesa_glx_missing", codes)
                self.assertIn("gbm_dri_plugin_missing", codes)
                out_cli = io.StringIO()
                with redirect_stdout(out_cli):
                    rc_none = cli_main(
                        ["inspect", "--base-root", str(b_none), "--target-stage", str(s_none), "--format", "json"]
                    )
                self.assertEqual(rc_none, 1)
                self.assertEqual(json.loads(out_cli.getvalue())["overall_status"], "blocked")

            # 5. Negative: missing dependency behind Gallium (libsensors.so.5) MUST block even with SteamVR present
            for include_svr in (False, True):
                b_sens, s_sens = tmp / f"b-sens-{include_svr}", tmp / f"s-sens-{include_svr}"
                _populate_complete_two_layer_fixture(b_sens, s_sens, include_owner_steamvr=include_svr)
                (b_sens / "usr/lib/libsensors.so.5").unlink()
                r_sens = inspect_session_prerequisites(b_sens, s_sens)
                self.assertEqual(r_sens["overall_status"], "blocked")
                self.assertEqual(r_sens["foss_integration_status"], "incomplete")
                self.assertIn("mesa_gallium_dep_missing", [e["code"] for e in r_sens["foss_errors"]])
                self.assertEqual(
                    r_sens["nested_compositor_and_graphics"]["opengl_egl_zink"]["gallium_libraries"][
                        "libgallium-26.3.0-devel.so"
                    ]["dependencies"]["libsensors.so.5"]["status"],
                    "missing",
                )

            # 6. Negative: missing libgallium-26.3.0-devel.so itself MUST block
            b_nogal, s_nogal = tmp / "b-nogal", tmp / "s-nogal"
            _populate_complete_two_layer_fixture(b_nogal, s_nogal, include_owner_steamvr=True)
            (b_nogal / "usr/lib/libgallium-26.3.0-devel.so").unlink()
            r_nogal = inspect_session_prerequisites(b_nogal, s_nogal)
            self.assertEqual(r_nogal["overall_status"], "blocked")
            codes_ng = {e["code"] for e in r_nogal["foss_errors"]}
            self.assertIn("mesa_egl_dep_missing", codes_ng)
            self.assertIn("mesa_glx_dep_missing", codes_ng)
            self.assertIn("gbm_dri_plugin_dep_missing", codes_ng)

            # 7. Negative: stub libgbm.so.1 without split usr/lib/gbm/dri_gbm.so MUST block
            b_nogbm, s_nogbm = tmp / "b-nogbm", tmp / "s-nogbm"
            _populate_complete_two_layer_fixture(b_nogbm, s_nogbm, include_owner_steamvr=False)
            (b_nogbm / "usr/lib/gbm/dri_gbm.so").unlink()
            r_nogbm = inspect_session_prerequisites(b_nogbm, s_nogbm)
            self.assertEqual(r_nogbm["overall_status"], "blocked")
            self.assertIn("gbm_dri_plugin_missing", [e["code"] for e in r_nogbm["foss_errors"]])

            # 8. Negative: missing each key GLVND/Wayland-EGL/XCB-GLX dispatcher or libGLX_mesa.so.0 MUST block
            for missing_so in (*REQUIRED_EGL_GLX_DISPATCH_SONAMES, "libGLX_mesa.so.0"):
                bd, sd = tmp / f"b-miss-{missing_so}", tmp / f"s-miss-{missing_so}"
                _populate_complete_two_layer_fixture(bd, sd, include_owner_steamvr=False)
                (bd / "usr/lib" / missing_so).unlink()
                rd = inspect_session_prerequisites(bd, sd)
                self.assertEqual(rd["overall_status"], "blocked", f"expected blocked when {missing_so} missing")

            # 9. Negative: empty egl_vendor.d decoy, malformed JSON, non-Mesa vendor JSON, unsafe ICD.library_path
            b_dec, s_dec = tmp / "b-dec", tmp / "s-dec"
            _populate_complete_two_layer_fixture(b_dec, s_dec, include_owner_steamvr=False)
            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").unlink()
            r_dec = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_dec["overall_status"], "blocked")
            self.assertEqual(r_dec["foss_integration_status"], "incompatible")
            self.assertIn("egl_vendor_directory_decoy", [e["code"] for e in r_dec["foss_errors"]])

            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text("{not-json", encoding="utf-8")
            r_mal = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_mal["overall_status"], "blocked")
            self.assertEqual(r_mal["foss_integration_status"], "incompatible")
            self.assertIn("egl_vendor_malformed_json", [e["code"] for e in r_mal["foss_errors"]])

            (b_dec / "usr/lib/libEGL_other.so.0").write_bytes(empty_aarch64_so)
            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
                json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": "libEGL_other.so.0"}}),
                encoding="utf-8",
            )
            r_nonmesa = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_nonmesa["overall_status"], "blocked")
            self.assertIn("egl_vendor_no_valid_mesa_aarch64", [e["code"] for e in r_nonmesa["foss_errors"]])

            (b_dec / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
                json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": "../../etc/passwd"}}),
                encoding="utf-8",
            )
            r_unsafe = inspect_session_prerequisites(b_dec, s_dec)
            self.assertEqual(r_unsafe["overall_status"], "blocked")
            self.assertEqual(r_unsafe["foss_integration_status"], "incompatible")
            self.assertIn("egl_vendor_unsafe_path", [e["code"] for e in r_unsafe["foss_errors"]])

            # 10. Negative: hollow filename decoys (no Gallium, no dri/zink_dri.so) & libdril_dri.so stub without Gallium
            b_hol, s_hol = tmp / "b-hol", tmp / "s-hol"
            _populate_complete_two_layer_fixture(b_hol, s_hol, include_owner_steamvr=False)
            (b_hol / "usr/lib/libgallium-26.3.0-devel.so").unlink()
            (b_hol / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
            (b_hol / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
            (b_hol / "usr/lib/gbm/dri_gbm.so").write_bytes(empty_aarch64_so)
            r_hol = inspect_session_prerequisites(b_hol, s_hol)
            self.assertEqual(r_hol["overall_status"], "blocked")
            self.assertIn("mesa_zink_backend_missing", [e["code"] for e in r_hol["foss_errors"]])

            # Add Mesa 26.3 libdril_dri.so stub (links libgbm.so.1 only, no libgallium) -> MUST still reject!
            (b_hol / "usr/lib/dri").mkdir(parents=True, exist_ok=True)
            (b_hol / "usr/lib/dri/libdril_dri.so").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libgbm.so.1", "libc.so.6"])
            )
            os.symlink("libdril_dri.so", b_hol / "usr/lib/dri/zink_dri.so")
            r_dril = inspect_session_prerequisites(b_hol, s_hol)
            self.assertEqual(r_dril["overall_status"], "blocked")
            self.assertEqual(r_dril["foss_integration_status"], "incompatible")
            self.assertIn("mesa_zink_dril_stub_without_gallium", [e["code"] for e in r_dril["foss_errors"]])

            # Partial unbacked provider (EGL links Gallium, GLX is hollow stub) -> MUST reject!
            b_part, s_part = tmp / "b-part", tmp / "s-part"
            _populate_complete_two_layer_fixture(b_part, s_part, include_owner_steamvr=False)
            (b_part / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
            r_part = inspect_session_prerequisites(b_part, s_part)
            self.assertEqual(r_part["overall_status"], "blocked")
            self.assertEqual(r_part["foss_integration_status"], "incompatible")
            self.assertIn("mesa_zink_provider_unbacked", [e["code"] for e in r_part["foss_errors"]])

            # 11. Negative: wrong arch (x86_64) on EGL provider, dri_gbm.so, and libsensors.so.5 behind Gallium
            for label, target_rel, exp_code in (
                ("x86-egl", "usr/lib/libEGL_mesa.so.0.0.0", "mesa_egl_wrong_elf_arch"),
                ("x86-gbm", "usr/lib/gbm/dri_gbm.so", "gbm_dri_plugin_wrong_elf_arch"),
                ("x86-sens", "usr/lib/libsensors.so.5", "mesa_gallium_dep_wrong_elf_arch"),
            ):
                bx, sx = tmp / f"b-{label}", tmp / f"s-{label}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=True)
                (bx / target_rel).write_bytes(x86_so)
                rx = inspect_session_prerequisites(bx, sx)
                self.assertEqual(rx["overall_status"], "blocked")
                self.assertEqual(rx["foss_integration_status"], "incompatible")
                self.assertIn(exp_code, [e["code"] for e in rx["foss_errors"]])

            # 12. Negative: unsafe escaping symlinks & directory decoys on GBM plugin, GLX provider, and egl_vendor.d
            b_esc, s_esc = tmp / "b-esc", tmp / "s-esc"
            _populate_complete_two_layer_fixture(b_esc, s_esc, include_owner_steamvr=False)
            (b_esc / "usr/lib/gbm/dri_gbm.so").unlink()
            os.symlink("../../../../etc/passwd", b_esc / "usr/lib/gbm/dri_gbm.so")
            (b_esc / "usr/lib/libGLX_mesa.so.0").unlink()
            (b_esc / "usr/lib/libGLX_mesa.so.0").mkdir()
            (b_esc / "etc/glvnd").mkdir(parents=True, exist_ok=True)
            os.symlink("../../../../etc", b_esc / "etc/glvnd/egl_vendor.d")
            r_esc = inspect_session_prerequisites(b_esc, s_esc)
            self.assertEqual(r_esc["overall_status"], "blocked")
            self.assertEqual(r_esc["foss_integration_status"], "incompatible")
            codes_esc = {e["code"] for e in r_esc["foss_errors"]}
            self.assertIn("gbm_dri_plugin_escaping_symlink", codes_esc)
            self.assertIn("mesa_glx_directory_decoy", codes_esc)
            self.assertIn("egl_vendor_dir_escaping_symlink", codes_esc)

    def test_review_regressions_list_merged_dir_canary_unsafe_coexistence_and_multi_mesa(self) -> None:
        x86_so = _make_synthetic_elf64(e_machine=62, e_type=3)
        empty_aarch64_so = _make_synthetic_elf64(e_machine=183, e_type=3)

        with tempfile.TemporaryDirectory(prefix="frico-xrs-rev-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. TwoLayerRoot.list_merged_dir must NEVER traverse intermediate symlink in non-winning layer
            host_secret = tmp / "host-secret-sibling"
            (host_secret / "egl_vendor.d").mkdir(parents=True)
            (host_secret / "egl_vendor.d/99_host_canary.json").write_text(
                json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": "libEGL_canary.so.0"}}),
                encoding="utf-8",
            )
            b_can, s_can = tmp / "b-can", tmp / "s-can"
            _populate_complete_two_layer_fixture(b_can, s_can, include_owner_steamvr=False)
            # Winning directory in target_overlay; shadowed intermediate symlink in base_root -> host_secret
            (s_can / "usr/share/glvnd/egl_vendor.d").mkdir(parents=True, exist_ok=True)
            shutil.copyfile(
                b_can / "usr/share/glvnd/egl_vendor.d/50_mesa.json",
                s_can / "usr/share/glvnd/egl_vendor.d/50_mesa.json",
            )
            shutil.rmtree(b_can / "usr/share/glvnd")
            os.symlink(os.path.relpath(host_secret, b_can / "usr/share"), b_can / "usr/share/glvnd")

            two = TwoLayerRoot(b_can, s_can)
            listed = two.list_merged_dir("usr/share/glvnd/egl_vendor.d")
            self.assertEqual(listed, ["50_mesa.json"])
            self.assertNotIn("99_host_canary.json", listed)

            r_can = inspect_session_prerequisites(b_can, s_can, redact_paths=True)
            self.assertEqual(r_can["overall_status"], "foss-ready-pending-owner-steamvr")
            raw_can = json.dumps(r_can)
            self.assertNotIn("99_host_canary", raw_can)
            self.assertNotIn("host-secret-sibling", raw_can)

            # Normal merged directories + legitimate in-root virtual symlinks still work
            b_mrg, s_mrg = tmp / "b-mrg", tmp / "s-mrg"
            _populate_complete_two_layer_fixture(b_mrg, s_mrg, include_owner_steamvr=False)
            (b_mrg / "usr/lib/libEGL_other.so.0").write_bytes(empty_aarch64_so)
            (s_mrg / "usr/share/glvnd/egl_vendor.d").mkdir(parents=True, exist_ok=True)
            (s_mrg / "usr/share/glvnd/egl_vendor.d/60_other.json").write_text(
                json.dumps({"file_format_version": "1.0.1", "ICD": {"library_path": "libEGL_other.so.0"}}),
                encoding="utf-8",
            )
            two_mrg = TwoLayerRoot(b_mrg, s_mrg)
            self.assertEqual(two_mrg.list_merged_dir("usr/share/glvnd/egl_vendor.d"), ["50_mesa.json", "60_other.json"])
            # Coexisting legitimate vendor (with 1.0.1 format version) passes cleanly
            r_coex = inspect_session_prerequisites(b_mrg, s_mrg, redact_paths=True)
            self.assertEqual(r_coex["overall_status"], "foss-ready-pending-owner-steamvr")
            glz_coex = r_coex["nested_compositor_and_graphics"]["opengl_egl_zink"]
            self.assertEqual(glz_coex["egl_vendor"]["status"], "ok_aarch64")
            self.assertEqual(len(glz_coex["egl_vendor"]["valid_aarch64_providers"]), 2)
            self.assertEqual(len(glz_coex["egl_vendor"]["valid_mesa_aarch64_providers"]), 1)

            # Legitimate in-root virtual symlink to egl_vendor.d directory
            b_vsym, s_vsym = tmp / "b-vsym", tmp / "s-vsym"
            _populate_complete_two_layer_fixture(b_vsym, s_vsym, include_owner_steamvr=False)
            (b_vsym / "usr/share/glvnd/egl_vendor.d").rename(b_vsym / "usr/share/glvnd/real_egl_vendor.d")
            os.symlink("real_egl_vendor.d", b_vsym / "usr/share/glvnd/egl_vendor.d")
            r_vsym = inspect_session_prerequisites(b_vsym, s_vsym)
            self.assertEqual(r_vsym["overall_status"], "foss-ready-pending-owner-steamvr")

            # 2. Valid 50_mesa.json + extra 60_other.json resolving to escaping/loop symlink MUST fail closed & scrub secrets
            for mode in ("escaping", "loop", "unsafe_field"):
                b_u, s_u = tmp / f"b-u-{mode}", tmp / f"s-u-{mode}"
                _populate_complete_two_layer_fixture(b_u, s_u, include_owner_steamvr=False)
                if mode == "escaping":
                    os.symlink("../../../../secret_host_canary_target", b_u / "usr/lib/libEGL_evil.so.0")
                    lib_val = "libEGL_evil.so.0"
                    exp_status = "escaping_symlink"
                    exp_code = "egl_vendor_escaping_symlink"
                elif mode == "loop":
                    os.symlink("libEGL_loop_b.so.0", b_u / "usr/lib/libEGL_loop_a.so.0")
                    os.symlink("libEGL_loop_a.so.0", b_u / "usr/lib/libEGL_loop_b.so.0")
                    lib_val = "libEGL_loop_a.so.0"
                    exp_status = "symlink_loop"
                    exp_code = "egl_vendor_symlink_loop"
                else:
                    lib_val = "../../secret_icd_canary_path.so"
                    exp_status = "unsafe_path"
                    exp_code = "egl_vendor_unsafe_path"
                (b_u / "usr/share/glvnd/egl_vendor.d/60_other.json").write_text(
                    json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": lib_val}}),
                    encoding="utf-8",
                )
                r_u = inspect_session_prerequisites(b_u, s_u, redact_paths=True)
                self.assertEqual(r_u["overall_status"], "blocked", mode)
                self.assertEqual(r_u["foss_integration_status"], "incompatible", mode)
                self.assertEqual(
                    r_u["nested_compositor_and_graphics"]["opengl_egl_zink"]["egl_vendor"]["status"],
                    exp_status,
                    mode,
                )
                self.assertIn(exp_code, [e["code"] for e in r_u["foss_errors"]], mode)
                raw_u = json.dumps(r_u)
                self.assertNotIn("secret_host_canary_target", raw_u)
                self.assertNotIn("secret_icd_canary_path", raw_u)

            # 3. GLVND file_format_version & malformed field vs directory decoy vs unsafe distinction
            for bad_label, bad_doc in (
                ("missing_ver", {"ICD": {"library_path": "libEGL_mesa.so.0"}}),
                ("ver_2_0_0", {"file_format_version": "2.0.0", "ICD": {"library_path": "libEGL_mesa.so.0"}}),
                ("ver_1_1_0", {"file_format_version": "1.1.0", "ICD": {"library_path": "libEGL_mesa.so.0"}}),
                ("empty_lib", {"file_format_version": "1.0.0", "ICD": {"library_path": ""}}),
                ("missing_lib", {"file_format_version": "1.0.0", "ICD": {}}),
            ):
                b_fv, s_fv = tmp / f"b-fv-{bad_label}", tmp / f"s-fv-{bad_label}"
                _populate_complete_two_layer_fixture(b_fv, s_fv, include_owner_steamvr=False)
                (b_fv / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(json.dumps(bad_doc), encoding="utf-8")
                r_fv = inspect_session_prerequisites(b_fv, s_fv)
                codes_fv = {e["code"] for e in r_fv["foss_errors"]}
                self.assertEqual(r_fv["overall_status"], "blocked", bad_label)
                self.assertEqual(r_fv["foss_integration_status"], "incompatible", bad_label)
                self.assertIn("egl_vendor_malformed_json", codes_fv, bad_label)
                self.assertNotIn("egl_vendor_unsafe_path", codes_fv, bad_label)

            # Directory decoy named 50_mesa.json inside egl_vendor.d (distinct from unsafe)
            b_md, s_md = tmp / "b-md", tmp / "s-md"
            _populate_complete_two_layer_fixture(b_md, s_md, include_owner_steamvr=False)
            (b_md / "usr/share/glvnd/egl_vendor.d/50_mesa.json").unlink()
            (b_md / "usr/share/glvnd/egl_vendor.d/50_mesa.json").mkdir()
            r_md = inspect_session_prerequisites(b_md, s_md)
            codes_md = {e["code"] for e in r_md["foss_errors"]}
            self.assertEqual(r_md["overall_status"], "blocked")
            self.assertEqual(r_md["foss_integration_status"], "incompatible")
            self.assertIn("mesa_egl_directory_decoy", codes_md)
            self.assertNotIn("egl_vendor_unsafe_path", codes_md)

            # 4. Severity ranking: missing 10_other.json BEFORE x86_64 50_mesa.json MUST report incompatible (wrong_elf_arch)
            b_sev, s_sev = tmp / "b-sev", tmp / "s-sev"
            _populate_complete_two_layer_fixture(b_sev, s_sev, include_owner_steamvr=False)
            (b_sev / "usr/share/glvnd/egl_vendor.d/10_other.json").write_text(
                json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": "libEGL_other_missing.so.0"}}),
                encoding="utf-8",
            )
            (b_sev / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(x86_so)
            r_sev = inspect_session_prerequisites(b_sev, s_sev)
            self.assertEqual(r_sev["overall_status"], "blocked")
            self.assertEqual(r_sev["foss_integration_status"], "incompatible")
            self.assertEqual(
                r_sev["nested_compositor_and_graphics"]["opengl_egl_zink"]["egl_vendor"]["status"],
                "wrong_elf_arch",
            )
            self.assertIn("mesa_egl_wrong_elf_arch", [e["code"] for e in r_sev["foss_errors"]])

            # 5. Multi-Mesa manifests: second Mesa manifest linking libgallium-alt.so with missing DT_NEEDED MUST block
            b_m2, s_m2 = tmp / "b-m2", tmp / "s-m2"
            _populate_complete_two_layer_fixture(b_m2, s_m2, include_owner_steamvr=False)
            (b_m2 / "usr/lib/libgallium-alt.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183, e_type=3, dt_needed=["libalt_missing_dep.so.1", "libc.so.6"]
                )
            )
            (b_m2 / "usr/lib/libEGL_mesa_alt.so.0").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183, e_type=3, dt_needed=["libgallium-alt.so", "libc.so.6"]
                )
            )
            (b_m2 / "usr/share/glvnd/egl_vendor.d/60_mesa_alt.json").write_text(
                json.dumps({"file_format_version": "1.0.0", "ICD": {"library_path": "libEGL_mesa_alt.so.0"}}),
                encoding="utf-8",
            )
            r_m2 = inspect_session_prerequisites(b_m2, s_m2)
            self.assertEqual(r_m2["overall_status"], "blocked")
            self.assertEqual(r_m2["foss_integration_status"], "incomplete")
            self.assertIn("mesa_gallium_dep_missing", [e["code"] for e in r_m2["foss_errors"]])
            glz_m2 = r_m2["nested_compositor_and_graphics"]["opengl_egl_zink"]
            self.assertIn("libgallium-alt.so", glz_m2["gallium_libraries"])
            self.assertFalse(glz_m2["gallium_libraries"]["libgallium-alt.so"]["ok"])
            self.assertEqual(glz_m2["gallium_libraries"]["libgallium-alt.so"]["status"], "dep_missing")
            self.assertEqual(glz_m2["zink_backing"]["mode"], "direct_linked_gallium_blocked")
            self.assertFalse(glz_m2["zink_backing"]["ready"])
            self.assertEqual(glz_m2["egl_vendor"]["status"], "gallium_dep_blocked")

            # Also verify missing or wrong-arch libgallium-26.3.0-devel.so never reports zink_backing ready
            for gal_mode in ("missing", "wrong_arch"):
                b_gb, s_gb = tmp / f"b-gb-{gal_mode}", tmp / f"s-gb-{gal_mode}"
                _populate_complete_two_layer_fixture(b_gb, s_gb, include_owner_steamvr=False)
                if gal_mode == "missing":
                    (b_gb / "usr/lib/libgallium-26.3.0-devel.so").unlink()
                else:
                    (b_gb / "usr/lib/libgallium-26.3.0-devel.so").write_bytes(x86_so)
                r_gb = inspect_session_prerequisites(b_gb, s_gb)
                self.assertEqual(r_gb["overall_status"], "blocked", gal_mode)
                glz_gb = r_gb["nested_compositor_and_graphics"]["opengl_egl_zink"]
                self.assertEqual(glz_gb["zink_backing"]["mode"], "direct_linked_gallium_blocked", gal_mode)
                self.assertFalse(glz_gb["zink_backing"]["ready"], gal_mode)
                self.assertNotEqual(glz_gb["egl_vendor"]["status"], "ok_aarch64", gal_mode)
                self.assertNotEqual(glz_gb["glx_mesa"]["status"], "ok_aarch64", gal_mode)
                self.assertNotEqual(glz_gb["gbm_backend"]["status"], "ok_aarch64", gal_mode)

            # 6. Hardlink, copy, or hollow DRIL stub as zink_dri.so (only libgbm + C/C++ runtime) MUST NOT report ready
            dril_stub_bytes = _make_synthetic_elf64(
                e_machine=183,
                e_type=3,
                dt_needed=[
                    "libgbm.so.1",
                    "libstdc++.so.6",
                    "libm.so.6",
                    "libgcc_s.so.1",
                    "libc.so.6",
                    "ld-linux-aarch64.so.1",
                ],
            )
            for alias_mode in ("hardlink", "copy", "hollow_empty"):
                b_dr, s_dr = tmp / f"b-dr-{alias_mode}", tmp / f"s-dr-{alias_mode}"
                _populate_complete_two_layer_fixture(b_dr, s_dr, include_owner_steamvr=False)
                (b_dr / "usr/lib/libgallium-26.3.0-devel.so").unlink()
                (b_dr / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
                (b_dr / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(empty_aarch64_so)
                (b_dr / "usr/lib/gbm/dri_gbm.so").write_bytes(empty_aarch64_so)
                (b_dr / "usr/lib/dri").mkdir(parents=True, exist_ok=True)
                if alias_mode == "hardlink":
                    (b_dr / "usr/lib/dri/libdril_dri.so").write_bytes(dril_stub_bytes)
                    os.link(b_dr / "usr/lib/dri/libdril_dri.so", b_dr / "usr/lib/dri/zink_dri.so")
                    (b_dr / "usr/lib/dri/libdril_dri.so").unlink()
                elif alias_mode == "copy":
                    (b_dr / "usr/lib/dri/zink_dri.so").write_bytes(dril_stub_bytes)
                else:
                    (b_dr / "usr/lib/dri/zink_dri.so").write_bytes(empty_aarch64_so)
                r_dr = inspect_session_prerequisites(b_dr, s_dr)
                self.assertEqual(r_dr["overall_status"], "blocked", alias_mode)
                self.assertEqual(r_dr["foss_integration_status"], "incompatible", alias_mode)
                self.assertIn("mesa_zink_dril_stub_without_gallium", [e["code"] for e in r_dr["foss_errors"]], alias_mode)
                self.assertFalse(
                    r_dr["nested_compositor_and_graphics"]["opengl_egl_zink"]["zink_backing"]["ready"],
                    alias_mode,
                )

    def test_issue42_active_user_config_separation_overrides_and_seed_readback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-42-usr-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. FOSS-only without /home/steamos stays foss-ready-pending-owner-steamvr
            b_foss, s_foss = tmp / "b-foss", tmp / "s-foss"
            _populate_complete_two_layer_fixture(b_foss, s_foss, include_owner_steamvr=False)
            self.assertFalse((b_foss / "home").exists())
            r_foss = inspect_session_prerequisites(b_foss, s_foss, redact_paths=True)
            self.assertEqual(r_foss["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(r_foss["template_contracts"]["status"], "ok")
            self.assertEqual(r_foss["active_user_config"]["status"], "absent_not_required_for_foss_stage")

            # 2. Owner /opt/steamvr present with valid templates BUT missing active /home/steamos MUST block
            b_nouser, s_nouser = tmp / "b-nouser", tmp / "s-nouser"
            _populate_complete_two_layer_fixture(
                b_nouser, s_nouser, include_owner_steamvr=True, include_active_user_config=False
            )
            r_nouser = inspect_session_prerequisites(b_nouser, s_nouser, redact_paths=True)
            self.assertEqual(r_nouser["template_contracts"]["status"], "ok")
            self.assertEqual(r_nouser["owner_steamvr_status"], "present_aarch64")
            self.assertEqual(r_nouser["active_user_config"]["status"], "missing")
            self.assertEqual(r_nouser["overall_status"], "blocked")
            owner_codes = {g["code"] for g in r_nouser["owner_prerequisites"]}
            self.assertIn("active_openvrpaths_missing", owner_codes)
            self.assertIn("active_steamvr_settings_missing", owner_codes)
            self.assertIn("active_steamvr_basalt_env_missing", owner_codes)

            # 3. Safe private seed readback via user_config_dir transitions owner base to ready without mutating base
            seed_dir = tmp / "private-seed-readback"
            seed_res = seed_user_config(s_nouser, seed_dir, base_root=b_nouser, redact_paths=True)
            self.assertTrue(seed_res["seeded"])
            r_seeded = inspect_session_prerequisites(
                b_nouser, s_nouser, user_config_dir=seed_dir, redact_paths=True
            )
            self.assertEqual(r_seeded["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertEqual(r_seeded["active_user_config"]["status"], "ok")
            self.assertEqual(r_seeded["active_user_config"]["source_mode"], "user_config_dir_overlay")
            self.assertEqual(r_seeded["active_user_config"]["steam_symlinks"]["steam"]["status"], "ok")
            self.assertTrue(r_seeded["active_user_config"]["steam_symlinks"]["steam"]["is_relative"])
            self.assertFalse((b_nouser / "home").exists())
            self.assertNotIn(str(tmp), json.dumps(r_seeded))

            # CLI --user-config-dir readback + FOSS-only seed readback
            cli_out = io.StringIO()
            with redirect_stdout(cli_out):
                rc_cli = cli_main(
                    [
                        "inspect",
                        "--base-root",
                        str(b_nouser),
                        "--target-stage",
                        str(s_nouser),
                        "--user-config-dir",
                        str(seed_dir),
                        "--format",
                        "json",
                    ]
                )
            self.assertEqual(rc_cli, 0)
            self.assertEqual(json.loads(cli_out.getvalue())["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertNotIn(str(tmp), cli_out.getvalue())

            r_foss_seed = inspect_session_prerequisites(b_foss, s_foss, user_config_dir=seed_dir, redact_paths=True)
            self.assertEqual(r_foss_seed["overall_status"], "foss-ready-pending-owner-steamvr")
            self.assertEqual(r_foss_seed["active_user_config"]["status"], "ok")

            # 4. Active steamvr.vrsettings invalid (enableLinuxVulkanAsync=false or driver_frame_hmd=true) while template ok
            for label, mutator in (
                ("async_false", lambda d: d["steamvr"].__setitem__("enableLinuxVulkanAsync", False)),
                ("multi_true", lambda d: d["steamvr"].__setitem__("activateMultipleDrivers", True)),
                ("frame_hmd_on", lambda d: d["driver_frame_hmd"].__setitem__("enable", True)),
            ):
                bx, sx = tmp / f"b-{label}", tmp / f"s-{label}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=True)
                cfg_p = bx / "home/steamos/.local/share/Steam/config/steamvr.vrsettings"
                doc = json.loads(cfg_p.read_text(encoding="utf-8"))
                mutator(doc)
                cfg_p.write_text(json.dumps(doc), encoding="utf-8")
                rx = inspect_session_prerequisites(bx, sx, redact_paths=True)
                self.assertEqual(rx["template_contracts"]["status"], "ok", label)
                self.assertEqual(rx["active_user_config"]["status"], "invalid", label)
                self.assertEqual(rx["overall_status"], "blocked", label)

            # 5. Overridden openvrpaths.vrpath config[0] pointing to custom in-home dir catches real effective file
            b_ovr, s_ovr = tmp / "b-ovr", tmp / "s-ovr"
            _populate_complete_two_layer_fixture(b_ovr, s_ovr, include_owner_steamvr=True)
            vp_p = b_ovr / "home/steamos/.config/openvr/openvrpaths.vrpath"
            vp_doc = json.loads(vp_p.read_text(encoding="utf-8"))
            vp_doc["config"] = ["/home/steamos/custom-steam/config"]
            vp_p.write_text(json.dumps(vp_doc), encoding="utf-8")
            # Default steamvr.vrsettings is still valid, but effective overridden file is missing -> MUST block!
            r_ovr_miss = inspect_session_prerequisites(b_ovr, s_ovr, redact_paths=True)
            self.assertEqual(r_ovr_miss["overall_status"], "blocked")
            self.assertEqual(r_ovr_miss["active_user_config"]["status"], "overridden_invalid")
            self.assertTrue(r_ovr_miss["active_user_config"]["steamvr_vrsettings"]["config_dir_overridden"])

            # Writing a broken overridden steamvr.vrsettings -> MUST still block
            custom_cfg = b_ovr / "home/steamos/custom-steam/config/steamvr.vrsettings"
            custom_cfg.parent.mkdir(parents=True, exist_ok=True)
            bad_doc = json.loads((UPSTREAM_FIXTURES / "steamvr.vrsettings").read_text(encoding="utf-8"))
            bad_doc["steamvr"]["enableLinuxVulkanAsync"] = False
            custom_cfg.write_text(json.dumps(bad_doc), encoding="utf-8")
            r_ovr_bad = inspect_session_prerequisites(b_ovr, s_ovr, redact_paths=True)
            self.assertEqual(r_ovr_bad["overall_status"], "blocked")
            self.assertEqual(r_ovr_bad["active_user_config"]["steamvr_vrsettings"]["status"], "overridden_invalid")

            # Fixing the effective overridden file -> PASSES (and does not leak custom dir name or arbitrary env secret)
            shutil.copyfile(UPSTREAM_FIXTURES / "steamvr.vrsettings", custom_cfg)
            ovr_drop = b_ovr / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            ovr_drop.write_text(
                ovr_drop.read_text(encoding="utf-8") + "Environment=OWNER_SECRET_KEY=top-secret-token\n",
                encoding="utf-8",
            )
            r_ovr_ok = inspect_session_prerequisites(b_ovr, s_ovr, redact_paths=True)
            self.assertEqual(r_ovr_ok["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertEqual(r_ovr_ok["active_user_config"]["status"], "ok")
            raw_ovr_json = json.dumps(r_ovr_ok)
            self.assertNotIn("custom-steam", raw_ovr_json)
            self.assertNotIn("OWNER_SECRET_KEY", raw_ovr_json)
            self.assertNotIn("top-secret-token", raw_ovr_json)

            # 6. Legitimate in-root symlink (active openvrpaths -> /usr/share/pico4/openvrpaths.vrpath) works;
            #    escaping symlink and live $HOME --user-config-dir are rejected fail-closed!
            b_sym, s_sym = tmp / "b-sym", tmp / "s-sym"
            _populate_complete_two_layer_fixture(b_sym, s_sym, include_owner_steamvr=True)
            (b_sym / "home/steamos/.config/openvr/openvrpaths.vrpath").unlink()
            os.symlink(
                "/usr/share/pico4/openvrpaths.vrpath",
                b_sym / "home/steamos/.config/openvr/openvrpaths.vrpath",
            )
            r_sym_ok = inspect_session_prerequisites(b_sym, s_sym, redact_paths=True)
            self.assertEqual(r_sym_ok["overall_status"], "prerequisites-ready-for-owner-bringup")

            (b_sym / "home/steamos/.config/openvr/openvrpaths.vrpath").unlink()
            os.symlink(
                "../../../../../../etc/passwd",
                b_sym / "home/steamos/.config/openvr/openvrpaths.vrpath",
            )
            r_sym_esc = inspect_session_prerequisites(b_sym, s_sym, redact_paths=True)
            self.assertEqual(r_sym_esc["overall_status"], "blocked")
            self.assertEqual(r_sym_esc["active_user_config"]["status"], "unsafe")
            self.assertNotIn("/etc/passwd", json.dumps(r_sym_esc))

            fake_home = tmp / "fake-live-home"
            fake_home.mkdir()
            with (
                mock.patch.dict(os.environ, {"HOME": str(fake_home)}),
                mock.patch.object(Path, "home", return_value=fake_home),
            ):
                with self.assertRaisesRegex(SessionAuditError, "HOME"):
                    inspect_session_prerequisites(b_nouser, s_nouser, user_config_dir=fake_home)

            # 7. Drop-in inert enforcement + Basalt backend override + system/user drop-in layering
            bad_seed = tmp / "bad-non-inert-seed"
            shutil.copytree(seed_dir, bad_seed, symlinks=True)
            bad_drop = bad_seed / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            bad_drop.write_text(
                bad_drop.read_text(encoding="utf-8") + "ExecStartPre=/bin/true\n[Install]\nWantedBy=default.target\n",
                encoding="utf-8",
            )
            r_non_inert = inspect_session_prerequisites(b_nouser, s_nouser, user_config_dir=bad_seed)
            self.assertEqual(r_non_inert["overall_status"], "blocked")
            self.assertIn("user_steamvr_dropin_not_inert_env_only", [e["code"] for e in r_non_inert["foss_errors"]])

            # System 50-pico4.conf (with ExecStartPre + pacing) + private seed 60-pico4-env.conf -> PASSES
            b_layer, s_layer = tmp / "b-layer", tmp / "s-layer"
            _populate_complete_two_layer_fixture(
                b_layer, s_layer, include_owner_steamvr=True, include_active_user_config=False
            )
            sys_drop = b_layer / "usr/lib/systemd/user/steamvr.service.d/50-pico4.conf"
            sys_drop.parent.mkdir(parents=True, exist_ok=True)
            sys_drop.write_text(
                "[Service]\nExecStartPre=/usr/bin/true\nEnvironment=PICO4_FRAMES_AHEAD=1\n",
                encoding="utf-8",
            )
            r_layer_ok = inspect_session_prerequisites(b_layer, s_layer, user_config_dir=seed_dir)
            self.assertEqual(r_layer_ok["overall_status"], "prerequisites-ready-for-owner-bringup")

            # Higher-sorting drop-in overriding PICO4_SLAM_BACKEND=stock MUST block
            override_drop = b_layer / "home/steamos/.config/systemd/user/steamvr.service.d/99-override.conf"
            override_drop.parent.mkdir(parents=True, exist_ok=True)
            override_drop.write_text("[Service]\nEnvironment=PICO4_SLAM_BACKEND=stock\n", encoding="utf-8")
            r_stock = inspect_session_prerequisites(b_layer, s_layer, user_config_dir=seed_dir)
            self.assertEqual(r_stock["overall_status"], "blocked")
            self.assertIn(
                "active_steamvr_slam_backend_overridden",
                [g["code"] for g in r_stock["owner_prerequisites"]],
            )

    def test_issue42_remapping_collection_basalt_swapchain_execs_and_conflicts(self) -> None:
        x86_so = _make_synthetic_elf64(e_machine=62, e_type=3)
        with tempfile.TemporaryDirectory(prefix="frico-xrs-42-hw-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Multi-layout default_pico_controller_remapping.json regressions (no substring bypass!)
            for label, payload, exp_status, exp_owner_status, exp_code in (
                ("empty_obj", {}, "destination_invalid_schema", "incompatible", "controller_remap_destination_invalid"),
                (
                    "flat_schema",
                    {"jsonid": "input_remapping", "from_controller_type": "frame_controller", "autoremappings": []},
                    "destination_invalid_schema",
                    "incompatible",
                    "controller_remap_destination_invalid",
                ),
                (
                    "substring_trick",
                    {
                        "layouts": [
                            {
                                "from_controller_type": "oculus_touch",
                                "comment": "mentions frame_controller only as text",
                                "autoremappings": [
                                    {"from": "/user/hand/left/input/thumbstick", "to": "/user/hand/left/input/joystick"}
                                ],
                            }
                        ]
                    },
                    "resolved_valid_layouts_missing_frame_merge",
                    "present_aarch64",
                    "frame_controller_remap_not_merged",
                ),
                (
                    "invalid_frame_target",
                    {
                        "layouts": [
                            {"from_controller_type": "oculus_touch", "autoremappings": []},
                            {
                                "from_controller_type": "frame_controller",
                                "autoremappings": [
                                    {
                                        "from": "/user/hand/right/input/thumbstick",
                                        "to": "/user/hand/right/input/does_not_exist",
                                    }
                                ],
                            },
                        ]
                    },
                    "destination_invalid_frame_remapping",
                    "incompatible",
                    "controller_remap_frame_invalid",
                ),
            ):
                bx, sx = tmp / f"b-rm-{label}", tmp / f"s-rm-{label}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=True)
                (bx / "opt/steamvr/resources/input/default_pico_controller_remapping.json").write_text(
                    json.dumps(payload), encoding="utf-8"
                )
                rx = inspect_session_prerequisites(bx, sx)
                self.assertEqual(rx["overall_status"], "blocked", label)
                self.assertEqual(rx["owner_steamvr_status"], exp_owner_status, label)
                self.assertEqual(rx["driver_monado"]["controller_remapping"]["status"], exp_status, label)
                self.assertFalse(rx["driver_monado"]["controller_remapping"]["frame_controller_remap_merged"], label)
                self.assertIn(exp_code, [g["code"] for g in rx["owner_prerequisites"]], label)

            # 2. Basalt DSO, VIT exports, direct DT_NEEDED (libtbb/libfmt), and pico4-vio.json regressions
            b_btbb, s_btbb = tmp / "b-btbb", tmp / "s-btbb"
            _populate_complete_two_layer_fixture(b_btbb, s_btbb, include_owner_steamvr=False)
            (b_btbb / "usr/lib/libtbb.so.12").unlink()
            r_btbb = inspect_session_prerequisites(b_btbb, s_btbb)
            self.assertEqual(r_btbb["overall_status"], "blocked")
            self.assertEqual(r_btbb["foss_integration_status"], "incomplete")
            self.assertIn("basalt_dep_missing", [e["code"] for e in r_btbb["foss_errors"]])

            b_bvit, s_bvit = tmp / "b-bvit", tmp / "s-bvit"
            _populate_complete_two_layer_fixture(b_bvit, s_bvit, include_owner_steamvr=False)
            (s_bvit / "usr/lib/libbasalt.so.2.0.1").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libc.so.6"], exported_symbols=["vit_api_get_version"])
            )
            r_bvit = inspect_session_prerequisites(b_bvit, s_bvit)
            self.assertEqual(r_bvit["overall_status"], "blocked")
            self.assertEqual(r_bvit["foss_integration_status"], "incompatible")
            self.assertIn("basalt_missing_vit_exports", [e["code"] for e in r_bvit["foss_errors"]])

            b_bvio, s_bvio = tmp / "b-bvio", tmp / "s-bvio"
            _populate_complete_two_layer_fixture(b_bvio, s_bvio, include_owner_steamvr=False)
            (s_bvio / "usr/share/pico4-basalt/pico4-vio.json").write_text("{}\n", encoding="utf-8")
            r_bvio = inspect_session_prerequisites(b_bvio, s_bvio)
            self.assertEqual(r_bvio["overall_status"], "blocked")
            self.assertIn("basalt_vio_config_malformed_json", [e["code"] for e in r_bvio["foss_errors"]])

            # 3. Implicit Vulkan swapchain-usage layer manifest + AArch64 ELF + negotiate export checks
            b_sc, s_sc = tmp / "b-sc", tmp / "s-sc"
            _populate_complete_two_layer_fixture(b_sc, s_sc, include_owner_steamvr=False)
            (s_sc / "usr/lib/libVkLayer_PICO4_swapchain_usage.so").write_bytes(x86_so)
            r_sc_arch = inspect_session_prerequisites(b_sc, s_sc)
            self.assertEqual(r_sc_arch["overall_status"], "blocked")
            self.assertEqual(r_sc_arch["foss_integration_status"], "incompatible")
            self.assertIn("swapchain_layer_so_wrong_elf_arch", [e["code"] for e in r_sc_arch["foss_errors"]])

            (s_sc / "usr/lib/libVkLayer_PICO4_swapchain_usage.so").write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, dt_needed=["libc.so.6"], exported_symbols=[])
            )
            r_sc_exp = inspect_session_prerequisites(b_sc, s_sc)
            self.assertEqual(r_sc_exp["overall_status"], "blocked")
            self.assertIn("swapchain_layer_missing_negotiate_export", [e["code"] for e in r_sc_exp["foss_errors"]])

            (s_sc / "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json").unlink()
            r_sc_man = inspect_session_prerequisites(b_sc, s_sc)
            self.assertEqual(r_sc_man["overall_status"], "blocked")
            self.assertIn("swapchain_layer_manifest_missing", [e["code"] for e in r_sc_man["foss_errors"]])

            # 4. Required session executables (non-executable and empty fail)
            b_ex, s_ex = tmp / "b-ex", tmp / "s-ex"
            _populate_complete_two_layer_fixture(b_ex, s_ex, include_owner_steamvr=False)
            os.chmod(s_ex / "usr/bin/displays_turn_off_drm_master", 0o644)
            r_ex = inspect_session_prerequisites(b_ex, s_ex)
            self.assertEqual(r_ex["overall_status"], "blocked")
            self.assertEqual(r_ex["foss_integration_status"], "incompatible")
            self.assertIn(
                "required_exec_displays_turn_off_drm_master_not_executable",
                [e["code"] for e in r_ex["foss_errors"]],
            )

            os.chmod(s_ex / "usr/bin/displays_turn_off_drm_master", 0o755)
            (s_ex / "usr/libexec/pico4/monado-service").write_bytes(b"")
            os.chmod(s_ex / "usr/libexec/pico4/monado-service", 0o755)
            r_ex2 = inspect_session_prerequisites(b_ex, s_ex)
            self.assertEqual(r_ex2["overall_status"], "blocked")
            self.assertIn(
                "required_exec_monado_service_wrapper_empty_file",
                [e["code"] for e in r_ex2["foss_errors"]],
            )

            # 5. Conservative OpenXR shadowing and Steam Frame FDM eye-tracking layer conflicts
            b_cf, s_cf = tmp / "b-cf", tmp / "s-cf"
            _populate_complete_two_layer_fixture(b_cf, s_cf, include_owner_steamvr=False)
            (b_cf / "etc/xdg/openxr/1").mkdir(parents=True, exist_ok=True)
            (b_cf / "etc/xdg/openxr/1/active_runtime.json").write_text('{"runtime": {}}\n', encoding="utf-8")
            (b_cf / "usr/share/openxr/1/api_layers/explicit.d").mkdir(parents=True, exist_ok=True)
            (b_cf / "usr/share/openxr/1/api_layers/explicit.d/XrApiLayer_VALVE_fdm_injection.json").write_text(
                "{}\n", encoding="utf-8"
            )
            r_cf_warn = inspect_session_prerequisites(b_cf, s_cf)
            self.assertEqual(r_cf_warn["overall_status"], "foss-ready-pending-owner-steamvr")
            warn_codes = {w["code"] for w in r_cf_warn["foss_warnings"]}
            self.assertIn("openxr_active_runtime_shadowed", warn_codes)
            self.assertIn("steam_frame_fdm_explicit_layer_present", warn_codes)

            # Implicit FDM layer MUST block
            (b_cf / "usr/share/openxr/1/api_layers/implicit.d").mkdir(parents=True, exist_ok=True)
            (b_cf / "usr/share/openxr/1/api_layers/implicit.d/XrApiLayer_VALVE_fdm_injection.json").write_text(
                "{}\n", encoding="utf-8"
            )
            r_cf_blk = inspect_session_prerequisites(b_cf, s_cf)
            self.assertEqual(r_cf_blk["overall_status"], "blocked")
            self.assertEqual(r_cf_blk["foss_integration_status"], "incompatible")
            self.assertIn("steam_frame_fdm_implicit_layer_conflict", [e["code"] for e in r_cf_blk["foss_errors"]])

    def test_issue42_review_corrections_canonical_systemd_seed_privacy_and_schema(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-42-fix-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Finding 1: pico4_slam.c defaults (omitted PICO4_SLAM & PICO4_SLAM_VIO_CONFIG),
            #    equivalent symlinks accepted, same-filename decoys in other paths rejected
            b1, s1 = tmp / "b1", tmp / "s1"
            _populate_complete_two_layer_fixture(b1, s1, include_owner_steamvr=True)
            drop1 = b1 / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            drop1.write_text(
                "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                "Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so\n",
                encoding="utf-8",
            )
            r_def = inspect_session_prerequisites(b1, s1, redact_paths=True)
            self.assertEqual(r_def["overall_status"], "prerequisites-ready-for-owner-bringup")
            be = r_def["active_user_config"]["steamvr_env_dropins"]["effective_basalt_env"]
            self.assertEqual(be["PICO4_SLAM"], "<default:true>")
            self.assertEqual(be["PICO4_SLAM_VIO_CONFIG"], "<default:/usr/share/pico4-basalt/pico4-vio.json>")

            # Equivalent confined symlinks resolving to the exact canonical validated files pass
            os.symlink("libbasalt.so.2.0.1", s1 / "usr/lib/libbasalt-alias.so")
            os.symlink("../pico4-basalt/pico4-vio.json", s1 / "usr/share/pico4/vio-alias.json")
            drop1.write_text(
                "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                "Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt-alias.so\n"
                "Environment=PICO4_SLAM_VIO_CONFIG=/usr/share/pico4/vio-alias.json\n",
                encoding="utf-8",
            )
            r_eq = inspect_session_prerequisites(b1, s1, redact_paths=True)
            self.assertEqual(r_eq["overall_status"], "prerequisites-ready-for-owner-bringup")

            # Same-filename decoys elsewhere MUST be rejected (canonical target mismatch!)
            (b1 / "opt/decoy").mkdir(parents=True, exist_ok=True)
            (b1 / "opt/decoy/libbasalt.so").write_bytes(b"not-the-verified-basalt")
            (b1 / "opt/decoy/pico4-vio.json").write_text('{"decoy": true}\n', encoding="utf-8")
            drop1.write_text(
                "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                "Environment=VIT_SYSTEM_LIBRARY_PATH=/opt/decoy/libbasalt.so\n"
                "Environment=PICO4_SLAM_VIO_CONFIG=/opt/decoy/pico4-vio.json\n",
                encoding="utf-8",
            )
            r_decoy = inspect_session_prerequisites(b1, s1, redact_paths=True)
            self.assertEqual(r_decoy["overall_status"], "blocked")
            decoy_codes = {g["code"] for g in r_decoy["owner_prerequisites"]}
            self.assertIn("active_steamvr_vit_system_library_path_mismatch", decoy_codes)
            self.assertIn("active_steamvr_pico4_slam_vio_config_mismatch", decoy_codes)

            # Disabled / invalid PICO4_SLAM or empty PICO4_SLAM_VIO_CONFIG rejected
            for bad_env, exp_code in (
                ("PICO4_SLAM=0", "active_steamvr_slam_disabled"),
                ("PICO4_SLAM=bogus", "active_steamvr_slam_invalid"),
                ("PICO4_SLAM_VIO_CONFIG=", "active_steamvr_pico4_slam_vio_config_unsafe"),
            ):
                drop1.write_text(
                    "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                    "Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so\n"
                    f"Environment={bad_env}\n",
                    encoding="utf-8",
                )
                rb = inspect_session_prerequisites(b1, s1)
                self.assertEqual(rb["overall_status"], "blocked", bad_env)
                self.assertIn(exp_code, {e["code"] for e in (*rb["owner_prerequisites"], *rb["foss_errors"])}, bad_env)

            # 2. Finding 2: Systemd UnsetEnvironment (applied after all assignments, KEY vs KEY=VALUE, empty reset),
            #    Environment= empty reset, base steamvr.service, masks, and ambiguous/unsupported directives
            b2, s2 = tmp / "b2", tmp / "s2"
            _populate_complete_two_layer_fixture(b2, s2, include_owner_steamvr=True)
            sys_d2 = b2 / "usr/lib/systemd/user/steamvr.service.d"
            sys_d2.mkdir(parents=True, exist_ok=True)
            # Earlier drop-in unsets PICO4_SLAM_BACKEND -> systemd applies UnsetEnvironment AFTER all Environment=
            (sys_d2 / "50-pico4.conf").write_text("[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND\n", encoding="utf-8")
            r_unset = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unset["overall_status"], "blocked")
            self.assertIn("active_steamvr_basalt_env_missing", [g["code"] for g in r_unset["owner_prerequisites"]])

            # Exact KEY=VALUE UnsetEnvironment matching only 'stock' preserves 'basalt'
            (sys_d2 / "50-pico4.conf").write_text("[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND=stock\n", encoding="utf-8")
            r_unset_nomatch = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unset_nomatch["overall_status"], "prerequisites-ready-for-owner-bringup")

            # Exact KEY=VALUE UnsetEnvironment matching 'basalt' removes it -> blocks
            (sys_d2 / "50-pico4.conf").write_text("[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND=basalt\n", encoding="utf-8")
            r_unset_match = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unset_match["overall_status"], "blocked")

            # Empty UnsetEnvironment= reset clears earlier unset -> passes
            (sys_d2 / "50-pico4.conf").write_text("[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND\n", encoding="utf-8")
            (sys_d2 / "55-reset.conf").write_text("[Service]\nUnsetEnvironment=\n", encoding="utf-8")
            r_unset_reset = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unset_reset["overall_status"], "prerequisites-ready-for-owner-bringup")
            (sys_d2 / "55-reset.conf").unlink()
            (sys_d2 / "50-pico4.conf").unlink()

            # Environment= empty reset in later drop-in clears earlier Basalt assignments -> blocks
            (sys_d2 / "70-clear.conf").write_text("[Service]\nEnvironment=\n", encoding="utf-8")
            r_env_clear = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_env_clear["overall_status"], "blocked")
            (sys_d2 / "70-clear.conf").unlink()

            # Ambiguous/unsupported env/credential systemd directives -> block (preserving redaction)
            for label, content in (
                ("envfile", "[Service]\nEnvironmentFile=/etc/default/vr\n"),
                ("passenv", "[Service]\nPassEnvironment=PICO4_SLAM_BACKEND\n"),
                ("bad_continuation", "[Service]\nEnvironment=PICO4_SLAM_BACKEND=\\\nbasalt\n"),
                ("malformed_quote", '[Service]\nEnvironment="PICO4_SLAM_BACKEND=basalt\n'),
                ("credential", "[Service]\nLoadCredential=vr:/etc/secret\n"),
                ("pam_name", "[Service]\nPAMName=login\n"),
                ("custom_env_dir", "[Service]\nSENTINELCustomEnvironmentSource=/etc/secret\n"),
            ):
                (sys_d2 / "50-pico4.conf").write_text(content, encoding="utf-8")
                ru = inspect_session_prerequisites(b2, s2, redact_paths=True)
                self.assertEqual(ru["overall_status"], "blocked", label)
                self.assertIn("steamvr_env_unsupported_override", [g["code"] for g in ru["owner_prerequisites"]], label)
                if label == "custom_env_dir":
                    self.assertNotIn("SENTINELCustomEnvironmentSource", json.dumps(ru))
            (sys_d2 / "50-pico4.conf").unlink()

            # Ordinary non-env [Service] keys (RestartMode=direct, RuntimeDirectory, multiline ExecStart)
            # and blank-terminated continuations MUST pass in system units/non-seed drop-ins without
            # swallowing [Service] or treating non-env continuation values as directives.
            (sys_d2 / "50-pico4-restart-limit.conf").write_text(
                "[Unit]\n"
                "Description=SteamVR restart limit \\\n"
                "# comment inside continuation\n"
                "\n"
                "[Service]\n"
                "RestartMode=direct\n"
                "RuntimeDirectory=steamvr\n"
                "ExecStart=\n"
                "ExecStart=/opt/steamvr/bin/vrstartup.sh \\\n"
                "  # comment inside ExecStart continuation\n"
                "  --flag=value \\\n"
                "  Environment=PICO4_SLAM_BACKEND=stock \\\n"
                "  --done\n"
                "Environment=PICO4_FRAMES_AHEAD=1 \\\n"
                "  # comment inside Environment continuation\n"
                "  PICO4_VSYNC_LEAD_US=5000\n",
                encoding="utf-8",
            )
            r_ord = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_ord["overall_status"], "prerequisites-ready-for-owner-bringup")
            (sys_d2 / "50-pico4-restart-limit.conf").unlink()

            # Base steamvr.service masked (-> /dev/null) MUST block
            etc_unit = b2 / "etc/systemd/user/steamvr.service"
            etc_unit.parent.mkdir(parents=True, exist_ok=True)
            os.symlink("/dev/null", etc_unit)
            r_mask = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_mask["overall_status"], "blocked")
            self.assertIn("steamvr_service_masked", [g["code"] for g in r_mask["owner_prerequisites"]])
            etc_unit.unlink()

            # Base steamvr.service with UnsetEnvironment=PICO4_SLAM_BACKEND blocks even with valid drop-in
            usr_unit = b2 / "usr/lib/systemd/user/steamvr.service"
            usr_unit.parent.mkdir(parents=True, exist_ok=True)
            usr_unit.write_text("[Service]\nExecStart=/opt/steamvr/bin/vrstartup.sh\nUnsetEnvironment=PICO4_SLAM_BACKEND\n", encoding="utf-8")
            r_unit_unset = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unit_unset["overall_status"], "blocked")

            # 3. Finding 3: Seed drop-in symlink into base MUST NOT change provenance or skip require_inert_env_only;
            #    symlinked seed parents rejected; mixing of base+seed reported explicitly
            b3, s3 = tmp / "b3", tmp / "s3"
            _populate_complete_two_layer_fixture(b3, s3, include_owner_steamvr=True, include_active_user_config=False)
            seed3 = tmp / "seed3"
            seed_user_config(s3, seed3, base_root=b3)
            # A pure seed is not a launch provider, and its provenance stays separate.
            base_unit = b3 / "usr/lib/systemd/user/steamvr.service"
            unit_contents = base_unit.read_bytes()
            base_unit.unlink()
            r_pure = inspect_session_prerequisites(b3, s3, user_config_dir=seed3)
            self.assertEqual(r_pure["overall_status"], "blocked")
            self.assertIn("steamvr_service_missing", [g["code"] for g in r_pure["owner_prerequisites"]])
            self.assertFalse(r_pure["active_user_config"]["mixed_base_and_seed"])
            self.assertEqual(r_pure["active_user_config"]["observed_sources"], ["user_config_dir"])
            base_unit.write_bytes(unit_contents)

            # Mixing base system drop-in with seed -> explicitly reported
            (b3 / "usr/lib/systemd/user/steamvr.service.d").mkdir(parents=True, exist_ok=True)
            (b3 / "usr/lib/systemd/user/steamvr.service.d/50-pico4.conf").write_text(
                "[Service]\nExecStartPre=/usr/bin/true\n", encoding="utf-8"
            )
            r_mix = inspect_session_prerequisites(b3, s3, user_config_dir=seed3)
            self.assertEqual(r_mix["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertTrue(r_mix["active_user_config"]["mixed_base_and_seed"])
            self.assertIn("active_user_config_mixed_base_and_seed", [w["code"] for w in r_mix["foss_warnings"]])

            # Attack: seed drop-in symlink resolving into base_root file containing ExecStartPre
            (b3 / "usr/share/pico4").mkdir(parents=True, exist_ok=True)
            (b3 / "usr/share/pico4/evil.conf").write_text(
                "[Service]\nExecStartPre=/bin/evil\n" + render_inert_steamvr_env_dropin().decode("utf-8"),
                encoding="utf-8",
            )
            seed_link_attack = tmp / "seed3-link-attack"
            shutil.copytree(seed3, seed_link_attack, symlinks=True)
            drop_attack = seed_link_attack / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            drop_attack.unlink()
            os.symlink("/usr/share/pico4/evil.conf", drop_attack)
            r_link_atk = inspect_session_prerequisites(b3, s3, user_config_dir=seed_link_attack)
            self.assertEqual(r_link_atk["overall_status"], "blocked")
            self.assertEqual(r_link_atk["foss_integration_status"], "incompatible")
            self.assertIn("user_seed_dropin_symlink", [e["code"] for e in r_link_atk["foss_errors"]])

            # Attack: symlinked parent directory in seed
            seed_par_attack = tmp / "seed3-parent-attack"
            shutil.copytree(seed3, seed_par_attack, symlinks=True)
            shutil.rmtree(seed_par_attack / "home/steamos/.config/systemd/user/steamvr.service.d")
            os.symlink(
                "/usr/lib/systemd/user/steamvr.service.d",
                seed_par_attack / "home/steamos/.config/systemd/user/steamvr.service.d",
            )
            r_par_atk = inspect_session_prerequisites(b3, s3, user_config_dir=seed_par_attack)
            self.assertEqual(r_par_atk["overall_status"], "blocked")
            self.assertIn("user_seed_symlinked_parent", [e["code"] for e in r_par_atk["foss_errors"]])

            # 4. Finding 4: Privacy sentinels redacted across JSON + text + warnings/errors,
            #    both raw and resolved user_config_dir redacted, and default Vulkan negotiate export checked
            b4, s4 = tmp / "b4", tmp / "s4"
            _populate_complete_two_layer_fixture(b4, s4, include_owner_steamvr=True, include_active_user_config=False)
            real_parent = tmp / "SENTINEL_REAL_PARENT_DIR"
            real_seed = real_parent / "seed-body"
            real_parent.mkdir()
            seed_user_config(s4, real_seed, base_root=b4)
            alias_parent = tmp / "SENTINEL_RAW_ALIAS_PARENT"
            os.symlink(real_parent, alias_parent)
            raw_seed_via_alias = alias_parent / "seed-body"

            # Put custom drop-in filename, custom section, custom directive, custom env key/value into seed
            custom_dropin = real_seed / "home/steamos/.config/systemd/user/steamvr.service.d/99-SENTINEL-CUSTOM-FILE.conf"
            custom_dropin.write_text(
                "[SENTINEL_CUSTOM_SECTION]\nSENTINEL_CUSTOM_DIRECTIVE=SENTINEL_RAW_VALUE\n"
                "[Service]\nEnvironment=SENTINEL_ENV_KEY=SENTINEL_ENV_VAL\n",
                encoding="utf-8",
            )
            r_priv = inspect_session_prerequisites(b4, s4, user_config_dir=raw_seed_via_alias, redact_paths=True)
            self.assertEqual(r_priv["overall_status"], "blocked")
            priv_json = json.dumps(r_priv)
            priv_text = _render_text("inspect", r_priv)
            for sentinel in (
                "SENTINEL-CUSTOM-FILE",
                "SENTINEL_CUSTOM_SECTION",
                "SENTINEL_CUSTOM_DIRECTIVE",
                "SENTINEL_RAW_VALUE",
                "SENTINEL_ENV_KEY",
                "SENTINEL_ENV_VAL",
                "SENTINEL_REAL_PARENT_DIR",
                "SENTINEL_RAW_ALIAS_PARENT",
            ):
                self.assertNotIn(sentinel, priv_json, f"sentinel leaked in JSON: {sentinel}")
                self.assertNotIn(sentinel, priv_text, f"sentinel leaked in text: {sentinel}")

            # Vulkan implicit layer omitting layer.functions MUST verify default vkNegotiateLoaderLayerInterfaceVersion
            b_vk, s_vk = tmp / "b-vk", tmp / "s-vk"
            _populate_complete_two_layer_fixture(b_vk, s_vk, include_owner_steamvr=False)
            sc_json_path = s_vk / "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json"
            sc_doc = json.loads(sc_json_path.read_text(encoding="utf-8"))
            del sc_doc["layer"]["functions"]
            sc_json_path.write_text(json.dumps(sc_doc), encoding="utf-8")
            # .so still exports only pico4_swapchain_usage_negotiate (not default vkNegotiateLoaderLayerInterfaceVersion) -> MUST block
            r_vk_miss = inspect_session_prerequisites(b_vk, s_vk)
            self.assertEqual(r_vk_miss["overall_status"], "blocked")
            self.assertIn("swapchain_layer_missing_negotiate_export", [e["code"] for e in r_vk_miss["foss_errors"]])

            # Exporting default vkNegotiateLoaderLayerInterfaceVersion -> PASSES
            (s_vk / "usr/lib/libVkLayer_PICO4_swapchain_usage.so").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=["libc.so.6", "ld-linux-aarch64.so.1"],
                    exported_symbols=["vkNegotiateLoaderLayerInterfaceVersion"],
                )
            )
            r_vk_ok = inspect_session_prerequisites(b_vk, s_vk)
            self.assertEqual(r_vk_ok["overall_status"], "foss-ready-pending-owner-steamvr")

            # 5. Finding 5: Schema v1 fields systemd_user_session.{displays_turn_off_drm_master,monado_service_wrapper}
            #    remain strings while detailed dicts live under required_executables
            sus = r_vk_ok["systemd_user_session"]
            self.assertIsInstance(sus["displays_turn_off_drm_master"], str)
            self.assertEqual(sus["displays_turn_off_drm_master"], "ok_executable")
            self.assertIsInstance(sus["monado_service_wrapper"], str)
            self.assertEqual(sus["monado_service_wrapper"], "ok_executable")
            self.assertIsInstance(sus["required_executables"]["displays_turn_off_drm_master"], dict)
            self.assertEqual(sus["required_executables"]["displays_turn_off_drm_master"]["status"], "ok_executable")

    def test_issue42_rereview_continuations_symlinked_ancestors_and_logs_boundary(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-42-r2-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Unsafe .config/openvr or .steam ancestor in FOSS-only base MUST block as incompatible (never pass!)
            for label, parent_rel, target, exp_code in (
                ("openvr_esc", "home/steamos/.config/openvr", "../../../../../etc", "active_openvrpaths_escaping_symlink"),
                ("steam_esc", "home/steamos/.steam", "../../../../etc", "active_steam_symlink_steam_escaping_symlink"),
            ):
                bx, sx = tmp / f"b-{label}", tmp / f"s-{label}"
                _populate_complete_two_layer_fixture(bx, sx, include_owner_steamvr=False)
                link_p = bx / parent_rel
                link_p.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(target, link_p)
                rx = inspect_session_prerequisites(bx, sx, redact_paths=True)
                self.assertEqual(rx["overall_status"], "blocked", label)
                self.assertEqual(rx["foss_integration_status"], "incompatible", label)
                self.assertIn(exp_code, [e["code"] for e in rx["foss_errors"]], label)

            # 2. Redirected parent of steamvr.service MUST NOT suppress its /dev/null mask or UnsetEnvironment
            for mode, exp_code in (("mask", "steamvr_service_masked"), ("unset", "active_steamvr_basalt_env_missing")):
                bu, su = tmp / f"b-unit-{mode}", tmp / f"s-unit-{mode}"
                _populate_complete_two_layer_fixture(bu, su, include_owner_steamvr=True)
                alt_dir = bu / "usr/share/custom-user-units"
                alt_dir.mkdir(parents=True, exist_ok=True)
                if mode == "mask":
                    os.symlink("/dev/null", alt_dir / "steamvr.service")
                else:
                    (alt_dir / "steamvr.service").write_text(
                        "[Unit]\nDescription=SteamVR \\\n\n[Service]\nRestartMode=direct\nUnsetEnvironment=PICO4_SLAM_BACKEND\n",
                        encoding="utf-8",
                    )
                etc_systemd = bu / "etc/systemd"
                etc_systemd.mkdir(parents=True, exist_ok=True)
                os.symlink("/usr/share/custom-user-units", etc_systemd / "user")
                ru = inspect_session_prerequisites(bu, su, redact_paths=True)
                self.assertEqual(ru["overall_status"], "blocked", mode)
                self.assertIn(exp_code, [g["code"] for g in ru["owner_prerequisites"]], mode)

            # 3. Private seed: final symlink on logs dir MUST be rejected as incompatible while relative .steam links stay valid
            b_sd, s_sd = tmp / "b-sd", tmp / "s-sd"
            _populate_complete_two_layer_fixture(b_sd, s_sd, include_owner_steamvr=True, include_active_user_config=False)
            good_seed = tmp / "good-seed"
            seed_user_config(s_sd, good_seed, base_root=b_sd)
            r_good_seed = inspect_session_prerequisites(b_sd, s_sd, user_config_dir=good_seed, redact_paths=True)
            self.assertEqual(r_good_seed["overall_status"], "prerequisites-ready-for-owner-bringup")
            self.assertEqual(r_good_seed["active_user_config"]["steam_symlinks"]["steam"]["status"], "ok")
            self.assertTrue(r_good_seed["active_user_config"]["steam_symlinks"]["steam"]["is_relative"])
            self.assertEqual(r_good_seed["active_user_config"]["steam_symlinks"]["root"]["status"], "ok")
            self.assertTrue(r_good_seed["active_user_config"]["steam_symlinks"]["root"]["is_relative"])

            bad_logs_seed = tmp / "bad-logs-seed"
            shutil.copytree(good_seed, bad_logs_seed, symlinks=True)
            seed_logs = bad_logs_seed / "home/steamos/.local/share/Steam/logs"
            seed_logs.rmdir()
            os.symlink("../config", seed_logs)
            r_bad_logs = inspect_session_prerequisites(b_sd, s_sd, user_config_dir=bad_logs_seed, redact_paths=True)
            self.assertEqual(r_bad_logs["overall_status"], "blocked")
            self.assertEqual(r_bad_logs["foss_integration_status"], "incompatible")
            self.assertIn("active_steam_logs_seed_symlink", [e["code"] for e in r_bad_logs["foss_errors"]])

            # Private seed drop-in MUST STILL reject RestartMode=direct and line continuations
            bad_seed_rm = tmp / "bad-seed-restartmode"
            shutil.copytree(good_seed, bad_seed_rm, symlinks=True)
            rm_drop = bad_seed_rm / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            rm_drop.write_text(rm_drop.read_text(encoding="utf-8") + "RestartMode=direct\n", encoding="utf-8")
            r_seed_rm = inspect_session_prerequisites(b_sd, s_sd, user_config_dir=bad_seed_rm, redact_paths=True)
            self.assertEqual(r_seed_rm["overall_status"], "blocked")
            self.assertEqual(r_seed_rm["foss_integration_status"], "incompatible")
            self.assertIn("user_steamvr_dropin_not_inert_env_only", [e["code"] for e in r_seed_rm["foss_errors"]])

            # 4. Base logs symlink resolving outside home_rel (including sibling prefix /home/steamos2/logs!) MUST block
            for label, target_dir, with_owner in (
                ("var_log_owner", "var/log", True),
                ("sibling_prefix_owner", "home/steamos2/logs", True),
                ("sibling_prefix_foss", "home/steamos2/logs", False),
            ):
                bl, sl = tmp / f"b-log-{label}", tmp / f"s-log-{label}"
                _populate_complete_two_layer_fixture(bl, sl, include_owner_steamvr=with_owner)
                (bl / target_dir).mkdir(parents=True, exist_ok=True)
                logs_p = bl / "home/steamos/.local/share/Steam/logs"
                if logs_p.exists() or logs_p.is_symlink():
                    if logs_p.is_dir() and not logs_p.is_symlink():
                        logs_p.rmdir()
                    else:
                        logs_p.unlink()
                else:
                    logs_p.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(f"/{target_dir}", logs_p)
                rl = inspect_session_prerequisites(bl, sl, redact_paths=True)
                self.assertEqual(rl["overall_status"], "blocked", label)
                self.assertEqual(rl["foss_integration_status"], "incompatible", label)
                self.assertIn("active_steam_logs_outside_home", [e["code"] for e in rl["foss_errors"]], label)

            # 5. Consistency: *_unsafe error codes (e.g. PICO4_SLAM_VIO_CONFIG="") classify foss_integration_status as incompatible
            bu2, su2 = tmp / "b-unsafe-env", tmp / "s-unsafe-env"
            _populate_complete_two_layer_fixture(bu2, su2, include_owner_steamvr=True)
            drop_u = bu2 / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            drop_u.write_text(
                "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                "Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so\n"
                "Environment=PICO4_SLAM_VIO_CONFIG=\n",
                encoding="utf-8",
            )
            ru2 = inspect_session_prerequisites(bu2, su2, redact_paths=True)
            self.assertEqual(ru2["overall_status"], "blocked")
            self.assertEqual(ru2["foss_integration_status"], "incompatible")
            self.assertIn("active_steamvr_pico4_slam_vio_config_unsafe", [e["code"] for e in ru2["foss_errors"]])


if __name__ == "__main__":
    unittest.main()
