# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Synthetic ELF and staged two-layer XR session fixtures."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import struct

from frico_xr_session.handoff import (
    REQUIRED_BASALT_VIT_EXPORTS,
    STEAMVR_USER_ENV_DROPIN_REL,
    render_inert_steamvr_env_dropin,
)
from frico_xr_session.inspector import (
    REPO_ROOT,
    REQUIRED_DRIVER_SONAMES,
    REQUIRED_GRAPHICS_SONAMES,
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

    return (
        ehdr
        + ph0
        + bytes(strtab)
        + bytes(dynamic)
        + bytes(dynsym)
        + payload
        + sh0
        + sh1
        + sh2
        + sh3
    )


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
    for so in (
        *REQUIRED_DRIVER_SONAMES,
        *basalt_runtime_deps,
        *REQUIRED_GRAPHICS_SONAMES,
    ):
        if so == "libSDL2-2.0.so.0":
            # Simulate sdl2-compat referencing libSDL3.so.0
            (base_root / "usr/lib" / so).write_bytes(
                _make_synthetic_elf64(
                    e_machine=183, e_type=3, extra_strings=[b"libSDL3.so.0\x00"]
                )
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
            (
                "libGLdispatch.so.0",
                "libGLdispatch.so.0.0.0",
                ["libc.so.6", "ld-linux-aarch64.so.1"],
            ),
            (
                "libEGL.so.1",
                "libEGL.so.1.1.0",
                ["libGLdispatch.so.0", "libc.so.6", "ld-linux-aarch64.so.1"],
            ),
            (
                "libGLESv2.so.2",
                "libGLESv2.so.2.1.0",
                ["libGLdispatch.so.0", "libc.so.6"],
            ),
            (
                "libOpenGL.so.0",
                "libOpenGL.so.0.0.0",
                ["libGLdispatch.so.0", "libc.so.6"],
            ),
            (
                "libGLX.so.0",
                "libGLX.so.0.0.0",
                [
                    "libGLdispatch.so.0",
                    "libX11.so.6",
                    "libc.so.6",
                    "ld-linux-aarch64.so.1",
                ],
            ),
            (
                "libGL.so.1",
                "libGL.so.1.7.0",
                ["libGLdispatch.so.0", "libGLX.so.0", "libc.so.6"],
            ),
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
                dt_needed=[
                    "libsensors.so.5",
                    "libdrm.so.2",
                    "libc.so.6",
                    "ld-linux-aarch64.so.1",
                ],
            )
        )

        # Mesa EGL & GLX providers directly linking libgallium-26.3.0-devel.so
        (base_root / "usr/lib/libEGL_mesa.so.0.0.0").write_bytes(
            _make_synthetic_elf64(
                e_machine=183,
                e_type=3,
                dt_needed=[
                    gallium_soname,
                    "libgbm.so.1",
                    "libdrm.so.2",
                    "libwayland-client.so.0",
                    "libc.so.6",
                ],
            )
        )
        os.symlink("libEGL_mesa.so.0.0.0", base_root / "usr/lib/libEGL_mesa.so.0")
        (base_root / "usr/share/glvnd/egl_vendor.d/50_mesa.json").write_text(
            json.dumps(
                {
                    "file_format_version": "1.0.0",
                    "ICD": {"library_path": "libEGL_mesa.so.0"},
                },
                indent=4,
            )
            + "\n",
            encoding="utf-8",
        )

        (base_root / "usr/lib/libGLX_mesa.so.0.0.0").write_bytes(
            _make_synthetic_elf64(
                e_machine=183,
                e_type=3,
                dt_needed=[
                    gallium_soname,
                    "libdrm.so.2",
                    "libX11.so.6",
                    "libxcb-glx.so.0",
                    "libc.so.6",
                ],
            )
        )
        os.symlink("libGLX_mesa.so.0.0.0", base_root / "usr/lib/libGLX_mesa.so.0")

        # GBM: split stub libgbm.so.1 + usr/lib/gbm/dri_gbm.so (default Mesa 26.3) OR built-in Gallium libgbm.so.1
        if gbm_mode == "builtin_gallium":
            (base_root / "usr/lib/libgbm.so.1.0.0").write_bytes(
                _make_synthetic_elf64(
                    e_machine=183,
                    e_type=3,
                    dt_needed=[
                        gallium_soname,
                        "libdrm.so.2",
                        "libc.so.6",
                        "ld-linux-aarch64.so.1",
                    ],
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
                    dt_needed=[
                        gallium_soname,
                        "libdrm.so.2",
                        "libc.so.6",
                        "ld-linux-aarch64.so.1",
                    ],
                )
            )

    # Turnip ICD
    (base_root / "usr/lib/libvulkan_freedreno.so").write_bytes(aarch64_so)
    (base_root / "usr/share/vulkan/icd.d/freedreno_icd.aarch64.json").write_text(
        json.dumps(
            {
                "file_format_version": "1.0.0",
                "ICD": {
                    "library_path": "/usr/lib/libvulkan_freedreno.so",
                    "api_version": "1.4.359",
                },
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
    gs_path.write_bytes(
        _make_synthetic_elf64(e_machine=183, e_type=3, extra_strings=gs_markers)
    )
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
            dt_needed=[
                "libc.so.6",
                "libstdc++.so.6",
                "libm.so.6",
                "libgcc_s.so.1",
                "ld-linux-aarch64.so.1",
            ],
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
        client = vrs_path.with_name("vrclient.so")
        client.write_bytes(
            _make_synthetic_elf64(
                dt_needed=["libc.so.6"], exported_symbols=["VRClientCoreFactory"]
            )
        )
        client.chmod(0o644)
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
            "[Service]\nExecStart=/usr/bin/gamescope --backend openvr\n",
            encoding="utf-8",
        )
        frame_remap_doc = json.loads(
            (UPSTREAM_FIXTURES / "frame-controller-remapping.json").read_text(
                encoding="utf-8"
            )
        )
        (
            base_root
            / "opt/steamvr/resources/input/default_pico_controller_remapping.json"
        ).write_text(
            json.dumps(
                {
                    "layouts": [
                        {
                            "from_controller_type": "oculus_touch",
                            "priority": 90,
                            "autoremappings": [
                                {
                                    "from": "/user/hand/right/input/a",
                                    "to": "/user/hand/right/input/a",
                                },
                                {
                                    "from": "/user/hand/left/input/thumbstick",
                                    "to": "/user/hand/left/input/joystick",
                                },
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
        (base_root / "home/steamos/.local/share/Steam/config").mkdir(
            parents=True, exist_ok=True
        )
        (base_root / "home/steamos/.local/share/Steam/logs").mkdir(
            parents=True, exist_ok=True
        )
        (base_root / "home/steamos/.steam").mkdir(parents=True, exist_ok=True)
        dropin_parent = (
            base_root / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
        ).parent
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
        (base_root / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL).write_bytes(
            render_inert_steamvr_env_dropin()
        )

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
    (
        target_overlay / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
    ).write_bytes(driver_bytes)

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
        json.dumps(
            {"config": {"optical_flow_type": "frame_to_frame", "vio_max_states": 3}},
            indent=2,
        )
        + "\n",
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
    (
        target_overlay
        / "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json"
    ).write_text(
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
        target_overlay
        / "usr/share/steamvr-monado/resources/input/default_pico_controller_remapping.json",
    )

    (
        target_overlay
        / "usr/lib/systemd/user/gamescope-session.service.d/50-pico4.conf"
    ).write_text(
        "[Service]\nEnvironment=WLR_LIBINPUT_NO_DEVICES=1\nEnvironment=MESA_LOADER_DRIVER_OVERRIDE=zink\n",
        encoding="utf-8",
    )
    drm_helper = target_overlay / "usr/bin/displays_turn_off_drm_master"
    drm_helper.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    os.chmod(drm_helper, 0o755)
    monado_wrap = target_overlay / "usr/libexec/pico4/monado-service"
    monado_wrap.write_text(
        "#!/bin/sh\nexec /usr/bin/monado-service\n", encoding="utf-8"
    )
    os.chmod(monado_wrap, 0o755)
