# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Turnip and lavapipe verification controls and reports."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
import json
import os
from pathlib import Path
import shutil
from typing import BinaryIO

from .common import DEFAULT_FIXTURES, require
from .inputs import GuestManifest, PinnedPackage
from .sandbox import (
    clone_usr_without_lib,
    run_in_bwrap,
    stage_guest_rootfs,
    verify_aarch64_elfs_and_closure,
)


def run_turnip_profile(
    *,
    manifest: GuestManifest,
    items: list[PinnedPackage],
    archives: Mapping[str, BinaryIO],
    arm64_bin: Path,
    scratch: Path,
    bwrap: str,
    qemu: str,
    host_ldso: str,
    probe_timeout: float,
    extract_timeout: float,
    print_sample_json: bool,
) -> None:
    print("=== [turnip] Staging Steam Frame / PICO 4 ARM64 Turnip ICD closure ===")
    guest_usr = stage_guest_rootfs(
        manifest, items, archives, scratch / "guest_turnip", timeout=extract_timeout
    )
    guest_bin_dir = guest_usr / "bin"
    guest_bin_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(arm64_bin, guest_bin_dir / "frico-gfx-check-aarch64")
    os.chmod(guest_bin_dir / "frico-gfx-check-aarch64", 0o755)

    # Verify extracted Mesa LICENSE text confirms FOSS MIT license
    lic_path = (
        guest_usr / "share" / "licenses" / "deckard-mesa-linux-aarch64" / "LICENSE"
    )
    require(
        lic_path.is_file() and not lic_path.is_symlink(),
        f"Missing extracted Mesa LICENSE: {lic_path}",
    )
    lic_text = lic_path.read_text(encoding="utf-8", errors="replace")
    require(
        "The Mesa 3D Graphics Library" in lic_text, "Unexpected Mesa LICENSE header"
    )
    require(
        "Permission is hereby granted, free of charge" in lic_text,
        "Mesa MIT license text missing",
    )
    require(
        "proprietary" not in lic_text.lower(),
        "Unexpected proprietary wording in Mesa LICENSE",
    )
    lic_sha = hashlib.sha256(lic_path.read_bytes()).hexdigest()

    # Verify freedreno_icd.aarch64.json matches pinned PICO 4 Turnip expectations
    icd_path = manifest["icd_manifest_path"]
    icd_file = guest_usr / icd_path.removeprefix("/usr/")
    require(icd_file.is_file(), f"Missing Turnip ICD manifest at {icd_file}")
    icd_json = json.loads(icd_file.read_text(encoding="utf-8"))
    require(
        icd_json["ICD"]["library_path"] == manifest["icd_library_path"],
        f"Unexpected ICD library_path: {icd_json}",
    )
    require(
        icd_json["ICD"]["api_version"] == manifest["expected_icd_api_version"],
        f"Unexpected ICD api_version: {icd_json}",
    )
    require(
        icd_json["ICD"].get("library_arch") == "64",
        f"Unexpected ICD library_arch: {icd_json}",
    )

    # Verify exact ARM64 library versions and complete ELF DT_NEEDED closure
    require(
        os.readlink(guest_usr / "lib" / "libsystemd.so.0") == "libsystemd.so.0.40.0",
        "Expected Steam Frame systemd-libs 257.7-2.2 (libsystemd.so.0.40.0)",
    )
    require(
        os.readlink(guest_usr / "lib" / "libudev.so.1") == "libudev.so.1.7.10",
        "Expected Steam Frame systemd-libs 257.7-2.2 (libudev.so.1.7.10)",
    )
    require(
        os.readlink(guest_usr / "lib" / "libdisplay-info.so.1")
        == "libdisplay-info.so.0.1.1",
        "Expected overpressure-libdisplay-info 0.1.1 (libdisplay-info.so.0.1.1)",
    )
    needed_map = verify_aarch64_elfs_and_closure(
        guest_usr,
        [
            guest_bin_dir / "frico-gfx-check-aarch64",
            guest_usr / "lib" / "libvulkan.so.1",
            guest_usr / "lib" / "libvulkan_freedreno.so",
        ],
        timeout=probe_timeout,
    )
    print(
        f"PASS: [turnip] Verified {len(needed_map)} ARM64 ELFs with 0 unresolved DT_NEEDED "
        f"(libvulkan_freedreno.so api={icd_json['ICD']['api_version']}, "
        f"Mesa LICENSE sha256={lic_sha[:16]}...)"
    )

    # T1: Positive no-GPU Turnip loader + ICD negotiation + vkCreateInstance -> 0 GPUs
    for gate in ("hardware", "gpu-only"):
        res = run_in_bwrap(
            bwrap,
            qemu,
            host_ldso,
            guest_usr,
            DEFAULT_FIXTURES,
            icd_path,
            ["--mode", gate],
            timeout=probe_timeout,
        )
        require(
            res.returncode == 1,
            f"turnip --mode {gate} without GPU returned rc={res.returncode}: {res.stderr}",
        )
        data = json.loads(res.stdout)
        require(data["schema_version"] == 2, f"bad schema_version: {data}")
        require(
            data["hardware_ready"] is False,
            f"false hardware_ready on no-GPU Turnip: {data}",
        )
        require(
            data["gpu_offscreen_ready"] is False,
            f"false gpu_offscreen_ready on no-GPU Turnip: {data}",
        )
        require(
            data["live_display_mode_advertised"] is False,
            f"false live_display_mode_advertised: {data}",
        )
        require(data["scanout_verified"] is False, f"false scanout_verified: {data}")
        require(
            data["software_test_passed"] is False, f"false software_test_passed: {data}"
        )
        require(
            data["vulkan_loaded"] is True,
            f"Turnip ICD failed to create VkInstance: {data}",
        )
        require(
            data["vk_create_instance_result"] == 0,
            f"vkCreateInstance != VK_SUCCESS: {data}",
        )
        require(
            data["vk_enum_devices_result"] in (0, -3),
            f"unexpected vkEnumeratePhysicalDevices VkResult (expected 0 or -3 on 0 GPUs): {data}",
        )
        require(
            data["enumerated_device_count"] == 0 and data["devices"] == [],
            f"expected 0 GPUs: {data}",
        )
        require(
            data["verdict"] == "icd_loaded_no_gpu",
            f"expected icd_loaded_no_gpu, got {data['verdict']}",
        )
        ge = data["gamescope_required_extensions"]
        require(ge["scope"] == "required_extensions_only", f"bad gamescope scope: {ge}")
        require(
            ge["status"] == "unqueried"
            and ge["reason"] == "no_physical_devices"
            and ge["queried"] is False
            and ge["all_required_present"] is False
            and ge["missing"] == []
            and all(v is None for v in ge["required"].values()),
            f"expected unqueried gamescope extensions on 0-GPU Turnip: {ge}",
        )
        ip = data["icd_probe"]
        require(ip["attempted"] is True, f"icd_probe not attempted: {ip}")
        require(ip["manifest_ok"] is True, f"icd_probe manifest_ok false: {ip}")
        require(ip["dlopen_ok"] is True, f"icd_probe dlopen_ok false: {ip}")
        require(
            ip["negotiate_ok"] is True and ip["negotiated_version"] >= 5,
            f"icd_probe negotiation failed: {ip}",
        )
        require(
            ip["has_get_instance_proc_addr"] is True
            and ip["has_create_instance"] is True,
            f"icd_probe missing symbols: {ip}",
        )
        require(
            ip["library_path"] == "/usr/lib/libvulkan_freedreno.so",
            f"unexpected library_path: {ip}",
        )
        require(
            ip["api_version"] == manifest["expected_icd_api_version"],
            f"unexpected api_version: {ip}",
        )
        if gate == "hardware":
            print(
                f"PASS: [turnip] Real ARM64 Vulkan loader + Mesa Turnip ICD loaded & negotiated "
                f"(v{ip['negotiated_version']}, api={ip['api_version']}), vkCreateInstance=0, "
                f"vkEnumeratePhysicalDevices={data['vk_enum_devices_result']}, "
                f"enumerated_devices=0 -> verdict=icd_loaded_no_gpu (hardware_ready=false)",
                flush=True,
            )
            if print_sample_json:
                print(res.stdout)
        else:
            print(
                "PASS: [turnip] --mode gpu-only also classified no-GPU Turnip cleanly (verdict=icd_loaded_no_gpu)"
            )

    # T2: Negative missing shared library (omit overpressure-libdisplay-info)
    nolib_usr = scratch / "guest_turnip_nolib" / "usr"
    clone_usr_without_lib(guest_usr, nolib_usr, "libdisplay-info.so")
    res_nolib = run_in_bwrap(
        bwrap,
        qemu,
        host_ldso,
        nolib_usr,
        DEFAULT_FIXTURES,
        icd_path,
        ["--mode", "hardware"],
        timeout=probe_timeout,
    )
    require(
        res_nolib.returncode != 0, "missing libdisplay-info unexpectedly returned 0"
    )
    d_nolib = json.loads(res_nolib.stdout)
    require(
        d_nolib["hardware_ready"] is False and d_nolib["vulkan_loaded"] is False,
        f"expected vulkan_loaded=false: {d_nolib}",
    )
    require(
        d_nolib["vk_create_instance_result"] != 0,
        f"expected non-zero vkCreateInstance result: {d_nolib}",
    )
    require(
        d_nolib["verdict"] == "vulkan_init_failed",
        f"expected vulkan_init_failed, got {d_nolib['verdict']}",
    )
    require(
        d_nolib["gamescope_required_extensions"]["status"] == "unqueried"
        and d_nolib["gamescope_required_extensions"]["reason"] == "vulkan_init_failed"
        and d_nolib["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on missing lib: {d_nolib['gamescope_required_extensions']}",
    )
    ip_nl = d_nolib["icd_probe"]
    require(
        ip_nl["attempted"] is True
        and ip_nl["manifest_ok"] is True
        and ip_nl["dlopen_ok"] is False,
        f"bad icd_probe: {ip_nl}",
    )
    require(
        "libdisplay-info.so.1" in ip_nl["error"],
        f"expected missing libdisplay-info.so.1 in error: {ip_nl}",
    )
    print(
        f"PASS: [turnip] Negative missing-library check differentiated from no-GPU "
        f"(vkCreateInstance={d_nolib['vk_create_instance_result']}, verdict=vulkan_init_failed, "
        f"dlopen_ok=false: libdisplay-info.so.1 missing)"
    )

    # T3: Negative missing ICD manifest
    res_noman = run_in_bwrap(
        bwrap,
        qemu,
        host_ldso,
        guest_usr,
        DEFAULT_FIXTURES,
        "/usr/share/vulkan/icd.d/missing_turnip.json",
        ["--mode", "hardware"],
        timeout=probe_timeout,
    )
    require(
        res_noman.returncode != 0, "missing Turnip manifest unexpectedly returned 0"
    )
    d_noman = json.loads(res_noman.stdout)
    require(
        d_noman["hardware_ready"] is False and d_noman["vulkan_loaded"] is False,
        f"bad missing-manifest report: {d_noman}",
    )
    require(
        d_noman["verdict"] == "vulkan_init_failed",
        f"expected vulkan_init_failed: {d_noman}",
    )
    require(
        d_noman["icd_probe"]["attempted"] is True
        and d_noman["icd_probe"]["manifest_ok"] is False,
        f"bad icd_probe: {d_noman['icd_probe']}",
    )
    require(
        d_noman["gamescope_required_extensions"]["status"] == "unqueried"
        and d_noman["gamescope_required_extensions"]["reason"] == "vulkan_init_failed"
        and d_noman["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on missing manifest: {d_noman['gamescope_required_extensions']}",
    )
    print(
        "PASS: [turnip] Negative missing-manifest check failed cleanly (verdict=vulkan_init_failed, manifest_ok=false)"
    )

    # T4: Offline display fixture check under Steam Frame ARM64 guest rootfs
    res_disp = run_in_bwrap(
        bwrap,
        qemu,
        host_ldso,
        guest_usr,
        DEFAULT_FIXTURES,
        icd_path,
        [
            "--skip-render",
            "--target-hz",
            "90",
            "--modes-file",
            "/fixtures/modes_pico4_full.txt",
        ],
        timeout=probe_timeout,
    )
    require(
        res_disp.returncode == 0, f"display fixture check failed: {res_disp.stderr}"
    )
    d_disp = json.loads(res_disp.stdout)
    require(
        d_disp["verdict"] == "display_fixture_ok" and d_disp["hardware_ready"] is False,
        f"bad display fixture verdict: {d_disp}",
    )
    require(
        d_disp["gamescope_required_extensions"]["status"] == "unqueried"
        and d_disp["gamescope_required_extensions"]["reason"] == "render_skipped"
        and d_disp["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on skip-render: {d_disp['gamescope_required_extensions']}",
    )
    print(
        "PASS: [turnip] Offline Sharp LS026B3SA 90 Hz display fixture validated on Steam Frame ARM64 rootfs"
    )


def run_lavapipe_profile(
    *,
    manifest: GuestManifest,
    items: list[PinnedPackage],
    archives: Mapping[str, BinaryIO],
    arm64_bin: Path,
    scratch: Path,
    bwrap: str,
    qemu: str,
    host_ldso: str,
    lp_threads: int,
    probe_timeout: float,
    render_timeout: float,
    extract_timeout: float,
    print_sample_json: bool,
) -> None:
    print("=== [lavapipe] Staging Holo Core mash-20251118.3 ARM64 lavapipe closure ===")
    guest_usr = stage_guest_rootfs(
        manifest, items, archives, scratch / "guest_lavapipe", timeout=extract_timeout
    )
    guest_bin_dir = guest_usr / "bin"
    guest_bin_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(arm64_bin, guest_bin_dir / "frico-gfx-check-aarch64")
    os.chmod(guest_bin_dir / "frico-gfx-check-aarch64", 0o755)

    icd_path = manifest["icd_manifest_path"]
    icd_file = guest_usr / icd_path.removeprefix("/usr/")
    require(icd_file.is_file(), f"Missing lavapipe ICD manifest at {icd_file}")
    needed_map = verify_aarch64_elfs_and_closure(
        guest_usr,
        [
            guest_bin_dir / "frico-gfx-check-aarch64",
            guest_usr / "lib" / "libvulkan.so.1",
            guest_usr / "lib" / "libvulkan_lvp.so",
        ],
        timeout=probe_timeout,
    )
    print(
        f"PASS: [lavapipe] Verified {len(needed_map)} ARM64 ELFs with 0 unresolved DT_NEEDED"
    )

    # L1: Real ARM64 4320x2160 stereo offscreen render + pixel readback
    res = run_in_bwrap(
        bwrap,
        qemu,
        host_ldso,
        guest_usr,
        DEFAULT_FIXTURES,
        icd_path,
        [
            "--mode",
            "lavapipe-test",
            "--target-hz",
            "72",
            "--modes-file",
            "/fixtures/modes_pico4_full.txt",
        ],
        timeout=render_timeout,
        lp_threads=lp_threads,
    )
    require(
        res.returncode == 0,
        f"ARM64 lavapipe-test failed (rc={res.returncode}): {res.stderr}\n{res.stdout}",
    )
    data = json.loads(res.stdout)
    require(data["schema_version"] == 2, f"bad schema_version: {data}")
    require(
        data["verdict"] == "software_lavapipe_only", f"bad verdict: {data['verdict']}"
    )
    require(data["gpu_offscreen_ready"] is False, "gpu_offscreen_ready must be false")
    require(
        data["live_display_mode_advertised"] is False,
        "live_display_mode_advertised must be false",
    )
    require(data["hardware_ready"] is False, "hardware_ready must be false")
    require(data["scanout_verified"] is False, "scanout_verified must be false")
    require(data["software_test_passed"] is True, "software_test_passed must be true")
    require(len(data["devices"]) == 1, f"expected 1 lavapipe device: {data['devices']}")
    dev = data["devices"][0]
    require(
        dev["path_class"] == "software_lavapipe"
        and dev["driver_id"] == 13
        and dev["device_type"] == "cpu",
        f"unexpected lavapipe device metadata: {dev}",
    )
    expected_lvp_req = {
        "VK_KHR_external_memory_fd": True,
        "VK_EXT_external_memory_dma_buf": True,
        "VK_KHR_external_semaphore_fd": False,
        "VK_EXT_robustness2": True,
    }
    for ge in (
        dev["gamescope_required_extensions"],
        data["gamescope_required_extensions"],
    ):
        require(ge["scope"] == "required_extensions_only", f"bad gamescope scope: {ge}")
        require(
            ge["status"] == "missing_required_extensions"
            and ge["queried"] is True
            and ge["all_required_present"] is False
            and ge["device_extensions_enum_result"] == 0
            and ge["device_extension_count"] > 0
            and ge["required"] == expected_lvp_req
            and ge["missing"] == ["VK_KHR_external_semaphore_fd"],
            f"unexpected pinned Lavapipe 25.2.7 Gamescope extensions: {ge}",
        )
    for ext_name, ext_val in expected_lvp_req.items():
        require(
            dev["extensions"][ext_name] is ext_val,
            f"extensions[{ext_name}] mismatch: {dev['extensions']}",
        )
    rr = data["render"]
    require(
        rr["passed"] is True and rr["native_pico4_geometry"] is True,
        f"render failed: {rr}",
    )
    require(
        rr["surface_width"] == 4320 and rr["surface_height"] == 2160,
        f"wrong dimensions: {rr}",
    )
    require(
        rr["verified_pixels"] == 9331200 and rr["bad_pixels"] == 0,
        f"bad pixel counts: {rr}",
    )
    require(
        rr["left_eye_verified"] == 4665600 and rr["right_eye_verified"] == 4665600,
        f"bad eye counts: {rr}",
    )
    require(
        rr["seam_verified"] == 17280 and rr["seam_bad"] == 0, f"bad seam counts: {rr}"
    )
    sp = rr["sample_pixels"]
    require(sp["left_outer"]["rgba"] == [255, 64, 32, 255], f"bad left_outer: {sp}")
    require(
        sp["left_seam"]["x"] == 2159 and sp["left_seam"]["rgba"] == [64, 64, 96, 255],
        f"bad left_seam: {sp}",
    )
    require(
        sp["right_seam"]["x"] == 2160
        and sp["right_seam"]["rgba"] == [96, 192, 255, 255],
        f"bad right_seam: {sp}",
    )
    require(sp["right_outer"]["rgba"] == [32, 64, 64, 255], f"bad right_outer: {sp}")
    require(
        data["display"]["ready"] is True
        and data["display"]["timing_exact_match"] is True,
        f"bad display: {data['display']}",
    )
    require(
        data["display"]["selected_mode"]["vtotal"] == 2781,
        f"expected 72Hz vtotal=2781: {data['display']}",
    )
    print(
        f"PASS: [lavapipe] ARM64 frico-gfx-check-aarch64 verified 9,331,200/9,331,200 stereo pixels "
        f"on guest {dev['device_name']} ({dev['driver_info']}); hardware_ready=false"
    )
    if print_sample_json:
        print(res.stdout)

    # L2: Software fallback strictly rejected in hardware & gpu-only modes (contrasted with Turnip icd_loaded_no_gpu)
    for gate in ("hardware", "gpu-only"):
        res_g = run_in_bwrap(
            bwrap,
            qemu,
            host_ldso,
            guest_usr,
            DEFAULT_FIXTURES,
            icd_path,
            ["--mode", gate],
            timeout=probe_timeout,
            lp_threads=lp_threads,
        )
        require(
            res_g.returncode != 0, f"--mode {gate} falsely passed on ARM64 lavapipe"
        )
        d_g = json.loads(res_g.stdout)
        require(
            d_g["hardware_ready"] is False and d_g["gpu_offscreen_ready"] is False,
            f"bad flags: {d_g}",
        )
        require(
            d_g["verdict"] == "fallback_software_rejected",
            f"expected fallback_software_rejected, got {d_g['verdict']}",
        )
        require(
            d_g["enumerated_device_count"] == 1, f"expected 1 software device: {d_g}"
        )
        require(
            d_g["devices"][0]["gamescope_required_extensions"]["missing"]
            == ["VK_KHR_external_semaphore_fd"],
            f"unexpected rejected-device gamescope_required_extensions: {d_g['devices'][0]}",
        )
        require(
            d_g["gamescope_required_extensions"]["status"] == "unqueried"
            and d_g["gamescope_required_extensions"]["reason"]
            == "no_selected_device_for_mode"
            and d_g["gamescope_required_extensions"]["missing"] == [],
            f"unexpected top-level gamescope_required_extensions on rejected fallback: {d_g['gamescope_required_extensions']}",
        )
    print(
        "PASS: [lavapipe] ARM64 --mode hardware and --mode gpu-only rejected software fallback (verdict=fallback_software_rejected)"
    )

    # L3: Seam bleed regression on real ARM64 lavapipe
    res_bleed = run_in_bwrap(
        bwrap,
        qemu,
        host_ldso,
        guest_usr,
        DEFAULT_FIXTURES,
        icd_path,
        ["--mode", "lavapipe-test", "--inject-corrupt-eye", "bleed"],
        timeout=render_timeout,
        lp_threads=lp_threads,
    )
    require(res_bleed.returncode != 0, "seam-bleed fault unexpectedly passed")
    d_bleed = json.loads(res_bleed.stdout)
    require(d_bleed["verdict"] == "render_failed", f"expected render_failed: {d_bleed}")
    require(
        d_bleed["render"]["left_eye_bad"] == 0, f"bad left_eye_bad: {d_bleed['render']}"
    )
    require(
        d_bleed["render"]["right_eye_bad"] == 64 * 2160,
        f"bad right_eye_bad: {d_bleed['render']}",
    )
    require(
        d_bleed["render"]["seam_bad"] == 4 * 2160, f"bad seam_bad: {d_bleed['render']}"
    )
    print(
        "PASS: [lavapipe] ARM64 seam-bleed regression caught (left_bad=0, right_bad=138240, seam_bad=8640)"
    )

    # L4: Missing ICD fails cleanly
    res_noicd = run_in_bwrap(
        bwrap,
        qemu,
        host_ldso,
        guest_usr,
        DEFAULT_FIXTURES,
        "/nonexistent_icd.json",
        ["--mode", "hardware"],
        timeout=probe_timeout,
        lp_threads=lp_threads,
    )
    require(res_noicd.returncode != 0, "missing ICD unexpectedly passed")
    d_noicd = json.loads(res_noicd.stdout)
    require(
        d_noicd["verdict"] == "vulkan_init_failed"
        and d_noicd["hardware_ready"] is False,
        f"bad missing-ICD report: {d_noicd}",
    )
    require(
        d_noicd["icd_probe"]["attempted"] is True
        and d_noicd["icd_probe"]["manifest_ok"] is False,
        f"bad icd_probe: {d_noicd['icd_probe']}",
    )
    require(
        d_noicd["gamescope_required_extensions"]["status"] == "unqueried"
        and d_noicd["gamescope_required_extensions"]["reason"] == "vulkan_init_failed"
        and d_noicd["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on lavapipe missing ICD: {d_noicd['gamescope_required_extensions']}",
    )
    print(
        "PASS: [lavapipe] ARM64 missing ICD failed cleanly (verdict=vulkan_init_failed)"
    )

    # L5: Unprobed 1024x768 DSI hazard rejected
    res_unp = run_in_bwrap(
        bwrap,
        qemu,
        host_ldso,
        guest_usr,
        DEFAULT_FIXTURES,
        icd_path,
        ["--skip-render", "--drm-sysfs-dir", "/fixtures/drm_sysfs_unprobed"],
        timeout=probe_timeout,
        lp_threads=lp_threads,
    )
    require(res_unp.returncode != 0, "unprobed 1024x768 DSI hazard unexpectedly passed")
    d_unp = json.loads(res_unp.stdout)
    require(
        d_unp["display"]["ready"] is False
        and d_unp["display"]["unprobed_1024x768_hazard"] is True,
        f"bad hazard report: {d_unp}",
    )
    require(
        d_unp["gamescope_required_extensions"]["status"] == "unqueried"
        and d_unp["gamescope_required_extensions"]["reason"] == "render_skipped"
        and d_unp["gamescope_required_extensions"]["missing"] == [],
        f"bad gamescope_required_extensions on skip-render hazard: {d_unp['gamescope_required_extensions']}",
    )
    print("PASS: [lavapipe] ARM64 unprobed 1024x768 DSI hazard rejected")
