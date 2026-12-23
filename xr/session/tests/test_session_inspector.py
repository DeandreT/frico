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

from frico_xr_session.inspector import (
    DEFAULT_EVIDENCE_PATH,
    REPO_ROOT,
    REQUIRED_DRIVER_SONAMES,
    REQUIRED_GRAPHICS_SONAMES,
    SessionAuditError,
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
    gamescope_with_openvr: bool = True,
    include_sdl3: bool = True,
) -> None:
    """Create a realistic two-layer offline ARM64 base + staged PICO 4 overlay using upstream JSONs."""
    aarch64_so = _make_synthetic_elf64(e_machine=183, e_type=3)
    aarch64_exe = _make_synthetic_elf64(e_machine=183, e_type=3)

    # 1. ARM64 base libraries (driver + nested graphics + sdl2-compat/sdl3 + Turnip ICD)
    (base_root / "usr/lib").mkdir(parents=True, exist_ok=True)
    (base_root / "usr/bin").mkdir(parents=True, exist_ok=True)
    (base_root / "usr/share/vulkan/icd.d").mkdir(parents=True, exist_ok=True)

    for so in (*REQUIRED_DRIVER_SONAMES, *REQUIRED_GRAPHICS_SONAMES):
        if so == "libSDL2-2.0.so.0":
            # Simulate sdl2-compat referencing libSDL3.so.0
            (base_root / "usr/lib" / so).write_bytes(
                _make_synthetic_elf64(e_machine=183, e_type=3, extra_strings=[b"libSDL3.so.0\x00"])
            )
        else:
            (base_root / "usr/lib" / so).write_bytes(aarch64_so)

    if include_sdl3:
        (base_root / "usr/lib/libSDL3.so.0").write_bytes(aarch64_so)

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
        (base_root / "opt/steamvr/resources/input/default_pico_controller_remapping.json").write_text(
            json.dumps(
                {
                    "jsonid": "input_remapping",
                    "from_controller_type": "frame_controller",
                    "autoremappings": [],
                }
            ),
            encoding="utf-8",
        )

    # 2. Target overlay (using authentic upstream 2026.12.6 JSON fixtures)
    for rel_dir in (
        "usr/share/steamvr-monado/bin/linuxarm64",
        "usr/share/steamvr-monado/resources/input",
        "usr/share/openxr/1",
        "etc/openxr/1",
        "usr/share/pico4",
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
    (target_overlay / "usr/bin/displays_turn_off_drm_master").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    (target_overlay / "usr/libexec/pico4/monado-service").write_text("#!/bin/sh\nexec /usr/bin/monado-service\n", encoding="utf-8")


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
            self.assertEqual(rep["driver_monado"]["controller_remapping"]["status"], "resolved_valid_json")
            self.assertTrue(rep["driver_monado"]["controller_remapping"]["frame_controller_remap_merged"])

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
            self.assertEqual(
                rep2["driver_monado"]["controller_remapping"]["status"],
                "missing_remap_destination_owner_steamvr",
            )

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


if __name__ == "__main__":
    unittest.main()
