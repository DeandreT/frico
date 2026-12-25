# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Bounded offline tests for isolated ARM64 OpenVR driver_monado.so & Monado/Basalt smoke tooling."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest

from frico_xr_driver.smoke import (
    DEFAULT_MANIFEST_PATH,
    DEFAULT_OPENVR_INCLUDE_DIR,
    DEFAULT_SERVICE_BASALT_DELTA_PATH,
    DEFAULT_SMOKE_SRC_PATH,
    REPO_ROOT,
    DriverSmokeError,
    _validate_work_dir,
    build_isolated_qemu_cmd,
    compile_smoke_probe,
    compose_service_basalt_manifest,
    compute_integration_delta,
    compute_service_basalt_delta,
    load_manifest,
    load_service_basalt_delta,
    parse_ld_list_output,
    stage_verified_sysroot,
    validate_foss_package_policy,
    validate_smoke_output,
    validate_vit_smoke_output,
    verified_driver_guest_entries,
    verify_package_inputs,
)
from frico_xr_driver.smoke import main as cli_main

HAS_OPENVR_HDR = (DEFAULT_OPENVR_INCLUDE_DIR / "openvr_driver.h").is_file()
HAS_CXX = bool(shutil.which("g++") or shutil.which("clang++"))
HAS_ZIG = bool(shutil.which("zig"))
HAS_BWRAP_QEMU = bool(
    shutil.which("bwrap") and shutil.which("qemu-aarch64") and shutil.which("ldd")
)


def _write_tar(
    path: Path, members: list[tuple[str, bytes | str, str]]
) -> tuple[int, str]:
    """Create a deterministic uncompressed tar with ('file'|'symlink') entries."""
    with tarfile.open(path, "w") as tf:
        for rel, payload, kind in members:
            ti = tarfile.TarInfo(name=rel)
            if kind == "file":
                assert isinstance(payload, bytes)
                ti.type = tarfile.REGTYPE
                ti.size = len(payload)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(payload))
            elif kind == "symlink":
                assert isinstance(payload, str)
                ti.type = tarfile.SYMTYPE
                ti.linkname = payload
                ti.mode = 0o777
                tf.addfile(ti)
            else:
                raise AssertionError(kind)
    data = path.read_bytes()
    return len(data), hashlib.sha256(data).hexdigest()


class TestDriverMonadoSmoke(unittest.TestCase):
    def test_default_manifest_integrity_and_sibling_pin_alignment(self) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        self.assertEqual(manifest.schema_version, 1)
        self.assertEqual(len(manifest.packages), 31)
        self.assertEqual(len(manifest.expected_member_digests), 51)
        self.assertEqual(
            manifest.driver_target["path"],
            "/usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so",
        )
        self.assertFalse(manifest.scope_boundaries["driver_init_called"])
        self.assertFalse(manifest.scope_boundaries["steamvr_included"])
        self.assertFalse(manifest.scope_boundaries["proprietary_or_eula_artifacts"])

        delta = compute_integration_delta(manifest)
        self.assertEqual(delta["reused_sibling_packages_count"], 5)
        self.assertEqual(delta["additional_packages_count"], 26)
        self.assertLess(delta["total_compressed_bytes"], 150 * 1024 * 1024)

        by_name = {p.name: p for p in manifest.packages}
        sf_path = REPO_ROOT / "steamframe/manifests/steamframe_systemd_257_foss.json"
        vm_path = REPO_ROOT / "vm/manifests/holo_core_aarch64_preview.json"
        if sf_path.is_file():
            sf = json.loads(sf_path.read_text(encoding="utf-8"))
            sf_by_name = {p["name"]: p["sha256"] for p in sf["packages"]}
            for reused in ("glibc", "gcc-libs", "libcap", "systemd-libs"):
                self.assertEqual(by_name[reused].sha256, sf_by_name[reused])
        if vm_path.is_file():
            vm = json.loads(vm_path.read_text(encoding="utf-8"))
            vm_by_name = {p["name"]: p["sha256"] for p in vm["packages"]}
            vm_by_name.update(
                {p["name"]: p["sha256"] for p in vm["xr_profile"]["packages"]}
            )
            for reused in ("glibc", "gcc-libs"):
                self.assertEqual(by_name[reused].sha256, vm_by_name[reused])

        for p in manifest.packages:
            if p.name != "pico4-monado":
                self.assertTrue(
                    p.overpressure_lock_match, f"{p.name} missing lock match"
                )

    def test_service_basalt_delta_manifest_composition_and_sibling_alignment(
        self,
    ) -> None:
        base = load_manifest(DEFAULT_MANIFEST_PATH)
        delta = load_service_basalt_delta(DEFAULT_SERVICE_BASALT_DELTA_PATH)
        self.assertEqual(len(delta.packages), 8)
        self.assertEqual(len(delta.expected_member_digests), 13)
        self.assertFalse(delta.scope_boundaries["monado_service_launched"])
        self.assertFalse(delta.scope_boundaries["basalt_tracking_api_called"])

        summary = compute_service_basalt_delta(base, delta)
        self.assertEqual(summary["base_driver_packages_count"], 31)
        self.assertEqual(summary["delta_packages_count"], 8)
        self.assertEqual(summary["new_packages_count"], 6)
        self.assertEqual(summary["combined_packages_count"], 39)
        self.assertLess(summary["combined_compressed_bytes"], 150 * 1024 * 1024)

        combined = compose_service_basalt_manifest(base, delta)
        self.assertEqual(len(combined.packages), 39)
        self.assertEqual(len(combined.expected_member_digests), 64)

        # Cross-check vulkan-icd-loader pin matches xr/tools/real_monado_openxr_diag.py
        delta_by_name = {p.name: p for p in delta.packages}
        diag_path = REPO_ROOT / "xr/tools/real_monado_openxr_diag.py"
        if diag_path.is_file():
            diag_src = diag_path.read_text(encoding="utf-8")
            self.assertIn(delta_by_name["vulkan-icd-loader"].sha256, diag_src)
        cat_path = REPO_ROOT / "target/src/frico_target/catalog.py"
        if cat_path.is_file():
            cat_src = cat_path.read_text(encoding="utf-8")
            self.assertIn(delta_by_name["pico4-basalt"].sha256, cat_src)

        for p in delta.packages:
            if p.name != "pico4-basalt":
                self.assertTrue(
                    p.overpressure_lock_match, f"{p.name} missing lock match"
                )

    def test_foss_policy_rejects_proprietary_and_unknown_licenses(self) -> None:
        validate_foss_package_policy("opencv", "Apache-2.0")
        validate_foss_package_policy("pico4-monado", "BSL-1.0")
        validate_foss_package_policy("libpng", "libpng-2.0")
        validate_foss_package_policy(
            "libbsd", "BSD-2-Clause AND BSD-3-Clause AND ISC AND MIT"
        )

        for bad_name, bad_lic in (
            ("deckard-steamvr-rel", "MIT"),
            ("steam-client", "MIT"),
            ("linux-firmware-qcom", "BSD-3-Clause"),
            ("somepkg", "custom"),
            ("somepkg", "Proprietary"),
            ("somepkg", "Valve EULA"),
            ("somepkg", "unknown"),
            ("somepkg", "SomeUnapprovedLicense-1.0"),
        ):
            with self.assertRaises(DriverSmokeError):
                validate_foss_package_policy(bad_name, bad_lic)

    def test_work_dir_safety_rejects_overlaps_nonempty_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrd-safe-") as tmpdir:
            tmp = Path(tmpdir)
            pkg_dir = tmp / "pkgs"
            pkg_dir.mkdir()

            with self.assertRaises(DriverSmokeError):
                _validate_work_dir(pkg_dir, [pkg_dir])
            with self.assertRaises(DriverSmokeError):
                _validate_work_dir(pkg_dir / "nested", [pkg_dir])
            with self.assertRaises(DriverSmokeError):
                _validate_work_dir(tmp, [pkg_dir])

            nonempty = tmp / "nonempty"
            nonempty.mkdir()
            (nonempty / "stale").write_text("x", encoding="utf-8")
            with self.assertRaisesRegex(DriverSmokeError, "empty"):
                _validate_work_dir(nonempty, [pkg_dir])

            real_empty = tmp / "real-empty"
            real_empty.mkdir()
            sym = tmp / "sym-work"
            sym.symlink_to(real_empty)
            with self.assertRaisesRegex(DriverSmokeError, "symlink"):
                _validate_work_dir(sym, [pkg_dir])
            with self.assertRaisesRegex(DriverSmokeError, "symlink"):
                _validate_work_dir(sym / "child", [pkg_dir])
            with self.assertRaisesRegex(DriverSmokeError, "symlink"):
                _validate_work_dir(Path(f"{sym}/../fresh"), [pkg_dir])

            with self.assertRaises(DriverSmokeError):
                _validate_work_dir(Path("/tmp"), [pkg_dir])
            with self.assertRaises(DriverSmokeError):
                _validate_work_dir(Path.home(), [pkg_dir])

            ok_dir = _validate_work_dir(tmp / "fresh-work", [pkg_dir])
            self.assertEqual(ok_dir, (tmp / "fresh-work").resolve(strict=False))

    def test_verified_driver_guest_entries_and_hardened_staging_safety(self) -> None:
        vm_str = str(REPO_ROOT / "vm")
        if vm_str not in sys.path:
            sys.path.insert(0, vm_str)
        from frico_vm.initramfs import CpioEntry  # type: ignore[import-not-found]

        with tempfile.TemporaryDirectory(prefix="frico-xrd-stage-") as tmpdir:
            tmp = Path(tmpdir)
            pkg_dir = tmp / "pkgs"
            pkg_dir.mkdir()
            payload = b"non-elf-test-payload"
            payload_sha = hashlib.sha256(payload).hexdigest()

            pkg_tar = pkg_dir / "dummy-1.0-1-aarch64.tar"
            sz, sha = _write_tar(
                pkg_tar,
                [
                    ("usr/lib/libdummy.so.1.0", payload, "file"),
                    ("usr/lib/libdummy.so.1", "libdummy.so.1.0", "symlink"),
                ],
            )

            man_path = tmp / "manifest.json"
            man_obj = {
                "schema_version": 1,
                "name": "synthetic-test",
                "driver_target": {"path": "/usr/lib/libdummy.so.1"},
                "packages": [
                    {
                        "name": "dummy",
                        "repo": "test",
                        "version": "1.0-1",
                        "arch": "aarch64",
                        "filename": pkg_tar.name,
                        "url": "https://example.invalid/dummy.tar",
                        "license": ["MIT"],
                        "verified_spdx_license": "MIT",
                        "packager": "test",
                        "size": sz,
                        "sha256": sha,
                        "overpressure_lock_match": False,
                        "already_pinned_in": [],
                        "extract_files": [
                            "usr/lib/libdummy.so.1",
                            "usr/lib/libdummy.so.1.0",
                        ],
                        "additional_extract_files_over_siblings": [],
                    }
                ],
                "expected_member_digests": {
                    "usr/lib/libdummy.so.1.0": {
                        "sha256": payload_sha,
                        "size": len(payload),
                        "require_aarch64_elf": False,
                    }
                },
                "expected_smoke_facts": {"machine": "aarch64"},
            }
            man_path.write_text(json.dumps(man_obj), encoding="utf-8")
            manifest = load_manifest(man_path)

            # 1. verified_driver_guest_entries returns genuine vm CpioEntry list
            entries = verified_driver_guest_entries(manifest, pkg_dir)
            self.assertEqual(len(entries), 2)
            self.assertTrue(all(isinstance(e, CpioEntry) for e in entries))
            self.assertEqual(
                [e.path for e in entries],
                ["usr/lib/libdummy.so.1", "usr/lib/libdummy.so.1.0"],
            )

            # 2. stage_verified_sysroot materializes cleanly into fresh dir
            sysroot_ok = tmp / "sysroot-ok"
            staged = stage_verified_sysroot(manifest, pkg_dir, sysroot_ok)
            self.assertEqual(staged["staged_entries_count"], 2)
            self.assertTrue((sysroot_ok / "usr/lib/libdummy.so.1").is_symlink())

            # 3. stage_verified_sysroot rejects non-empty reused sysroot_dir & symlink sysroot_dir
            with self.assertRaisesRegex(DriverSmokeError, "empty"):
                stage_verified_sysroot(manifest, pkg_dir, sysroot_ok)
            real_empty = tmp / "empty-real"
            real_empty.mkdir()
            sym_root = tmp / "sym-sysroot"
            sym_root.symlink_to(real_empty)
            with self.assertRaisesRegex(DriverSmokeError, "symlink"):
                stage_verified_sysroot(manifest, pkg_dir, sym_root)

            # 4. Reject symlink colliding with required parent directory path before writing anything
            col_tar = pkg_dir / "collide-1.0-1-aarch64.tar"
            col_sz, col_sha = _write_tar(
                col_tar,
                [
                    ("usr/lib", "other", "symlink"),
                    ("usr/lib/libdummy.so.1.0", payload, "file"),
                ],
            )
            man_col = json.loads(json.dumps(man_obj))
            man_col["packages"][0]["filename"] = col_tar.name
            man_col["packages"][0]["size"] = col_sz
            man_col["packages"][0]["sha256"] = col_sha
            man_col["packages"][0]["extract_files"] = [
                "usr/lib",
                "usr/lib/libdummy.so.1.0",
            ]
            col_man_path = tmp / "manifest-col.json"
            col_man_path.write_text(json.dumps(man_col), encoding="utf-8")
            col_sysroot = tmp / "sysroot-col"
            with self.assertRaisesRegex(
                DriverSmokeError, "collision with parent directory"
            ):
                stage_verified_sysroot(
                    load_manifest(col_man_path), pkg_dir, col_sysroot
                )
            self.assertFalse(
                col_sysroot.exists(), "Failed staging must not create output tree"
            )

            # 5. Tampered archive fails before extraction
            pkg_tar.write_bytes(pkg_tar.read_bytes()[:-1] + b"X")
            rep_bad = verify_package_inputs(manifest, pkg_dir)
            self.assertFalse(rep_bad["passed"])
            with self.assertRaisesRegex(DriverSmokeError, "SHA-256 mismatch"):
                verified_driver_guest_entries(manifest, pkg_dir)

            # 6. Escaping symlink rejected by reused vm/frico_vm/initramfs.py
            esc_tar = pkg_dir / "escape-1.0-1-aarch64.tar"
            esc_sz, esc_sha = _write_tar(
                esc_tar,
                [("usr/lib/bad.so", "../../../../etc/passwd", "symlink")],
            )
            man_obj["packages"][0]["filename"] = esc_tar.name
            man_obj["packages"][0]["size"] = esc_sz
            man_obj["packages"][0]["sha256"] = esc_sha
            man_obj["packages"][0]["extract_files"] = ["usr/lib/bad.so"]
            man_obj["expected_member_digests"] = {}
            man_path.write_text(json.dumps(man_obj), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "Symlink target escapes rootfs"):
                verified_driver_guest_entries(load_manifest(man_path), pkg_dir)

    @unittest.skipUnless(
        HAS_OPENVR_HDR and HAS_CXX, "openvr_driver.h and host C++ compiler required"
    )
    def test_native_smoke_probe_openvr_and_vit_mock_drivers(self) -> None:
        cxx = shutil.which("g++") or shutil.which("clang++")
        assert cxx is not None

        with tempfile.TemporaryDirectory(prefix="frico-xrd-native-") as tmpdir:
            tmp = Path(tmpdir)
            probe = compile_smoke_probe(
                tmp / "frico-driver-smoke-native",
                smoke_src=DEFAULT_SMOKE_SRC_PATH,
                openvr_include_dir=DEFAULT_OPENVR_INCLUDE_DIR,
                work_dir=tmp,
                arch="native",
            )
            ovr_inc = tmp / "ovr_inc"
            canary = tmp / "init_must_not_exist.canary"

            # 1. Good OpenVR mock driver
            good_src = tmp / "good_driver.cpp"
            good_src.write_text(
                f"""// SPDX-License-Identifier: MIT
#include <openvr/openvr_driver.h>
#include <cstdio>
#include <cstring>

namespace {{
class MockServer final : public vr::IServerTrackedDeviceProvider {{
public:
    vr::EVRInitError Init(vr::IVRDriverContext *) override {{
        if (FILE *f = std::fopen("{canary}", "w")) {{ std::fputs("CALLED", f); std::fclose(f); }}
        return vr::VRInitError_None;
    }}
    void Cleanup() override {{}}
    const char *const *GetInterfaceVersions() override {{ return vr::k_InterfaceVersions; }}
    void RunFrame() override {{}}
    bool ShouldBlockStandbyMode() override {{ return false; }}
    void EnterStandby() override {{}}
    void LeaveStandby() override {{}}
}};
class MockWatchdog final : public vr::IVRWatchdogProvider {{
public:
    vr::EVRInitError Init(vr::IVRDriverContext *) override {{ return vr::VRInitError_None; }}
    void Cleanup() override {{}}
}};
MockServer g_server;
MockWatchdog g_watchdog;
}}

extern "C" __attribute__((visibility("default")))
void *HmdDriverFactory(const char *pInterfaceName, int *pReturnCode) {{
    if (std::strcmp(pInterfaceName, vr::IServerTrackedDeviceProvider_Version) == 0) {{
        if (pReturnCode) *pReturnCode = vr::VRInitError_None;
        return &g_server;
    }}
    if (std::strcmp(pInterfaceName, vr::IVRWatchdogProvider_Version) == 0) {{
        if (pReturnCode) *pReturnCode = vr::VRInitError_None;
        return &g_watchdog;
    }}
    if (pReturnCode) *pReturnCode = vr::VRInitError_Init_InterfaceNotFound;
    return nullptr;
}}
""",
                encoding="utf-8",
            )
            good_so = tmp / "libgood_driver.so"
            subprocess.run(
                [
                    cxx,
                    "-std=c++17",
                    "-shared",
                    "-fPIC",
                    "-isystem",
                    str(ovr_inc),
                    str(good_src),
                    "-o",
                    str(good_so),
                ],
                check=True,
                capture_output=True,
            )
            p_good = subprocess.run(
                [str(probe), str(good_so)],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_good.returncode, 0, p_good.stderr + p_good.stdout)
            d_good = json.loads(p_good.stdout)
            self.assertTrue(d_good["ok"])
            self.assertFalse(d_good["init_called"])
            self.assertFalse(
                canary.exists(), "Init() must never be called by smoke probe"
            )
            self.assertIn("mnt_entry_count", d_good["isolation"])
            self.assertEqual(d_good["unsupported_rc"], 105)

            optional_src = tmp / "optional.cpp"
            optional_src.write_text(
                good_src.read_text(encoding="utf-8").replace(
                    "return &g_watchdog;", "*pReturnCode = 105; return nullptr;"
                ),
                encoding="utf-8",
            )
            optional_so = tmp / "liboptional.so"
            subprocess.run(
                [
                    cxx,
                    "-std=c++17",
                    "-shared",
                    "-fPIC",
                    "-isystem",
                    str(ovr_inc),
                    str(optional_src),
                    "-o",
                    str(optional_so),
                ],
                check=True,
                capture_output=True,
            )
            for args, rc, stage in [
                ([], 1, "abi_check"),
                (["--no-watchdog"], 0, "complete"),
            ]:
                result = subprocess.run(
                    [str(probe), str(optional_so), *args],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                report = json.loads(result.stdout)
                self.assertEqual(result.returncode, rc, result.stderr + result.stdout)
                self.assertEqual(report["stage"], stage)
                self.assertEqual(report["watchdog_required"], not args)
                self.assertFalse(report["watchdog_non_null"])
                self.assertEqual(report["watchdog_rc"], 105)
                self.assertTrue(report["reported_interface_versions"])
            bad_args = subprocess.run(
                [str(probe), "--invalid"],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(bad_args.returncode, 2)
            self.assertEqual(bad_args.stdout, "")
            self.assertIn("usage:", bad_args.stderr)

            # 2. Negative OpenVR mock: missing HmdDriverFactory symbol
            nosym_src = tmp / "nosym.cpp"
            nosym_src.write_text(
                'extern "C" int dummy_fn() { return 1; }\n', encoding="utf-8"
            )
            nosym_so = tmp / "libnosym.so"
            subprocess.run(
                [cxx, "-shared", "-fPIC", str(nosym_src), "-o", str(nosym_so)],
                check=True,
            )
            p_nosym = subprocess.run(
                [str(probe), str(nosym_so)],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_nosym.returncode, 1)
            self.assertEqual(json.loads(p_nosym.stdout)["stage"], "dlsym")

            # 3. Negative OpenVR mock: fails to reject unsupported interface
            badabi_src = tmp / "badabi.cpp"
            badabi_src.write_text(
                """// SPDX-License-Identifier: MIT
#include <openvr/openvr_driver.h>
#include <cstdlib>
namespace {
class BadMockServer final : public vr::IServerTrackedDeviceProvider {
public:
    vr::EVRInitError Init(vr::IVRDriverContext *) override { return vr::VRInitError_None; }
    void Cleanup() override {}
    const char *const *GetInterfaceVersions() override { std::abort(); }
    void RunFrame() override {}
    bool ShouldBlockStandbyMode() override { return false; }
    void EnterStandby() override {}
    void LeaveStandby() override {}
};
BadMockServer g_bad;
}
extern "C" __attribute__((visibility("default")))
void *HmdDriverFactory(const char *, int *rc) {
    if (rc) *rc = vr::VRInitError_None;
    return &g_bad;
}
""",
                encoding="utf-8",
            )
            badabi_so = tmp / "libbadabi.so"
            subprocess.run(
                [
                    cxx,
                    "-std=c++17",
                    "-shared",
                    "-fPIC",
                    "-isystem",
                    str(ovr_inc),
                    str(badabi_src),
                    "-o",
                    str(badabi_so),
                ],
                check=True,
                capture_output=True,
            )
            p_badabi = subprocess.run(
                [str(probe), str(badabi_so)],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_badabi.returncode, 1)
            d_badabi = json.loads(p_badabi.stdout)
            self.assertFalse(d_badabi["ok"])
            self.assertEqual(d_badabi["stage"], "abi_check")
            self.assertEqual(d_badabi["reported_interface_versions"], [])

            # 4. Negative OpenVR mock: unresolved DT_NEEDED library fails eager RTLD_NOW dlopen
            dep_src = tmp / "dep.c"
            dep_src.write_text(
                "int frico_dep_sym(void) { return 42; }\n", encoding="utf-8"
            )
            dep_so = tmp / "libfrico_missing_dep.so.99"
            subprocess.run(
                [
                    cxx,
                    "-shared",
                    "-fPIC",
                    "-Wl,-soname,libfrico_missing_dep.so.99",
                    str(dep_src),
                    "-o",
                    str(dep_so),
                ],
                check=True,
            )
            need_src = tmp / "needs_dep.cpp"
            need_src.write_text(
                'extern "C" int frico_dep_sym(void); extern "C" int use_dep() { return frico_dep_sym(); }\n',
                encoding="utf-8",
            )
            need_so = tmp / "libneeds_dep.so"
            subprocess.run(
                [
                    cxx,
                    "-shared",
                    "-fPIC",
                    "-Wl,--no-as-needed",
                    str(need_src),
                    str(dep_so),
                    "-o",
                    str(need_so),
                ],
                check=True,
            )
            dep_so.unlink()
            p_miss = subprocess.run(
                [str(probe), str(need_so)],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_miss.returncode, 1)
            d_miss = json.loads(p_miss.stdout)
            self.assertEqual(d_miss["stage"], "dlopen")
            self.assertIn("libfrico_missing_dep.so.99", d_miss["error"])

            # 5. Positive & negative --vit Basalt mock checks (tracking API never called)
            vit_canary = tmp / "vit_tracker_must_not_run.canary"
            vit_src = tmp / "mock_vit.cpp"
            vit_src.write_text(
                f"""// SPDX-License-Identifier: MIT
#include <cstdint>
#include <cstdio>
extern "C" {{
__attribute__((visibility("default"))) int vit_api_get_version(uint32_t *maj, uint32_t *min, uint32_t *pat) {{
    *maj = 2; *min = 0; *pat = 1; return 0;
}}
__attribute__((visibility("default"))) int vit_tracker_create() {{
    if (FILE *f = std::fopen("{vit_canary}", "w")) {{ std::fputs("CALLED", f); std::fclose(f); }}
    return 0;
}}
__attribute__((visibility("default"))) void vit_tracker_destroy() {{}}
__attribute__((visibility("default"))) int vit_tracker_start() {{ return 0; }}
__attribute__((visibility("default"))) int vit_tracker_stop() {{ return 0; }}
__attribute__((visibility("default"))) int vit_tracker_get_supported_extensions() {{ return 0; }}
__attribute__((visibility("default"))) int vit_tracker_push_imu_sample() {{ return 0; }}
__attribute__((visibility("default"))) int vit_tracker_push_img_sample() {{ return 0; }}
__attribute__((visibility("default"))) int vit_tracker_pop_pose() {{ return 0; }}
}}
""",
                encoding="utf-8",
            )
            vit_so = tmp / "libmock_basalt.so"
            subprocess.run(
                [
                    cxx,
                    "-std=c++17",
                    "-shared",
                    "-fPIC",
                    str(vit_src),
                    "-o",
                    str(vit_so),
                ],
                check=True,
            )
            p_vit = subprocess.run(
                [str(probe), "--vit", str(vit_so)],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_vit.returncode, 0, p_vit.stderr + p_vit.stdout)
            d_vit = json.loads(p_vit.stdout)
            self.assertTrue(d_vit["ok"])
            self.assertEqual(d_vit["mode"], "vit")
            self.assertEqual(d_vit["vit_version"], [2, 0, 1])
            self.assertFalse(d_vit["tracking_api_called"])
            self.assertEqual(len(d_vit["found_vit_exports"]), 9)
            self.assertFalse(
                vit_canary.exists(), "vit_tracker_create() must never be called"
            )

            p_vit_missing = subprocess.run(
                [str(probe), "--vit", str(nosym_so)],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertEqual(p_vit_missing.returncode, 1)
            self.assertEqual(json.loads(p_vit_missing.stdout)["stage"], "dlsym")

    @unittest.skipUnless(
        HAS_OPENVR_HDR and HAS_ZIG and HAS_BWRAP_QEMU,
        "openvr_driver.h, zig, bwrap, qemu-aarch64 required",
    )
    def test_arm64_cross_compile_and_isolated_bwrap_qemu_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrd-arm64-") as tmpdir:
            tmp = Path(tmpdir)
            sysroot = tmp / "sysroot"
            (sysroot / "usr/bin").mkdir(parents=True)
            (sysroot / "usr/lib").mkdir(parents=True)

            arm64_bin = compile_smoke_probe(
                sysroot / "usr/bin/frico-driver-smoke",
                smoke_src=DEFAULT_SMOKE_SRC_PATH,
                openvr_include_dir=DEFAULT_OPENVR_INCLUDE_DIR,
                work_dir=tmp / "build",
                arch="aarch64",
            )
            readelf_bin = shutil.which("readelf") or shutil.which("llvm-readelf")
            assert readelf_bin is not None
            dt = subprocess.check_output([readelf_bin, "-d", str(arm64_bin)], text=True)
            needed = re.findall(r"\(NEEDED\)\s+Shared library:\s+\[([^\]]+)\]", dt)
            self.assertEqual(needed, ["libc.so.6"])

            host_secret = tmp / "host_only_marker.txt"
            host_secret.write_text("MUST-NOT-BE-VISIBLE", encoding="utf-8")

            iso_src = tmp / "iso_check.c"
            iso_src.write_text(
                f"""#include <dirent.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>
static int exists(const char *p) {{ struct stat st; return lstat(p, &st) == 0; }}
static int count_dir(const char *p) {{
    DIR *d = opendir(p); if (!d) return -1;
    int n = 0; struct dirent *e;
    while ((e = readdir(d))) if (strcmp(e->d_name,".") && strcmp(e->d_name,"..")) n++;
    closedir(d); return n;
}}
int main(void) {{
    struct utsname u; uname(&u);
    printf("{{\\"machine\\":\\"%s\\",\\"page_size\\":%ld,\\"home_entries\\":%d,\\"dri\\":%d,\\"usb\\":%d,\\"mnt\\":%d,\\"host_secret\\":%d}}\\n",
           u.machine, sysconf(_SC_PAGESIZE), count_dir("/home"),
           exists("/dev/dri"), exists("/dev/bus/usb"), exists("/mnt"),
           exists("{host_secret}"));
    return 0;
}}
""",
                encoding="utf-8",
            )
            iso_bin = sysroot / "usr/bin/iso-check"
            env = dict(os.environ)
            env["ZIG_LOCAL_CACHE_DIR"] = str(tmp / "build/zig-local")
            env["ZIG_GLOBAL_CACHE_DIR"] = str(tmp / "build/zig-global")
            subprocess.run(
                [
                    "zig",
                    "cc",
                    "-target",
                    "aarch64-linux-musl",
                    "-static",
                    "-O2",
                    str(iso_src),
                    "-o",
                    str(iso_bin),
                ],
                env=env,
                check=True,
                capture_output=True,
            )

            cmd = build_isolated_qemu_cmd(sysroot, ["/usr/bin/iso-check"])
            self.assertIn("--unshare-all", cmd)
            self.assertIn("--clearenv", cmd)
            ro_pairs = [
                (cmd[i + 1], cmd[i + 2])
                for i in range(len(cmd) - 2)
                if cmd[i] == "--ro-bind"
            ]
            for host_p, sb_p in ro_pairs:
                self.assertNotEqual(host_p, "/usr")
                self.assertNotEqual(host_p, "/home")
                self.assertNotEqual(sb_p, "/home")
                self.assertNotEqual(sb_p, "/mnt")

            proc = subprocess.run(
                cmd, check=False, capture_output=True, text=True, timeout=20
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            out = json.loads(proc.stdout)
            self.assertEqual(out["machine"], "aarch64")
            self.assertEqual(out["page_size"], 4096)
            self.assertEqual(out["home_entries"], 0)
            self.assertEqual(out["dri"], 0)
            self.assertEqual(out["usb"], 0)
            self.assertEqual(out["mnt"], 0)
            self.assertEqual(out["host_secret"], 0)

    def test_validate_smoke_output_strict_host_vs_vm_empty_mnt_and_vit_parser(
        self,
    ) -> None:
        manifest = load_manifest(DEFAULT_MANIFEST_PATH)
        facts = manifest.expected_smoke_facts
        valid = {
            "ok": True,
            "stage": "complete",
            "machine": "aarch64",
            "page_size": 4096,
            "dlopen_flags": "RTLD_NOW|RTLD_LOCAL",
            "server_interface": facts["server_interface"],
            "server_non_null": True,
            "server_rc": 0,
            "watchdog_interface": facts["watchdog_interface"],
            "watchdog_non_null": True,
            "watchdog_rc": 0,
            "unsupported_interface": facts["unsupported_interface"],
            "unsupported_null": True,
            "unsupported_rc": 105,
            "init_called": False,
            "isolation": {
                "home_entry_count": 0,
                "has_dev_dri": False,
                "has_dev_usb": False,
                "has_host_mnt": False,
                "mnt_entry_count": -1,
            },
            "reported_interface_versions": list(facts["expected_interface_versions"]),
            "loaded_objects": ["linux-vdso.so.1", *facts["required_loaded_objects"]],
        }
        self.assertEqual(validate_smoke_output(manifest, valid), [])

        # Empty /mnt directory in system QEMU VM: REJECTED by strict host default, ACCEPTED with allow_empty_mnt=True
        vm_empty_mnt = json.loads(json.dumps(valid))
        vm_empty_mnt["isolation"]["has_host_mnt"] = True
        vm_empty_mnt["isolation"]["mnt_entry_count"] = 0
        self.assertTrue(
            any(
                "/mnt" in e
                for e in validate_smoke_output(
                    manifest, vm_empty_mnt, allow_empty_mnt=False
                )
            )
        )
        self.assertEqual(
            validate_smoke_output(manifest, vm_empty_mnt, allow_empty_mnt=True), []
        )

        # Non-empty /mnt is ALWAYS rejected, even with allow_empty_mnt=True!
        vm_nonempty_mnt = json.loads(json.dumps(vm_empty_mnt))
        vm_nonempty_mnt["isolation"]["mnt_entry_count"] = 1
        self.assertTrue(
            any(
                "/mnt" in e
                for e in validate_smoke_output(
                    manifest, vm_nonempty_mnt, allow_empty_mnt=True
                )
            )
        )

        # Host leaks and init_called rejected
        self.assertTrue(
            any(
                "init_called" in e
                for e in validate_smoke_output(manifest, dict(valid, init_called=True))
            )
        )
        self.assertTrue(
            any(
                "non-sysroot" in e
                for e in validate_smoke_output(
                    manifest,
                    dict(
                        valid,
                        loaded_objects=[
                            *valid["loaded_objects"],
                            "/_emu/lib/libc.so.6",
                        ],
                    ),
                )
            )
        )

        # ld.so --list parser + Basalt VIT validator
        parsed = parse_ld_list_output(
            "\tlinux-vdso.so.1 (0x0001)\n\tlibdrm.so.2 => /usr/lib/libdrm.so.2 (0x0002)\n\tlibmissing.so.1 => not found\n",
            "undefined symbol: foo_bar",
        )
        self.assertEqual(parsed["resolved"]["libdrm.so.2"], "/usr/lib/libdrm.so.2")
        self.assertEqual(parsed["not_found"], ["libmissing.so.1"])
        self.assertEqual(len(parsed["undefined_symbols"]), 1)

        delta = load_service_basalt_delta(DEFAULT_SERVICE_BASALT_DELTA_PATH)
        bf = delta.expected_linkage_facts["basalt"]
        vit_ok = {
            "ok": True,
            "mode": "vit",
            "stage": "complete",
            "machine": "aarch64",
            "page_size": 4096,
            "dlopen_flags": "RTLD_NOW|RTLD_LOCAL",
            "vit_version_rc": 0,
            "vit_version": [2, 0, 1],
            "tracking_api_called": False,
            "isolation": valid["isolation"],
            "found_vit_exports": list(bf["required_vit_exports"]),
            "loaded_objects": [
                "linux-vdso.so.1",
                *(f"/usr/lib/{s}" for s in bf["required_resolved_sonames"]),
            ],
        }
        self.assertEqual(validate_vit_smoke_output(delta, vit_ok), [])
        self.assertTrue(
            any(
                "tracking_api_called" in e
                for e in validate_vit_smoke_output(
                    delta, dict(vit_ok, tracking_api_called=True)
                )
            )
        )

    def test_cli_deltas_and_missing_pkg_dir(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["integration-delta", "--format", "json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["total_packages"], 31)
        self.assertEqual(doc["additional_packages_count"], 26)

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = cli_main(["service-basalt-delta", "--format", "json"])
        self.assertEqual(rc2, 0)
        doc2 = json.loads(buf2.getvalue())
        self.assertEqual(doc2["delta_packages_count"], 8)
        self.assertEqual(doc2["new_packages_count"], 6)
        self.assertEqual(doc2["combined_packages_count"], 39)

        err = io.StringIO()
        with redirect_stderr(err):
            rc_err = cli_main(
                ["verify-inputs", "--pkg-dir", "/nonexistent/frico-pkg-dir"]
            )
        self.assertEqual(rc_err, 2)
        self.assertIn("error:", err.getvalue())


if __name__ == "__main__":
    unittest.main()
