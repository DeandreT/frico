# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Clean-base build, verification, and ext4 handoff cases."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
from typing import Any
from unittest.mock import patch as mock_patch

from _system_base_fixture import (
    SYSTEMD_DBUS_POLICIES,
    SystemBaseFixture,
    _make_minimal_aarch64_elf,
)
from frico_system_base import (
    PROFILE_MINIMAL,
    PROFILE_XR_EXTENDED,
    BaseBuildError,
    BaseSafetyError,
    build_clean_base,
    check_merged_viability,
    plan_clean_base,
    verify_clean_base,
)
from frico_system_base.cli import main as cli_main
from frico_system_base.safety import check_clean_entry_policy


class SystemBaseBuildCases(SystemBaseFixture):
    def _materialized_verification_fixture(self, out: Path) -> dict[str, Any]:
        return build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )

    def test_materialized_tree_verifies_in_one_transaction_and_checks_file_dir_and_link_modes(
        self,
    ) -> None:
        out = self.root / "one-tree"
        manifest = self._materialized_verification_fixture(out)
        from frico_system import native_boundary

        with mock_patch.object(
            native_boundary, "_run_request", wraps=native_boundary._run_request
        ) as run:
            report = verify_clean_base(out)
        self.assertTrue(report["verified"], report["errors"])
        self.assertEqual(report["base_tree_sha256"], manifest["base_tree_sha256"])
        self.assertEqual(report["checked_entries"], manifest["counts"]["total_entries"])
        run.assert_called_once()
        request = json.loads(run.call_args.args[0])
        self.assertEqual(request["operation"], "verify_staged_tree")
        self.assertEqual(request["policy"], "clean_base")
        self.assertEqual(
            set(request), {"operation", "policy", "root_hex", "manifest_sha256"}
        )

        base = out / "base"
        (base / "usr/lib/os-release").chmod(0o600)
        (base / "usr").chmod(0o711)
        (base / "bin").unlink()
        (base / "bin").symlink_to("../../outside")
        result = verify_clean_base(out)
        self.assertFalse(result["verified"])
        self.assertEqual(result["checked_entries"], report["checked_entries"])
        for diagnostic in (
            "Mode mismatch at /usr/lib/os-release",
            "Mode mismatch at /usr:",
            "Symlink target mismatch at /bin:",
            "escapes clean base root",
        ):
            self.assertTrue(
                any(diagnostic in error for error in result["errors"]), result["errors"]
            )

    def test_materialized_tree_reports_missing_extra_special_and_bounded_files(
        self,
    ) -> None:
        out = self.root / "incomplete-tree"
        self._materialized_verification_fixture(out)
        base = out / "base"
        (base / "etc/nsswitch.conf").unlink()
        (base / "usr/bin/extra").write_bytes(b"unlisted fixture")
        (base / "usr/bin/bash").unlink()
        os.mkfifo(base / "usr/bin/bash")
        (base / "bin").unlink()
        (base / "bin").mkdir()
        with (base / "usr/lib/os-release").open("r+b") as output:
            output.truncate(64 * 1024 * 1024 + 1)
        result = verify_clean_base(out)
        self.assertFalse(result["verified"])
        self.assertIn("Unlisted entry in base/: /usr/bin/extra", result["errors"])
        self.assertIn(
            "Missing manifest entry in base/: /etc/nsswitch.conf", result["errors"]
        )
        self.assertIn(
            "Forbidden special file node in base/: /usr/bin/bash", result["errors"]
        )
        self.assertIn(
            "Kind mismatch at /bin: expected symlink, got dir", result["errors"]
        )
        self.assertTrue(
            any(
                "Failed hashing /usr/lib/os-release:" in error
                and "exceeds size limit" in error
                for error in result["errors"]
            ),
            result["errors"],
        )

    def test_materialized_tree_refuses_manifest_and_parent_swaps_and_missing_pair(
        self,
    ) -> None:
        parent = self.root / "parent"
        parent.mkdir()
        out = parent / "build"
        self._materialized_verification_fixture(out)
        from frico_system import native_boundary

        with mock_patch.dict(
            os.environ, FRICO_RS_BIN=str(self.root / "absent" / "frico-rs")
        ):
            report = verify_clean_base(out)
        self.assertFalse(report["verified"])
        self.assertTrue(
            any(
                "engine is unavailable or incompatible" in error
                for error in report["errors"]
            )
        )

        run = native_boundary._run_request
        manifest_path = out / "manifest.json"
        original = manifest_path.read_bytes()

        def after_manifest_read(request: bytes) -> tuple[int, bytes]:
            manifest_path.write_bytes(original + b" ")
            return run(request)

        with mock_patch.object(native_boundary, "_run_request", after_manifest_read):
            changed = verify_clean_base(out)
        self.assertFalse(changed["verified"])
        self.assertTrue(
            any("exact manifest.json bytes" in error for error in changed["errors"])
        )
        manifest_path.write_bytes(original)

        def swap_parent(request: bytes) -> tuple[int, bytes]:
            parent.rename(self.root / "same-bytes")
            parent.symlink_to(self.root / "same-bytes", target_is_directory=True)
            return run(request)

        with mock_patch.object(native_boundary, "_run_request", swap_parent):
            swapped = verify_clean_base(out)
        self.assertFalse(swapped["verified"])
        self.assertTrue(
            any(
                "Cannot safely open private clean base" in error
                for error in swapped["errors"]
            )
        )

    def test_plan_reports_ordered_archive_refusals_without_following_links(
        self,
    ) -> None:
        inputs = self.fx["inputs"]
        bash = inputs / "bash-5.3.3-3-aarch64.pkg.tar.zst"
        bash.rename(inputs / "bash-data")
        bash.symlink_to("bash-data")
        fs = inputs / "filesystem-2021.12.07-1.26-aarch64.pkg.tar.zst"
        fs.unlink()
        glibc = inputs / "glibc-2.42-1-aarch64.pkg.tar.zst"
        glibc.write_bytes(glibc.read_bytes() + b"!")
        systemd = inputs / "systemd-257.7-2.2-aarch64.pkg.tar.zst"
        contents = systemd.read_bytes()
        systemd.write_bytes(bytes([contents[0] ^ 1]) + contents[1:])
        plan = plan_clean_base(
            inputs,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
        )
        self.assertFalse(plan["ready"])
        errors = plan["errors"]
        self.assertEqual(len(errors), 4)
        self.assertEqual(
            errors[0], f"Package archive must be a regular non-symlink file: {bash}"
        )
        self.assertTrue(
            errors[1].startswith(f"Missing pinned package archive {fs.name!r}")
        )
        self.assertTrue(errors[2].startswith(f"Size mismatch for {glibc.name}:"))
        self.assertTrue(errors[3].startswith(f"SHA-256 mismatch for {systemd.name}:"))

    def test_build_and_verify_minimal_strips_vm_test_artifacts(self) -> None:
        out = self.root / "out-minimal"
        plan = plan_clean_base(
            self.fx["inputs"],
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
        )
        self.assertTrue(plan["ready"])
        self.assertFalse(plan["boot_ready"])
        self.assertEqual(plan["verified_package_count"], 9)

        manifest = build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        self.assertFalse(manifest["boot_ready"])
        self.assertFalse(manifest["flashable_image"])
        self.assertFalse(manifest["host_binaries_executed"])
        self.assertEqual(stat.S_IMODE(os.lstat(out).st_mode), 0o700)

        base_dir = out / "base"
        # VM smoke / test artifacts must be completely absent
        self.assertFalse((base_dir / "etc/machine-id").exists())
        self.assertFalse((base_dir / "etc/hostname").exists())
        self.assertFalse((base_dir / "usr/libexec/frico").exists())
        self.assertFalse((base_dir / "etc/systemd/system/default.target").exists())
        for rel in SYSTEMD_DBUS_POLICIES:
            self.assertFalse(os.path.lexists(base_dir / rel), rel)
        # Genuine upstream nsswitch.conf replaces systemd_vm's synthetic stub
        self.assertEqual(
            (base_dir / "etc/nsswitch.conf").read_bytes(), self.fx["nsswitch_upstream"]
        )
        # Real Holo OpenXR loader + upstream Frame os-release + multi-user.target present
        self.assertTrue((base_dir / "usr/lib/libopenxr_loader.so.1.1.53").is_file())
        self.assertIn(
            "ID=steamos", (base_dir / "usr/lib/os-release").read_text(encoding="utf-8")
        )
        self.assertTrue(
            (base_dir / "usr/lib/systemd/system/multi-user.target").is_file()
        )

        ver = verify_clean_base(out)
        self.assertTrue(ver["verified"], ver["errors"])
        self.assertEqual(ver["base_tree_sha256"], manifest["base_tree_sha256"])

    def test_xr_extended_excludes_pico_target_packages_even_when_absent_from_inputs(
        self,
    ) -> None:
        # Remove PICO target archives from inputs to prove xr-extended never requires or stages them!
        (self.fx["inputs"] / "pico4-monado-25.1.0-41-aarch64.pkg.tar.zst").unlink()
        (self.fx["inputs"] / "pico4-basalt-2.0.1-3-aarch64.pkg.tar.zst").unlink()

        out = self.root / "out-xr"
        manifest = build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_XR_EXTENDED,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        base_dir = out / "base"
        self.assertTrue((base_dir / "usr/lib/libvulkan.so.1.4.328").is_file())
        self.assertTrue((base_dir / "usr/lib/libdrm.so.2.134.0").is_file())
        self.assertTrue((base_dir / "usr/lib/libwayland-client.so.0.26.0").is_file())
        for rel in SYSTEMD_DBUS_POLICIES:
            self.assertFalse(os.path.lexists(base_dir / rel), rel)
        # Target packages/files strictly excluded
        self.assertFalse((base_dir / "usr/bin/monado-service").exists())
        self.assertFalse((base_dir / "usr/lib/libbasalt.so.2.0.1").exists())
        self.assertFalse((base_dir / "usr/lib/libbasalt.so").is_symlink())
        self.assertFalse(
            (
                base_dir / "usr/share/steamvr-monado/bin/linuxarm64/driver_monado.so"
            ).exists()
        )
        excl_names = [x["name"] for x in manifest["excluded_target_packages"]]
        self.assertEqual(excl_names, ["pico4-basalt", "pico4-monado"])

        ver = verify_clean_base(out)
        self.assertTrue(ver["verified"], ver["errors"])

    def test_refuses_tampered_pin_conflicting_pin_and_overwrite(self) -> None:
        # 1. Tampered archive bytes rejected before extraction
        tampered_inputs = self.root / "tampered-inputs"
        shutil.copytree(self.fx["inputs"], tampered_inputs)
        p = tampered_inputs / "openxr-1.1.53-1-aarch64.pkg.tar.zst"
        p.write_bytes(p.read_bytes() + b"\x00")
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                tampered_inputs,
                self.root / "out-tampered",
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )
        self.assertFalse((self.root / "out-tampered").exists())

        # 2. Conflicting pin across manifests rejected
        bad_vm = json.loads(self.fx["vm_path"].read_text(encoding="utf-8"))
        bad_vm["xr_profile"]["packages"][2]["sha256"] = "0" * 64
        bad_vm_path = self.root / "bad-vm.json"
        bad_vm_path.write_text(json.dumps(bad_vm), encoding="utf-8")
        with self.assertRaises(BaseBuildError):
            plan_clean_base(
                self.fx["inputs"],
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=bad_vm_path,
            )

        # 3. Existing output directory refused (never overwrites)
        existing = self.root / "already-exists"
        existing.mkdir(mode=0o700)
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                self.fx["inputs"],
                existing,
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )

        # 4. Symlink ancestor refused
        real_parent = self.root / "real-parent"
        real_parent.mkdir(mode=0o700)
        sym_parent = self.root / "sym-parent"
        os.symlink(real_parent, sym_parent)
        with self.assertRaises(BaseBuildError):
            build_clean_base(
                self.fx["inputs"],
                sym_parent / "out",
                profile=PROFILE_MINIMAL,
                systemd_manifest_path=self.fx["sf_path"],
                vm_manifest_path=self.fx["vm_path"],
                extra_extract_override=self.fx["extra_extract"],
            )

    def test_verify_detects_post_build_tampering_and_unlisted_files(self) -> None:
        out = self.root / "out-verify"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        # Inject unlisted file
        (out / "base/usr/bin/extra-evil").write_bytes(b"x")
        ver = verify_clean_base(out)
        self.assertFalse(ver["verified"])
        self.assertTrue(any("Unlisted entry" in e for e in ver["errors"]))
        (out / "base/usr/bin/extra-evil").unlink()

        # Tamper tracked file bytes
        osr = out / "base/usr/lib/os-release"
        osr.write_bytes(osr.read_bytes() + b"\n# tampered\n")
        ver2 = verify_clean_base(out)
        self.assertFalse(ver2["verified"])
        self.assertTrue(any("Digest/size mismatch" in e for e in ver2["errors"]))

    def test_verify_rejects_single_field_manifest_mutations_and_malformed_types(
        self,
    ) -> None:
        out = self.root / "out-manifest-mutations"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        man_path = out / "manifest.json"
        original_text = man_path.read_text(encoding="utf-8")
        original = json.loads(original_text)

        # Single-field mutations must ALL return verified=False cleanly (never unhandled TypeError)
        mutations: list[tuple[str, dict[str, Any]]] = [
            ("empty_packages", {"packages": []}),
            ("non_list_packages", {"packages": "not-a-list"}),
            ("malformed_package_record", {"packages": [{"name": "glibc"}]}),
            ("zero_regular_files_count", {"counts": {"regular_files": 0}}),
            (
                "inconsistent_count_value",
                {"counts": {**original["counts"], "regular_files": 0}},
            ),
            ("bool_count_value", {"counts": {**original["counts"], "packages": True}}),
            ("non_dict_counts", {"counts": 42}),
            ("wrong_xr_flag_on_minimal", {"includes_xr_extended_libs": True}),
            ("wrong_p4_flag_on_minimal", {"includes_pico4_runtime_stack": True}),
            ("non_list_entries_int", {"entries": 7}),
            ("empty_entries", {"entries": []}),
            ("malformed_entry_item", {"entries": [123]}),
            ("boot_ready_true", {"boot_ready": True}),
            ("flashable_image_true", {"flashable_image": True}),
            ("host_binaries_executed_true", {"host_binaries_executed": True}),
            ("wrong_profile", {"profile": "unknown-profile"}),
            ("non_string_profile", {"profile": 99}),
            ("non_bool_shipped_flag", {"is_shipped_default_manifests": "yes"}),
            (
                "shipped_true_with_synthetic_pkgs",
                {"is_shipped_default_manifests": True},
            ),
        ]

        for label, patch in mutations:
            mutated = dict(original)
            mutated.update(patch)
            man_path.write_text(json.dumps(mutated, indent=2) + "\n", encoding="utf-8")
            try:
                ver = verify_clean_base(out)
                self.assertFalse(
                    ver["verified"], f"Mutation {label!r} unexpectedly verified True"
                )
                self.assertTrue(
                    ver["errors"], f"Mutation {label!r} produced no error details"
                )
            finally:
                man_path.write_text(original_text, encoding="utf-8")

        # Confirm CLI verify exits cleanly (nonzero, no unhandled traceback) on entries=7
        bad_entries = dict(original)
        bad_entries["entries"] = 7
        man_path.write_text(json.dumps(bad_entries, indent=2) + "\n", encoding="utf-8")
        try:
            env = dict(os.environ)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "frico_system_base",
                    "verify",
                    str(out),
                    "--format",
                    "json",
                ],
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            self.assertNotIn("Traceback", proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertFalse(parsed["verified"])
        finally:
            man_path.write_text(original_text, encoding="utf-8")

        # Original unmodified manifest still verifies cleanly
        self.assertTrue(verify_clean_base(out)["verified"])

    def test_safety_policy_rejects_lavapipe_suid_smoke_and_symlink_escape(self) -> None:
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "system" / "src"))
        from frico_system import vfs as sys_vfs

        for bad_path, kind, mode, target in (
            ("usr/lib/libvulkan_lvp.so", "file", 0o755, None),
            ("usr/share/vulkan/icd.d/lvp_icd.aarch64.json", "file", 0o644, None),
            ("usr/bin/suid-tool", "file", 0o4755, None),
            ("etc/machine-id", "file", 0o444, None),
            ("etc/systemd/system/frico-steamframe-smoke.target", "file", 0o644, None),
            ("home/deck/.bashrc", "file", 0o644, None),
            ("usr/lib/escape", "symlink", 0o777, "../../../../etc/passwd"),
        ):
            with self.assertRaises(BaseSafetyError, msg=f"Should reject {bad_path}"):
                check_clean_entry_policy(bad_path, kind, mode, target, sys_vfs=sys_vfs)

    def test_merged_viability_reports_missing_sonames_and_interpreters_honestly(
        self,
    ) -> None:
        out = self.root / "out-viab"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_XR_EXTENDED,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            xr_driver_manifest_path=self.fx["drv_path"],
            xr_delta_manifest_path=self.fx["delta_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        # Create a synthetic target overlay with one viable ELF, one ELF missing libasound.so.2,
        # one /bin/sh script (present), and one python3 script (missing).
        ov = self.root / "synth-overlay"
        (ov / "usr/bin").mkdir(parents=True)
        (ov / "usr/bin/ok-tool").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libvulkan.so.1", "libopenxr_loader.so.1"),
            )
        )
        (ov / "usr/bin/audio-tool").write_bytes(
            _make_minimal_aarch64_elf(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6", "libasound.so.2"),
            )
        )
        (ov / "usr/bin/sh-helper").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        (ov / "usr/bin/py-helper").write_text(
            "#!/usr/bin/env python3\nprint(1)\n", encoding="utf-8"
        )

        rep = check_merged_viability(out / "base", ov)
        self.assertFalse(rep["boot_ready"])
        self.assertEqual(
            rep["base_summary"]["elf_viable"], rep["base_summary"]["elf_total"]
        )
        self.assertEqual(rep["target_summary"]["elf_total"], 2)
        self.assertEqual(rep["target_summary"]["elf_viable"], 1)
        self.assertEqual(rep["target_summary"]["script_total"], 2)
        self.assertEqual(rep["target_summary"]["script_interpreter_present"], 1)
        self.assertIn("libasound.so.2", rep["missing_sonames"])
        self.assertIn("python3", rep["missing_interpreters"])

    def test_ext4_handoff_via_frico_system_and_readback(self) -> None:
        if (
            not Path("/usr/bin/mke2fs").is_file()
            or not Path("/usr/bin/e2fsck").is_file()
        ):
            self.skipTest(
                "System e2fsprogs (/usr/bin/mke2fs, /usr/bin/e2fsck) unavailable"
            )

        out = self.root / "out-ext4-base"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "system" / "src"))
        from frico_system import assembler as sys_asm

        work = self.root / "ext4-work"
        work.mkdir(mode=0o700)
        ext4_out = self.root / "clean.ext4"
        cfg = sys_asm.AssemblyConfig(
            name="synthetic-clean-base",
            layout="usr-merge",
            require_aarch64_elf=True,
            allow_suid=False,
            base_dir=sys_asm.DirectoryLayerSpec(
                path=out / "base", layer_kind="base_dir"
            ),
        )
        res = sys_asm.assemble_ext4(
            cfg, ext4_out, work_dir=work, verify=True, check_all_bytes=True
        )
        self.assertTrue(res["verification"]["verified"])
        self.assertFalse(res["boot_ready"])
        self.assertEqual(res["suid_paths"], [])

    def test_cli_verify_and_check_viability_json(self) -> None:
        out = self.root / "out-cli"
        build_clean_base(
            self.fx["inputs"],
            out,
            profile=PROFILE_MINIMAL,
            systemd_manifest_path=self.fx["sf_path"],
            vm_manifest_path=self.fx["vm_path"],
            extra_extract_override=self.fx["extra_extract"],
        )
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "frico_system_base",
                "verify",
                str(out),
                "--format",
                "json",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["verified"])
        self.assertFalse(parsed["boot_ready"])

        # Bad profile rejected cleanly by argparse/CLI
        self.assertNotEqual(
            cli_main(["plan", "--inputs-dir", str(self.root / "missing")]), 0
        )
