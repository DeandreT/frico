# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""DSP helper pin, tamper, mode, omission, and sourceless .pyc negative cases."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from typing import Any
import unittest

from frico_target.safety import check_path_safety, scan_file_content_safety
from frico_target.stager import StageError, stage_pico4_target
from frico_target.verifier import verify_staged_target


class DspSafetyNegativeCases(unittest.TestCase):
    def test_dsp_runtime_helper_legacy_vs_claimed_tamper_mode_omission_and_sourceless_lazy_load(
        self,
    ) -> None:
        """Verify independent pin enforcement and legacy compatibility without an ELF build input."""
        import py_compile
        import shutil
        from unittest import mock

        from frico_target.dsp_helper_asset import (
            DSP_RUNTIME_ELF,
            DSP_RUNTIME_HELPER_REL,
            DSP_RUNTIME_INPUT_ENV,
            DSP_RUNTIME_LEGACY,
            MAX_DSP_RUNTIME_HELPER_BYTES,
            DspHelperAssetError,
            dsp_helper_identity,
            is_static_aarch64_dsp_elf,
            load_trusted_dsp_runtime_payload,
        )
        import frico_target.stager as stager_mod
        from frico_target.stager import compute_overlay_tree_sha256, plan_target_staging
        from test_staging_and_system_handoff import _synthetic_curated_catalog

        for historical_rust_sha, historical_size in (
            (
                "2cb201d2435ff24d6e0c471cb266d27b08c867cdbf5c58ab5fa21a881f926532",
                586072,
            ),
            (
                "ede77f3cc399ed53f00f6b3630e065b45698802e4aa70146807c45b8e90861d9",
                587864,
            ),
            (
                "0718905731338c88bdd8f3313231f9eeb74098f59a53804012691eb204c7b6b3",
                586088,
            ),
        ):
            self.assertNotEqual(DSP_RUNTIME_ELF.sha256, historical_rust_sha)
            historical_id = dsp_helper_identity(historical_rust_sha)
            self.assertIsNotNone(historical_id)
            assert historical_id is not None
            self.assertEqual(
                (historical_id.size, historical_id.elf_arch),
                (historical_size, "aarch64"),
            )
            self.assertGreaterEqual(MAX_DSP_RUNTIME_HELPER_BYTES, historical_id.size)
        self.assertEqual(
            dsp_helper_identity(DSP_RUNTIME_LEGACY.sha256), DSP_RUNTIME_LEGACY
        )

        trusted_bytes, trusted_sha = load_trusted_dsp_runtime_payload()
        self.assertTrue(is_static_aarch64_dsp_elf(trusted_bytes))
        wrong_machine = bytearray(trusted_bytes)
        wrong_machine[18:20] = (62).to_bytes(2, "little")
        self.assertFalse(is_static_aarch64_dsp_elf(bytes(wrong_machine)))
        interpreter = bytearray(trusted_bytes)
        phoff = int.from_bytes(trusted_bytes[32:40], "little")
        interpreter[phoff : phoff + 4] = (3).to_bytes(4, "little")
        self.assertFalse(is_static_aarch64_dsp_elf(bytes(interpreter)))

        # 1. Safety policy blocks /usr/libexec/frico/pico4-dsp-runtime unless explicitly permitted
        self.assertTrue(check_path_safety(DSP_RUNTIME_HELPER_REL))
        self.assertEqual(
            check_path_safety(DSP_RUNTIME_HELPER_REL, allow_dsp_runtime_helper=True), []
        )
        self.assertTrue(scan_file_content_safety(DSP_RUNTIME_HELPER_REL, trusted_bytes))
        self.assertEqual(
            scan_file_content_safety(
                DSP_RUNTIME_HELPER_REL, trusted_bytes, allow_dsp_runtime_helper=True
            ),
            [],
        )

        def _resign(stage_dir: Path) -> dict[str, Any]:
            emb_path = stage_dir / "overlay/usr/share/frico/pico4-target-manifest.json"
            emb_raw = emb_path.read_bytes()
            outer = json.loads(
                (stage_dir / "manifest.json").read_text(encoding="utf-8")
            )
            for item in outer["staged_files"]:
                if (
                    item["relative_path"]
                    == "usr/share/frico/pico4-target-manifest.json"
                ):
                    item["sha256"] = hashlib.sha256(emb_raw).hexdigest()
                    item["size_bytes"] = len(emb_raw)
            outer["staged_files"].sort(key=lambda r: r["relative_path"])
            outer["staged_entry_count"] = len(outer["staged_files"])
            outer["overlay_tree_sha256"] = compute_overlay_tree_sha256(
                outer["staged_files"]
            )
            (stage_dir / "manifest.json").write_text(
                json.dumps(outer, indent=2) + "\n", encoding="utf-8"
            )
            return outer

        with tempfile.TemporaryDirectory(prefix="frico-tgt-dsp-neg-") as td:
            root = Path(td)
            pkg_dir = root / "pkgs"
            with _synthetic_curated_catalog(pkg_dir) as (sums_path, sums_sha):
                base_def = root / "base-default"
                stage_pico4_target(
                    pkg_dir,
                    base_def,
                    sha256sums_path=sums_path,
                    profile="default",
                    work_dir=root / "work",
                    validate_xr=True,
                    expected_sha256sums_sha256=sums_sha,
                )
                base_xr = root / "base-xrcore"
                stage_pico4_target(
                    pkg_dir,
                    base_xr,
                    sha256sums_path=sums_path,
                    profile="xr-core",
                    work_dir=root / "work",
                    validate_xr=True,
                    expected_sha256sums_sha256=sums_sha,
                )

                # 2. Genuine legacy default stage (never claimed helper) needs no staging input.
                legacy_dir = root / "legacy-default"
                shutil.copytree(base_def, legacy_dir, symlinks=True)
                os.chmod(legacy_dir, 0o700)
                (legacy_dir / "overlay" / DSP_RUNTIME_HELPER_REL).unlink()
                (legacy_dir / "overlay/usr/libexec/frico").rmdir()
                emb_leg = json.loads(
                    (
                        legacy_dir
                        / "overlay/usr/share/frico/pico4-target-manifest.json"
                    ).read_text(encoding="utf-8")
                )
                emb_leg.pop("dsp_runtime_helper", None)
                (
                    legacy_dir / "overlay/usr/share/frico/pico4-target-manifest.json"
                ).write_text(
                    json.dumps(emb_leg, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                out_leg = json.loads(
                    (legacy_dir / "manifest.json").read_text(encoding="utf-8")
                )
                out_leg.pop("include_dsp_runtime_helper", None)
                out_leg.pop("dsp_runtime_helper", None)
                out_leg["staged_files"] = [
                    r
                    for r in out_leg["staged_files"]
                    if r["relative_path"] != DSP_RUNTIME_HELPER_REL
                ]
                (legacy_dir / "manifest.json").write_text(
                    json.dumps(out_leg, indent=2) + "\n", encoding="utf-8"
                )
                _resign(legacy_dir)
                with mock.patch.dict(
                    os.environ, {DSP_RUNTIME_INPUT_ENV: "/unused/staging/input"}
                ):
                    v_leg = verify_staged_target(legacy_dir, validate_xr=True)
                self.assertTrue(v_leg["verified"], v_leg["errors"])
                self.assertFalse(v_leg["include_dsp_runtime_helper"])

                # 3. Explicit include_dsp_runtime_helper=false on default is refused (not legacy)
                explicit_false = root / "default-explicit-false"
                shutil.copytree(legacy_dir, explicit_false, symlinks=True)
                os.chmod(explicit_false, 0o700)
                out_ef = json.loads(
                    (explicit_false / "manifest.json").read_text(encoding="utf-8")
                )
                out_ef["include_dsp_runtime_helper"] = False
                (explicit_false / "manifest.json").write_text(
                    json.dumps(out_ef, indent=2) + "\n", encoding="utf-8"
                )
                v_ef = verify_staged_target(explicit_false, validate_xr=True)
                self.assertFalse(v_ef["verified"])
                self.assertTrue(
                    any(
                        "explicitly declares include_dsp_runtime_helper=false" in e
                        for e in v_ef["errors"]
                    )
                )

                # 4. Partial strip: outer omits helper while embedded provenance still claims it -> refused
                partial_strip = root / "default-partial-strip"
                shutil.copytree(legacy_dir, partial_strip, symlinks=True)
                os.chmod(partial_strip, 0o700)
                emb_ps = json.loads(
                    (
                        partial_strip
                        / "overlay/usr/share/frico/pico4-target-manifest.json"
                    ).read_text(encoding="utf-8")
                )
                emb_ps["dsp_runtime_helper"] = {
                    "manual_only": True,
                    "enabled_by_default": False,
                    "services_activated": False,
                    "helper": "/" + DSP_RUNTIME_HELPER_REL,
                    "mode": "0755",
                    "sha256": trusted_sha,
                }
                (
                    partial_strip / "overlay/usr/share/frico/pico4-target-manifest.json"
                ).write_text(
                    json.dumps(emb_ps, indent=2, sort_keys=True) + "\n",
                    encoding="utf-8",
                )
                _resign(partial_strip)
                v_ps = verify_staged_target(partial_strip, validate_xr=True)
                self.assertFalse(v_ps["verified"])
                self.assertTrue(
                    any("unexpected dsp_runtime_helper" in e for e in v_ps["errors"])
                )

                # 5. Claimed stage with missing on-disk helper -> refused
                missing_disk = root / "claimed-missing-disk"
                shutil.copytree(base_def, missing_disk, symlinks=True)
                os.chmod(missing_disk, 0o700)
                (missing_disk / "overlay" / DSP_RUNTIME_HELPER_REL).unlink()
                v_miss = verify_staged_target(missing_disk, validate_xr=True)
                self.assertFalse(v_miss["verified"])
                self.assertTrue(
                    any(DSP_RUNTIME_HELPER_REL in e for e in v_miss["errors"])
                )

                # 6. Tampered helper bytes WITH self-consistent re-signed outer + embedded manifests -> refused against trusted copy!
                tampered = root / "claimed-tampered-resigned"
                shutil.copytree(base_def, tampered, symlinks=True)
                os.chmod(tampered, 0o700)
                evil_bytes = trusted_bytes[:-1] + bytes((trusted_bytes[-1] ^ 1,))
                self.assertTrue(is_static_aarch64_dsp_elf(evil_bytes))
                evil_sha = hashlib.sha256(evil_bytes).hexdigest()
                (tampered / "overlay" / DSP_RUNTIME_HELPER_REL).write_bytes(evil_bytes)
                os.chmod(tampered / "overlay" / DSP_RUNTIME_HELPER_REL, 0o755)
                emb_t = json.loads(
                    (
                        tampered / "overlay/usr/share/frico/pico4-target-manifest.json"
                    ).read_text(encoding="utf-8")
                )
                emb_t["dsp_runtime_helper"]["sha256"] = evil_sha
                (
                    tampered / "overlay/usr/share/frico/pico4-target-manifest.json"
                ).write_text(
                    json.dumps(emb_t, indent=2, sort_keys=True) + "\n", encoding="utf-8"
                )
                out_t = json.loads(
                    (tampered / "manifest.json").read_text(encoding="utf-8")
                )
                out_t["dsp_runtime_helper"]["sha256"] = evil_sha
                for item in out_t["staged_files"]:
                    if item["relative_path"] == DSP_RUNTIME_HELPER_REL:
                        item["sha256"] = evil_sha
                        item["size_bytes"] = len(evil_bytes)
                (tampered / "manifest.json").write_text(
                    json.dumps(out_t, indent=2) + "\n", encoding="utf-8"
                )
                _resign(tampered)
                v_tamp = verify_staged_target(tampered, validate_xr=True)
                self.assertFalse(v_tamp["verified"])
                self.assertTrue(
                    any("independent pin" in e for e in v_tamp["errors"]),
                    v_tamp["errors"],
                )
                with self.assertRaisesRegex(
                    DspHelperAssetError, "independent Rust pin"
                ):
                    load_trusted_dsp_runtime_payload(
                        tampered / "overlay" / DSP_RUNTIME_HELPER_REL
                    )

                # 7. Wrong mode (0644 instead of 0755, even re-signed) and symlink replacement -> refused
                bad_mode = root / "claimed-bad-mode"
                shutil.copytree(base_def, bad_mode, symlinks=True)
                os.chmod(bad_mode, 0o700)
                os.chmod(bad_mode / "overlay" / DSP_RUNTIME_HELPER_REL, 0o644)
                out_m = json.loads(
                    (bad_mode / "manifest.json").read_text(encoding="utf-8")
                )
                for item in out_m["staged_files"]:
                    if item["relative_path"] == DSP_RUNTIME_HELPER_REL:
                        item["mode"] = "0644"
                (bad_mode / "manifest.json").write_text(
                    json.dumps(out_m, indent=2) + "\n", encoding="utf-8"
                )
                _resign(bad_mode)
                v_mode = verify_staged_target(bad_mode, validate_xr=True)
                self.assertFalse(v_mode["verified"])

                sym_dir = root / "claimed-symlink"
                shutil.copytree(base_def, sym_dir, symlinks=True)
                os.chmod(sym_dir, 0o700)
                (sym_dir / "overlay" / DSP_RUNTIME_HELPER_REL).unlink()
                (sym_dir / "overlay" / DSP_RUNTIME_HELPER_REL).symlink_to(
                    "/usr/bin/true"
                )
                v_sym = verify_staged_target(sym_dir, validate_xr=True)
                self.assertFalse(v_sym["verified"])

                # 8. xr-core containing stray DSP helper on disk or claiming include_dsp_runtime_helper=true -> refused
                xr_stray = root / "xrcore-stray-helper"
                shutil.copytree(base_xr, xr_stray, symlinks=True)
                os.chmod(xr_stray, 0o700)
                (xr_stray / "overlay/usr/libexec/frico").mkdir(parents=True, mode=0o755)
                (xr_stray / "overlay" / DSP_RUNTIME_HELPER_REL).write_bytes(
                    trusted_bytes
                )
                os.chmod(xr_stray / "overlay" / DSP_RUNTIME_HELPER_REL, 0o755)
                v_xr_stray = verify_staged_target(xr_stray, validate_xr=True)
                self.assertFalse(v_xr_stray["verified"])

                # 9. Missing/symlink trusted source fails cleanly when requested, while unrelated commands succeed
                sym_src = root / "dsp_runtime_link"
                sym_src.symlink_to(base_def / "overlay" / DSP_RUNTIME_HELPER_REL)
                with self.assertRaises(DspHelperAssetError):
                    load_trusted_dsp_runtime_payload(root / "nonexistent")
                with self.assertRaises(DspHelperAssetError):
                    load_trusted_dsp_runtime_payload(sym_src)

                with mock.patch.dict(os.environ, {DSP_RUNTIME_INPUT_ENV: ""}):
                    with self.assertRaises(StageError):
                        stage_pico4_target(
                            pkg_dir,
                            root / "fail-default-no-src",
                            sha256sums_path=sums_path,
                            profile="default",
                            work_dir=root / "work",
                            expected_sha256sums_sha256=sums_sha,
                        )
                    self.assertFalse((root / "fail-default-no-src").exists())
                    # Unrelated plan and xr-core stage succeed without helper source
                    self.assertTrue(
                        plan_target_staging(profile="default")[
                            "include_dsp_runtime_helper"
                        ]
                    )
                    ok_xr = root / "ok-xr-no-src"
                    stage_pico4_target(
                        pkg_dir,
                        ok_xr,
                        sha256sums_path=sums_path,
                        profile="xr-core",
                        work_dir=root / "work",
                        expected_sha256sums_sha256=sums_sha,
                    )
                    self.assertTrue((ok_xr / "manifest.json").is_file())

                with mock.patch.dict(os.environ, {DSP_RUNTIME_INPUT_ENV: ""}):
                    v_nosrc = verify_staged_target(base_def, validate_xr=True)
                    self.assertTrue(v_nosrc["verified"], v_nosrc["errors"])

            # 10. True sourceless .pyc-only import: zero import-time source read; plan/prerequisites succeed; lazy load fails cleanly
            src_pkg = Path(stager_mod.__file__).resolve().parent
            pyc_root = root / "pyc-only"
            pyc_pkg = pyc_root / "frico_target"
            pyc_pkg.mkdir(parents=True, mode=0o700)
            for mod_name in (
                "__init__.py",
                "_imports.py",
                "_staged_overlay.py",
                "catalog.py",
                "dsp_helper_asset.py",
                "standalone_session.py",
                "safety.py",
                "stager.py",
                "verifier.py",
                "cli.py",
            ):
                py_compile.compile(
                    str(src_pkg / mod_name),
                    cfile=str(pyc_pkg / (Path(mod_name).stem + ".pyc")),
                    dfile=f"/sourceless/frico_target/{mod_name}",
                    doraise=True,
                )
            self.assertEqual(list(pyc_pkg.glob("*.py")), [])
            repo_sys_src = str(Path(__file__).resolve().parents[2] / "system" / "src")
            probe = (
                "import io, json, sys\n"
                "from contextlib import redirect_stdout\n"
                "sys.path.insert(0, sys.argv[2])\n"
                "sys.path.insert(0, sys.argv[1])\n"
                "import frico_target.cli as cli\n"
                "import frico_target.dsp_helper_asset as dha\n"
                "buf = io.StringIO()\n"
                "with redirect_stdout(buf):\n"
                "    assert cli.main(['plan', '--format', 'json']) == 0\n"
                "assert json.loads(buf.getvalue())['include_dsp_runtime_helper'] is True\n"
                "buf2 = io.StringIO()\n"
                "with redirect_stdout(buf2):\n"
                "    assert cli.main(['prerequisites', '--format', 'json']) == 0\n"
                "try:\n"
                "    dha.load_trusted_dsp_runtime_payload()\n"
                "    raise SystemExit(99)\n"
                "except dha.DspHelperAssetError:\n"
                "    pass\n"
            )
            env = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "PYTHONDONTWRITEBYTECODE": "1",
            }
            proc = subprocess.run(
                [sys.executable, "-I", "-c", probe, str(pyc_root), repo_sys_src],
                env=env,
                capture_output=True,
                text=True,
                check=False,
                timeout=20,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr!r}")


if __name__ == "__main__":
    unittest.main()
