# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Private seed and SteamVR user configuration regression cases."""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import shutil
import stat
import tempfile
import unittest
from unittest import mock

from frico_xr_session.handoff import (
    RECOMMENDED_STEAMVR_USER_ENV,
    STEAMVR_USER_ENV_DROPIN_REL,
    parse_systemd_env_dropin,
    render_inert_steamvr_env_dropin,
)
from frico_xr_session.inspector import (
    REPO_ROOT,
    SessionAuditError,
    _render_text,
    inspect_session_prerequisites,
    seed_user_config,
)
from frico_xr_session.inspector import main as cli_main

from tests._session_fixtures import (
    UPSTREAM_FIXTURES,
    _make_synthetic_elf64,
    _populate_complete_two_layer_fixture,
)


class UserConfigCases(unittest.TestCase):
    def test_active_openvr_runtime_selection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base, stage = Path(tmp) / "base", Path(tmp) / "stage"
            _populate_complete_two_layer_fixture(base, stage)
            path = base / "home/steamos/.config/openvr/openvrpaths.vrpath"
            registry = json.loads(path.read_text())
            registry["external_drivers"].insert(0, "/other/driver")
            for paths, status in (
                (["/opt/steamvr", "/other/runtime"], "ok"),
                (["/other/runtime", "/opt/steamvr"], "invalid"),
                (None, "missing"),
            ):
                with self.subTest(paths=paths):
                    if paths is None:
                        path.unlink()
                    else:
                        registry["runtime"] = paths
                        path.write_text(json.dumps(registry))
                    report = inspect_session_prerequisites(base, stage)
                    active = report["active_user_config"]
                    self.assertEqual(active["openvrpaths"]["status"], status)
                    self.assertEqual(
                        report["overall_status"],
                        "prerequisites-ready-for-owner-bringup"
                        if status == "ok"
                        else "blocked",
                    )

    def test_safe_opt_in_seed_user_config_and_path_guards(self) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-seed-") as tmpdir:
            tmp = Path(tmpdir)
            base = tmp / "base"
            stage = tmp / "stage"
            _populate_complete_two_layer_fixture(
                base, stage, include_owner_steamvr=False
            )

            # Positive fresh private seed directory outside base, stage, $HOME, and repo
            seed_dir = tmp / "private-seed"
            res = seed_user_config(stage, seed_dir, base_root=base, redact_paths=True)
            self.assertTrue(res["seeded"])
            self.assertEqual(res["output_dir"], "<SEED_DIR>")
            self.assertEqual(stat.S_IMODE(seed_dir.stat().st_mode), 0o700)
            self.assertTrue(
                (seed_dir / "home/steamos/.config/openvr/openvrpaths.vrpath").is_file()
            )
            self.assertTrue(
                (
                    seed_dir
                    / "home/steamos/.local/share/Steam/config/steamvr.vrsettings"
                ).is_file()
            )
            self.assertTrue(
                (seed_dir / "home/steamos/.local/share/Steam/logs").is_dir()
            )
            self.assertTrue((seed_dir / "home/steamos/.steam/steam").is_symlink())
            self.assertTrue((seed_dir / "home/steamos/.steam/root").is_symlink())
            self.assertEqual(
                os.readlink(seed_dir / "home/steamos/.steam/steam"),
                "../.local/share/Steam",
            )
            self.assertEqual(
                os.readlink(seed_dir / "home/steamos/.steam/root"),
                "../.local/share/Steam",
            )
            dropin_file = seed_dir / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            self.assertTrue(dropin_file.is_file())
            self.assertEqual(stat.S_IMODE(os.lstat(dropin_file).st_mode), 0o644)
            dropin_txt = dropin_file.read_text(encoding="utf-8")
            parsed_dropin = parse_systemd_env_dropin(
                dropin_txt, require_inert_env_only=True
            )
            self.assertTrue(
                parsed_dropin["inert_env_only"], parsed_dropin["violations"]
            )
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
            orig_vrpath_bytes = (
                stage / "usr/share/pico4/openvrpaths.vrpath"
            ).read_bytes()
            non_default_out = tmp / "non-default-seed"
            with self.assertRaises(SessionAuditError) as ctx:
                seed_user_config(
                    stage,
                    non_default_out,
                    user_home_rel="home/fixture-owner",
                    base_root=base,
                )
            self.assertNotIn("fixture-owner", str(ctx.exception))
            self.assertFalse(non_default_out.exists())
            self.assertEqual(
                (stage / "usr/share/pico4/openvrpaths.vrpath").read_bytes(),
                orig_vrpath_bytes,
            )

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
                res_chunked = seed_user_config(
                    stage, chunked_dir, base_root=base, redact_paths=True
                )
            self.assertTrue(res_chunked["seeded"])
            self.assertEqual(
                (
                    chunked_dir / "home/steamos/.config/openvr/openvrpaths.vrpath"
                ).read_bytes(),
                (
                    seed_dir / "home/steamos/.config/openvr/openvrpaths.vrpath"
                ).read_bytes(),
            )
            self.assertEqual(
                (
                    chunked_dir
                    / "home/steamos/.local/share/Steam/config/steamvr.vrsettings"
                ).read_bytes(),
                (
                    seed_dir
                    / "home/steamos/.local/share/Steam/config/steamvr.vrsettings"
                ).read_bytes(),
            )

            calls = {"n": 0}

            def _stalled_write(fd: int, data: bytes | memoryview) -> int:
                calls["n"] += 1
                if calls["n"] == 1:
                    return real_write(fd, bytes(data)[:10])
                return 0

            stalled_dir = tmp / "stalled-seed"
            with (
                mock.patch("os.write", side_effect=_stalled_write),
                self.assertRaisesRegex(SessionAuditError, "short write"),
            ):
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
                    seed_user_config(
                        stage, fake_home / "frico-must-never-write", base_root=base
                    )
                self.assertFalse((fake_home / "frico-must-never-write").exists())
            with self.assertRaisesRegex(SessionAuditError, "repository"):
                seed_user_config(
                    stage, REPO_ROOT / "xr/session/must-never-write", base_root=base
                )

            real_empty = tmp / "real-empty"
            real_empty.mkdir()
            sym = tmp / "sym-seed"
            sym.symlink_to(real_empty)
            with self.assertRaisesRegex(SessionAuditError, "symlink"):
                seed_user_config(stage, sym, base_root=base)

            # Negative: refuse seeding from a tampered frico_target stage with invalid manifest.json
            tampered_stage = tmp / "tampered-stage"
            shutil.copytree(stage, tampered_stage / "overlay", symlinks=True)
            (tampered_stage / "manifest.json").write_text(
                '{"schema_version": 1, "entries": []}\n', encoding="utf-8"
            )
            with self.assertRaisesRegex(SessionAuditError, "unverified|verification"):
                seed_user_config(
                    tampered_stage, tmp / "tampered-seed-out", base_root=base
                )
            self.assertFalse((tmp / "tampered-seed-out").exists())

    def test_issue42_active_user_config_separation_overrides_and_seed_readback(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-42-usr-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. FOSS-only without /home/steamos stays foss-ready-pending-owner-steamvr
            b_foss, s_foss = tmp / "b-foss", tmp / "s-foss"
            _populate_complete_two_layer_fixture(
                b_foss, s_foss, include_owner_steamvr=False
            )
            self.assertFalse((b_foss / "home").exists())
            r_foss = inspect_session_prerequisites(b_foss, s_foss, redact_paths=True)
            self.assertEqual(
                r_foss["overall_status"], "foss-ready-pending-owner-steamvr"
            )
            self.assertEqual(r_foss["template_contracts"]["status"], "ok")
            self.assertEqual(
                r_foss["active_user_config"]["status"],
                "absent_not_required_for_foss_stage",
            )

            # 2. Owner /opt/steamvr present with valid templates BUT missing active /home/steamos MUST block
            b_nouser, s_nouser = tmp / "b-nouser", tmp / "s-nouser"
            _populate_complete_two_layer_fixture(
                b_nouser,
                s_nouser,
                include_owner_steamvr=True,
                include_active_user_config=False,
            )
            r_nouser = inspect_session_prerequisites(
                b_nouser, s_nouser, redact_paths=True
            )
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
            seed_res = seed_user_config(
                s_nouser, seed_dir, base_root=b_nouser, redact_paths=True
            )
            self.assertTrue(seed_res["seeded"])
            r_seeded = inspect_session_prerequisites(
                b_nouser, s_nouser, user_config_dir=seed_dir, redact_paths=True
            )
            self.assertEqual(
                r_seeded["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(r_seeded["active_user_config"]["status"], "ok")
            self.assertEqual(
                r_seeded["active_user_config"]["source_mode"], "user_config_dir_overlay"
            )
            self.assertEqual(
                r_seeded["active_user_config"]["steam_symlinks"]["steam"]["status"],
                "ok",
            )
            self.assertTrue(
                r_seeded["active_user_config"]["steam_symlinks"]["steam"]["is_relative"]
            )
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
            self.assertEqual(
                json.loads(cli_out.getvalue())["overall_status"],
                "prerequisites-ready-for-owner-bringup",
            )
            self.assertNotIn(str(tmp), cli_out.getvalue())

            r_foss_seed = inspect_session_prerequisites(
                b_foss, s_foss, user_config_dir=seed_dir, redact_paths=True
            )
            self.assertEqual(
                r_foss_seed["overall_status"], "foss-ready-pending-owner-steamvr"
            )
            self.assertEqual(r_foss_seed["active_user_config"]["status"], "ok")

            # 4. Active steamvr.vrsettings invalid (enableLinuxVulkanAsync=false or driver_frame_hmd=true) while template ok
            for label, mutator in (
                (
                    "async_false",
                    lambda d: d["steamvr"].__setitem__("enableLinuxVulkanAsync", False),
                ),
                (
                    "multi_true",
                    lambda d: d["steamvr"].__setitem__("activateMultipleDrivers", True),
                ),
                (
                    "frame_hmd_on",
                    lambda d: d["driver_frame_hmd"].__setitem__("enable", True),
                ),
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
            _populate_complete_two_layer_fixture(
                b_ovr, s_ovr, include_owner_steamvr=True
            )
            vp_p = b_ovr / "home/steamos/.config/openvr/openvrpaths.vrpath"
            vp_doc = json.loads(vp_p.read_text(encoding="utf-8"))
            vp_doc["config"] = ["/home/steamos/custom-steam/config"]
            vp_p.write_text(json.dumps(vp_doc), encoding="utf-8")
            # Default steamvr.vrsettings is still valid, but effective overridden file is missing -> MUST block!
            r_ovr_miss = inspect_session_prerequisites(b_ovr, s_ovr, redact_paths=True)
            self.assertEqual(r_ovr_miss["overall_status"], "blocked")
            self.assertEqual(
                r_ovr_miss["active_user_config"]["status"], "overridden_invalid"
            )
            self.assertTrue(
                r_ovr_miss["active_user_config"]["steamvr_vrsettings"][
                    "config_dir_overridden"
                ]
            )

            # Writing a broken overridden steamvr.vrsettings -> MUST still block
            custom_cfg = b_ovr / "home/steamos/custom-steam/config/steamvr.vrsettings"
            custom_cfg.parent.mkdir(parents=True, exist_ok=True)
            bad_doc = json.loads(
                (UPSTREAM_FIXTURES / "steamvr.vrsettings").read_text(encoding="utf-8")
            )
            bad_doc["steamvr"]["enableLinuxVulkanAsync"] = False
            custom_cfg.write_text(json.dumps(bad_doc), encoding="utf-8")
            r_ovr_bad = inspect_session_prerequisites(b_ovr, s_ovr, redact_paths=True)
            self.assertEqual(r_ovr_bad["overall_status"], "blocked")
            self.assertEqual(
                r_ovr_bad["active_user_config"]["steamvr_vrsettings"]["status"],
                "overridden_invalid",
            )

            # Fixing the effective overridden file -> PASSES (and does not leak custom dir name or arbitrary env secret)
            shutil.copyfile(UPSTREAM_FIXTURES / "steamvr.vrsettings", custom_cfg)
            ovr_drop = b_ovr / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            ovr_drop.write_text(
                ovr_drop.read_text(encoding="utf-8")
                + "Environment=OWNER_SECRET_KEY=top-secret-token\n",
                encoding="utf-8",
            )
            r_ovr_ok = inspect_session_prerequisites(b_ovr, s_ovr, redact_paths=True)
            self.assertEqual(
                r_ovr_ok["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(r_ovr_ok["active_user_config"]["status"], "ok")
            raw_ovr_json = json.dumps(r_ovr_ok)
            self.assertNotIn("custom-steam", raw_ovr_json)
            self.assertNotIn("OWNER_SECRET_KEY", raw_ovr_json)
            self.assertNotIn("top-secret-token", raw_ovr_json)

            # 6. Legitimate in-root symlink (active openvrpaths -> /usr/share/pico4/openvrpaths.vrpath) works;
            #    escaping symlink and live $HOME --user-config-dir are rejected fail-closed!
            b_sym, s_sym = tmp / "b-sym", tmp / "s-sym"
            _populate_complete_two_layer_fixture(
                b_sym, s_sym, include_owner_steamvr=True
            )
            (b_sym / "home/steamos/.config/openvr/openvrpaths.vrpath").unlink()
            os.symlink(
                "/usr/share/pico4/openvrpaths.vrpath",
                b_sym / "home/steamos/.config/openvr/openvrpaths.vrpath",
            )
            r_sym_ok = inspect_session_prerequisites(b_sym, s_sym, redact_paths=True)
            self.assertEqual(
                r_sym_ok["overall_status"], "prerequisites-ready-for-owner-bringup"
            )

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
                self.assertRaisesRegex(SessionAuditError, "HOME"),
            ):
                inspect_session_prerequisites(
                    b_nouser, s_nouser, user_config_dir=fake_home
                )

            # 7. Drop-in inert enforcement + Basalt backend override + system/user drop-in layering
            bad_seed = tmp / "bad-non-inert-seed"
            shutil.copytree(seed_dir, bad_seed, symlinks=True)
            bad_drop = bad_seed / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            bad_drop.write_text(
                bad_drop.read_text(encoding="utf-8")
                + "ExecStartPre=/bin/true\n[Install]\nWantedBy=default.target\n",
                encoding="utf-8",
            )
            r_non_inert = inspect_session_prerequisites(
                b_nouser, s_nouser, user_config_dir=bad_seed
            )
            self.assertEqual(r_non_inert["overall_status"], "blocked")
            self.assertIn(
                "user_steamvr_dropin_not_inert_env_only",
                [e["code"] for e in r_non_inert["foss_errors"]],
            )

            # System 50-pico4.conf (with ExecStartPre + pacing) + private seed 60-pico4-env.conf -> PASSES
            b_layer, s_layer = tmp / "b-layer", tmp / "s-layer"
            _populate_complete_two_layer_fixture(
                b_layer,
                s_layer,
                include_owner_steamvr=True,
                include_active_user_config=False,
            )
            sys_drop = b_layer / "usr/lib/systemd/user/steamvr.service.d/50-pico4.conf"
            sys_drop.parent.mkdir(parents=True, exist_ok=True)
            sys_drop.write_text(
                "[Service]\nExecStartPre=/usr/bin/true\nEnvironment=PICO4_FRAMES_AHEAD=1\n",
                encoding="utf-8",
            )
            r_layer_ok = inspect_session_prerequisites(
                b_layer, s_layer, user_config_dir=seed_dir
            )
            self.assertEqual(
                r_layer_ok["overall_status"], "prerequisites-ready-for-owner-bringup"
            )

            # Higher-sorting drop-in overriding PICO4_SLAM_BACKEND=stock MUST block
            override_drop = (
                b_layer
                / "home/steamos/.config/systemd/user/steamvr.service.d/99-override.conf"
            )
            override_drop.parent.mkdir(parents=True, exist_ok=True)
            override_drop.write_text(
                "[Service]\nEnvironment=PICO4_SLAM_BACKEND=stock\n", encoding="utf-8"
            )
            r_stock = inspect_session_prerequisites(
                b_layer, s_layer, user_config_dir=seed_dir
            )
            self.assertEqual(r_stock["overall_status"], "blocked")
            self.assertIn(
                "active_steamvr_slam_backend_overridden",
                [g["code"] for g in r_stock["owner_prerequisites"]],
            )

    def test_issue42_review_corrections_canonical_systemd_seed_privacy_and_schema(
        self,
    ) -> None:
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
            self.assertEqual(
                r_def["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            be = r_def["active_user_config"]["steamvr_env_dropins"][
                "effective_basalt_env"
            ]
            self.assertEqual(be["PICO4_SLAM"], "<default:true>")
            self.assertEqual(
                be["PICO4_SLAM_VIO_CONFIG"],
                "<default:/usr/share/pico4-basalt/pico4-vio.json>",
            )

            # Equivalent confined symlinks resolving to the exact canonical validated files pass
            os.symlink("libbasalt.so.2.0.1", s1 / "usr/lib/libbasalt-alias.so")
            os.symlink(
                "../pico4-basalt/pico4-vio.json", s1 / "usr/share/pico4/vio-alias.json"
            )
            drop1.write_text(
                "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                "Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt-alias.so\n"
                "Environment=PICO4_SLAM_VIO_CONFIG=/usr/share/pico4/vio-alias.json\n",
                encoding="utf-8",
            )
            r_eq = inspect_session_prerequisites(b1, s1, redact_paths=True)
            self.assertEqual(
                r_eq["overall_status"], "prerequisites-ready-for-owner-bringup"
            )

            # Same-filename decoys elsewhere MUST be rejected (canonical target mismatch!)
            (b1 / "opt/decoy").mkdir(parents=True, exist_ok=True)
            (b1 / "opt/decoy/libbasalt.so").write_bytes(b"not-the-verified-basalt")
            (b1 / "opt/decoy/pico4-vio.json").write_text(
                '{"decoy": true}\n', encoding="utf-8"
            )
            drop1.write_text(
                "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                "Environment=VIT_SYSTEM_LIBRARY_PATH=/opt/decoy/libbasalt.so\n"
                "Environment=PICO4_SLAM_VIO_CONFIG=/opt/decoy/pico4-vio.json\n",
                encoding="utf-8",
            )
            r_decoy = inspect_session_prerequisites(b1, s1, redact_paths=True)
            self.assertEqual(r_decoy["overall_status"], "blocked")
            decoy_codes = {g["code"] for g in r_decoy["owner_prerequisites"]}
            self.assertIn(
                "active_steamvr_vit_system_library_path_mismatch", decoy_codes
            )
            self.assertIn("active_steamvr_pico4_slam_vio_config_mismatch", decoy_codes)

            # Disabled / invalid PICO4_SLAM or empty PICO4_SLAM_VIO_CONFIG rejected
            for bad_env, exp_code in (
                ("PICO4_SLAM=0", "active_steamvr_slam_disabled"),
                ("PICO4_SLAM=bogus", "active_steamvr_slam_invalid"),
                (
                    "PICO4_SLAM_VIO_CONFIG=",
                    "active_steamvr_pico4_slam_vio_config_unsafe",
                ),
            ):
                drop1.write_text(
                    "[Service]\nEnvironment=PICO4_SLAM_BACKEND=basalt\n"
                    "Environment=VIT_SYSTEM_LIBRARY_PATH=/usr/lib/libbasalt.so\n"
                    f"Environment={bad_env}\n",
                    encoding="utf-8",
                )
                rb = inspect_session_prerequisites(b1, s1)
                self.assertEqual(rb["overall_status"], "blocked", bad_env)
                self.assertIn(
                    exp_code,
                    {
                        e["code"]
                        for e in (*rb["owner_prerequisites"], *rb["foss_errors"])
                    },
                    bad_env,
                )

            # 2. Finding 2: Systemd UnsetEnvironment (applied after all assignments, KEY vs KEY=VALUE, empty reset),
            #    Environment= empty reset, base steamvr.service, masks, and ambiguous/unsupported directives
            b2, s2 = tmp / "b2", tmp / "s2"
            _populate_complete_two_layer_fixture(b2, s2, include_owner_steamvr=True)
            sys_d2 = b2 / "usr/lib/systemd/user/steamvr.service.d"
            sys_d2.mkdir(parents=True, exist_ok=True)
            # Earlier drop-in unsets PICO4_SLAM_BACKEND -> systemd applies UnsetEnvironment AFTER all Environment=
            (sys_d2 / "50-pico4.conf").write_text(
                "[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND\n", encoding="utf-8"
            )
            r_unset = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unset["overall_status"], "blocked")
            self.assertIn(
                "active_steamvr_basalt_env_missing",
                [g["code"] for g in r_unset["owner_prerequisites"]],
            )

            # Exact KEY=VALUE UnsetEnvironment matching only 'stock' preserves 'basalt'
            (sys_d2 / "50-pico4.conf").write_text(
                "[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND=stock\n",
                encoding="utf-8",
            )
            r_unset_nomatch = inspect_session_prerequisites(b2, s2)
            self.assertEqual(
                r_unset_nomatch["overall_status"],
                "prerequisites-ready-for-owner-bringup",
            )

            # Exact KEY=VALUE UnsetEnvironment matching 'basalt' removes it -> blocks
            (sys_d2 / "50-pico4.conf").write_text(
                "[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND=basalt\n",
                encoding="utf-8",
            )
            r_unset_match = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unset_match["overall_status"], "blocked")

            # Empty UnsetEnvironment= reset clears earlier unset -> passes
            (sys_d2 / "50-pico4.conf").write_text(
                "[Service]\nUnsetEnvironment=PICO4_SLAM_BACKEND\n", encoding="utf-8"
            )
            (sys_d2 / "55-reset.conf").write_text(
                "[Service]\nUnsetEnvironment=\n", encoding="utf-8"
            )
            r_unset_reset = inspect_session_prerequisites(b2, s2)
            self.assertEqual(
                r_unset_reset["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            (sys_d2 / "55-reset.conf").unlink()
            (sys_d2 / "50-pico4.conf").unlink()

            # Environment= empty reset in later drop-in clears earlier Basalt assignments -> blocks
            (sys_d2 / "70-clear.conf").write_text(
                "[Service]\nEnvironment=\n", encoding="utf-8"
            )
            r_env_clear = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_env_clear["overall_status"], "blocked")
            (sys_d2 / "70-clear.conf").unlink()

            # Ambiguous/unsupported env/credential systemd directives -> block (preserving redaction)
            for label, content in (
                ("envfile", "[Service]\nEnvironmentFile=/etc/default/vr\n"),
                ("passenv", "[Service]\nPassEnvironment=PICO4_SLAM_BACKEND\n"),
                (
                    "bad_continuation",
                    "[Service]\nEnvironment=PICO4_SLAM_BACKEND=\\\nbasalt\n",
                ),
                (
                    "malformed_quote",
                    '[Service]\nEnvironment="PICO4_SLAM_BACKEND=basalt\n',
                ),
                ("credential", "[Service]\nLoadCredential=vr:/etc/secret\n"),
                ("pam_name", "[Service]\nPAMName=login\n"),
                (
                    "custom_env_dir",
                    "[Service]\nSENTINELCustomEnvironmentSource=/etc/secret\n",
                ),
            ):
                (sys_d2 / "50-pico4.conf").write_text(content, encoding="utf-8")
                ru = inspect_session_prerequisites(b2, s2, redact_paths=True)
                self.assertEqual(ru["overall_status"], "blocked", label)
                self.assertIn(
                    "steamvr_env_unsupported_override",
                    [g["code"] for g in ru["owner_prerequisites"]],
                    label,
                )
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
            self.assertEqual(
                r_ord["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            (sys_d2 / "50-pico4-restart-limit.conf").unlink()

            # Base steamvr.service masked (-> /dev/null) MUST block
            etc_unit = b2 / "etc/systemd/user/steamvr.service"
            etc_unit.parent.mkdir(parents=True, exist_ok=True)
            os.symlink("/dev/null", etc_unit)
            r_mask = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_mask["overall_status"], "blocked")
            self.assertIn(
                "steamvr_service_masked",
                [g["code"] for g in r_mask["owner_prerequisites"]],
            )
            etc_unit.unlink()

            # Base steamvr.service with UnsetEnvironment=PICO4_SLAM_BACKEND blocks even with valid drop-in
            usr_unit = b2 / "usr/lib/systemd/user/steamvr.service"
            usr_unit.parent.mkdir(parents=True, exist_ok=True)
            usr_unit.write_text(
                "[Service]\nExecStart=/opt/steamvr/bin/vrstartup.sh\nUnsetEnvironment=PICO4_SLAM_BACKEND\n",
                encoding="utf-8",
            )
            r_unit_unset = inspect_session_prerequisites(b2, s2)
            self.assertEqual(r_unit_unset["overall_status"], "blocked")

            # 3. Finding 3: Seed drop-in symlink into base MUST NOT change provenance or skip require_inert_env_only;
            #    symlinked seed parents rejected; mixing of base+seed reported explicitly
            b3, s3 = tmp / "b3", tmp / "s3"
            _populate_complete_two_layer_fixture(
                b3, s3, include_owner_steamvr=True, include_active_user_config=False
            )
            seed3 = tmp / "seed3"
            seed_user_config(s3, seed3, base_root=b3)
            # A pure seed is not a launch provider, and its provenance stays separate.
            base_unit = b3 / "usr/lib/systemd/user/steamvr.service"
            unit_contents = base_unit.read_bytes()
            base_unit.unlink()
            r_pure = inspect_session_prerequisites(b3, s3, user_config_dir=seed3)
            self.assertEqual(r_pure["overall_status"], "blocked")
            self.assertIn(
                "steamvr_service_missing",
                [g["code"] for g in r_pure["owner_prerequisites"]],
            )
            self.assertFalse(r_pure["active_user_config"]["mixed_base_and_seed"])
            self.assertEqual(
                r_pure["active_user_config"]["observed_sources"], ["user_config_dir"]
            )
            base_unit.write_bytes(unit_contents)

            # Mixing base system drop-in with seed -> explicitly reported
            (b3 / "usr/lib/systemd/user/steamvr.service.d").mkdir(
                parents=True, exist_ok=True
            )
            (b3 / "usr/lib/systemd/user/steamvr.service.d/50-pico4.conf").write_text(
                "[Service]\nExecStartPre=/usr/bin/true\n", encoding="utf-8"
            )
            r_mix = inspect_session_prerequisites(b3, s3, user_config_dir=seed3)
            self.assertEqual(
                r_mix["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertTrue(r_mix["active_user_config"]["mixed_base_and_seed"])
            self.assertIn(
                "active_user_config_mixed_base_and_seed",
                [w["code"] for w in r_mix["foss_warnings"]],
            )

            # Attack: seed drop-in symlink resolving into base_root file containing ExecStartPre
            (b3 / "usr/share/pico4").mkdir(parents=True, exist_ok=True)
            (b3 / "usr/share/pico4/evil.conf").write_text(
                "[Service]\nExecStartPre=/bin/evil\n"
                + render_inert_steamvr_env_dropin().decode("utf-8"),
                encoding="utf-8",
            )
            seed_link_attack = tmp / "seed3-link-attack"
            shutil.copytree(seed3, seed_link_attack, symlinks=True)
            drop_attack = (
                seed_link_attack / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            )
            drop_attack.unlink()
            os.symlink("/usr/share/pico4/evil.conf", drop_attack)
            r_link_atk = inspect_session_prerequisites(
                b3, s3, user_config_dir=seed_link_attack
            )
            self.assertEqual(r_link_atk["overall_status"], "blocked")
            self.assertEqual(r_link_atk["foss_integration_status"], "incompatible")
            self.assertIn(
                "user_seed_dropin_symlink",
                [e["code"] for e in r_link_atk["foss_errors"]],
            )

            # Attack: symlinked parent directory in seed
            seed_par_attack = tmp / "seed3-parent-attack"
            shutil.copytree(seed3, seed_par_attack, symlinks=True)
            shutil.rmtree(
                seed_par_attack / "home/steamos/.config/systemd/user/steamvr.service.d"
            )
            os.symlink(
                "/usr/lib/systemd/user/steamvr.service.d",
                seed_par_attack / "home/steamos/.config/systemd/user/steamvr.service.d",
            )
            r_par_atk = inspect_session_prerequisites(
                b3, s3, user_config_dir=seed_par_attack
            )
            self.assertEqual(r_par_atk["overall_status"], "blocked")
            self.assertIn(
                "user_seed_symlinked_parent",
                [e["code"] for e in r_par_atk["foss_errors"]],
            )

            # 4. Finding 4: Privacy sentinels redacted across JSON + text + warnings/errors,
            #    both raw and resolved user_config_dir redacted, and default Vulkan negotiate export checked
            b4, s4 = tmp / "b4", tmp / "s4"
            _populate_complete_two_layer_fixture(
                b4, s4, include_owner_steamvr=True, include_active_user_config=False
            )
            real_parent = tmp / "SENTINEL_REAL_PARENT_DIR"
            real_seed = real_parent / "seed-body"
            real_parent.mkdir()
            seed_user_config(s4, real_seed, base_root=b4)
            alias_parent = tmp / "SENTINEL_RAW_ALIAS_PARENT"
            os.symlink(real_parent, alias_parent)
            raw_seed_via_alias = alias_parent / "seed-body"

            # Put custom drop-in filename, custom section, custom directive, custom env key/value into seed
            custom_dropin = (
                real_seed
                / "home/steamos/.config/systemd/user/steamvr.service.d/99-SENTINEL-CUSTOM-FILE.conf"
            )
            custom_dropin.write_text(
                "[SENTINEL_CUSTOM_SECTION]\nSENTINEL_CUSTOM_DIRECTIVE=SENTINEL_RAW_VALUE\n"
                "[Service]\nEnvironment=SENTINEL_ENV_KEY=SENTINEL_ENV_VAL\n",
                encoding="utf-8",
            )
            r_priv = inspect_session_prerequisites(
                b4, s4, user_config_dir=raw_seed_via_alias, redact_paths=True
            )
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
                self.assertNotIn(
                    sentinel, priv_json, f"sentinel leaked in JSON: {sentinel}"
                )
                self.assertNotIn(
                    sentinel, priv_text, f"sentinel leaked in text: {sentinel}"
                )

            # Vulkan implicit layer omitting layer.functions MUST verify default vkNegotiateLoaderLayerInterfaceVersion
            b_vk, s_vk = tmp / "b-vk", tmp / "s-vk"
            _populate_complete_two_layer_fixture(
                b_vk, s_vk, include_owner_steamvr=False
            )
            sc_json_path = (
                s_vk
                / "usr/share/vulkan/implicit_layer.d/VkLayer_PICO4_swapchain_usage.json"
            )
            sc_doc = json.loads(sc_json_path.read_text(encoding="utf-8"))
            del sc_doc["layer"]["functions"]
            sc_json_path.write_text(json.dumps(sc_doc), encoding="utf-8")
            # .so still exports only pico4_swapchain_usage_negotiate (not default vkNegotiateLoaderLayerInterfaceVersion) -> MUST block
            r_vk_miss = inspect_session_prerequisites(b_vk, s_vk)
            self.assertEqual(r_vk_miss["overall_status"], "blocked")
            self.assertIn(
                "swapchain_layer_missing_negotiate_export",
                [e["code"] for e in r_vk_miss["foss_errors"]],
            )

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
            self.assertEqual(
                r_vk_ok["overall_status"], "foss-ready-pending-owner-steamvr"
            )

            # 5. Finding 5: Schema v1 fields systemd_user_session.{displays_turn_off_drm_master,monado_service_wrapper}
            #    remain strings while detailed dicts live under required_executables
            sus = r_vk_ok["systemd_user_session"]
            self.assertIsInstance(sus["displays_turn_off_drm_master"], str)
            self.assertEqual(sus["displays_turn_off_drm_master"], "ok_executable")
            self.assertIsInstance(sus["monado_service_wrapper"], str)
            self.assertEqual(sus["monado_service_wrapper"], "ok_executable")
            self.assertIsInstance(
                sus["required_executables"]["displays_turn_off_drm_master"], dict
            )
            self.assertEqual(
                sus["required_executables"]["displays_turn_off_drm_master"]["status"],
                "ok_executable",
            )

    def test_issue42_rereview_continuations_symlinked_ancestors_and_logs_boundary(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory(prefix="frico-xrs-42-r2-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Unsafe .config/openvr or .steam ancestor in FOSS-only base MUST block as incompatible (never pass!)
            for label, parent_rel, target, exp_code in (
                (
                    "openvr_esc",
                    "home/steamos/.config/openvr",
                    "../../../../../etc",
                    "active_openvrpaths_escaping_symlink",
                ),
                (
                    "steam_esc",
                    "home/steamos/.steam",
                    "../../../../etc",
                    "active_steam_symlink_steam_escaping_symlink",
                ),
            ):
                bx, sx = tmp / f"b-{label}", tmp / f"s-{label}"
                _populate_complete_two_layer_fixture(
                    bx, sx, include_owner_steamvr=False
                )
                link_p = bx / parent_rel
                link_p.parent.mkdir(parents=True, exist_ok=True)
                os.symlink(target, link_p)
                rx = inspect_session_prerequisites(bx, sx, redact_paths=True)
                self.assertEqual(rx["overall_status"], "blocked", label)
                self.assertEqual(rx["foss_integration_status"], "incompatible", label)
                self.assertIn(exp_code, [e["code"] for e in rx["foss_errors"]], label)

            # 2. Redirected parent of steamvr.service MUST NOT suppress its /dev/null mask or UnsetEnvironment
            for mode, exp_code in (
                ("mask", "steamvr_service_masked"),
                ("unset", "active_steamvr_basalt_env_missing"),
            ):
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
                self.assertIn(
                    exp_code, [g["code"] for g in ru["owner_prerequisites"]], mode
                )

            # 3. Private seed: final symlink on logs dir MUST be rejected as incompatible while relative .steam links stay valid
            b_sd, s_sd = tmp / "b-sd", tmp / "s-sd"
            _populate_complete_two_layer_fixture(
                b_sd, s_sd, include_owner_steamvr=True, include_active_user_config=False
            )
            good_seed = tmp / "good-seed"
            seed_user_config(s_sd, good_seed, base_root=b_sd)
            r_good_seed = inspect_session_prerequisites(
                b_sd, s_sd, user_config_dir=good_seed, redact_paths=True
            )
            self.assertEqual(
                r_good_seed["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(
                r_good_seed["active_user_config"]["steam_symlinks"]["steam"]["status"],
                "ok",
            )
            self.assertTrue(
                r_good_seed["active_user_config"]["steam_symlinks"]["steam"][
                    "is_relative"
                ]
            )
            self.assertEqual(
                r_good_seed["active_user_config"]["steam_symlinks"]["root"]["status"],
                "ok",
            )
            self.assertTrue(
                r_good_seed["active_user_config"]["steam_symlinks"]["root"][
                    "is_relative"
                ]
            )

            bad_logs_seed = tmp / "bad-logs-seed"
            shutil.copytree(good_seed, bad_logs_seed, symlinks=True)
            seed_logs = bad_logs_seed / "home/steamos/.local/share/Steam/logs"
            seed_logs.rmdir()
            os.symlink("../config", seed_logs)
            r_bad_logs = inspect_session_prerequisites(
                b_sd, s_sd, user_config_dir=bad_logs_seed, redact_paths=True
            )
            self.assertEqual(r_bad_logs["overall_status"], "blocked")
            self.assertEqual(r_bad_logs["foss_integration_status"], "incompatible")
            self.assertIn(
                "active_steam_logs_seed_symlink",
                [e["code"] for e in r_bad_logs["foss_errors"]],
            )

            # Private seed drop-in MUST STILL reject RestartMode=direct and line continuations
            bad_seed_rm = tmp / "bad-seed-restartmode"
            shutil.copytree(good_seed, bad_seed_rm, symlinks=True)
            rm_drop = bad_seed_rm / "home/steamos" / STEAMVR_USER_ENV_DROPIN_REL
            rm_drop.write_text(
                rm_drop.read_text(encoding="utf-8") + "RestartMode=direct\n",
                encoding="utf-8",
            )
            r_seed_rm = inspect_session_prerequisites(
                b_sd, s_sd, user_config_dir=bad_seed_rm, redact_paths=True
            )
            self.assertEqual(r_seed_rm["overall_status"], "blocked")
            self.assertEqual(r_seed_rm["foss_integration_status"], "incompatible")
            self.assertIn(
                "user_steamvr_dropin_not_inert_env_only",
                [e["code"] for e in r_seed_rm["foss_errors"]],
            )

            # 4. Base logs symlink resolving outside home_rel (including sibling prefix /home/steamos2/logs!) MUST block
            for label, target_dir, with_owner in (
                ("var_log_owner", "var/log", True),
                ("sibling_prefix_owner", "home/steamos2/logs", True),
                ("sibling_prefix_foss", "home/steamos2/logs", False),
            ):
                bl, sl = tmp / f"b-log-{label}", tmp / f"s-log-{label}"
                _populate_complete_two_layer_fixture(
                    bl, sl, include_owner_steamvr=with_owner
                )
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
                self.assertIn(
                    "active_steam_logs_outside_home",
                    [e["code"] for e in rl["foss_errors"]],
                    label,
                )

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
            self.assertIn(
                "active_steamvr_pico4_slam_vio_config_unsafe",
                [e["code"] for e in ru2["foss_errors"]],
            )
