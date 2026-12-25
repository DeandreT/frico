# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Packaged MIT mesavars EnvironmentFile and target unit regression cases."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch

from frico_xr_session import _active_user, _systemd_env, _user_units
from frico_xr_session._systemd_env import (
    PACKAGED_DECKARD_MESAVARS_ENV,
    PACKAGED_DECKARD_MESAVARS_PATH,
    PACKAGED_GAMESCOPE_SERVICE_PIN,
    PACKAGED_GAMESCOPE_SUPPORT_PINS,
    PACKAGED_GAMESCOPE_TARGET_PIN,
    PACKAGED_MESAVARS_PIN,
    PinnedBaseFile,
    apply_systemd_env_ops,
    parse_systemd_env_dropin,
)
from frico_xr_session.inspector import (
    inspect_session_prerequisites,
    seed_user_config,
)

from tests._session_fixtures import _populate_complete_two_layer_fixture


class PackagedEnvCases(unittest.TestCase):
    def test_packaged_mesavars_parser_precedence_and_vendor_steamvr_controls(
        self,
    ) -> None:
        # 1. Verify production MIT deckard-steamvr-session 1.6.1-8 pins.
        self.assertEqual(
            PACKAGED_MESAVARS_PIN,
            PinnedBaseFile(
                vpath="usr/share/deckard/mesavars.sh",
                mode=0o755,
                size=787,
                sha256="4c642e067d933154c401b931665b5c64c8f4a1be1bed5975ea14424b65e18938",
            ),
        )
        self.assertEqual(
            PACKAGED_GAMESCOPE_SERVICE_PIN,
            PinnedBaseFile(
                vpath="usr/lib/systemd/user/gamescope-session.service",
                mode=0o644,
                size=1079,
                sha256="41f2c2f77f6908801607ec97db5b4880c5945f6462b1dfc3c399d3b259af8576",
            ),
        )
        self.assertEqual(
            PACKAGED_GAMESCOPE_TARGET_PIN,
            PinnedBaseFile(
                vpath="usr/lib/systemd/user/gamescope-session.target",
                mode=0o644,
                size=446,
                sha256="a1ef74b0a9d7268ef3692bfbea251f32f5460938b07bb0105be507a88b9d86b2",
            ),
        )
        self.assertEqual(
            [pin.vpath for pin in PACKAGED_GAMESCOPE_SUPPORT_PINS],
            [
                "usr/share/deckard/mesavars.sh",
                "usr/lib/steamos/gamescope-session",
                "usr/lib/steamos/gamescope-onready",
                "usr/lib/steamos/gamescope-cleanup",
                "usr/lib/steamos/gamescope-env-list",
            ],
        )

        # 2. Parser controls: default refuses; opt-in allows only one exact non-continued directive.
        single_unit = f"[Service]\nEnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH}\n"
        default_parsed = parse_systemd_env_dropin(single_unit)
        self.assertIsNone(default_parsed["packaged_env_file"])
        self.assertIn(
            "unsupported_directive_EnvironmentFile",
            default_parsed["unsupported_features"],
        )

        allowed_parsed = parse_systemd_env_dropin(
            single_unit, allow_packaged_mesavars_env_file=True
        )
        self.assertEqual(
            allowed_parsed["packaged_env_file"], PACKAGED_DECKARD_MESAVARS_PATH
        )
        self.assertEqual(allowed_parsed["unsupported_features"], [])
        self.assertEqual(allowed_parsed["env"], {})

        # Private seed mode refuses even if opt-in is passed.
        seed_parsed = parse_systemd_env_dropin(
            single_unit,
            require_inert_env_only=True,
            allow_packaged_mesavars_env_file=True,
        )
        self.assertFalse(seed_parsed["inert_env_only"])
        self.assertIsNone(seed_parsed["packaged_env_file"])

        mv_line = f"EnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH}\n"
        for label, bad_unit in (
            ("duplicate_same_section", f"[Service]\n{mv_line}{mv_line}"),
            ("duplicate_two_sections", f"[Service]\n{mv_line}[Service]\n{mv_line}"),
            ("reset_after", f"[Service]\n{mv_line}EnvironmentFile=\n"),
            ("reset_before", f"[Service]\nEnvironmentFile=\n{mv_line}"),
            (
                "optional_dash",
                f"[Service]\nEnvironmentFile=-{PACKAGED_DECKARD_MESAVARS_PATH}\n",
            ),
            (
                "quoted_path",
                f'[Service]\nEnvironmentFile="{PACKAGED_DECKARD_MESAVARS_PATH}"\n',
            ),
            (
                "extra_token",
                f"[Service]\nEnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH} /other\n",
            ),
            (
                "non_canonical_path",
                "[Service]\nEnvironmentFile=/usr/share/deckard/../deckard/mesavars.sh\n",
            ),
            ("other_path", "[Service]\nEnvironmentFile=/etc/PRIVATE-ENV-SENTINEL\n"),
            (
                "continuation",
                f"[Service]\nEnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH}\\\n\n",
            ),
        ):
            with self.subTest(bad_envfile=label):
                bad_parsed = parse_systemd_env_dropin(
                    bad_unit, allow_packaged_mesavars_env_file=True
                )
                self.assertIsNone(bad_parsed["packaged_env_file"])
                self.assertIn(
                    "unsupported_directive_EnvironmentFile",
                    bad_parsed["unsupported_features"],
                )
                self.assertNotIn("PRIVATE-ENV-SENTINEL", json.dumps(bad_parsed))

        # 3. Exact systemd precedence: Environment= -> EnvironmentFile= -> final UnsetEnvironment=.
        merged = apply_systemd_env_ops(
            [
                ("set", "MESA_GL_VERSION_OVERRIDE", "4.6"),
                ("clear",),
                ("set", "VRCOMPOSITOR_TU_DEBUG", "custom"),
                ("set", "KEEP", "1"),
            ],
            [
                ("exact", "VRCOMPOSITOR_TU_DEBUG", "custom"),
                ("exact", "MESA_GLSL_VERSION_OVERRIDE", "430"),
            ],
            env_file_vars=PACKAGED_DECKARD_MESAVARS_ENV,
        )
        self.assertEqual(merged["KEEP"], "1")
        self.assertEqual(merged["MESA_GL_VERSION_OVERRIDE"], "4.3")
        self.assertEqual(merged["VRCOMPOSITOR_TU_DEBUG"], "sysmem,preempt")
        self.assertNotIn("MESA_GLSL_VERSION_OVERRIDE", merged)

        # 4. Synthetic vendor base steamvr.service with monkeypatched synthetic mesavars pin
        #    (no licensed package text in repository tests).
        synth_mv = b"# synthetic-mesavars-fixture\n"
        synth_mv_pin = PinnedBaseFile(
            vpath=PACKAGED_MESAVARS_PIN.vpath,
            mode=0o755,
            size=len(synth_mv),
            sha256=hashlib.sha256(synth_mv).hexdigest(),
        )
        with (
            patch.object(_active_user, "PACKAGED_MESAVARS_PIN", synth_mv_pin),
            tempfile.TemporaryDirectory(prefix="frico-xrs-mv-sv-") as scratch,
        ):
            root = Path(scratch)
            base, stage = root / "base-PRIVATE-SENTINEL", root / "stage"
            _populate_complete_two_layer_fixture(
                base, stage, include_owner_steamvr=True
            )
            mv_path = base / synth_mv_pin.vpath
            mv_path.parent.mkdir(parents=True, exist_ok=True)
            mv_path.write_bytes(synth_mv)
            os.chmod(mv_path, 0o755)

            vendor_sv = base / "usr/lib/systemd/user/steamvr.service"
            vendor_sv.write_text(
                f"[Service]\nEnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH}\n"
                "Environment=VRCOMPOSITOR_TU_DEBUG=PRIVATE-VAL-SENTINEL\n"
                "ExecStart=/opt/steamvr/bin/vrstartup.sh\n",
                encoding="utf-8",
            )
            os.chmod(vendor_sv, 0o644)

            rep = inspect_session_prerequisites(base, stage, redact_paths=True)
            self.assertEqual(
                rep["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            sv_rep = rep["systemd_user_session"]["steamvr_env_dropins"]
            self.assertEqual(sv_rep["winning_unit"]["status"], "ok")
            self.assertEqual(
                sv_rep["winning_unit"]["packaged_env_file"]["status"], "matched"
            )
            self.assertEqual(
                sv_rep["effective_packaged_env"],
                dict(PACKAGED_DECKARD_MESAVARS_ENV),
            )
            self.assertNotIn("PRIVATE-VAL-SENTINEL", json.dumps(rep))
            self.assertNotIn("PRIVATE-SENTINEL", json.dumps(rep))

            # Drop-in UnsetEnvironment matching post-file value removes it; stale value does not.
            drop_dir = base / "usr/lib/systemd/user/steamvr.service.d"
            drop_dir.mkdir(parents=True, exist_ok=True)
            drop_unset = drop_dir / "70-unset.conf"
            drop_unset.write_text(
                "[Service]\nUnsetEnvironment=VRCOMPOSITOR_TU_DEBUG=PRIVATE-VAL-SENTINEL\n",
                encoding="utf-8",
            )
            rep_no_match = inspect_session_prerequisites(base, stage)
            self.assertEqual(
                rep_no_match["systemd_user_session"]["steamvr_env_dropins"][
                    "effective_packaged_env"
                ]["VRCOMPOSITOR_TU_DEBUG"],
                "sysmem,preempt",
            )
            drop_unset.write_text(
                "[Service]\nUnsetEnvironment=VRCOMPOSITOR_TU_DEBUG=sysmem,preempt\n",
                encoding="utf-8",
            )
            rep_unset = inspect_session_prerequisites(base, stage)
            self.assertNotIn(
                "VRCOMPOSITOR_TU_DEBUG",
                rep_unset["systemd_user_session"]["steamvr_env_dropins"][
                    "effective_packaged_env"
                ],
            )
            drop_unset.unlink()

            # Drop-in with EnvironmentFile=/usr/share/deckard/mesavars.sh MUST block and redact custom name.
            bad_drop = drop_dir / "99-PRIVATE-DROPIN.conf"
            bad_drop.write_text(single_unit, encoding="utf-8")
            rep_drop = inspect_session_prerequisites(base, stage)
            self.assertEqual(rep_drop["overall_status"], "blocked")
            self.assertIn(
                "steamvr_env_unsupported_override",
                [g["code"] for g in rep_drop["owner_prerequisites"]],
            )
            self.assertEqual(
                rep_drop["systemd_user_session"]["steamvr_env_dropins"][
                    "effective_packaged_env"
                ],
                {},
            )
            self.assertNotIn("PRIVATE-DROPIN", json.dumps(rep_drop))
            bad_drop.unlink()

            # Private seed drop-in with EnvironmentFile= MUST fail inert-env-only check.
            seed = root / "seed"
            seed_user_config(stage, seed, base_root=base)
            seed_drop = (
                seed
                / "home/steamos/.config/systemd/user/steamvr.service.d/99-envfile.conf"
            )
            seed_drop.write_text(single_unit, encoding="utf-8")
            rep_seed = inspect_session_prerequisites(base, stage, user_config_dir=seed)
            self.assertEqual(rep_seed["overall_status"], "blocked")
            self.assertIn(
                "user_steamvr_dropin_not_inert_env_only",
                [e["code"] for e in rep_seed["foss_errors"]],
            )

            # Negative controls on mesavars.sh itself.
            def _check_mv_fail(
                expected_code: str, *, expect_unsafe: bool = False
            ) -> None:
                r = inspect_session_prerequisites(base, stage)
                self.assertEqual(r["overall_status"], "blocked", expected_code)
                codes = [
                    e["code"] for e in (*r["owner_prerequisites"], *r["foss_errors"])
                ]
                self.assertIn(expected_code, codes)
                if expect_unsafe:
                    self.assertTrue(
                        r["systemd_user_session"]["steamvr_env_dropins"]["unsafe"]
                    )

            mv_path.unlink()
            _check_mv_fail("steamvr_packaged_env_file_missing")

            mv_path.write_bytes(synth_mv + b"x")
            os.chmod(mv_path, 0o755)
            _check_mv_fail("steamvr_packaged_env_file_pin_mismatch")

            mv_path.write_bytes(synth_mv)
            os.chmod(mv_path, 0o644)
            _check_mv_fail("steamvr_packaged_env_file_mode_mismatch")

            os.chmod(mv_path, 0o755)
            alias = mv_path.parent / "mesavars-hardlink.sh"
            os.link(mv_path, alias)
            _check_mv_fail("steamvr_packaged_env_file_hardlink")
            alias.unlink()

            real_copy = mv_path.parent / "mesavars-real.sh"
            shutil.move(str(mv_path), str(real_copy))
            os.symlink("mesavars-real.sh", mv_path)
            _check_mv_fail("steamvr_packaged_env_file_symlink")
            mv_path.unlink()
            real_copy.unlink()

            os.symlink("../../../../../../PRIVATE-ESCAPE-SENTINEL", mv_path)
            _check_mv_fail(
                "steamvr_packaged_env_file_escaping_symlink", expect_unsafe=True
            )
            self.assertNotIn(
                "PRIVATE-ESCAPE-SENTINEL",
                json.dumps(inspect_session_prerequisites(base, stage)),
            )
            mv_path.unlink()

            mv_path.mkdir()
            _check_mv_fail("steamvr_packaged_env_file_directory_decoy")
            mv_path.rmdir()

            mv_path.write_bytes(synth_mv)
            os.chmod(mv_path, 0o755)
            shadow_mv = stage / synth_mv_pin.vpath
            shadow_mv.parent.mkdir(parents=True, exist_ok=True)
            shadow_mv.write_bytes(synth_mv)
            os.chmod(shadow_mv, 0o755)
            _check_mv_fail("steamvr_packaged_env_file_shadowed")
            shadow_mv.unlink()

            # Non-vendor tier (/etc) override with EnvironmentFile= MUST block.
            etc_sv = base / "etc/systemd/user/steamvr.service"
            etc_sv.parent.mkdir(parents=True, exist_ok=True)
            etc_sv.write_bytes(vendor_sv.read_bytes())
            r_etc = inspect_session_prerequisites(base, stage)
            self.assertEqual(r_etc["overall_status"], "blocked")
            self.assertIn(
                "steamvr_env_unsupported_override",
                [g["code"] for g in r_etc["owner_prerequisites"]],
            )
            etc_sv.unlink()

            # Executable, hardlinked, or target-shadowed vendor steamvr.service MUST block.
            os.chmod(vendor_sv, 0o755)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["overall_status"], "blocked"
            )
            os.chmod(vendor_sv, 0o644)
            sv_hardlink = vendor_sv.parent / "steamvr-hardlink.service"
            os.link(vendor_sv, sv_hardlink)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["overall_status"], "blocked"
            )
            sv_hardlink.unlink()

            shadow_sv = stage / "usr/lib/systemd/user/steamvr.service"
            shadow_sv.parent.mkdir(parents=True, exist_ok=True)
            shadow_sv.write_bytes(vendor_sv.read_bytes())
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["overall_status"], "blocked"
            )
            shadow_sv.unlink()

    def test_packaged_gamescope_unit_target_and_support_pins_offline_and_leak_checks(
        self,
    ) -> None:
        # 1. With real production pins, a non-matching synthetic gamescope-session.service
        #    containing EnvironmentFile=/usr/share/deckard/mesavars.sh MUST still block.
        with tempfile.TemporaryDirectory(prefix="frico-xrs-gs-unpinned-") as scratch:
            root = Path(scratch)
            base, stage = root / "base", root / "stage"
            _populate_complete_two_layer_fixture(
                base, stage, include_owner_steamvr=True
            )
            (base / "usr/lib/systemd/user/gamescope-session.service").write_text(
                f"[Service]\nEnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH}\n"
                "ExecStart=/usr/bin/gamescope --backend openvr\n",
                encoding="utf-8",
            )
            rep_unpinned = inspect_session_prerequisites(base, stage)
            self.assertEqual(rep_unpinned["overall_status"], "blocked")
            self.assertEqual(
                rep_unpinned["systemd_user_session"]["gamescope_launch_units"][
                    "status"
                ],
                "unsupported_override",
            )

        # 2. Synthetic pinned gamescope-session.service + gamescope-session.target + all 5 support files
        #    (zero licensed package text in repository tests).
        synth_service = (
            "[Unit]\n"
            "RefuseManualStart=yes\n"
            "[Service]\n"
            "ExecStart=/usr/lib/steamos/gamescope-session\n"
            "Environment=SRT_LOG_TO_JOURNAL=1\n"
            f"EnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH}\n"
        ).encode()
        synth_target = (
            b"[Unit]\n"
            b"Description=Synthetic VR Session Target\n"
            b"Requires=gamescope-session.service\n"
        )
        synth_support: dict[str, bytes] = {
            "usr/share/deckard/mesavars.sh": b"# synth-mesavars\n",
            "usr/lib/steamos/gamescope-session": b"#!/bin/bash\n# synth-session\n",
            "usr/lib/steamos/gamescope-onready": b"#!/bin/bash\n# synth-onready\n",
            "usr/lib/steamos/gamescope-cleanup": b"#!/bin/bash\n# synth-cleanup\n",
            "usr/lib/steamos/gamescope-env-list": b"#!/bin/bash\n# synth-env-list\n",
        }
        synth_service_pin = PinnedBaseFile(
            vpath="usr/lib/systemd/user/gamescope-session.service",
            mode=0o644,
            size=len(synth_service),
            sha256=hashlib.sha256(synth_service).hexdigest(),
        )
        synth_target_pin = PinnedBaseFile(
            vpath="usr/lib/systemd/user/gamescope-session.target",
            mode=0o644,
            size=len(synth_target),
            sha256=hashlib.sha256(synth_target).hexdigest(),
        )
        synth_support_pins = tuple(
            PinnedBaseFile(
                vpath=vpath,
                mode=0o755,
                size=len(body),
                sha256=hashlib.sha256(body).hexdigest(),
            )
            for vpath, body in synth_support.items()
        )
        with (
            patch.object(
                _user_units, "PACKAGED_GAMESCOPE_SERVICE_PIN", synth_service_pin
            ),
            patch.object(
                _user_units, "PACKAGED_GAMESCOPE_TARGET_PIN", synth_target_pin
            ),
            patch.object(
                _user_units, "PACKAGED_GAMESCOPE_SUPPORT_PINS", synth_support_pins
            ),
            patch.object(_systemd_env, "PACKAGED_MESAVARS_PIN", synth_support_pins[0]),
            tempfile.TemporaryDirectory(prefix="frico-xrs-gs-pinned-") as scratch,
        ):
            root = Path(scratch)
            base, stage = root / "base-PRIVATE-GS", root / "stage"
            _populate_complete_two_layer_fixture(
                base, stage, include_owner_steamvr=True
            )
            gs_unit = base / synth_service_pin.vpath
            gs_unit.write_bytes(synth_service)
            os.chmod(gs_unit, 0o644)
            gs_target = base / synth_target_pin.vpath
            gs_target.write_bytes(synth_target)
            os.chmod(gs_target, 0o644)
            for vpath, body in synth_support.items():
                p = base / vpath
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(body)
                os.chmod(p, 0o755)

            # Positive: exact vendor service + exact vendor target + all 5 support files match.
            rep_ok = inspect_session_prerequisites(base, stage, redact_paths=True)
            self.assertEqual(
                rep_ok["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            launch_ok = rep_ok["systemd_user_session"]["gamescope_launch_units"]
            self.assertEqual(launch_ok["status"], "ok")
            self.assertEqual(
                launch_ok["effective_packaged_env"],
                dict(PACKAGED_DECKARD_MESAVARS_ENV),
            )
            self.assertEqual(
                launch_ok["service"]["packaged_env_file"]["status"], "matched"
            )
            self.assertEqual(
                launch_ok["service"]["packaged_env_file"]["target_status"], "matched"
            )
            self.assertNotIn("PRIVATE-GS", json.dumps(rep_ok))

            # Precedence in gamescope drop-in: file overrides Environment=, UnsetEnvironment= runs last.
            gs_drop_dir = base / "usr/lib/systemd/user/gamescope-session.service.d"
            gs_drop_dir.mkdir(parents=True, exist_ok=True)
            prec_drop = gs_drop_dir / "60-prec.conf"
            prec_drop.write_text(
                "[Service]\nEnvironment=MESA_GL_VERSION_OVERRIDE=4.6\n"
                "UnsetEnvironment=VRCOMPOSITOR_TU_DEBUG=sysmem,preempt\n",
                encoding="utf-8",
            )
            rep_prec = inspect_session_prerequisites(base, stage)
            self.assertEqual(
                rep_prec["overall_status"], "prerequisites-ready-for-owner-bringup"
            )
            self.assertEqual(
                rep_prec["systemd_user_session"]["gamescope_launch_units"][
                    "effective_packaged_env"
                ],
                {
                    "MESA_GL_VERSION_OVERRIDE": "4.3",
                    "MESA_GLSL_VERSION_OVERRIDE": "430",
                },
            )
            prec_drop.unlink()

            # Drop-in clearing required PICO 4 Gamescope env blocks readiness.
            unset_pico = gs_drop_dir / "60-unset-pico.conf"
            unset_pico.write_text(
                "[Service]\nUnsetEnvironment=MESA_LOADER_DRIVER_OVERRIDE\n",
                encoding="utf-8",
            )
            rep_env_bad = inspect_session_prerequisites(base, stage)
            self.assertEqual(rep_env_bad["overall_status"], "blocked")
            self.assertEqual(
                rep_env_bad["systemd_user_session"]["gamescope_launch_units"]["status"],
                "env_mismatch",
            )
            self.assertEqual(
                rep_env_bad["systemd_user_session"]["gamescope_launch_units"][
                    "effective_packaged_env"
                ],
                {},
            )
            unset_pico.unlink()

            # Drop-in adding EnvironmentFile= MUST block.
            bad_gs_drop = gs_drop_dir / "70-envfile.conf"
            bad_gs_drop.write_text(
                f"[Service]\nEnvironmentFile={PACKAGED_DECKARD_MESAVARS_PATH}\n",
                encoding="utf-8",
            )
            rep_gs_drop = inspect_session_prerequisites(base, stage)
            self.assertEqual(rep_gs_drop["overall_status"], "blocked")
            self.assertEqual(
                rep_gs_drop["systemd_user_session"]["gamescope_launch_units"]["status"],
                "unsupported_override",
            )
            bad_gs_drop.unlink()

            # #289 packaged gamescope-session.target controls:
            # Missing target MUST block owner bring-up.
            gs_target.unlink()
            rep_no_tgt = inspect_session_prerequisites(base, stage)
            self.assertEqual(rep_no_tgt["overall_status"], "blocked")
            launch_no_tgt = rep_no_tgt["systemd_user_session"]["gamescope_launch_units"]
            self.assertEqual(launch_no_tgt["status"], "packaged_target_missing")
            self.assertEqual(launch_no_tgt["effective_packaged_env"], {})
            self.assertIn(
                "gamescope_service_packaged_target_missing",
                [g["code"] for g in rep_no_tgt["owner_prerequisites"]],
            )

            # Altered, wrong-mode, hardlink, in-root symlink, directory decoy, shadow on target.
            gs_target.write_bytes(synth_target + b"\n")
            os.chmod(gs_target, 0o644)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_target_pin_mismatch",
            )
            gs_target.write_bytes(synth_target)
            os.chmod(gs_target, 0o755)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_target_mode_mismatch",
            )
            os.chmod(gs_target, 0o644)

            tgt_hard = gs_target.parent / "target-hardlink.target"
            os.link(gs_target, tgt_hard)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_target_hardlink",
            )
            tgt_hard.unlink()

            tgt_real = gs_target.parent / "target-real.target"
            shutil.move(str(gs_target), str(tgt_real))
            os.symlink(tgt_real.name, gs_target)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_target_symlink",
            )
            gs_target.unlink()
            gs_target.mkdir()
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_target_directory_decoy",
            )
            gs_target.rmdir()
            shutil.move(str(tgt_real), str(gs_target))

            shadow_tgt = stage / synth_target_pin.vpath
            shadow_tgt.parent.mkdir(parents=True, exist_ok=True)
            shadow_tgt.write_bytes(synth_target)
            os.chmod(shadow_tgt, 0o644)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_target_shadowed",
            )
            shadow_tgt.unlink()

            # Masks and overriding target units in higher-precedence tiers MUST block.
            for rel_override in (
                "etc/systemd/user/gamescope-session.target",
                "home/steamos/.config/systemd/user/gamescope-session.target",
                "etc/xdg/systemd/user/gamescope-session.target",
                "usr/local/lib/systemd/user/gamescope-session.target",
            ):
                ov = base / rel_override
                ov.parent.mkdir(parents=True, exist_ok=True)
                with self.subTest(target_override=rel_override):
                    ov.write_bytes(synth_target)
                    r_ov = inspect_session_prerequisites(base, stage)
                    self.assertEqual(r_ov["overall_status"], "blocked")
                    self.assertEqual(
                        r_ov["systemd_user_session"]["gamescope_launch_units"][
                            "status"
                        ],
                        "packaged_target_overridden",
                    )
                    ov.unlink()
                    os.symlink("/dev/null", ov)
                    r_mk = inspect_session_prerequisites(base, stage)
                    self.assertEqual(r_mk["overall_status"], "blocked")
                    self.assertEqual(
                        r_mk["systemd_user_session"]["gamescope_launch_units"][
                            "status"
                        ],
                        "packaged_target_masked",
                    )
                    ov.unlink()
                    ov.write_bytes(b"")
                    r_zero = inspect_session_prerequisites(base, stage)
                    self.assertEqual(r_zero["overall_status"], "blocked")
                    self.assertEqual(
                        r_zero["systemd_user_session"]["gamescope_launch_units"][
                            "status"
                        ],
                        "packaged_target_masked",
                    )
                    ov.unlink()

            # Competing and invalid target drop-ins (unit-specific and broad) MUST block.
            for rel_dropin in (
                "usr/lib/systemd/user/gamescope-session.target.d/50-override.conf",
                "etc/systemd/user/gamescope-session.target.d/50-override.conf",
                "etc/xdg/systemd/user/gamescope-session.target.d/50-override.conf",
                "usr/lib/systemd/user/gamescope-.target.d/50-prefix.conf",
                "etc/systemd/user/target.d/50-type.conf",
            ):
                dp = base / rel_dropin
                dp.parent.mkdir(parents=True, exist_ok=True)
                with self.subTest(target_dropin=rel_dropin):
                    dp.write_text(
                        "[Unit]\nConflicts=steamvr.service\n", encoding="utf-8"
                    )
                    r_dp = inspect_session_prerequisites(base, stage)
                    self.assertEqual(r_dp["overall_status"], "blocked")
                    self.assertEqual(
                        r_dp["systemd_user_session"]["gamescope_launch_units"][
                            "status"
                        ],
                        "packaged_target_dropin_conflict",
                    )
                    dp.unlink()

            # Invalid target drop-in directory decoy blocks.
            bad_tgt_dir = base / "etc/systemd/user/gamescope-session.target.d"
            bad_tgt_dir.parent.mkdir(parents=True, exist_ok=True)
            shutil.rmtree(bad_tgt_dir, ignore_errors=True)
            bad_tgt_dir.write_text("not-a-dir\n", encoding="utf-8")
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_target_dropin_file",
            )
            bad_tgt_dir.unlink()

            # Private seed shadowing gamescope-session.target or target drop-in dirs MUST block.
            for seed_rel in (
                "home/steamos/.config/systemd/user/gamescope-session.target",
                "home/steamos/.config/systemd/user/gamescope-session.target.d",
                "home/steamos/.config/systemd/user/gamescope-.target.d",
                "home/steamos/.config/systemd/user/target.d",
            ):
                seed_dir = root / f"seed-{seed_rel.replace('/', '_')}"
                seed_user_config(stage, seed_dir, base_root=base)
                seed_item = seed_dir / seed_rel
                if seed_rel.endswith(".d"):
                    seed_item.mkdir(parents=True, exist_ok=True)
                else:
                    seed_item.parent.mkdir(parents=True, exist_ok=True)
                    seed_item.write_bytes(synth_target)
                r_seed_tgt = inspect_session_prerequisites(
                    base, stage, user_config_dir=seed_dir
                )
                self.assertEqual(r_seed_tgt["overall_status"], "blocked")
                self.assertEqual(
                    r_seed_tgt["systemd_user_session"]["gamescope_launch_units"][
                        "status"
                    ],
                    "seed_override_forbidden",
                )
                self.assertIn(
                    "gamescope_seed_override_forbidden",
                    [e["code"] for e in r_seed_tgt["foss_errors"]],
                )

            # Every single missing or altered support file MUST block.
            for vpath, body in synth_support.items():
                target_file = base / vpath
                with self.subTest(missing_support=vpath):
                    target_file.unlink()
                    r_miss = inspect_session_prerequisites(base, stage)
                    self.assertEqual(r_miss["overall_status"], "blocked")
                    self.assertEqual(
                        r_miss["systemd_user_session"]["gamescope_launch_units"][
                            "status"
                        ],
                        "packaged_support_missing",
                    )
                    target_file.write_bytes(body + b"!")
                    os.chmod(target_file, 0o755)
                    r_mod = inspect_session_prerequisites(base, stage)
                    self.assertEqual(r_mod["overall_status"], "blocked")
                    self.assertEqual(
                        r_mod["systemd_user_session"]["gamescope_launch_units"][
                            "status"
                        ],
                        "packaged_support_pin_mismatch",
                    )
                    target_file.write_bytes(body)
                    os.chmod(target_file, 0o755)

            # Wrong mode, hardlink, directory decoy, shadow on helpers.
            cleanup = base / "usr/lib/steamos/gamescope-cleanup"
            os.chmod(cleanup, 0o644)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_support_mode_mismatch",
            )
            os.chmod(cleanup, 0o755)

            hard_alias = cleanup.parent / "cleanup-hardlink"
            os.link(cleanup, hard_alias)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_support_hardlink",
            )
            hard_alias.unlink()

            cleanup_bytes = synth_support["usr/lib/steamos/gamescope-cleanup"]
            cleanup.unlink()
            cleanup.mkdir()
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_support_directory_decoy",
            )
            cleanup.rmdir()
            cleanup.write_bytes(cleanup_bytes)
            os.chmod(cleanup, 0o755)

            shadow_cleanup = stage / "usr/lib/steamos/gamescope-cleanup"
            shadow_cleanup.parent.mkdir(parents=True, exist_ok=True)
            shadow_cleanup.write_bytes(cleanup_bytes)
            os.chmod(shadow_cleanup, 0o755)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "packaged_support_shadowed",
            )
            shadow_cleanup.unlink()

            # FOSS-only pending preservation & unsafe escaping symlink checks (both helper and target).
            b_foss, s_foss = root / "bfoss", root / "sfoss"
            _populate_complete_two_layer_fixture(
                b_foss, s_foss, include_owner_steamvr=False
            )
            (b_foss / synth_service_pin.vpath).parent.mkdir(parents=True, exist_ok=True)
            (b_foss / synth_service_pin.vpath).write_bytes(synth_service)
            os.chmod(b_foss / synth_service_pin.vpath, 0o644)
            for vpath, body in synth_support.items():
                p = b_foss / vpath
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_bytes(body)
                os.chmod(p, 0o755)

            # Non-unsafe missing target keeps FOSS-only pending while reporting packaged_target_missing.
            r_foss_no_tgt = inspect_session_prerequisites(b_foss, s_foss)
            self.assertEqual(
                r_foss_no_tgt["overall_status"], "foss-ready-pending-owner-steamvr"
            )
            self.assertEqual(
                r_foss_no_tgt["systemd_user_session"]["gamescope_launch_units"][
                    "status"
                ],
                "packaged_target_missing",
            )

            # Escaping symlink target blocks EVEN in FOSS-only mode and redacts target path.
            foss_tgt = b_foss / synth_target_pin.vpath
            os.symlink("../../../../../../PRIVATE-TARGET-ESCAPE", foss_tgt)
            r_foss_tgt_esc = inspect_session_prerequisites(b_foss, s_foss)
            self.assertEqual(r_foss_tgt_esc["overall_status"], "blocked")
            self.assertEqual(r_foss_tgt_esc["foss_integration_status"], "incompatible")
            self.assertTrue(
                r_foss_tgt_esc["systemd_user_session"]["gamescope_launch_units"][
                    "unsafe"
                ]
            )
            self.assertNotIn("PRIVATE-TARGET-ESCAPE", json.dumps(r_foss_tgt_esc))
            foss_tgt.unlink()
            foss_tgt.write_bytes(synth_target)
            os.chmod(foss_tgt, 0o644)

            # Escaping symlink helper blocks EVEN in FOSS-only mode.
            esc_helper = b_foss / "usr/lib/steamos/gamescope-env-list"
            esc_helper.unlink()
            os.symlink("../../../../../../PRIVATE-HELPER-ESCAPE", esc_helper)
            r_foss_esc = inspect_session_prerequisites(b_foss, s_foss)
            self.assertEqual(r_foss_esc["overall_status"], "blocked")
            self.assertEqual(r_foss_esc["foss_integration_status"], "incompatible")
            self.assertTrue(
                r_foss_esc["systemd_user_session"]["gamescope_launch_units"]["unsafe"]
            )
            self.assertNotIn("PRIVATE-HELPER-ESCAPE", json.dumps(r_foss_esc))

            # Wrong mode, hardlink, /etc override, and /dev/null mask on gamescope-session.service itself.
            os.chmod(gs_unit, 0o755)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "unsupported_override",
            )
            os.chmod(gs_unit, 0o644)

            gs_hard = gs_unit.parent / "gamescope-hardlink.service"
            os.link(gs_unit, gs_hard)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "unsupported_override",
            )
            gs_hard.unlink()

            etc_gs = base / "etc/systemd/user/gamescope-session.service"
            etc_gs.parent.mkdir(parents=True, exist_ok=True)
            etc_gs.write_bytes(synth_service)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "unsupported_override",
            )
            etc_gs.unlink()
            os.symlink("/dev/null", etc_gs)
            self.assertEqual(
                inspect_session_prerequisites(base, stage)["systemd_user_session"][
                    "gamescope_launch_units"
                ]["status"],
                "masked",
            )
            etc_gs.unlink()
