# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline regression cases for staged and pinned synthetic SteamVR inputs."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import tempfile
from typing import Protocol

from _frico_steamvr_schema import (
    validate_bindings,
    validate_controller_profile,
    validate_driver_manifest,
    validate_hmd_profile,
    validate_openvrpaths,
    validate_openxr_manifest,
    validate_remapping,
    validate_remapping_collection,
    validate_steamvr_settings,
)
from _frico_steamvr_stage import (
    _load_json_safe,
    inspect_elf_aarch64_so,
)


class StageUserConfig(Protocol):
    def __call__(
        self, stage_root: Path, user_home_rel: str = "home/steamos"
    ) -> dict[str, str]: ...


def run_contract_self_test(
    fixture_dir: Path | None, *, stage_steamvr_user_config: StageUserConfig
) -> int:
    # 1. Negative regression tests (strictly catch real misconfigurations and malformed inputs)
    assert validate_openvrpaths(
        {
            "jsonid": "vrpathreg",
            "version": 1,
            "external_drivers": ["/unrelated/driver"],
            "runtime": ["/opt/steamvr"],
        }
    ), "must reject /unrelated/driver without /usr/share/steamvr-monado"

    assert validate_openvrpaths(
        {
            "jsonid": "vrpathreg",
            "version": 1,
            "external_drivers": ["/usr/share/steamvr-monado"],
        }
    ), "must reject openvrpaths missing runtime"

    registry = {
        "jsonid": "vrpathreg",
        "version": 1,
        "external_drivers": ["/other/driver", "/usr/share/steamvr-monado"],
        "runtime": ["/opt/steamvr", "/other/runtime"],
    }
    assert not validate_openvrpaths(registry)
    for paths in ([], ["/other/runtime", "/opt/steamvr"], ["/opt/steamvr", "../bad"]):
        assert validate_openvrpaths({**registry, "runtime": paths})

    assert validate_openvrpaths(["not", "a", "dict"]), (
        "must reject non-dict openvrpaths cleanly"
    )

    assert validate_controller_profile(
        {
            "jsonid": "input_profile",
            "controller_type": "pico_controller",
            "input_source": {},
        }
    ), "must reject empty input_source profile"

    assert validate_controller_profile(
        {
            "jsonid": "input_profile",
            "controller_type": "pico_controller",
            "input_source": {
                "/input/trigger": {
                    "type": "trigger",
                    "value": True,
                    "click": True,
                    "touch": True,
                }
            },
        }
    ), "must reject incomplete controller profile missing essential PICO 4 inputs"

    assert validate_steamvr_settings(None), "must handle None settings cleanly"
    assert validate_steamvr_settings(
        {"jsonid": "vrsettings", "steamvr": None, "driver_monado": True}
    ), "must handle malformed nested settings cleanly without AttributeError"
    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {"forcedDriver": "monado"},
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": True},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        }
    ), "must reject conflicting driver_cv enabled"

    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {
                "forcedDriver": "monado",
                "enableLinuxVulkanAsync": False,
                "activateMultipleDrivers": False,
            },
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": False},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        }
    ), "must reject explicit enableLinuxVulkanAsync=false"

    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {
                "forcedDriver": "monado",
                "enableLinuxVulkanAsync": True,
                "activateMultipleDrivers": True,
            },
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": False},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        }
    ), "must reject explicit activateMultipleDrivers=true"

    assert validate_steamvr_settings(
        {
            "jsonid": "vrsettings",
            "steamvr": {"forcedDriver": "monado"},
            "driver_monado": {"enable": True},
            "driver_cv": {"enable": False},
            "driver_frame_hmd": {"enable": False},
            "driver_frame_controller": {"enable": False},
        },
        require_runtime_flags=True,
    ), (
        "must reject missing enableLinuxVulkanAsync/activateMultipleDrivers when require_runtime_flags=True"
    )

    assert validate_openvrpaths(
        {
            "jsonid": "vrpathreg",
            "version": 1,
            "external_drivers": ["/usr/share/steamvr-monado"],
            "runtime": ["/opt/steamvr"],
        },
        require_user_dirs=True,
    ), "must reject missing config/log when require_user_dirs=True"

    assert validate_openvrpaths(
        {
            "jsonid": "vrpathreg",
            "version": 1,
            "external_drivers": ["/usr/share/steamvr-monado"],
            "runtime": ["/opt/steamvr"],
            "config": ["/home/steamos/../../etc"],
            "log": ["/home/steamos/.local/share/Steam/logs"],
        },
        require_user_dirs=True,
    ), "must reject parent traversal in openvrpaths config"

    # 2. If pinned 2026.12.6 JSON fixtures are provided, validate every single real file + staging helper
    if fixture_dir is not None:
        vrpath_doc, e = _load_json_safe(
            fixture_dir / "openvrpaths.vrpath", "openvrpaths.vrpath"
        )
        assert not e and not validate_openvrpaths(vrpath_doc, require_user_dirs=True), (
            f"pinned openvrpaths failed: {e or validate_openvrpaths(vrpath_doc, require_user_dirs=True)}"
        )

        vrset_doc, e = _load_json_safe(
            fixture_dir / "steamvr.vrsettings", "steamvr.vrsettings"
        )
        assert not e and not validate_steamvr_settings(
            vrset_doc, require_runtime_flags=True
        ), "pinned steamvr.vrsettings failed"

        drv_doc, e = _load_json_safe(
            fixture_dir / "driver.vrdrivermanifest", "driver.vrdrivermanifest"
        )
        assert not e and not validate_driver_manifest(drv_doc), (
            "pinned driver.vrdrivermanifest failed"
        )

        oxr_doc, e = _load_json_safe(
            fixture_dir / "openxr_monado.json", "openxr_monado.json"
        )
        assert not e and not validate_openxr_manifest(oxr_doc), (
            "pinned openxr_monado.json failed"
        )

        ctrl_doc, e = _load_json_safe(
            fixture_dir / "pico4_controller_profile.json",
            "pico4_controller_profile.json",
        )
        assert not e and not validate_controller_profile(ctrl_doc), (
            f"pinned controller profile failed: {validate_controller_profile(ctrl_doc)}"
        )

        for bname in ("pico4_vrcompositor_bindings.json", "pico4_vrlink_bindings.json"):
            bdoc, be = _load_json_safe(fixture_dir / bname, bname)
            assert not be and not validate_bindings(ctrl_doc, bdoc, label=bname), (
                f"pinned {bname} failed"
            )

        remap_doc, re_errs = _load_json_safe(
            fixture_dir / "frame-controller-remapping.json",
            "frame-controller-remapping.json",
        )
        assert not re_errs and not validate_remapping(ctrl_doc, remap_doc), (
            "pinned remapping failed"
        )

        hmd_doc, e = _load_json_safe(
            fixture_dir / "pico4_hmd_profile.json", "pico4_hmd_profile.json"
        )
        assert not e and not validate_hmd_profile(hmd_doc), "pinned hmd profile failed"

        hmd_bind, e = _load_json_safe(
            fixture_dir / "pico4_hmd_vrcompositor_bindings.json",
            "pico4_hmd_vrcompositor_bindings.json",
        )
        assert not e and not validate_bindings(
            hmd_doc, hmd_bind, label="pico4_hmd_vrcompositor_bindings"
        ), "pinned hmd bindings failed"

        # Negative checks against the real pinned profile (wrong hand, undeclared chord, bad remap)
        bad_bindings = {
            "controller_type": "pico_controller",
            "bindings": {
                "/actions/test": {"sources": [{"path": "/user/hand/left/input/a"}]}
            },
        }
        assert validate_bindings(ctrl_doc, bad_bindings), (
            "must reject left-hand /input/a"
        )

        bad_chord = {
            "controller_type": "pico_controller",
            "bindings": {
                "/actions/test": {
                    "chords": [
                        {"inputs": [["/user/hand/left/input/nonexistent", "click"]]}
                    ]
                }
            },
        }
        assert validate_bindings(ctrl_doc, bad_chord), (
            "must reject undeclared chord input"
        )

        bad_remap = {
            "from_controller_type": "frame_controller",
            "autoremappings": [
                {
                    "from": "/user/hand/right/input/thumbstick",
                    "to": "/user/hand/right/input/thumbstick",
                }
            ],
        }
        assert validate_remapping(ctrl_doc, bad_remap), (
            "must reject undeclared /input/thumbstick target"
        )

        # Multi-layout default_pico_controller_remapping.json contract regressions
        assert not validate_remapping_collection(ctrl_doc, {})["valid_schema"], (
            "must reject empty {}"
        )
        assert not validate_remapping_collection(
            ctrl_doc,
            {
                "jsonid": "input_remapping",
                "from_controller_type": "frame_controller",
                "autoremappings": [],
            },
        )["valid_schema"], "must reject flat non-layouts schema"
        assert not validate_remapping_collection(ctrl_doc, {"layouts": []})[
            "valid_schema"
        ], "must reject empty layouts array"
        unmerged_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {
                        "from_controller_type": "oculus_touch",
                        "autoremappings": [
                            {
                                "from": "/user/hand/left/input/thumbstick",
                                "to": "/user/hand/left/input/joystick",
                            },
                            {
                                "from": "/user/hand/left/input/legacy_pad",
                                "to": "/user/hand/left/input/legacy_pad",
                            },
                        ],
                    }
                ]
            },
        )
        assert (
            unmerged_col["valid_schema"] and not unmerged_col["frame_controller_found"]
        ), (
            "valid unrelated controller layout must pass schema without overconstraining legacy targets"
        )
        bad_side_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {
                        "from_controller_type": "oculus_touch",
                        "autoremappings": [
                            {
                                "from": "/user/hand/left/input/x",
                                "to": "/user/hand/left/input/a",
                            }
                        ],
                    }
                ]
            },
        )
        assert not bad_side_col["valid_schema"], (
            "must reject wrong-hand known target in unrelated layout"
        )

        bad_frame_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {"from_controller_type": "oculus_touch", "autoremappings": []},
                    {"from_controller_type": "frame_controller", "autoremappings": []},
                ]
            },
        )
        assert (
            bad_frame_col["frame_controller_found"]
            and not bad_frame_col["frame_controller_valid"]
        ), "must reject empty frame_controller autoremappings"

        merged_col = validate_remapping_collection(
            ctrl_doc,
            {
                "layouts": [
                    {
                        "from_controller_type": "oculus_touch",
                        "autoremappings": [
                            {
                                "from": "/user/hand/right/input/a",
                                "to": "/user/hand/right/input/a",
                            }
                        ],
                    },
                    remap_doc,
                ]
            },
        )
        assert (
            merged_col["valid_schema"]
            and merged_col["frame_controller_found"]
            and merged_col["frame_controller_valid"]
        ), f"merged layouts with pinned frame remap failed: {merged_col}"

        # Verify stage_steamvr_user_config: normal fresh private stage + full negative safety regressions
        def _expect_stage_error(
            stage_path: Path, rel: str = "home/steamos", msg: str = ""
        ) -> None:
            try:
                stage_steamvr_user_config(stage_path, rel)
            except ValueError:
                return
            raise AssertionError(f"expected ValueError for {msg}")

        # 2a. Normal fresh private staging tree succeeds with 0644 files and valid content
        with tempfile.TemporaryDirectory(prefix="frico-stage-selftest-") as td:
            stage = Path(td) / "stage"
            (stage / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                stage / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                stage / "usr/share/pico4/steamvr.vrsettings",
            )

            staged = stage_steamvr_user_config(stage)
            vrp_out = Path(staged["openvrpaths"])
            vrs_out = Path(staged["steamvr_vrsettings"])
            assert not vrp_out.is_symlink() and not vrs_out.is_symlink()
            assert (os.lstat(vrp_out).st_mode & 0o777) == 0o644
            assert (os.lstat(vrs_out).st_mode & 0o777) == 0o644
            assert not validate_openvrpaths(
                json.loads(vrp_out.read_text(encoding="utf-8"))
            )
            assert not validate_steamvr_settings(
                json.loads(vrs_out.read_text(encoding="utf-8"))
            )

            # Re-running against already-populated tree MUST fail cleanly (fresh-only)
            _expect_stage_error(
                stage, msg="re-staging into non-fresh populated user tree"
            )

        # 2b. Live host root, system dir, live $HOME, symlinked stage_root, and traversal user_home_rel rejected
        _expect_stage_error(Path("/"), msg="host root /")
        _expect_stage_error(Path("/etc"), msg="system dir /etc")
        _expect_stage_error(Path.home(), msg="live user home")

        with tempfile.TemporaryDirectory(prefix="frico-stage-neg-") as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            outside_sentinel = outside / "owner_file.txt"
            outside_sentinel.write_text("DO NOT TOUCH\n", encoding="utf-8")

            # Symlinked stage_root
            real_stage = base / "real_stage"
            (real_stage / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                real_stage / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                real_stage / "usr/share/pico4/steamvr.vrsettings",
            )
            link_stage = base / "link_stage"
            link_stage.symlink_to(real_stage)
            _expect_stage_error(link_stage, msg="symlinked stage_root")
            _expect_stage_error(
                real_stage, "../outside", msg="parent traversal in user_home_rel"
            )
            _expect_stage_error(
                real_stage, "/home/steamos", msg="absolute user_home_rel"
            )

            # Symlinked ancestor under .config escaping stage_root
            s_cfg = base / "stage_cfg_link"
            (s_cfg / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_cfg / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                s_cfg / "usr/share/pico4/steamvr.vrsettings",
            )
            (s_cfg / "home/steamos").mkdir(parents=True)
            (s_cfg / "home/steamos/.config").symlink_to(outside)
            _expect_stage_error(s_cfg, msg="symlinked .config escaping stage_root")
            assert not (outside / "openvr").exists(), (
                "must not create dirs through symlinked .config"
            )
            assert not (s_cfg / "home/steamos/.local").exists(), (
                "must not partially create .local on failure"
            )

            # Symlinked ancestor under .local escaping stage_root
            s_loc = base / "stage_loc_link"
            (s_loc / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_loc / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                s_loc / "usr/share/pico4/steamvr.vrsettings",
            )
            (s_loc / "home/steamos/.local/share").mkdir(parents=True)
            (s_loc / "home/steamos/.local/share/Steam").symlink_to(outside)
            _expect_stage_error(
                s_loc, msg="symlinked .local/share/Steam escaping stage_root"
            )
            assert not (s_loc / "home/steamos/.config").exists(), (
                "must not partially write .config on .local failure"
            )

            # Symlinked home/ itself escaping stage_root + dangling symlink at steamvr.vrsettings
            s_home_link = base / "stage_home_link"
            (s_home_link / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_home_link / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                s_home_link / "usr/share/pico4/steamvr.vrsettings",
            )
            (s_home_link / "home").symlink_to(outside)
            _expect_stage_error(s_home_link, msg="symlinked home/ escaping stage_root")
            assert not (outside / "steamos").exists(), (
                "must not traverse symlinked home/"
            )

            s_dangling = base / "stage_dangling_target"
            (s_dangling / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_dangling / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                s_dangling / "usr/share/pico4/steamvr.vrsettings",
            )
            (s_dangling / "home/steamos/.local/share/Steam/config").mkdir(parents=True)
            (
                s_dangling / "home/steamos/.local/share/Steam/config/steamvr.vrsettings"
            ).symlink_to(outside / "does_not_exist_target.json")
            _expect_stage_error(
                s_dangling, msg="dangling symlink at steamvr.vrsettings"
            )
            assert not (outside / "does_not_exist_target.json").exists(), (
                "must not create file through dangling symlink"
            )
            assert not (s_dangling / "home/steamos/.config").exists()

            # Existing symlink at openvrpaths.vrpath pointing to outside file MUST NOT be followed/overwritten
            s_file_link = base / "stage_file_link"
            (s_file_link / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_file_link / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                s_file_link / "usr/share/pico4/steamvr.vrsettings",
            )
            (s_file_link / "home/steamos/.config/openvr").mkdir(parents=True)
            (s_file_link / "home/steamos/.config/openvr/openvrpaths.vrpath").symlink_to(
                outside_sentinel
            )
            _expect_stage_error(
                s_file_link, msg="symlinked openvrpaths.vrpath destination"
            )
            assert outside_sentinel.read_text(encoding="utf-8") == "DO NOT TOUCH\n"

            # Existing MALFORMED steamvr.vrsettings MUST be preserved byte-for-byte (never destroyed/replaced!)
            s_malformed = base / "stage_malformed_existing"
            (s_malformed / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_malformed / "usr/share/pico4/openvrpaths.vrpath",
            )
            shutil.copyfile(
                fixture_dir / "steamvr.vrsettings",
                s_malformed / "usr/share/pico4/steamvr.vrsettings",
            )
            malformed_cfg = (
                s_malformed
                / "home/steamos/.local/share/Steam/config/steamvr.vrsettings"
            )
            malformed_cfg.parent.mkdir(parents=True)
            malformed_bytes = "{owner malformed json that must never be clobbered"
            malformed_cfg.write_text(malformed_bytes, encoding="utf-8")
            _expect_stage_error(
                s_malformed, msg="existing malformed steamvr.vrsettings"
            )
            assert malformed_cfg.read_text(encoding="utf-8") == malformed_bytes, (
                "existing malformed settings must remain untouched byte-for-byte"
            )
            assert not (s_malformed / "home/steamos/.config").exists(), (
                "must not write openvrpaths.vrpath when steamvr.vrsettings preflight fails"
            )

            # Malformed source steamvr.vrsettings rejected before creating any destination dirs
            s_bad_src = base / "stage_bad_source"
            (s_bad_src / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_bad_src / "usr/share/pico4/openvrpaths.vrpath",
            )
            (s_bad_src / "usr/share/pico4/steamvr.vrsettings").write_text(
                "{not valid json", encoding="utf-8"
            )
            _expect_stage_error(s_bad_src, msg="malformed source steamvr.vrsettings")
            assert not (s_bad_src / "home").exists(), (
                "must not create home tree on invalid source config"
            )

            # FIFO (named pipe) source configs & ELF paths MUST fail cleanly without blocking/hanging
            fifo_path = base / "no_writer.fifo"
            os.mkfifo(fifo_path)
            fifo_doc, fifo_errs = _load_json_safe(fifo_path, "fifo_cfg")
            assert fifo_doc is None and fifo_errs, (
                "FIFO config must be rejected cleanly without hanging"
            )
            assert inspect_elf_aarch64_so(fifo_path), (
                "FIFO ELF path must be rejected cleanly without hanging"
            )

            s_fifo_src = base / "stage_fifo_source"
            (s_fifo_src / "usr/share/pico4").mkdir(parents=True)
            shutil.copyfile(
                fixture_dir / "openvrpaths.vrpath",
                s_fifo_src / "usr/share/pico4/openvrpaths.vrpath",
            )
            os.mkfifo(s_fifo_src / "usr/share/pico4/steamvr.vrsettings")
            _expect_stage_error(s_fifo_src, msg="FIFO source steamvr.vrsettings")
            assert not (s_fifo_src / "home").exists(), (
                "must not create home tree on FIFO source"
            )

    print("PASS: strict SteamVR/PICO 4 contract and staging checks succeeded")
    return 0
