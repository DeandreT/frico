# SPDX-License-Identifier: MIT
"""Paired Rust DTB validation and SteamOS Manager DeviceMatch parity tests."""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from frico_steamframe.steamos_manager import (
    FDT_BEGIN_NODE,
    FDT_END,
    FDT_END_NODE,
    FDT_MAGIC,
    FDT_PROP,
    SteamosManagerError,
    evaluate_profiles_against_dtb,
    match_device_config_against_dt,
    parse_fdt_devicetree_identity,
    render_pico4_identity_profile,
    validate_device_config_toml,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
BOARD_FIXTURES = REPO_ROOT / "board" / "tests" / "fixtures"


def _compile_dts_to_dtb(dts_path: Path, dtb_path: Path) -> None:
    dtc = shutil.which("dtc")
    if dtc is None:
        raise unittest.SkipTest("dtc not available in PATH")
    res = subprocess.run(
        [dtc, "-q", "-I", "dts", "-O", "dtb", "-o", str(dtb_path), str(dts_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if res.returncode != 0:
        raise AssertionError(f"dtc failed for {dts_path}: {res.stderr}")


def _pad4(data: bytes) -> bytes:
    rem = len(data) % 4
    return data if rem == 0 else data + (b"\x00" * (4 - rem))


def _fdt_begin(name: bytes) -> bytes:
    return struct.pack(">I", FDT_BEGIN_NODE) + _pad4(name + b"\x00")


def _fdt_prop(name_off: int, value: bytes) -> bytes:
    return struct.pack(">III", FDT_PROP, len(value), name_off) + _pad4(value)


def _build_raw_v17_dtb(struct_block: bytes, strings_block: bytes) -> bytes:
    off_rsv = 40
    rsv = b"\x00" * 16
    off_struct = off_rsv + len(rsv)
    off_strings = off_struct + len(struct_block)
    total = off_strings + len(strings_block)
    header = struct.pack(
        ">IIIIIIIIII",
        FDT_MAGIC,
        total,
        off_struct,
        off_strings,
        off_rsv,
        17,
        16,
        0,
        len(strings_block),
        len(struct_block),
    )
    return header + rsv + struct_block + strings_block


def _run_steamframe_cli(
    args: list[str], *, env_overrides: dict[str, str | None] | None = None
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT / "steamframe" / "src")
    if env_overrides:
        for key, value in env_overrides.items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
    return subprocess.run(
        [sys.executable, "-m", "frico_steamframe", *args],
        cwd=str(REPO_ROOT),
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


class SteamosManagerRustDtbParityTests(unittest.TestCase):
    def test_real_paired_cli_raw_dt_matches_combined_dmi_dt_and_shadowing(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dts = root / "raw_board.dts"
            dtb = root / "raw_board.dtb"
            dts.write_text(
                "/dts-v1/;\n/ {\n"
                '  model = "PICO 4 Raw Match Fixture";\n'
                '  compatible = "pico,phoenix", "qcom,sm8250";\n'
                "  board-info {\n"
                '    board_revision = "evt";\n'
                "    raw_rev = [65 76 74];\n"
                '    spaced = " evt ";\n'
                '    embedded = "a", "b";\n'
                "  };\n"
                "};\n",
                encoding="utf-8",
            )
            _compile_dts_to_dtb(dts, dtb)

            raw_ok = root / "raw-ok.toml"
            raw_ok.write_text(
                "[[device]]\n"
                'dt.compatible = "pico,phoenix"\n'
                'dt.present = ["board-info", "board-info/board_revision"]\n'
                'dt.matches = { "board-info/board_revision" = "evt\\u0000", '
                '"board-info/raw_rev" = "evt", '
                '"board-info/spaced" = " evt \\u0000", '
                '"board-info/embedded" = "a\\u0000b\\u0000" }\n'
                'device = "pico_4"\nvariant = "raw-exact"\n',
                encoding="utf-8",
            )
            proc = _run_steamframe_cli(
                [
                    "verify-steamos-manager-dtb",
                    "--format",
                    "json",
                    "--dtb",
                    str(dtb),
                    "--profile",
                    str(raw_ok),
                ]
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            report = json.loads(proc.stdout)
            self.assertTrue(report["matched"])
            self.assertEqual(report["device_model"], ["pico_4", "raw-exact"])

            # Upstream steamos-manager preserves raw NULs and whitespace verbatim.
            for label, body in (
                (
                    "missing_nul",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/board_revision" = "evt" }\n'
                        'device = "pico_4"\nvariant = "bad"\n'
                    ),
                ),
                (
                    "extra_nul_on_raw",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/raw_rev" = "evt\\u0000" }\n'
                        'device = "pico_4"\nvariant = "bad"\n'
                    ),
                ),
                (
                    "trimmed_space",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/spaced" = "evt\\u0000" }\n'
                        'device = "pico_4"\nvariant = "bad"\n'
                    ),
                ),
            ):
                with self.subTest(case=label):
                    prof = root / f"{label}.toml"
                    prof.write_text(body, encoding="utf-8")
                    res = _run_steamframe_cli(
                        [
                            "verify-steamos-manager-dtb",
                            "--format",
                            "json",
                            "--dtb",
                            str(dtb),
                            "--profile",
                            str(prof),
                        ]
                    )
                    self.assertEqual(res.returncode, 2, res.stderr)
                    self.assertFalse(json.loads(res.stdout)["matched"])

            # Combined dmi + dt matches on DT-only systems and shadows pico-phoenix.toml.
            dmi_dt = root / "dmi-and-dt.toml"
            dmi_dt.write_text(
                '[[device]]\ndmi.sys_vendor = "Pico"\ndt.compatible = "pico,phoenix"\n'
                'device = "hybrid_dev"\nvariant = "hybrid"\n',
                encoding="utf-8",
            )
            pico_only = root / "pico-phoenix.toml"
            pico_only.write_text(render_pico4_identity_profile(), encoding="utf-8")

            res_hybrid = _run_steamframe_cli(
                [
                    "verify-steamos-manager-dtb",
                    "--format",
                    "json",
                    "--dtb",
                    str(dtb),
                    "--profile",
                    str(dmi_dt),
                ]
            )
            self.assertEqual(res_hybrid.returncode, 0, res_hybrid.stderr)
            self.assertEqual(
                json.loads(res_hybrid.stdout)["device_model"], ["hybrid_dev", "hybrid"]
            )

            res_shadow = _run_steamframe_cli(
                [
                    "verify-steamos-manager-dtb",
                    "--format",
                    "json",
                    "--dtb",
                    str(dtb),
                    "--profile",
                    str(pico_only),
                    "--profile",
                    str(dmi_dt),
                ]
            )
            self.assertEqual(res_shadow.returncode, 2, res_shadow.stderr)
            shadow_rep = json.loads(res_shadow.stdout)
            self.assertFalse(shadow_rep["matched"])
            self.assertTrue(shadow_rep["ambiguous_shadowing"])
            self.assertEqual(len(shadow_rep["matched_profiles"]), 2)

            # Within a single TOML file, the first matching [[device]] entry wins.
            ordered = root / "ordered.toml"
            ordered.write_text(
                '[[device]]\ndt.compatible = "qcom,missing"\ndevice = "none"\nvariant = "none"\n\n'
                '[[device]]\ndt.compatible = "pico,phoenix"\ndevice = "pico_4"\nvariant = "first"\n\n'
                '[[device]]\ndt.compatible = "qcom,sm8250"\ndevice = "pico_4"\nvariant = "second"\n',
                encoding="utf-8",
            )
            res_order = _run_steamframe_cli(
                [
                    "verify-steamos-manager-dtb",
                    "--format",
                    "json",
                    "--dtb",
                    str(dtb),
                    "--profile",
                    str(ordered),
                ]
            )
            self.assertEqual(res_order.returncode, 0, res_order.stderr)
            order_rep = json.loads(res_order.stdout)
            self.assertTrue(order_rep["matched"])
            self.assertFalse(order_rep["ambiguous_shadowing"])
            self.assertEqual(order_rep["device_model"], ["pico_4", "first"])

    def test_real_paired_cli_abl_aliases_and_strict_compatible_rules(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            alias_dts = root / "aliases.dts"
            alias_dtb = root / "aliases.dtb"
            alias_dts.write_text(
                "/dts-v1/;\n/ {\n"
                '  compatible = "pico,phoenix", "qcom,sm8250";\n'
                '  aliases { serial1 = "/soc/serial@0"; };\n'
                '  soc { serial@0 { status = "okay"; }; };\n'
                "};\n",
                encoding="utf-8",
            )
            _compile_dts_to_dtb(alias_dts, alias_dtb)

            alias_bad = root / "alias-bad.toml"
            alias_bad.write_text(
                '[[device]]\ndt.compatible = "pico,phoenix"\ndt.present = ["serial1"]\n'
                'device = "pico_4"\nvariant = "alias"\n',
                encoding="utf-8",
            )
            alias_literal = root / "alias-literal.toml"
            alias_literal.write_text(
                '[[device]]\ndt.compatible = "pico,phoenix"\ndt.present = ["aliases/serial1"]\n'
                'device = "pico_4"\nvariant = "literal"\n',
                encoding="utf-8",
            )
            self.assertEqual(
                _run_steamframe_cli(
                    [
                        "verify-steamos-manager-dtb",
                        "--dtb",
                        str(alias_dtb),
                        "--profile",
                        str(alias_bad),
                    ]
                ).returncode,
                2,
            )
            self.assertEqual(
                _run_steamframe_cli(
                    [
                        "verify-steamos-manager-dtb",
                        "--dtb",
                        str(alias_dtb),
                        "--profile",
                        str(alias_literal),
                    ]
                ).returncode,
                0,
            )

            # ABL-overwritten root compatible must NOT fall back to pico4,compatible.
            abl_dts = root / "abl.dts"
            abl_dtb = root / "abl.dtb"
            abl_dts.write_text(
                "/dts-v1/;\n/ {\n"
                '  compatible = "qcom,kona-mtp", "qcom,kona";\n'
                '  pico4,compatible = "pico,phoenix", "qcom,sm8250";\n'
                "};\n",
                encoding="utf-8",
            )
            _compile_dts_to_dtb(abl_dts, abl_dtb)
            self.assertEqual(
                _run_steamframe_cli(
                    ["verify-steamos-manager-dtb", "--dtb", str(abl_dtb)]
                ).returncode,
                2,
            )

            # Strict upstream compatible: optional single trailing NUL only, strict UTF-8.
            strings = b"compatible\x00"
            for label, raw_compat, expected_list in (
                ("no_nul", b"pico,phoenix", ["pico,phoenix"]),
                ("one_nul", b"pico,phoenix\x00", ["pico,phoenix"]),
                ("two_nuls", b"pico,phoenix\x00\x00", ["pico,phoenix", ""]),
            ):
                with self.subTest(case=label):
                    blob = _build_raw_v17_dtb(
                        _fdt_begin(b"")
                        + _fdt_prop(0, raw_compat)
                        + struct.pack(">II", FDT_END_NODE, FDT_END),
                        strings,
                    )
                    path = root / f"{label}.dtb"
                    path.write_bytes(blob)
                    rep = evaluate_profiles_against_dtb(path)
                    self.assertEqual(rep["root_compatible"], expected_list)
                    self.assertTrue(rep["matched"])

            bad_utf8 = root / "bad_utf8.dtb"
            bad_utf8.write_bytes(
                _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"pico,phoenix\x00\xff\xfe\x00")
                    + struct.pack(">II", FDT_END_NODE, FDT_END),
                    strings,
                )
            )
            res_utf8 = _run_steamframe_cli(
                ["verify-steamos-manager-dtb", "--dtb", str(bad_utf8)]
            )
            self.assertEqual(res_utf8.returncode, 1)
            self.assertIn("UTF-8", res_utf8.stderr)

    def test_real_paired_cli_rejects_overlays_malformed_and_adversarial_dtbs(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            abl_overlay = root / "abl_overlay.dtbo"
            _compile_dts_to_dtb(
                BOARD_FIXTURES / "abl_kona_mtp_overlay.dtso", abl_overlay
            )
            spoof_dtso = root / "spoof_overlay.dtso"
            spoof_dtbo = root / "spoof_overlay.dtbo"
            spoof_dtso.write_text(
                '/dts-v1/; /plugin/; / { compatible = "pico,phoenix", "qcom,sm8250"; };\n'
                '&{/} { dummy { status = "okay"; }; };\n',
                encoding="utf-8",
            )
            _compile_dts_to_dtb(spoof_dtso, spoof_dtbo)
            for overlay in (abl_overlay, spoof_dtbo):
                res = _run_steamframe_cli(
                    ["verify-steamos-manager-dtb", "--dtb", str(overlay)]
                )
                self.assertEqual(res.returncode, 1, overlay.name)
                self.assertIn("overlay", res.stderr.lower())

            strings = b"compatible\x00board-info\x00a/b\x00..\x00"
            valid_struct = (
                _fdt_begin(b"")
                + _fdt_prop(0, b"pico,phoenix\x00")
                + struct.pack(">II", FDT_END_NODE, FDT_END)
            )
            adversarial: dict[str, bytes] = {
                "trailing": _build_raw_v17_dtb(valid_struct, strings) + b"TAIL",
                "dup_prop": _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"qcom,sm8250\x00")
                    + _fdt_prop(0, b"pico,phoenix\x00")
                    + struct.pack(">II", FDT_END_NODE, FDT_END),
                    strings,
                ),
                "dup_node": _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"pico,phoenix\x00")
                    + _fdt_begin(b"child")
                    + struct.pack(">I", FDT_END_NODE)
                    + _fdt_begin(b"child")
                    + struct.pack(">III", FDT_END_NODE, FDT_END_NODE, FDT_END),
                    strings,
                ),
                "node_prop_collision": _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"pico,phoenix\x00")
                    + _fdt_prop(11, b"val\x00")
                    + _fdt_begin(b"board-info")
                    + struct.pack(">III", FDT_END_NODE, FDT_END_NODE, FDT_END),
                    strings,
                ),
                "slash_node": _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"qcom,sm8650\x00")
                    + _fdt_begin(b"board-info/board_revision")
                    + struct.pack(">III", FDT_END_NODE, FDT_END_NODE, FDT_END),
                    strings,
                ),
                "slash_prop": _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"pico,phoenix\x00")
                    + _fdt_prop(22, b"x\x00")
                    + struct.pack(">II", FDT_END_NODE, FDT_END),
                    strings,
                ),
                "dotdot_prop": _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"pico,phoenix\x00")
                    + _fdt_prop(26, b"x\x00")
                    + struct.pack(">II", FDT_END_NODE, FDT_END),
                    strings,
                ),
                "missing_end": _build_raw_v17_dtb(
                    _fdt_begin(b"")
                    + _fdt_prop(0, b"pico,phoenix\x00")
                    + struct.pack(">I", FDT_END_NODE),
                    strings,
                ),
            }
            for label, payload in adversarial.items():
                with self.subTest(case=label):
                    path = root / f"{label}.dtb"
                    path.write_bytes(payload)
                    res = _run_steamframe_cli(
                        ["verify-steamos-manager-dtb", "--dtb", str(path)]
                    )
                    self.assertEqual(
                        res.returncode, 1, f"{label}: {res.stdout} {res.stderr}"
                    )
                    with self.assertRaises(SteamosManagerError):
                        evaluate_profiles_against_dtb(path)

    def test_real_paired_cli_unsafe_inputs_unpaired_engine_and_no_path_disclosure(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            secret_dir = root / "secret-sentinel-dir"
            secret_dir.mkdir()
            valid_dtb = secret_dir / "valid.dtb"
            _compile_dts_to_dtb(BOARD_FIXTURES / "pico4_linux72_model.dts", valid_dtb)

            symlink_dtb = root / "alias.dtb"
            symlink_dtb.symlink_to(valid_dtb)
            fifo_dtb = root / "pipe.dtb"
            os.mkfifo(fifo_dtb)
            for label, target in (
                ("symlink", symlink_dtb),
                ("fifo", fifo_dtb),
                ("dir", secret_dir),
            ):
                with self.subTest(case=label):
                    res = _run_steamframe_cli(
                        ["verify-steamos-manager-dtb", "--dtb", str(target)]
                    )
                    self.assertEqual(res.returncode, 1, res.stderr)
                    with self.assertRaises(SteamosManagerError):
                        evaluate_profiles_against_dtb(target)

            # Rust refusal errors never echo caller paths.
            bad_dtb = secret_dir / "bad.dtb"
            bad_dtb.write_bytes(b"not-a-dtb")
            res_bad = _run_steamframe_cli(
                ["verify-steamos-manager-dtb", "--dtb", str(bad_dtb)]
            )
            self.assertEqual(res_bad.returncode, 1)
            self.assertNotIn("secret-sentinel-dir", res_bad.stderr)
            self.assertNotIn("Traceback", res_bad.stderr)

            # Unpaired or missing engine fails closed on both CLI and API.
            missing_engine = str(root / "missing" / "frico-rs")
            res_unpaired = _run_steamframe_cli(
                ["verify-steamos-manager-dtb", "--dtb", str(valid_dtb)],
                env_overrides={"FRICO_RS_BIN": missing_engine},
            )
            self.assertEqual(res_unpaired.returncode, 1)
            self.assertIn("engine is unavailable", res_unpaired.stderr)
            self.assertNotIn("Traceback", res_unpaired.stderr)
            with (
                mock.patch.dict(os.environ, {"FRICO_RS_BIN": missing_engine}),
                self.assertRaisesRegex(SteamosManagerError, "engine is unavailable"),
            ):
                evaluate_profiles_against_dtb(valid_dtb)

    def test_standalone_identity_match_api_and_anti_amplification(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dts = root / "standalone.dts"
            dtb = root / "standalone.dtb"
            dts.write_text(
                "/dts-v1/;\n/ {\n"
                '  model = "Standalone Fixture";\n'
                '  compatible = "pico,phoenix", "qcom,sm8250";\n'
                '  board-info { rev = "evt"; };\n'
                "};\n",
                encoding="utf-8",
            )
            _compile_dts_to_dtb(dts, dtb)
            ident = parse_fdt_devicetree_identity(dtb.read_bytes())
            self.assertEqual(ident.root_compatible, ("pico,phoenix", "qcom,sm8250"))
            self.assertEqual(ident.root_model, "Standalone Fixture")
            self.assertIn("board-info/rev", ident.present_paths)
            self.assertEqual(ident.string_properties["board-info/rev"], "evt\x00")

            prof_ok = validate_device_config_toml(
                "ok.toml",
                '[[device]]\ndmi.sys_vendor = "Pico"\ndt.compatible = "pico,phoenix"\n'
                'dt.matches = { "board-info/rev" = "evt\\u0000" }\n'
                'device = "pico_4"\nvariant = "standalone"\n',
            )
            matched = match_device_config_against_dt(
                prof_ok,
                ident.root_compatible,
                present_paths=ident.present_paths,
                dt_properties=ident.string_properties,
            )
            self.assertIsNotNone(matched)
            assert matched is not None
            self.assertEqual(matched["variant"], "standalone")

            prof_no_nul = validate_device_config_toml(
                "no-nul.toml",
                '[[device]]\ndt.compatible = "pico,phoenix"\n'
                'dt.matches = { "board-info/rev" = "evt" }\n'
                'device = "pico_4"\nvariant = "nope"\n',
            )
            self.assertIsNone(
                match_device_config_against_dt(
                    prof_no_nul,
                    ident.root_compatible,
                    present_paths=ident.present_paths,
                    dt_properties=ident.string_properties,
                )
            )
            self.assertIsNone(
                match_device_config_against_dt(
                    {"valid_schema": False}, ident.root_compatible
                )
            )

            # Deep tree with many leaf properties: match_profiles avoids path amplification,
            # while standalone identity fails closed at its bounded response budget.
            strings = bytearray(b"compatible\x00")
            prop_offsets: list[int] = []
            for idx in range(1100):
                prop_offsets.append(len(strings))
                strings.extend(f"p{idx:04d}\x00".encode("ascii"))
            st = bytearray()
            st.extend(_fdt_begin(b""))
            st.extend(_fdt_prop(0, b"pico,phoenix\x00"))
            for level in range(50):
                st.extend(
                    _fdt_begin(f"node-{level:02d}-".encode("ascii") + (b"x" * 32))
                )
            for off in prop_offsets:
                st.extend(_fdt_prop(off, b""))
            for _ in range(51):
                st.extend(struct.pack(">I", FDT_END_NODE))
            st.extend(struct.pack(">I", FDT_END))
            deep_dtb = root / "deep.dtb"
            deep_dtb.write_bytes(_build_raw_v17_dtb(bytes(st), bytes(strings)))

            rep = evaluate_profiles_against_dtb(deep_dtb)
            self.assertTrue(rep["matched"])
            self.assertEqual(rep["device_model"], ["pico_4", "phoenix"])
            with self.assertRaisesRegex(SteamosManagerError, "bounded response limit"):
                parse_fdt_devicetree_identity(deep_dtb.read_bytes())

    def test_real_paired_cli_reached_read_errors_and_short_circuit_controls(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            dts = root / "binary_props.dts"
            dtb = root / "binary_props.dtb"
            dts.write_text(
                "/dts-v1/;\n/ {\n"
                '  model = "PICO 4 Binary Control Fixture";\n'
                '  compatible = "pico,phoenix", "qcom,sm8250";\n'
                "  unrelated_bin = [ff fe];\n"
                "  board-info {\n"
                '    rev = "evt";\n'
                "    bin = [ff fe];\n"
                "  };\n"
                "};\n",
                encoding="utf-8",
            )
            _compile_dts_to_dtb(dts, dtb)

            fallback_block = (
                '\n[[device]]\ndt.compatible = "qcom,sm8250"\n'
                'device = "fallback_dev"\nvariant = "fallback"\n'
            )

            # Reached invalid UTF-8, directory node, and ENOTDIR paths must refuse
            # cleanly with a redacted message instead of falling back to later entries.
            for label, first_entry, leaked_token in (
                (
                    "invalid_utf8",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/bin" = "x" }\n'
                        'device = "pico_4"\nvariant = "first"\n'
                    ),
                    "board-info/bin",
                ),
                (
                    "directory_target",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info" = "x" }\n'
                        'device = "pico_4"\nvariant = "first"\n'
                    ),
                    "board-info",
                ),
                (
                    "notdir_in_matches",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/rev/sub" = "x" }\n'
                        'device = "pico_4"\nvariant = "first"\n'
                    ),
                    "board-info/rev/sub",
                ),
                (
                    "notdir_in_present",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.present = ["board-info/rev/sub"]\n'
                        'device = "pico_4"\nvariant = "first"\n'
                    ),
                    "board-info/rev/sub",
                ),
                (
                    "mixed_missing_and_invalid_utf8",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "a_missing" = "x", "board-info/bin" = "x" }\n'
                        'device = "pico_4"\nvariant = "first"\n'
                    ),
                    "board-info/bin",
                ),
            ):
                with self.subTest(refusal=label):
                    prof = root / f"refuse-{label}.toml"
                    prof.write_text(first_entry + fallback_block, encoding="utf-8")
                    res = _run_steamframe_cli(
                        [
                            "verify-steamos-manager-dtb",
                            "--format",
                            "json",
                            "--dtb",
                            str(dtb),
                            "--profile",
                            str(prof),
                        ]
                    )
                    self.assertEqual(res.returncode, 1, res.stdout)
                    self.assertIn("DTB property read failed", res.stderr)
                    self.assertNotIn(leaked_token, res.stderr)
                    self.assertNotIn("Traceback", res.stderr)

            # Cross-file: a reached read error in one profile refuses rather than
            # reporting a second profile as cleanly selected.
            bad_prof = root / "bad-cross.toml"
            bad_prof.write_text(
                '[[device]]\ndt.compatible = "pico,phoenix"\n'
                'dt.matches = { "board-info/bin" = "x" }\n'
                'device = "bad"\nvariant = "bad"\n',
                encoding="utf-8",
            )
            pico_prof = root / "pico-cross.toml"
            pico_prof.write_text(render_pico4_identity_profile(), encoding="utf-8")
            res_cross = _run_steamframe_cli(
                [
                    "verify-steamos-manager-dtb",
                    "--format",
                    "json",
                    "--dtb",
                    str(dtb),
                    "--profile",
                    str(bad_prof),
                    "--profile",
                    str(pico_prof),
                ]
            )
            self.assertEqual(res_cross.returncode, 1, res_cross.stdout)
            self.assertIn("DTB property read failed", res_cross.stderr)

            # Controls: unrelated binary property, missing property, valid UTF-8 mismatch,
            # stat-only dt.present on binary property, skipped compatible/present matchers,
            # and subsequent bad entries after an in-file match all work cleanly.
            for label, body, expected_model in (
                (
                    "unrelated_binary_ignored",
                    render_pico4_identity_profile(),
                    ["pico_4", "phoenix"],
                ),
                (
                    "missing_property_falls_back",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/missing" = "x", "missing/sub" = "y" }\n'
                        'device = "first"\nvariant = "first"\n' + fallback_block
                    ),
                    ["fallback_dev", "fallback"],
                ),
                (
                    "valid_utf8_mismatch_falls_back",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/rev" = "dvt\\u0000" }\n'
                        'device = "first"\nvariant = "first"\n' + fallback_block
                    ),
                    ["fallback_dev", "fallback"],
                ),
                (
                    "skipped_compatible_short_circuits",
                    (
                        '[[device]]\ndt.compatible = "qcom,other"\n'
                        'dt.present = ["board-info/rev/sub"]\n'
                        'dt.matches = { "board-info/bin" = "x" }\n'
                        'device = "other"\nvariant = "other"\n' + fallback_block
                    ),
                    ["fallback_dev", "fallback"],
                ),
                (
                    "missing_present_short_circuits_matches_and_later_present",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.present = ["nonexistent", "board-info/rev/sub"]\n'
                        'dt.matches = { "board-info/bin" = "x" }\n'
                        'device = "other"\nvariant = "other"\n' + fallback_block
                    ),
                    ["fallback_dev", "fallback"],
                ),
                (
                    "present_on_binary_and_subsequent_bad_entry_skipped_after_match",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.present = ["board-info/bin"]\n'
                        'dt.matches = { "board-info/rev" = "evt\\u0000" }\n'
                        'device = "pico_4"\nvariant = "winner"\n\n'
                        '[[device]]\ndt.compatible = "qcom,sm8250"\n'
                        'dt.matches = { "board-info" = "x", "board-info/bin" = "y" }\n'
                        'device = "after"\nvariant = "never"\n'
                    ),
                    ["pico_4", "winner"],
                ),
            ):
                with self.subTest(control=label):
                    prof = root / f"ctrl-{label}.toml"
                    prof.write_text(body, encoding="utf-8")
                    res = _run_steamframe_cli(
                        [
                            "verify-steamos-manager-dtb",
                            "--format",
                            "json",
                            "--dtb",
                            str(dtb),
                            "--profile",
                            str(prof),
                        ]
                    )
                    self.assertEqual(res.returncode, 0, res.stderr)
                    rep = json.loads(res.stdout)
                    self.assertTrue(rep["matched"])
                    self.assertEqual(rep["device_model"], expected_model)

            # Standalone match_device_config_against_dt matches paired Rust refusal/control semantics.
            ident = parse_fdt_devicetree_identity(dtb.read_bytes())
            for label, toml_text in (
                (
                    "standalone_invalid_utf8",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/bin" = "x" }\n'
                        'device = "a"\nvariant = "b"\n'
                    )
                    + fallback_block,
                ),
                (
                    "standalone_dir",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info" = "x" }\n'
                        'device = "a"\nvariant = "b"\n'
                    )
                    + fallback_block,
                ),
                (
                    "standalone_notdir",
                    (
                        '[[device]]\ndt.compatible = "pico,phoenix"\n'
                        'dt.matches = { "board-info/rev/sub" = "x" }\n'
                        'device = "a"\nvariant = "b"\n'
                    )
                    + fallback_block,
                ),
            ):
                with self.subTest(case=label):
                    parsed = validate_device_config_toml(f"{label}.toml", toml_text)
                    with self.assertRaisesRegex(
                        SteamosManagerError, "DTB property read failed"
                    ):
                        match_device_config_against_dt(
                            parsed,
                            ident.root_compatible,
                            present_paths=ident.present_paths,
                            dt_properties=ident.string_properties,
                        )

            standalone_ctrl = validate_device_config_toml(
                "ctrl.toml",
                '[[device]]\ndt.compatible = "pico,phoenix"\n'
                'dt.present = ["nonexistent"]\n'
                'dt.matches = { "board-info/bin" = "x" }\n'
                'device = "skip"\nvariant = "skip"\n' + fallback_block,
            )
            hit = match_device_config_against_dt(
                standalone_ctrl,
                ident.root_compatible,
                present_paths=ident.present_paths,
                dt_properties=ident.string_properties,
            )
            self.assertIsNotNone(hit)
            assert hit is not None
            self.assertEqual(hit["variant"], "fallback")


if __name__ == "__main__":
    unittest.main()
