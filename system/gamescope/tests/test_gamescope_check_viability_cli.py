# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Deandre Thomas and Frico contributors
"""Offline CLI tests for ``frico_system_gamescope check-viability``."""

from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager, redirect_stderr, redirect_stdout
import io
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from typing import Any
import unittest
from unittest import mock

from frico_system_gamescope._imports import import_frico_system_base, repo_root
from frico_system_gamescope.cli import main as cli_main


def _make_elf64(
    *,
    interp: str | None = None,
    needed: tuple[str, ...] = (),
    e_machine: int = 183,
    load_vaddr: int = 0x400000,
    load_align: int = 4096,
) -> bytes:
    """Build a minimal little-endian ELF64 binary with PT_LOAD, optional PT_INTERP, and DT_NEEDED."""
    buf = bytearray(0x0600)
    phdrs: list[bytes] = [
        struct.pack(
            "<IIQQQQQQ",
            1,  # PT_LOAD
            5,  # PF_R | PF_X
            0,
            load_vaddr,
            load_vaddr,
            0x0600,
            0x0600,
            load_align,
        )
    ]
    if interp is not None:
        interp_bytes = interp.encode("utf-8") + b"\x00"
        buf[0x0100 : 0x0100 + len(interp_bytes)] = interp_bytes
        phdrs.append(
            struct.pack(
                "<IIQQQQQQ",
                3,  # PT_INTERP
                4,  # PF_R
                0x0100,
                0x400100,
                0x400100,
                len(interp_bytes),
                len(interp_bytes),
                1,
            )
        )

    dynstr = bytearray(b"\x00")
    dyn_entries = bytearray()
    for soname in needed:
        offset = len(dynstr)
        dynstr.extend(soname.encode("utf-8") + b"\x00")
        dyn_entries.extend(struct.pack("<qQ", 1, offset))
    dyn_entries.extend(struct.pack("<qQ", 0, 0))
    buf[0x0200 : 0x0200 + len(dynstr)] = dynstr
    buf[0x0300 : 0x0300 + len(dyn_entries)] = dyn_entries

    shstr = b"\x00.dynstr\x00.dynamic\x00.shstrtab\x00"
    buf[0x0480 : 0x0480 + len(shstr)] = shstr
    shdrs = [
        struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        struct.pack("<IIQQQQIIQQ", 1, 3, 2, 0, 0x0200, len(dynstr), 0, 0, 1, 0),
        struct.pack("<IIQQQQIIQQ", 9, 6, 3, 0, 0x0300, len(dyn_entries), 1, 0, 8, 16),
        struct.pack("<IIQQQQIIQQ", 18, 3, 0, 0, 0x0480, len(shstr), 0, 0, 1, 0),
    ]
    for index, phdr in enumerate(phdrs):
        buf[0x0040 + index * 56 : 0x0040 + (index + 1) * 56] = phdr
    for index, shdr in enumerate(shdrs):
        buf[0x0500 + index * 64 : 0x0500 + (index + 1) * 64] = shdr

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        3,  # ET_DYN
        e_machine,
        1,
        0,
        0x0040,
        0x0500,
        0,
        64,
        56,
        len(phdrs),
        64,
        len(shdrs),
        3,
    )
    buf[0:64] = ehdr
    return bytes(buf)


class TestGamescopeCheckViabilityCli(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="frico-gs-viab-cli-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        os.chmod(self.root, 0o700)

    def _make_passing_trees(self, name: str) -> tuple[Path, Path, Path]:
        base = self.root / f"{name}-base"
        gs = self.root / f"{name}-gamescope"
        target = self.root / f"{name}-target"
        for directory in (
            base / "usr/lib",
            base / "usr/bin",
            gs / "usr/bin",
            target / "usr/bin",
        ):
            directory.mkdir(parents=True)
        os.symlink("usr/lib", base / "lib")
        os.symlink("usr/bin", base / "bin")
        (base / "usr/lib/ld-linux-aarch64.so.1").write_bytes(_make_elf64())
        (base / "usr/lib/libc.so.6").write_bytes(_make_elf64())
        (base / "usr/bin/sh").write_bytes(
            _make_elf64(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        )
        (base / "usr/bin/env").write_bytes(
            _make_elf64(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        )
        (gs / "usr/bin/gamescope").write_bytes(
            _make_elf64(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        )
        (gs / "usr/bin/gs-helper").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
        return base, gs, target

    def _run_inproc(
        self,
        base: Path,
        gs: Path,
        target: Path | None = None,
        *,
        fmt: str = "text",
    ) -> tuple[int, str, str]:
        argv = [
            "check-viability",
            "--base-dir",
            str(base),
            "--gamescope-overlay-dir",
            str(gs),
            "--format",
            fmt,
        ]
        if target is not None:
            argv.extend(["--target-overlay-dir", str(target)])
        stdout = io.StringIO()
        stderr = io.StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            code = cli_main(argv)
        return code, stdout.getvalue(), stderr.getvalue()

    def _run_subprocess(
        self,
        base: Path,
        gs: Path,
        target: Path | None = None,
        *,
        fmt: str = "text",
        frico_rs_bin: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        argv = [
            sys.executable,
            "-m",
            "frico_system_gamescope",
            "check-viability",
            "--base-dir",
            str(base),
            "--gamescope-overlay-dir",
            str(gs),
            "--format",
            fmt,
        ]
        if target is not None:
            argv.extend(["--target-overlay-dir", str(target)])
        env = dict(os.environ)
        env["PYTHONPATH"] = str(repo_root() / "system" / "gamescope" / "src")
        if frico_rs_bin is not None:
            env["FRICO_RS_BIN"] = frico_rs_bin
        return subprocess.run(
            argv,
            cwd=repo_root(),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    @contextmanager
    def _broken_engine(self, name: str = "bad-frico-rs") -> Generator[Path, None, None]:
        stub = self.root / name
        stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        os.chmod(stub, 0o700)
        with mock.patch.dict(os.environ, {"FRICO_RS_BIN": str(stub)}):
            yield stub

    def test_passing_base_and_target_text_and_json_preserve_schema(self) -> None:
        base, gs, target = self._make_passing_trees("passing")
        (target / "usr/bin/target-tool").write_bytes(
            _make_elf64(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        )
        (target / "usr/bin/target-script").write_text(
            "#!/usr/bin/env sh\necho ok\n", encoding="utf-8"
        )

        # Base + Gamescope only (no target overlay)
        rc, out, err = self._run_inproc(base, gs, fmt="text")
        self.assertEqual(rc, 0)
        self.assertEqual(err, "")
        self.assertIn("Composed Base+Gamescope ELFs: 5/5 viable; scripts: 1/1", out)
        self.assertNotIn("Target ELFs:", out)
        self.assertIn("Missing SONAMEs: []", out)
        self.assertIn("Missing interpreters: []", out)
        self.assertIn("boot_ready: False", out)

        rc_json, out_json, err_json = self._run_inproc(base, gs, fmt="json")
        self.assertEqual(rc_json, 0)
        self.assertEqual(err_json, "")
        payload: dict[str, Any] = json.loads(out_json)
        self.assertEqual(payload["schema_version"], 1)
        self.assertIsNone(payload["target_summary"])
        self.assertEqual(payload["missing_sonames"], {})
        self.assertEqual(payload["missing_interpreters"], {})
        self.assertFalse(payload["boot_ready"])
        self.assertTrue(payload["gamescope_layer_included"])
        self.assertIn("elf_details", payload)
        self.assertIn("script_details", payload)
        self.assertIn("note", payload)

        # Base + Gamescope + target overlay
        rc_t, out_t, err_t = self._run_inproc(base, gs, target, fmt="text")
        self.assertEqual(rc_t, 0)
        self.assertEqual(err_t, "")
        self.assertIn("Composed Base+Gamescope ELFs: 5/5 viable; scripts: 1/1", out_t)
        self.assertIn("Target ELFs: 1/1 viable; scripts: 1/1", out_t)
        self.assertIn("Missing SONAMEs: []", out_t)
        self.assertIn("Missing interpreters: []", out_t)

        rc_tj, out_tj, err_tj = self._run_inproc(base, gs, target, fmt="json")
        self.assertEqual(rc_tj, 0)
        self.assertEqual(err_tj, "")
        t_payload: dict[str, Any] = json.loads(out_tj)
        self.assertEqual(t_payload["target_summary"]["elf_total"], 1)
        self.assertEqual(t_payload["target_summary"]["elf_viable"], 1)
        self.assertEqual(t_payload["target_summary"]["script_total"], 1)
        self.assertEqual(t_payload["target_summary"]["script_interpreter_present"], 1)
        self.assertFalse(t_payload["boot_ready"])

        # Legitimate config-only target overlay with zero ELFs and zero scripts
        cfg_only = self.root / "config-only-target"
        (cfg_only / "etc").mkdir(parents=True)
        (cfg_only / "etc/config.json").write_text("{}\n", encoding="utf-8")
        rc_cfg, out_cfg, err_cfg = self._run_inproc(base, gs, cfg_only, fmt="text")
        self.assertEqual(rc_cfg, 0)
        self.assertEqual(err_cfg, "")
        self.assertIn("Target ELFs: 0/0 viable; scripts: 0/0", out_cfg)

    def test_failing_composed_base_nonviable_cases_return_1(self) -> None:
        cases: list[tuple[str, str, bytes | str, str]] = [
            (
                "missing-pt-interp",
                "usr/bin/bad-interp",
                _make_elf64(interp="/lib/missing-ld.so.1", needed=("libc.so.6",)),
                "Missing interpreters: ['/lib/missing-ld.so.1']",
            ),
            (
                "bad-page-4k",
                "usr/bin/bad-page",
                _make_elf64(
                    interp="/lib/ld-linux-aarch64.so.1",
                    needed=("libc.so.6",),
                    load_vaddr=0x400100,
                ),
                "Composed Base+Gamescope ELFs: 5/6 viable;",
            ),
            (
                "wrong-abi-x86",
                "usr/bin/x86-tool",
                _make_elf64(
                    interp="/lib/ld-linux-aarch64.so.1",
                    needed=("libc.so.6",),
                    e_machine=62,
                ),
                "Composed Base+Gamescope ELFs: 5/6 viable;",
            ),
            (
                "corrupt-elf-parse-error",
                "usr/bin/corrupt-elf",
                b"\x7fELF\x02\x01\x01" + b"\x00" * 5,
                "Composed Base+Gamescope ELFs: 5/6 viable;",
            ),
            (
                "missing-soname",
                "usr/bin/missing-lib",
                _make_elf64(
                    interp="/lib/ld-linux-aarch64.so.1", needed=("libmissing.so.1",)
                ),
                "Missing SONAMEs: ['libmissing.so.1']",
            ),
            (
                "missing-script-interpreter",
                "usr/bin/missing-py",
                "#!/usr/bin/env python3\nprint(1)\n",
                "Missing interpreters: ['python3']",
            ),
        ]
        for label, relpath, content, expected_text in cases:
            with self.subTest(case=label):
                base, gs, _ = self._make_passing_trees(f"base-{label}")
                dest = gs / relpath
                if isinstance(content, bytes):
                    dest.write_bytes(content)
                else:
                    dest.write_text(content, encoding="utf-8")

                rc, out, err = self._run_inproc(base, gs, fmt="text")
                self.assertEqual(rc, 1)
                self.assertEqual(err, "")
                self.assertIn(expected_text, out)

                rc_j, out_j, err_j = self._run_inproc(base, gs, fmt="json")
                self.assertEqual(rc_j, 1)
                self.assertEqual(err_j, "")
                doc: dict[str, Any] = json.loads(out_j)
                self.assertFalse(doc["boot_ready"])

    def test_failing_supplied_target_cases_return_1_and_surface_target_summary(
        self,
    ) -> None:
        cases: list[tuple[str, str, bytes | str, str]] = [
            (
                "target-missing-interp",
                "usr/bin/tgt-interp",
                _make_elf64(
                    interp="/lib/missing-target-ld.so.1", needed=("libc.so.6",)
                ),
                "Missing interpreters: ['/lib/missing-target-ld.so.1']",
            ),
            (
                "target-bad-page-4k",
                "usr/bin/tgt-page",
                _make_elf64(
                    interp="/lib/ld-linux-aarch64.so.1",
                    needed=("libc.so.6",),
                    load_vaddr=0x400200,
                ),
                "Target ELFs: 0/1 viable; scripts: 0/0",
            ),
            (
                "target-parse-error",
                "usr/bin/tgt-corrupt",
                b"\x7fELF\x02\x01\x01" + b"\x00" * 5,
                "Target ELFs: 0/1 viable; scripts: 0/0",
            ),
            (
                "target-missing-soname",
                "usr/bin/tgt-soname",
                _make_elf64(
                    interp="/lib/ld-linux-aarch64.so.1", needed=("libtarget.so.1",)
                ),
                "Missing SONAMEs: ['libtarget.so.1']",
            ),
            (
                "target-missing-script",
                "usr/bin/tgt-script",
                "#!/usr/bin/env python3\nprint(1)\n",
                "Missing interpreters: ['python3']",
            ),
        ]
        for label, relpath, content, expected_text in cases:
            with self.subTest(case=label):
                base, gs, target = self._make_passing_trees(f"tgt-{label}")
                dest = target / relpath
                if isinstance(content, bytes):
                    dest.write_bytes(content)
                else:
                    dest.write_text(content, encoding="utf-8")

                rc, out, err = self._run_inproc(base, gs, target, fmt="text")
                self.assertEqual(rc, 1)
                self.assertEqual(err, "")
                self.assertIn("Target ELFs:", out)
                self.assertIn(expected_text, out)

                rc_j, out_j, err_j = self._run_inproc(base, gs, target, fmt="json")
                self.assertEqual(rc_j, 1)
                self.assertEqual(err_j, "")
                doc: dict[str, Any] = json.loads(out_j)
                self.assertIsNotNone(doc["target_summary"])
                self.assertFalse(doc["boot_ready"])

    def test_input_and_paired_engine_errors_return_2_without_traceback(self) -> None:
        base, gs, target = self._make_passing_trees("errors")

        # Missing input directory
        rc_missing, out_missing, err_missing = self._run_inproc(
            self.root / "missing-base", gs
        )
        self.assertEqual(rc_missing, 2)
        self.assertEqual(out_missing, "")
        self.assertTrue(err_missing.startswith("error:"))
        self.assertNotIn("Traceback", err_missing)

        # Broken paired frico-rs binary triggers BaseVerifyError in check_merged_viability
        with self._broken_engine():
            rc_eng, out_eng, err_eng = self._run_inproc(base, gs, target)
        self.assertEqual(rc_eng, 2)
        self.assertEqual(out_eng, "")
        self.assertIn("error:", err_eng)
        self.assertNotIn("Traceback", err_eng)

        # Direct BaseVerifyError at the command boundary also exits 2 cleanly
        base_mod = import_frico_system_base()
        with mock.patch(
            "frico_system_gamescope.cli.check_composed_viability",
            side_effect=base_mod.BaseVerifyError("synthetic base verify failure"),
        ):
            rc_bv, out_bv, err_bv = self._run_inproc(base, gs)
        self.assertEqual(rc_bv, 2)
        self.assertEqual(out_bv, "")
        self.assertEqual(err_bv.strip(), "error: synthetic base verify failure")

    def test_public_cli_subprocess_passing_failing_and_missing_engine(self) -> None:
        base, gs, target = self._make_passing_trees("subproc")
        (target / "usr/bin/target-ok").write_bytes(
            _make_elf64(interp="/lib/ld-linux-aarch64.so.1", needed=("libc.so.6",))
        )

        # Passing JSON & text via real `python -m frico_system_gamescope check-viability`
        ok_json = self._run_subprocess(base, gs, target, fmt="json")
        self.assertEqual(ok_json.returncode, 0, ok_json.stderr)
        self.assertEqual(ok_json.stderr, "")
        doc: dict[str, Any] = json.loads(ok_json.stdout)
        self.assertFalse(doc["boot_ready"])
        self.assertTrue(doc["gamescope_layer_included"])
        self.assertEqual(doc["target_summary"]["elf_viable"], 1)

        # Failing non-SONAME case (bad 4K page in base + missing script interpreter in target)
        (gs / "usr/bin/bad-page").write_bytes(
            _make_elf64(
                interp="/lib/ld-linux-aarch64.so.1",
                needed=("libc.so.6",),
                load_vaddr=0x400100,
            )
        )
        (target / "usr/bin/missing-py").write_text(
            "#!/usr/bin/env python3\nprint(1)\n", encoding="utf-8"
        )
        fail_text = self._run_subprocess(base, gs, target, fmt="text")
        self.assertEqual(fail_text.returncode, 1, fail_text.stderr)
        self.assertEqual(fail_text.stderr, "")
        self.assertIn(
            "Composed Base+Gamescope ELFs: 5/6 viable; scripts: 1/1", fail_text.stdout
        )
        self.assertIn("Target ELFs: 1/1 viable; scripts: 0/1", fail_text.stdout)
        self.assertIn("Missing SONAMEs: []", fail_text.stdout)
        self.assertIn("Missing interpreters: ['python3']", fail_text.stdout)

        # Missing/broken paired Rust engine exits 2 with clean error line and no traceback
        bad_engine = self.root / "broken-frico-rs"
        bad_engine.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        os.chmod(bad_engine, 0o700)
        err_proc = self._run_subprocess(base, gs, target, frico_rs_bin=str(bad_engine))
        self.assertEqual(err_proc.returncode, 2)
        self.assertEqual(err_proc.stdout, "")
        self.assertTrue(err_proc.stderr.startswith("error:"))
        self.assertNotIn("Traceback", err_proc.stderr)


if __name__ == "__main__":
    unittest.main()
