# SPDX-License-Identifier: MIT
"""Offline source-size guard tests using only disposable filesystem fixtures."""

from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path, PurePosixPath
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tools import check_source_size as checker


class SourceSizeTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def write(self, name: str, body: bytes) -> Path:
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        return path

    def run_check(self, *options: str) -> tuple[int, str, str]:
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = checker.main(("--root", str(self.root), *options))
        return code, out.getvalue(), err.getvalue()

    def test_physical_line_count_including_empty_crlf_and_unterminated(self) -> None:
        for body, expected in (
            (b"", 0),
            (b"\n", 1),
            (b"\r\n\r\nlast", 3),
            (b"first\rsecond\r", 2),
            (b"first\n\nlast", 3),
            (b"x" * 65535 + b"\r\n\n\xff", 3),
        ):
            with self.subTest(expected=expected, prefix=body[:15]):
                self.assertEqual(checker.count_lines(io.BytesIO(body)), expected)

    def test_limit_and_stable_paths_in_clean_export(self) -> None:
        self.write("limit.rs", b"\r\n" * 1199 + b"final")
        self.write("tests/b sample.py", b"\n" * 1200 + b"unterminated")
        self.write("tests/a test.rs", b"\r\n" * 1201)
        expected = (
            "tests/a test.rs: 1201 lines (limit 1200)\n"
            "tests/b sample.py: 1201 lines (limit 1200)\n"
            "Checked 3 source files: 2 over 1200 lines, 0 errors.\n"
        )
        self.assertEqual(self.run_check("--source-export"), (1, expected, ""))
        self.assertEqual(self.run_check()[0], 2)

    def test_build_languages_headers_source_templates_and_scripts(self) -> None:
        names = (
            "Makefile",
            "GNUmakefile",
            "Kbuild",
            "Kconfig.debug",
            "toolchain.mk",
            "CMakeLists.txt",
            "Dockerfile",
            ".gitignore",
            ".python-version",
            "pointer.S",
            "cpp/header.HPP",
            "test.C",
            "test.cxx",
            "main.java",
            "graphics/native/tests/render.rs",
            "xr/src/src/probe.rs",
            "xr/controllers/Cargo.toml",
            "board.dts",
            "board.dtsi",
            "board.dtso",
            "kernel.config",
            "kernel.fragment",
            "effect.vert",
            "effect.frag",
            "xr/android/probe_exports.map",
            "AndroidManifest.xml.example",
            "config/runtime.json",
            "script.sh.in",
            "typed_tool.pyw",
            "module.pyi",
            "service.service",
            "tools/run fixture",
            "tools/build",
            "tools/script.unknown",
        )
        for name in names:
            self.write(
                name,
                b"#!/bin/sh\n" + b"\n" * 1200
                if name.startswith("tools/")
                else b"\n" * 1201,
            )
        self.write("other.unknown", b"\0data\n" * 1201)
        self.write("sample.txt", b"text fixture\n" * 1201)
        code, out, err = self.run_check("--source-export")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out.splitlines()[:-1],
            [f"{name}: 1201 lines (limit 1200)" for name in sorted(names)],
        )

    def test_excludes_actual_generated_and_vendored_paths_and_build_trees(self) -> None:
        for name in (
            "build/code.cpp",
            "rust/target/local.rs",
            "bringup/init/target/local.rs",
            "graphics/src/frico_stereo_shaders.h",
            "xr/tests/fixtures/overpressure-2026.12.6/openxr_monado.json",
            "third/nested/node_modules/input.js",
        ):
            self.write(name, b"\n" * 1201)
        self.write("target/src/additive.rs", b"\n" * 1201)
        self.write("board/tests/fixtures/mock_tree/bindings.h", b"\n" * 1201)
        self.write(
            "another/frico_stereo_shaders.h",
            b"// Generated wording isn't an exemption\n" + b"\n" * 1200,
        )
        code, out, err = self.run_check("--source-export")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out.splitlines()[:-1],
            [
                "another/frico_stereo_shaders.h: 1201 lines (limit 1200)",
                "board/tests/fixtures/mock_tree/bindings.h: 1201 lines (limit 1200)",
                "target/src/additive.rs: 1201 lines (limit 1200)",
            ],
        )

    def test_git_inventory_uses_tracked_and_untracked_worktree_paths(self) -> None:
        (self.root / ".git").mkdir()
        self.write(".git/should_not_scan.rs", b"\n" * 1201)
        self.write("tracked.rs", b"\n" * 1200)
        self.write("untracked file.py", b"\n" * 1201)
        self.write("odd\nname.sh", b"\n" * 1201)
        self.write("ignored.rs", b"\n" * 1201)
        listing = (
            b"tracked.rs\0tracked.rs\0deleted.rs\0odd\nname.sh\0untracked file.py\0"
        )
        with patch.object(
            checker.subprocess,
            "run",
            return_value=subprocess.CompletedProcess((), 0, stdout=listing, stderr=b""),
        ) as run:
            code, out, err = self.run_check()
            args, kwargs = run.call_args
            self.assertTrue(
                {
                    "--cached",
                    "--others",
                    "--exclude-standard",
                    "--no-optional-locks",
                    "-z",
                }
                <= set(args[0])
            )
            self.assertEqual(kwargs["cwd"], self.root)
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out.splitlines(),
            [
                "'odd\\nname.sh': 1201 lines (limit 1200)",
                "untracked file.py: 1201 lines (limit 1200)",
                "Checked 3 source files: 2 over 1200 lines, 0 errors.",
            ],
        )
        self.assertEqual(self.run_check("--source-export")[0], 2)

    def test_git_listed_source_in_build_named_directories_is_checked(self) -> None:
        names = (
            "tools/build/parser.py",
            "tests/out/sample.rs",
            "rust/target/fixture.rs",
        )
        for name in names:
            self.write(name, b"\n" * 1201)

        code, out, err = self.run_check("--source-export")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out.splitlines()[:-1],
            [
                "tests/out/sample.rs: 1201 lines (limit 1200)",
                "tools/build/parser.py: 1201 lines (limit 1200)",
            ],
        )

        (self.root / ".git").mkdir()
        with patch.object(
            checker, "git_paths", return_value={PurePosixPath(name) for name in names}
        ):
            code, out, err = self.run_check()
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out.splitlines()[:-1],
            [f"{name}: 1201 lines (limit 1200)" for name in sorted(names)],
        )

    def test_only_the_recorded_upstream_lock_path_is_excluded(self) -> None:
        lock = "xr/driver/manifests/pico4_driver_monado_closure.json"
        controls = (
            "xr/driver/manifests/other_config.json",
            f"{lock}.py",
            "tests/pico4_driver_monado_closure.json",
        )
        for name in (lock, *controls):
            self.write(name, b"\n" * 1201)
        code, out, err = self.run_check("--source-export")
        self.assertEqual((code, err), (1, ""))
        self.assertEqual(
            out.splitlines()[:-1],
            [f"{name}: 1201 lines (limit 1200)" for name in sorted(controls)],
        )

    def test_symlink_leaf_symlink_ancestor_and_fifo_are_not_opened(self) -> None:
        self.write("real/outside.rs", b"\n" * 1201)
        (self.root / "alias").symlink_to("real", target_is_directory=True)
        (self.root / "linked.rs").symlink_to("real/outside.rs")
        os.mkfifo(self.root / "pipe.py")
        code, out, err = self.run_check("--source-export")
        self.assertEqual(code, 2)
        self.assertIn("Checked 1 source files: 1 over 1200 lines, 3 errors.", out)
        for path in ("alias", "linked.rs", "pipe.py"):
            self.assertIn(f"{path}:", err)
        (self.root / ".git").mkdir()
        with patch.object(
            checker, "git_paths", return_value={PurePosixPath("alias/outside.rs")}
        ):
            code, out, err = self.run_check()
        self.assertEqual(code, 2)
        self.assertIn("alias/outside.rs:", err)
        self.assertNotIn("1201 lines", out)

    def test_git_failure_does_not_silently_use_export_inventory(self) -> None:
        (self.root / ".git").mkdir()
        self.write("small.c", b"int zero;\n")
        with patch.object(
            checker.subprocess,
            "run",
            side_effect=subprocess.CalledProcessError(
                128, "git", stderr=b"cannot read index"
            ),
        ):
            code, out, err = self.run_check()
        self.assertEqual((code, out), (2, ""))
        self.assertIn("Git listing failed (128): cannot read index", err)

    @unittest.skipUnless(shutil.which("make"), "GNU Make is required for this test")
    def test_make_test_targets_share_the_source_size_prerequisite(self) -> None:
        shutil.copyfile(checker.ROOT / "Makefile", self.root / "Makefile")
        (self.root / "tools").mkdir()
        shutil.copyfile(
            Path(checker.__file__), self.root / "tools/check_source_size.py"
        )
        sentinel = self.write("xr/controllers/tests/fixture.rs", b"\n" * 1200 + b"last")
        env = os.environ.copy()
        for name in ("GNUMAKEFLAGS", "MAKEFLAGS", "MFLAGS"):
            env.pop(name, None)
        command = (
            "make",
            "--no-print-directory",
            f"PYTHON={shlex.quote(sys.executable)}",
            "SOURCE_EXPORT=1",
        )
        failed = subprocess.run(
            (*command, "-j2", "test", "test-root"),
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(failed.returncode, 2, failed.stderr)
        self.assertEqual(
            failed.stdout.count("xr/controllers/tests/fixture.rs: 1201 lines"),
            1,
        )
        self.assertIn("[Makefile:", failed.stderr)
        self.assertIn("check-source-size]", failed.stderr)
        self.assertNotIn("frico_dev.py", failed.stderr)

        sentinel.write_bytes(b"\n" * 1199 + b"last")
        passed = subprocess.run(
            (*command, "check-source-size"),
            cwd=self.root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(passed.returncode, 0, passed.stderr)
        self.assertIn("0 over 1200 lines, 0 errors.", passed.stdout)


if __name__ == "__main__":
    unittest.main()
