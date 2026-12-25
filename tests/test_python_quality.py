# SPDX-License-Identifier: MIT
"""Focused synthetic and repository registry checks for tools/python_quality.py."""

import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import python_quality


def _config(
    *,
    targets: dict[str, str],
    groups: dict[str, dict[str, list[str]]],
    default_floor: str = "py310",
) -> dict[str, object]:
    return {
        "tool": {
            "ruff": {
                "target-version": default_floor,
                "per-file-target-version": targets,
            },
            "frico": {
                "python-quality": {
                    "groups": groups,
                }
            },
        }
    }


_REPO_ROOT = Path(__file__).resolve().parent.parent


def _pinned_ty_available() -> bool:
    if sys.implementation.name != "cpython":
        return False
    expected_python = (
        (_REPO_ROOT / ".python-version").read_text(encoding="ascii").strip()
    )
    if platform.python_version() != expected_python:
        return False
    ty_bin = shutil.which("ty")
    if ty_bin is None:
        return False
    res = subprocess.run(
        (ty_bin, "--version"), check=False, capture_output=True, text=True
    )
    return res.returncode == 0 and res.stdout.split()[:2] == ["ty", "1.5.0"]


class PythonQualityRegistryTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        root_patch = patch.object(python_quality, "ROOT", self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)

    def _write_file(self, path: str, content: str = "") -> Path:
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")
        return file

    def _registration_error(self, path: str) -> str:
        return re.escape(
            f'Set "{path}" = "py310" in [tool.ruff.per-file-target-version]'
        )

    def test_installed_cli_modules_and_scoped_floor_overrides_resolve(self) -> None:
        for path in (
            "src/frico/__init__.py",
            "src/frico/cli.py",
            "board/frico_board/a.py",
            "steamframe/src/frico_steamframe/a.py",
            "steamframe/tests/test_a.py",
            "tools/frico_dev.py",
            "tools/python_quality.py",
            "src/frico/example.pyi",
        ):
            self._write_file(path)

        cfg = _config(
            targets={
                "src/frico/__init__.py": "py310",
                "src/frico/cli.py": "py310",
                "steamframe/**/*.py": "py311",
                "tools/frico_dev.py": "py311",
                "tools/python_quality.py": "py315",
            },
            groups={
                "cli": {"include": ["src/frico/**/*.py"], "roots": ["src"]},
                "board": {"include": ["board/**/*.py"], "roots": ["board", "src"]},
                "steamframe": {
                    "include": ["steamframe/**/*.py"],
                    "roots": ["steamframe/src", "steamframe"],
                },
                "tools": {"include": ["tools/**/*.py"], "roots": ["tools", "src"]},
            },
        )
        self.assertEqual(
            python_quality.checked_files(cfg),
            {
                "board/frico_board/a.py": "3.10",
                "src/frico/__init__.py": "3.10",
                "src/frico/cli.py": "3.10",
                "steamframe/src/frico_steamframe/a.py": "3.11",
                "steamframe/tests/test_a.py": "3.11",
                "tools/frico_dev.py": "3.11",
                "tools/python_quality.py": "3.15",
            },
        )

    def test_installed_cli_guard_requires_explicit_py310_entries(self) -> None:
        self._write_file("src/frico/__init__.py")
        nested = "src/frico/nested/new.py"
        self._write_file(nested)
        groups = {"cli": {"include": ["src/frico/**/*.py"], "roots": ["src"]}}

        with self.assertRaisesRegex(
            python_quality.QualityError, self._registration_error(nested)
        ):
            python_quality.resolve_plan(
                _config(targets={"src/frico/__init__.py": "py310"}, groups=groups)
            )

        with self.assertRaisesRegex(
            python_quality.QualityError,
            self._registration_error("src/frico/__init__.py"),
        ):
            python_quality.resolve_plan(_config(targets={}, groups=groups))

        with self.assertRaisesRegex(
            python_quality.QualityError,
            self._registration_error("src/frico/__init__.py"),
        ):
            python_quality.resolve_plan(
                _config(targets={"src/frico/**/*.py": "py310"}, groups=groups)
            )

        for floor in ("py39", "py311"):
            with (
                self.subTest(floor=floor),
                self.assertRaisesRegex(
                    python_quality.QualityError, self._registration_error(nested)
                ),
            ):
                python_quality.resolve_plan(
                    _config(
                        targets={
                            "src/frico/__init__.py": "py310",
                            nested: floor,
                        },
                        groups=groups,
                    )
                )

    def test_floor_override_rejects_overlap_single_star_and_stale_rules(self) -> None:
        self._write_file("steamframe/src/a.py")
        self._write_file("steamframe/tests/test_a.py")
        groups = {
            "steamframe": {
                "include": ["steamframe/**/*.py"],
                "roots": ["steamframe/src", "steamframe"],
            }
        }

        with self.assertRaisesRegex(
            python_quality.QualityError, "Overlapping floor overrides"
        ):
            python_quality.resolve_plan(
                _config(
                    targets={
                        "steamframe/**/*.py": "py311",
                        "steamframe/tests/test_a.py": "py311",
                    },
                    groups=groups,
                )
            )

        with self.assertRaisesRegex(
            python_quality.QualityError, r'exact \.py paths or "<dir>/\*\*/\*\.py"'
        ):
            python_quality.resolve_plan(
                _config(targets={"steamframe/tests/*.py": "py311"}, groups=groups)
            )

        with self.assertRaisesRegex(
            python_quality.QualityError, "matched no maintained Python files"
        ):
            python_quality.resolve_plan(
                _config(targets={"steamframe/missing.py": "py311"}, groups=groups)
            )

    def test_discovery_ignores_caches_and_cargo_targets_without_git(self) -> None:
        self._write_file("target/src/frico_target/cli.py")
        self._write_file("tools/.support/helper.py")
        self._write_file("rust/Cargo.toml", "[package]\nname = 'demo'\n")
        self._write_file("rust/target/debug/build/out.py")
        self._write_file(
            "bringup/init/target/CACHEDIR.TAG",
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        self._write_file("bringup/init/target/gen.py")
        self._write_file(".git/hooks/check.py")
        self._write_file(".venv/lib/site.py")
        self._write_file("build/lib/copied.py")
        self._write_file("target/src/__pycache__/cached.py")
        self._write_file("frico.egg-info/pkg.py")

        self.assertEqual(
            python_quality.discover_python_files(self.root),
            ("target/src/frico_target/cli.py", "tools/.support/helper.py"),
        )

    def test_hidden_python_needs_an_explicit_group(self) -> None:
        self._write_file("tools/.support/helper.py")
        self._write_file(".automation/check.py")
        groups = {"tools": {"include": ["tools/**/*.py"], "roots": ["tools"]}}
        with self.assertRaisesRegex(
            python_quality.QualityError,
            r"Unregistered Python file.*\.automation/check\.py",
        ):
            python_quality.resolve_plan(_config(targets={}, groups=groups))
        groups["automation"] = {"include": [".automation/**/*.py"], "roots": ["."]}
        self.assertEqual(
            python_quality.resolve_plan(_config(targets={}, groups=groups)).files,
            {".automation/check.py": "3.10", "tools/.support/helper.py": "3.10"},
        )

    def test_discovery_refuses_symlinked_python_files(self) -> None:
        real = self._write_file("board/a.py")
        os.symlink(real, self.root / "board/link.py")
        with self.assertRaisesRegex(
            python_quality.QualityError, "Symlinked Python file is not allowed"
        ):
            python_quality.discover_python_files(self.root)

    def test_registry_detects_gaps_duplicates_stale_patterns_and_bad_roots(
        self,
    ) -> None:
        self._write_file("board/a.py")
        self._write_file("orphan/b.py")

        with self.assertRaisesRegex(
            python_quality.QualityError, r"Unregistered Python file\(s\).*orphan/b\.py"
        ):
            python_quality.resolve_plan(
                _config(
                    targets={},
                    groups={
                        "board": {"include": ["board/**/*.py"], "roots": ["board"]}
                    },
                )
            )

        with self.assertRaisesRegex(
            python_quality.QualityError, "matched multiple groups"
        ):
            python_quality.resolve_plan(
                _config(
                    targets={},
                    groups={
                        "a": {"include": ["board/**/*.py"], "roots": ["board"]},
                        "b": {
                            "include": ["board/a.py", "orphan/**/*.py"],
                            "roots": ["board"],
                        },
                    },
                )
            )

        with self.assertRaisesRegex(
            python_quality.QualityError, "include pattern matched no files"
        ):
            python_quality.resolve_plan(
                _config(
                    targets={},
                    groups={
                        "board": {
                            "include": ["board/**/*.py", "board/none/*.py"],
                            "roots": ["board"],
                        },
                        "orphan": {"include": ["orphan/*.py"], "roots": ["orphan"]},
                    },
                )
            )

        with self.assertRaisesRegex(
            python_quality.QualityError, "root directory does not exist"
        ):
            python_quality.resolve_plan(
                _config(
                    targets={},
                    groups={
                        "board": {"include": ["board/**/*.py"], "roots": ["missing"]},
                        "orphan": {"include": ["orphan/*.py"], "roots": ["orphan"]},
                    },
                )
            )

    def test_group_selection_and_isolated_ty_commands_preserve_order(self) -> None:
        self._write_file("tests/test_a.py")
        self._write_file("tests/test_b.py")
        self._write_file("steamframe/tests/fixtures.py")
        self._write_file("steamframe/tests/test_sf.py")
        self._write_file("vm/frico_vm/mod.py")
        self._write_file("vm/tests/test_vm.py")

        cfg = _config(
            targets={
                "tests/test_b.py": "py311",
                "steamframe/**/*.py": "py311",
            },
            groups={
                "root-tests": {"include": ["tests/**/*.py"], "roots": ["tests", "."]},
                "steamframe": {
                    "include": ["steamframe/**/*.py"],
                    "roots": ["steamframe", "steamframe/tests"],
                },
                "vm": {"include": ["vm/**/*.py"], "roots": ["vm", "vm/tests", "."]},
            },
        )
        plan = python_quality.resolve_plan(cfg)
        ty_checks = python_quality.build_ty_checks(plan, "/py/3.15")
        self.assertEqual(
            ty_checks,
            (
                (
                    "ty",
                    "check",
                    "--error-on-warning",
                    "--python",
                    "/py/3.15",
                    "--python-version",
                    "3.10",
                    "-c",
                    'environment.root = ["tests", "."]',
                    "tests/test_a.py",
                ),
                (
                    "ty",
                    "check",
                    "--error-on-warning",
                    "--python",
                    "/py/3.15",
                    "--python-version",
                    "3.11",
                    "-c",
                    'environment.root = ["tests", "."]',
                    "tests/test_b.py",
                ),
                (
                    "ty",
                    "check",
                    "--error-on-warning",
                    "--python",
                    "/py/3.15",
                    "--python-version",
                    "3.11",
                    "-c",
                    'environment.root = ["steamframe", "steamframe/tests"]',
                    "steamframe/tests/fixtures.py",
                    "steamframe/tests/test_sf.py",
                ),
                (
                    "ty",
                    "check",
                    "--error-on-warning",
                    "--python",
                    "/py/3.15",
                    "--python-version",
                    "3.10",
                    "-c",
                    'environment.root = ["vm", "vm/tests", "."]',
                    "vm/frico_vm/mod.py",
                    "vm/tests/test_vm.py",
                ),
            ),
        )

        subset = python_quality.resolve_plan(cfg, selected_groups=("steamframe",))
        self.assertEqual([group.name for group in subset.groups], ["steamframe"])
        self.assertEqual(
            set(subset.files),
            {"steamframe/tests/fixtures.py", "steamframe/tests/test_sf.py"},
        )

        with self.assertRaisesRegex(
            python_quality.QualityError, r"Unknown quality group\(s\): nope"
        ):
            python_quality.resolve_plan(cfg, selected_groups=("nope",))

    def test_isolated_ty_roots_prevent_cross_package_tests_and_fixtures_shadowing(
        self,
    ) -> None:
        if not _pinned_ty_available():
            self.skipTest("Pinned CPython 3.15.3 and ty 1.5.0 are required on PATH")

        self._write_file(
            "pyproject.toml",
            '[tool.ty.rules]\nblanket-ignore-comment = "error"\nunsound-return = "error"\n',
        )
        # Colliding `tests.fixtures` packages with incompatible return types.
        self._write_file("tests/__init__.py", "")
        self._write_file(
            "tests/fixtures.py",
            'def root_token() -> str:\n    return "root"\n',
        )
        self._write_file(
            "tests/test_root.py",
            "from tests.fixtures import root_token\n"
            "def check() -> str:\n    return root_token()\n",
        )
        self._write_file("steamframe/tests/__init__.py", "")
        self._write_file(
            "steamframe/tests/fixtures.py",
            "def sf_count() -> int:\n    return 7\n",
        )
        self._write_file(
            "steamframe/tests/test_sf.py",
            "from tests.fixtures import sf_count\n"
            "def check() -> int:\n    return sf_count()\n",
        )
        # Colliding bare `fixtures` modules with incompatible return types.
        self._write_file(
            "native/tests/fixtures.py",
            "def marker() -> bytes:\n    return b'native'\n",
        )
        self._write_file(
            "native/tests/test_native.py",
            "import fixtures\ndef check() -> bytes:\n    return fixtures.marker()\n",
        )
        self._write_file(
            "target/tests/fixtures.py",
            "def marker() -> int:\n    return 42\n",
        )
        self._write_file(
            "target/tests/test_target.py",
            "import fixtures\ndef check() -> int:\n    return fixtures.marker()\n",
        )

        # Control: a single shared root list shadows steamframe's `tests` and target's `fixtures`.
        shared = subprocess.run(
            (
                "ty",
                "check",
                "--error-on-warning",
                "--python",
                sys.executable,
                "--python-version",
                "3.11",
                "-c",
                f"environment.root = {json.dumps(['.', 'steamframe', 'native/tests', 'target/tests'])}",
                "steamframe/tests/test_sf.py",
                "target/tests/test_target.py",
            ),
            cwd=self.root,
            check=False,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(
            shared.returncode,
            0,
            "Expected shared ty roots to fail from tests/fixtures shadowing",
        )

        cfg = _config(
            targets={
                "native/**/*.py": "py311",
                "steamframe/**/*.py": "py311",
            },
            groups={
                "native": {"include": ["native/**/*.py"], "roots": ["native/tests"]},
                "root-tests": {"include": ["tests/**/*.py"], "roots": ["."]},
                "steamframe": {
                    "include": ["steamframe/**/*.py"],
                    "roots": ["steamframe"],
                },
                "target": {"include": ["target/**/*.py"], "roots": ["target/tests"]},
            },
        )
        plan = python_quality.resolve_plan(cfg)
        for cmd in python_quality.build_ty_checks(plan, sys.executable):
            result = subprocess.run(
                cmd, cwd=self.root, check=False, capture_output=True, text=True
            )
            self.assertEqual(
                result.returncode,
                0,
                f"Isolated ty command failed: {cmd}\nstdout={result.stdout}\nstderr={result.stderr}",
            )


class RepositoryConfigTests(unittest.TestCase):
    def test_repository_pyproject_covers_every_maintained_python_file(self) -> None:
        if sys.version_info < (3, 11):
            self.skipTest("stdlib tomllib requires Python 3.11+")
        config = python_quality.load_config()
        plan = python_quality.resolve_plan(config)
        self.assertGreater(len(plan.files), 0)
        self.assertGreater(len(plan.groups), 0)
        self.assertEqual(
            sum(len(group.files) for group in plan.groups), len(plan.files)
        )
        self.assertEqual(plan.files["tools/python_quality.py"], "3.15")
        self.assertEqual(plan.files["src/frico/cli.py"], "3.10")
        self.assertEqual(plan.files["tools/frico_dev.py"], "3.11")
        self.assertEqual(plan.files["bringup/image/bootimg.py"], "3.12")
        self.assertEqual(plan.files["tests/test_compat_and_cli.py"], "3.11")
        self.assertEqual(plan.files["tests/test_offline_device_cli.py"], "3.11")
