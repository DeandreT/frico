# SPDX-License-Identifier: MIT
"""Synthetic coverage checks for the installed Python package registry."""

from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tools import python_quality


class PythonQualityCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        root_patch = patch.object(python_quality, "ROOT", self.root)
        root_patch.start()
        self.addCleanup(root_patch.stop)

    def _write_file(self, path: str) -> None:
        file = self.root / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.touch()

    def _checked(self, targets: dict[str, str]) -> dict[str, str]:
        return python_quality.checked_files(
            {"tool": {"ruff": {"per-file-target-version": targets}}}
        )

    def _registration_error(self, path: str) -> str:
        return re.escape(
            f'Set "{path}" = "py310" in [tool.ruff.per-file-target-version]'
        )

    def test_registered_modules_and_other_tool_floors_are_accepted(self) -> None:
        targets = {"src/frico/__init__.py": "py310", "tools/other.py": "py315"}
        for path in (*targets, "tests/unenrolled.py", "src/frico/example.pyi"):
            self._write_file(path)
        self.assertEqual(
            self._checked(targets),
            {"src/frico/__init__.py": "3.10", "tools/other.py": "3.15"},
        )

    def test_new_nested_module_requires_explicit_registration(self) -> None:
        self._write_file("src/frico/__init__.py")
        path = "src/frico/nested/new.py"
        self._write_file(path)
        with self.assertRaisesRegex(
            python_quality.QualityError, self._registration_error(path)
        ):
            self._checked({"src/frico/__init__.py": "py310"})

    def test_omitted_module_is_reported_even_with_an_empty_registry(self) -> None:
        path = "src/frico/cli.py"
        self._write_file(path)
        with self.assertRaisesRegex(
            python_quality.QualityError, self._registration_error(path)
        ):
            self._checked({})

    def test_installed_module_rejects_incompatible_floors(self) -> None:
        path = "src/frico/cli.py"
        self._write_file(path)
        for floor in ("py39", "py311"):
            with (
                self.subTest(floor=floor),
                self.assertRaisesRegex(
                    python_quality.QualityError, self._registration_error(path)
                ),
            ):
                self._checked({path: floor})
