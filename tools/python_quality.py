# SPDX-License-Identifier: MIT
"""Run the opt-in Python quality checks with already provisioned tools."""

from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import cast

ROOT = Path(__file__).resolve().parent.parent


class QualityError(ValueError):
    """The pinned quality environment could not be verified."""


def table(value: object) -> dict[str, object]:
    if not isinstance(value, dict):
        raise QualityError("Expected a table in the project tooling configuration.")
    # TOML table keys are strings; values are narrowed at their use sites.
    return cast("dict[str, object]", value)


def load_config() -> dict[str, object]:
    import tomllib

    with (ROOT / "pyproject.toml").open("rb") as source:
        config: dict[str, object] = tomllib.load(source)
    return config


def tool_pins(config: dict[str, object]) -> dict[str, str]:
    uv_pin = table(table(config.get("tool")).get("uv")).get("required-version")
    group = table(config.get("dependency-groups")).get("quality")
    if not isinstance(uv_pin, str) or not isinstance(group, list):
        raise QualityError("Expected an exact uv pin and a quality dependency group.")

    pins: dict[str, str] = {}
    for requirement in ("uv" + uv_pin, *cast("list[object]", group)):
        if not isinstance(requirement, str):
            raise QualityError("Expected a version requirement for each quality tool.")
        name, _, version = requirement.partition("==")
        if name in pins or re.fullmatch(r"\d+\.\d+\.\d+", version) is None:
            raise QualityError("Quality tools require unique exact version pins.")
        pins[name] = version
    if pins.keys() != {"uv", "ruff", "ty"}:
        raise QualityError("Expected exact pins for uv, Ruff, and ty.")
    return pins


def checked_files(config: dict[str, object]) -> dict[str, str]:
    """Map each enforced file to its Python floor from Ruff's per-file targets."""
    ruff = table(table(config.get("tool")).get("ruff"))
    targets = table(ruff.get("per-file-target-version"))
    for module in sorted((ROOT / "src/frico").rglob("*.py")):
        if not module.is_file():
            continue
        path = module.relative_to(ROOT).as_posix()
        if targets.get(path) != "py310":
            raise QualityError(
                f'Set "{path}" = "py310" in [tool.ruff.per-file-target-version] '
                "to register this installed Python 3.10 module."
            )

    files: dict[str, str] = {}
    for path, target in targets.items():
        match = re.fullmatch(r"py3(\d+)", target) if isinstance(target, str) else None
        if match is None or not (ROOT / path).is_file():
            raise QualityError(f"Expected an existing file and pyXY target: {path}")
        files[path] = f"3.{match[1]}"
    if not files:
        raise QualityError("Expected at least one enforced file.")
    return files


def check_tool(command: str, expected: str) -> None:
    try:
        result = subprocess.run(
            (command, "--version"), cwd=ROOT, check=True, capture_output=True, text=True
        )
    except FileNotFoundError as exc:
        raise QualityError(f"{command} {expected} is required on PATH.") from exc
    if result.stdout.split()[:2] != [command, expected]:
        raise QualityError(f"Expected {command} {expected} on PATH.")


def main() -> int:
    try:
        expected_python = (ROOT / ".python-version").read_text(encoding="ascii").strip()
        if (
            sys.implementation.name != "cpython"
            or platform.python_version() != expected_python
        ):
            raise QualityError(
                f"CPython {expected_python} is required for the quality checks."
            )
        config = load_config()
        files = checked_files(config)
        for command, expected in tool_pins(config).items():
            check_tool(command, expected)

        checks: list[tuple[str, ...]] = [
            (
                "uv",
                "lock",
                "--check",
                "--offline",
                "--no-python-downloads",
                "--no-cache",
                "--python",
                sys.executable,
            ),
            ("ruff", "check", "--no-fix", "--no-cache", *files),
            ("ruff", "format", "--check", "--no-cache", *files),
        ]
        for version in sorted(set(files.values())):
            checks.append(
                (
                    "ty",
                    "check",
                    "--error-on-warning",
                    "--python",
                    sys.executable,
                    "--python-version",
                    version,
                    *(path for path, floor in files.items() if floor == version),
                )
            )
        for check in checks:
            subprocess.run(check, cwd=ROOT, check=True)
    except subprocess.CalledProcessError as exc:
        return exc.returncode if exc.returncode > 0 else 1
    except (OSError, ValueError) as exc:
        print(f"python-quality: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
