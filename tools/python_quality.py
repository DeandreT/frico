# SPDX-License-Identifier: MIT
"""Run the opt-in Python quality checks with already provisioned tools."""

import argparse
from dataclasses import dataclass
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
from typing import cast

ROOT = Path(__file__).resolve().parent.parent

_IGNORED_DIRS = frozenset(
    {
        ".eggs",
        ".git",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        ".venv",
        "__pycache__",
        "build",
        "dist",
        "node_modules",
        "venv",
    }
)
_SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_GLOB_SEGMENT_RE = re.compile(r"^[A-Za-z0-9._*-]+$")
_FLOOR_RE = re.compile(r"^py3(\d+)$")
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")


class QualityError(ValueError):
    """The pinned quality environment or registry could not be verified."""


@dataclass(frozen=True)
class QualityGroup:
    """A disjoint group of maintained Python files with isolated ty roots."""

    name: str
    roots: tuple[str, ...]
    files: tuple[str, ...]


@dataclass(frozen=True)
class QualityPlan:
    """Resolved file floors and per-group ty execution plan."""

    files: dict[str, str]
    groups: tuple[QualityGroup, ...]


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


def _string_list(value: object, label: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise QualityError(f"Expected a non-empty list of strings for {label}.")
    items: list[str] = []
    for entry in cast("list[object]", value):
        if not isinstance(entry, str) or not entry:
            raise QualityError(f"Expected non-empty string entries in {label}.")
        items.append(entry)
    return tuple(items)


def _parse_floor(value: object, label: str) -> str:
    match = _FLOOR_RE.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise QualityError(f"Expected a py3X Python floor for {label}.")
    return f"3.{match[1]}"


def _version_key(floor: str) -> tuple[int, int]:
    major, _, minor = floor.partition(".")
    return (int(major), int(minor))


def _validate_relative_segments(
    segments: list[str], *, allow_star: bool, label: str
) -> None:
    pattern = _GLOB_SEGMENT_RE if allow_star else _SAFE_SEGMENT_RE
    for segment in segments:
        if (
            not segment
            or segment in {".", ".."}
            or pattern.fullmatch(segment) is None
            or "**" in segment
        ):
            raise QualityError(f"Invalid relative path pattern for {label}: {segment}")


def _compile_floor_pattern(pattern: str) -> re.Pattern[str]:
    """Compile a Ruff per-file-target-version pattern with Ruff-identical semantics.

    Only exact relative .py paths and recursive ``<dir>/**/*.py`` subtrees are
    permitted so Ruff's globset matcher and this checker cannot diverge on ``*``.
    """
    if pattern.endswith("/**/*.py"):
        prefix = pattern[: -len("/**/*.py")]
        segments = prefix.split("/")
        _validate_relative_segments(segments, allow_star=False, label=pattern)
        escaped = "/".join(re.escape(part) for part in segments)
        return re.compile(rf"^{escaped}/(?:[^/]+/)*[^/]+\.py$")
    if not pattern.endswith(".py") or any(ch in pattern for ch in "*?["):
        raise QualityError(
            "Floor overrides in [tool.ruff.per-file-target-version] must be "
            f'exact .py paths or "<dir>/**/*.py" globs: {pattern}'
        )
    segments = pattern.split("/")
    _validate_relative_segments(segments, allow_star=False, label=pattern)
    return re.compile(rf"^{re.escape(pattern)}$")


def _compile_group_pattern(pattern: str, group: str) -> re.Pattern[str]:
    """Compile a segment-aware relative .py glob pattern for a quality group."""
    if not pattern.endswith(".py") or any(ch in pattern for ch in "?["):
        raise QualityError(f"Group {group!r} include must match .py paths: {pattern}")
    parts = pattern.split("/")
    regex_parts: list[str] = []
    for index, segment in enumerate(parts):
        if segment == "**":
            if index == len(parts) - 1:
                raise QualityError(
                    f"Group {group!r} include cannot end with '**': {pattern}"
                )
            regex_parts.append("(?:[^/]+/)*")
            continue
        _validate_relative_segments([segment], allow_star=True, label=pattern)
        piece = "[^/]*".join(re.escape(tok) for tok in segment.split("*"))
        suffix = "/" if index < len(parts) - 1 else ""
        regex_parts.append(piece + suffix)
    return re.compile("^" + "".join(regex_parts) + "$")


def _validate_root_dir(raw: str, group: str) -> str:
    if raw == ".":
        candidate = ROOT
    else:
        segments = raw.split("/")
        _validate_relative_segments(segments, allow_star=False, label=f"group {group}")
        candidate = ROOT / raw
    if not candidate.is_dir():
        raise QualityError(f"Group {group!r} root directory does not exist: {raw}")
    resolved_root = ROOT.resolve()
    resolved_candidate = candidate.resolve()
    if resolved_candidate != resolved_root and not resolved_candidate.is_relative_to(
        resolved_root
    ):
        raise QualityError(f"Group {group!r} root escapes repository: {raw}")
    return raw


def _is_ignored_dir(parent: Path, name: str) -> bool:
    if name in _IGNORED_DIRS or name.endswith(".egg-info"):
        return True
    path = parent / name
    if path.is_symlink():
        return True
    return name == "target" and (
        (parent / "Cargo.toml").is_file() or (path / "CACHEDIR.TAG").is_file()
    )


def discover_python_files(root: Path) -> tuple[str, ...]:
    """Walk maintained Python files without .git, avoiding caches and build trees."""

    def fail_scan(error: OSError) -> None:
        raise error

    discovered: list[str] = []
    for current, dirnames, filenames in os.walk(root, onerror=fail_scan):
        current_path = Path(current)
        dirnames[:] = sorted(
            name for name in dirnames if not _is_ignored_dir(current_path, name)
        )
        for filename in sorted(filenames):
            if not filename.endswith(".py"):
                continue
            file_path = current_path / filename
            rel = file_path.relative_to(root).as_posix()
            if file_path.is_symlink():
                raise QualityError(f"Symlinked Python file is not allowed: {rel}")
            if file_path.is_file():
                discovered.append(rel)
    return tuple(sorted(discovered))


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
        if name in pins or _VERSION_RE.fullmatch(version) is None:
            raise QualityError("Quality tools require unique exact version pins.")
        pins[name] = version
    if pins.keys() != {"uv", "ruff", "ty"}:
        raise QualityError("Expected exact pins for uv, Ruff, and ty.")
    return pins


def resolve_plan(
    config: dict[str, object], *, selected_groups: tuple[str, ...] = ()
) -> QualityPlan:
    """Validate floors, installed CLI registrations, and disjoint ty root groups."""
    tool_cfg = table(config.get("tool"))
    ruff = table(tool_cfg.get("ruff"))
    default_floor = _parse_floor(
        ruff.get("target-version"), "[tool.ruff].target-version"
    )
    targets = table(ruff.get("per-file-target-version"))

    frico_cfg = table(tool_cfg.get("frico"))
    quality_cfg = table(frico_cfg.get("python-quality"))
    raw_groups = table(quality_cfg.get("groups"))
    if not raw_groups:
        raise QualityError(
            "Expected at least one group in [tool.frico.python-quality.groups]."
        )

    discovered = discover_python_files(ROOT)
    if not discovered:
        raise QualityError("Expected at least one maintained Python file.")

    for path in discovered:
        if path.startswith("src/frico/") and targets.get(path) != "py310":
            raise QualityError(
                f'Set "{path}" = "py310" in [tool.ruff.per-file-target-version] '
                "to register this installed Python 3.10 module."
            )

    override_owner: dict[str, str] = {}
    floors: dict[str, str] = {path: default_floor for path in discovered}
    for pattern, raw_target in targets.items():
        floor = _parse_floor(
            raw_target, f"[tool.ruff.per-file-target-version].{pattern}"
        )
        compiled = _compile_floor_pattern(pattern)
        matched = [path for path in discovered if compiled.match(path) is not None]
        if not matched:
            raise QualityError(
                "Floor override in [tool.ruff.per-file-target-version] "
                f"matched no maintained Python files: {pattern}"
            )
        for path in matched:
            previous = override_owner.get(path)
            if previous is not None:
                raise QualityError(
                    f"Overlapping floor overrides for {path}: {previous}, {pattern}"
                )
            override_owner[path] = pattern
            floors[path] = floor

    file_owner: dict[str, str] = {}
    resolved_groups: list[QualityGroup] = []
    for group_name in sorted(raw_groups):
        spec = table(raw_groups[group_name])
        includes = _string_list(spec.get("include"), f"group {group_name}.include")
        raw_roots = _string_list(spec.get("roots"), f"group {group_name}.roots")
        seen_roots: set[str] = set()
        roots: list[str] = []
        for raw_root in raw_roots:
            valid_root = _validate_root_dir(raw_root, group_name)
            if valid_root in seen_roots:
                raise QualityError(
                    f"Duplicate root {valid_root!r} in group {group_name!r}."
                )
            seen_roots.add(valid_root)
            roots.append(valid_root)

        group_files: list[str] = []
        group_seen: set[str] = set()
        for pattern in includes:
            compiled = _compile_group_pattern(pattern, group_name)
            matched = [path for path in discovered if compiled.match(path) is not None]
            if not matched:
                raise QualityError(
                    f"Group {group_name!r} include pattern matched no files: {pattern}"
                )
            for path in matched:
                if path in group_seen:
                    raise QualityError(
                        f"Duplicate include match inside group {group_name!r}: {path}"
                    )
                previous = file_owner.get(path)
                if previous is not None:
                    raise QualityError(
                        f"Python file matched multiple groups ({previous}, {group_name}): {path}"
                    )
                group_seen.add(path)
                file_owner[path] = group_name
                group_files.append(path)

        resolved_groups.append(
            QualityGroup(
                name=group_name,
                roots=tuple(roots),
                files=tuple(sorted(group_files)),
            )
        )

    uncovered = [path for path in discovered if path not in file_owner]
    if uncovered:
        preview = ", ".join(uncovered[:5])
        suffix = f" (+{len(uncovered) - 5} more)" if len(uncovered) > 5 else ""
        raise QualityError(
            f"Unregistered Python file(s) not covered by any quality group: {preview}{suffix}"
        )

    if selected_groups:
        by_name = {group.name: group for group in resolved_groups}
        unknown = [name for name in selected_groups if name not in by_name]
        if unknown:
            raise QualityError(
                f"Unknown quality group(s): {', '.join(unknown)}. "
                f"Available: {', '.join(by_name)}"
            )
        wanted = set(selected_groups)
        filtered_groups = tuple(
            group for group in resolved_groups if group.name in wanted
        )
        filtered_files = {
            path: floors[path] for group in filtered_groups for path in group.files
        }
        return QualityPlan(
            files=dict(sorted(filtered_files.items())),
            groups=filtered_groups,
        )

    return QualityPlan(files=floors, groups=tuple(resolved_groups))


def checked_files(config: dict[str, object]) -> dict[str, str]:
    """Return every enforced Python file mapped to its resolved Python floor."""
    return resolve_plan(config).files


def build_ty_checks(
    plan: QualityPlan, python_executable: str
) -> tuple[tuple[str, ...], ...]:
    """Build per-group, per-floor ty invocations with isolated import roots."""
    checks: list[tuple[str, ...]] = []
    for group in plan.groups:
        by_floor: dict[str, list[str]] = {}
        for path in group.files:
            by_floor.setdefault(plan.files[path], []).append(path)
        roots_override = f"environment.root = {json.dumps(list(group.roots))}"
        for floor in sorted(by_floor, key=_version_key):
            checks.append(
                (
                    "ty",
                    "check",
                    "--error-on-warning",
                    "--python",
                    python_executable,
                    "--python-version",
                    floor,
                    "-c",
                    roots_override,
                    *sorted(by_floor[floor]),
                )
            )
    return tuple(checks)


def build_checks(
    plan: QualityPlan, python_executable: str
) -> tuple[tuple[str, ...], ...]:
    """Build the full offline lock, Ruff lint/format, and isolated ty command list."""
    ordered_files = tuple(sorted(plan.files))
    return (
        (
            "uv",
            "lock",
            "--check",
            "--offline",
            "--no-python-downloads",
            "--no-cache",
            "--python",
            python_executable,
        ),
        ("ruff", "check", "--no-fix", "--no-cache", *ordered_files),
        ("ruff", "format", "--check", "--no-cache", *ordered_files),
        *build_ty_checks(plan, python_executable),
    )


def check_tool(command: str, expected: str) -> None:
    try:
        result = subprocess.run(
            (command, "--version"), cwd=ROOT, check=True, capture_output=True, text=True
        )
    except FileNotFoundError as exc:
        raise QualityError(f"{command} {expected} is required on PATH.") from exc
    if result.stdout.split()[:2] != [command, expected]:
        raise QualityError(f"Expected {command} {expected} on PATH.")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run Frico's offline Python lock, Ruff, and isolated ty checks."
    )
    parser.add_argument(
        "--group",
        action="append",
        default=[],
        help="Check only the named quality group (repeatable).",
    )
    parser.add_argument(
        "--list-groups",
        action="store_true",
        help="Validate the registry and print groups, file counts, floors, and ty roots.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    try:
        args = _parse_args(argv)
        selected = tuple(cast("list[str]", args.group))
        config = load_config()
        plan = resolve_plan(config, selected_groups=selected)

        if args.list_groups:
            for group in plan.groups:
                floors = ",".join(
                    sorted({plan.files[p] for p in group.files}, key=_version_key)
                )
                print(
                    f"{group.name:18s} files={len(group.files):3d} "
                    f"floors={floors:9s} roots={json.dumps(list(group.roots))}"
                )
            return 0

        expected_python = (ROOT / ".python-version").read_text(encoding="ascii").strip()
        if (
            sys.implementation.name != "cpython"
            or platform.python_version() != expected_python
        ):
            raise QualityError(
                f"CPython {expected_python} is required for the quality checks."
            )
        for command, expected in tool_pins(config).items():
            check_tool(command, expected)

        for check in build_checks(plan, sys.executable):
            subprocess.run(check, cwd=ROOT, check=True)
    except subprocess.CalledProcessError as exc:
        return exc.returncode if exc.returncode > 0 else 1
    except (OSError, ValueError) as exc:
        print(f"python-quality: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
