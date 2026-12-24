# SPDX-License-Identifier: MIT
"""Enforce Frico's physical line limit on first-party source and configuration."""

import argparse
from collections.abc import Generator, Iterator, Sequence
from contextlib import contextmanager
import io
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import sys
from typing import BinaryIO

ROOT = Path(__file__).resolve().parent.parent
LIMIT = 1200
DIRECTORY_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

# Without Git's ignore inventory, prune build/cache directories in clean exports.
EXPORT_CACHE_DIRS = frozenset(
    {
        ".venv",
        "venv",
        "__pycache__",
        ".ruff_cache",
        ".pytest_cache",
        ".mypy_cache",
        "node_modules",
        ".zig-cache",
        "zig-cache",
        "zig-out",
    }
)
EXPORT_BUILD_TREES = (
    ("build",),
    ("dist",),
    ("out",),
    ("rust", "target"),
    ("bringup", "init", "target"),
)
VENDORED_TREES = (
    # The checked-in upstream payloads and licenses are identified by NOTICE.md.
    ("xr", "tests", "fixtures", "overpressure-2026.12.6"),
)
GENERATED = {
    PurePosixPath("graphics/src/frico_stereo_shaders.h"),  # Generated SPIR-V words.
}
RECORDED_UPSTREAM_LOCK_MANIFESTS = {
    # Records 31 upstream package pins and 51 extracted member digests.
    PurePosixPath("xr/driver/manifests/pico4_driver_monado_closure.json"),
}
SOURCE_NAMES = frozenset(
    {
        ".gitignore",
        ".python-version",
        "makefile",
        "gnumakefile",
        "kbuild",
        "kconfig",
        "cmakelists.txt",
        "meson.build",
        "meson_options.txt",
        "dockerfile",
        "containerfile",
        "justfile",
        "pkgbuild",
    }
)
SOURCE_SUFFIXES = frozenset(
    {
        ".py",
        ".pyi",
        ".pyw",
        ".rs",
        ".c",
        ".cc",
        ".cpp",
        ".cxx",
        ".h",
        ".hh",
        ".hpp",
        ".hxx",
        ".inc",
        ".inl",
        ".s",
        ".asm",
        ".java",
        ".kt",
        ".sh",
        ".bash",
        ".zsh",
        ".fish",
        ".ksh",
        ".bats",
        ".ps1",
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".tsx",
        ".dts",
        ".dtsi",
        ".dtso",
        ".fragment",
        ".config",
        ".conf",
        ".mk",
        ".cmake",
        ".vert",
        ".frag",
        ".comp",
        ".geom",
        ".glsl",
        ".map",  # Linker version scripts, such as xr/android/probe_exports.map.
        ".json",
        ".toml",
        ".yaml",
        ".yml",
        ".xml",
        ".vrsettings",
        ".vrpath",
        ".vrdrivermanifest",
        ".service",
        ".socket",
        ".target",
        ".rules",
        ".go",
        ".zig",
        ".lua",
    }
)
TEMPLATE_SUFFIXES = frozenset({".in", ".example", ".sample", ".template"})


def excluded(path: PurePosixPath) -> bool:
    return (
        path in GENERATED
        or path in RECORDED_UPSTREAM_LOCK_MANIFESTS
        or ".git" in path.parts
        or any(path.parts[: len(tree)] == tree for tree in VENDORED_TREES)
    )


def named_source(path: PurePosixPath) -> bool:
    name = PurePosixPath(path.name.lower())
    while name.suffix in TEMPLATE_SUFFIXES:
        name = name.with_suffix("")
    return (
        name.name in SOURCE_NAMES
        or name.name.startswith(("makefile.", "gnumakefile.", "kbuild.", "kconfig."))
        or name.suffix in SOURCE_SUFFIXES
    )


def git_paths(root: Path) -> set[PurePosixPath]:
    env = os.environ.copy()
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"):
        env.pop(name, None)
    result = subprocess.run(
        (
            "git",
            "--no-optional-locks",
            "-c",
            "core.fsmonitor=false",
            "ls-files",
            "--cached",
            "--others",
            "--exclude-standard",
            "-z",
        ),
        cwd=root,
        env=env,
        check=True,
        capture_output=True,
    )
    return {
        PurePosixPath(os.fsdecode(name)) for name in result.stdout.split(b"\0") if name
    }


def raise_walk_error(error: OSError) -> None:
    raise error


def export_paths(root_fd: int) -> Iterator[PurePosixPath]:
    """Walk a clean source export; Git ignore rules require a checkout."""
    for folder, directories, files, fd in os.fwalk(
        dir_fd=root_fd, onerror=raise_walk_error
    ):
        relative = PurePosixPath(folder)
        for name in directories[:]:
            path = relative / name
            if (
                excluded(path)
                or name in EXPORT_CACHE_DIRS
                or path.parts in EXPORT_BUILD_TREES
            ):
                directories.remove(name)
            elif stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                # fwalk will not enter this directory; report the unsafe link.
                directories.remove(name)
                yield path
        yield from (relative / name for name in files)


@contextmanager
def directory(parts: Sequence[str], start_fd: int) -> Generator[int, None, None]:
    fd = os.dup(start_fd)
    try:
        for part in parts:
            child = os.open(part, DIRECTORY_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def count_lines(stream: BinaryIO) -> int:
    """Count blank lines and a final unterminated line; normalize CRLF and CR."""
    with io.TextIOWrapper(stream, encoding="latin-1", newline=None) as text:
        count = 0
        last = ""
        while block := text.read(64 * 1024):
            count += block.count("\n")
            last = block[-1]
        return count + int(bool(last) and last != "\n")


def source_lines(root_fd: int, path: PurePosixPath) -> int | None:
    if path.is_absolute() or not path.parts or ".." in path.parts:
        raise ValueError("expected a confined relative file path")
    with directory(path.parts[:-1], root_fd) as parent:
        # O_PATH inspects the inode without opening a symlink, device or FIFO.
        fd = os.open(path.name, os.O_PATH | os.O_NOFOLLOW, dir_fd=parent)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(
                    "expected a regular file, not a symlink or special file"
                )
            with open(f"/proc/self/fd/{fd}", "rb") as stream:
                if not named_source(path):
                    if stream.read(2) != b"#!":
                        return None
                    stream.seek(0)
                return count_lines(stream)
        finally:
            os.close(fd)


def label(path: PurePosixPath) -> str:
    text = str(path)
    return text if text.isprintable() else repr(text)


def check(root: Path, *, source_export: bool) -> int:
    root = root.absolute()
    if root.anchor != "/" or ".." in root.parts:
        raise ValueError("root must be a local path without '..' components")
    count = offenders = errors = 0
    absolute_fd = os.open("/", DIRECTORY_FLAGS)
    try:
        with directory(root.parts[1:], absolute_fd) as root_fd:
            try:
                git_mode = os.stat(
                    ".git", dir_fd=root_fd, follow_symlinks=False
                ).st_mode
            except FileNotFoundError:
                git_mode = None
            if source_export and git_mode is not None:
                raise ValueError("--source-export requires an export without .git")
            if not source_export and not (
                git_mode is not None
                and (stat.S_ISDIR(git_mode) or stat.S_ISREG(git_mode))
            ):
                raise ValueError(
                    "expected a Git checkout, or use --source-export on a clean export"
                )
            paths = export_paths(root_fd) if source_export else git_paths(root)
            for path in sorted(paths):
                if excluded(path):
                    continue
                try:
                    lines = source_lines(root_fd, path)
                except FileNotFoundError:
                    # An unstaged deletion can still appear in the Git index.
                    continue
                except (OSError, ValueError) as exc:
                    print(f"{label(path)}: {exc}", file=sys.stderr)
                    errors += 1
                    continue
                if lines is None:
                    continue
                count += 1
                if lines > LIMIT:
                    print(f"{label(path)}: {lines} lines (limit {LIMIT})")
                    offenders += 1
    finally:
        os.close(absolute_fd)
    print(
        f"Checked {count} source files: {offenders} over {LIMIT} lines, {errors} errors."
    )
    return 2 if errors else int(bool(offenders))


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--root", type=Path, default=ROOT, help="repository or export root"
    )
    parser.add_argument(
        "--source-export",
        action="store_true",
        help="scan a clean source export without Git metadata or local ignored files",
    )
    args = parser.parse_args(argv)
    try:
        return check(args.root, source_export=args.source_export)
    except subprocess.CalledProcessError as exc:
        reason = exc.stderr.decode(errors="replace").strip()
        print(
            f"source-size: Git listing failed ({exc.returncode}): {reason}",
            file=sys.stderr,
        )
    except (OSError, ValueError) as exc:
        print(f"source-size: {exc}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
