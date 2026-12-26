# SPDX-License-Identifier: MIT
"""Pack and verify Frico's offline Android v2 diagnostics image."""

from __future__ import annotations

import argparse
from collections.abc import Callable, Generator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from importlib.util import module_from_spec, spec_from_file_location
import json
import os
from pathlib import Path
import sys
from typing import Literal, NoReturn, cast

_ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(_ROOT / "bringup" / "image"), str(_ROOT / "src")]

from _bridge import (
    PROTOCOL,
    Action,
    AuditReceipt,
    BootImageError,
    KernelFormat,
    PackRequest,
    Report,
    Request,
    VerifyRequest,
    at_path,
    checked_receipt,
    invoke,
)

DEFAULT_ARGS = "rdinit=/init debugfs=off loglevel=7"


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        # argparse diagnostics can otherwise echo private values from the command line.
        super().error("invalid arguments; see --help")


@dataclass
class Parsed(argparse.Namespace):
    mode: Literal["pack", "verify"] = "verify"
    kernel_bundle: Path = Path()
    init: Path = Path()
    init_sha256: str = ""
    kernel_format: KernelFormat = "raw"
    layout: Path | None = None
    phoenix_stock_header: bool = False
    handoff_evidence: Path | None = None
    handoff_dtb: Path | None = None
    cmdline: str = DEFAULT_ARGS
    output: Path | None = None
    boot_image: Path | None = None
    extract_to: Path | None = None


def cli() -> argparse.ArgumentParser:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode in ("pack", "verify"):
        command = modes.add_parser(mode, allow_abbrev=False)
        command.add_argument("--kernel-bundle", type=Path, required=True)
        command.add_argument("--init", type=Path, required=True)
        command.add_argument("--init-sha256", required=True)
        command.add_argument("--kernel-format", choices=("raw", "gzip"), default="raw")
        placement = command.add_mutually_exclusive_group()
        placement.add_argument(
            "--layout", type=Path, help="numeric JSON reference, offline only"
        )
        placement.add_argument(
            "--phoenix-stock-header",
            action="store_true",
            help="use PICO 4 v2 header fields; actual RAM placement depends on the loader",
        )
        command.add_argument(
            "--handoff-evidence",
            type=Path,
            help="compare separately supplied numeric runtime ranges"
            if mode == "verify"
            else argparse.SUPPRESS,
        )
        command.add_argument(
            "--handoff-dtb",
            type=Path,
            help="cross-check a separately supplied final DTB against --handoff-evidence"
            if mode == "verify"
            else argparse.SUPPRESS,
        )
        command.add_argument("--cmdline", default=DEFAULT_ARGS)
        if mode == "pack":
            command.add_argument("--output", type=Path, required=True)
        else:
            command.add_argument("--boot-image", type=Path, required=True)
            command.add_argument("--extract-to", type=Path)
    return parser


@contextmanager
def _bundle_directory(path: Path) -> Generator[int, None, None]:
    absolute = path.absolute()
    if absolute.anchor != "/" or ".." in absolute.parts:
        raise BootImageError(
            "kernel bundle path must not contain '..' or a non-local root"
        )
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    fd = os.open("/", flags | os.O_PATH)
    try:
        for component in absolute.parts[1:]:
            child = os.open(component, flags | os.O_PATH, dir_fd=fd)
            os.close(fd)
            fd = child
        directory = os.open(".", flags, dir_fd=fd)
        try:
            yield directory
        finally:
            os.close(directory)
    finally:
        os.close(fd)


@cache
def _load_audit() -> Callable[[int], object]:
    # The repository's bringup directories are namespace packages. Loading from
    # the sibling file prevents another bringup package from supplying the audit.
    spec = spec_from_file_location(
        "_frico_phoenix_kernel_audit",
        _ROOT / "bringup" / "kernel" / "phoenix_kernel.py",
    )
    if spec is None or spec.loader is None:
        raise BootImageError("the independent kernel audit is unavailable")
    try:
        module = module_from_spec(spec)
        spec.loader.exec_module(module)
        audit: object = getattr(module, "audit_bundle_fd", None)
    except (ImportError, OSError):
        raise BootImageError("the independent kernel audit is unavailable") from None
    if not callable(audit):
        raise BootImageError("the independent kernel audit is unavailable")
    return cast(Callable[[int], object], audit)


def _audit(path: Path) -> AuditReceipt:
    try:
        audit = _load_audit()
        with _bundle_directory(path) as fd:
            result = audit(fd)
    except BootImageError:
        raise
    except EOFError:
        raise BootImageError(
            "kernel bundle audit: gzip ended before the end-of-stream marker"
        ) from None
    # The pinned audit can raise parser/decompression errors with raw values; no such output is public.
    except Exception:  # noqa: BLE001 - libfdt and other audit parsers use unrelated exception types.
        raise BootImageError("kernel bundle audit did not verify the bundle") from None
    return checked_receipt(result)


def _action(args: Parsed) -> Action:
    if args.handoff_evidence is not None and (
        args.mode != "verify" or args.extract_to is not None
    ):
        raise BootImageError(
            "handoff evidence: requires read-only verify without --extract-to"
        )
    if args.handoff_dtb is not None and (
        args.mode != "verify"
        or args.extract_to is not None
        or args.handoff_evidence is None
    ):
        raise BootImageError(
            "handoff DTB: requires --handoff-evidence in read-only verify without --extract-to"
        )
    output = args.output if args.mode == "pack" else args.extract_to
    if output is not None and output.is_absolute() and output.is_relative_to(_ROOT):
        raise BootImageError("output must be outside the repository")
    if args.mode == "pack" and args.output is not None:
        pack: PackRequest = {"mode": "pack", "output": at_path(args.output)}
        return pack
    if args.mode == "verify" and args.boot_image is not None:
        verify: VerifyRequest = {
            "mode": "verify",
            "boot_image": at_path(args.boot_image),
            "extract_to": at_path(args.extract_to)
            if args.extract_to is not None
            else None,
            "handoff_evidence": at_path(args.handoff_evidence)
            if args.handoff_evidence is not None
            else None,
            "handoff_dtb": at_path(args.handoff_dtb)
            if args.handoff_dtb is not None
            else None,
        }
        return verify
    raise BootImageError("missing the boot image or output path")


def run(args: Parsed) -> Report:
    action = _action(args)
    bundle = at_path(args.kernel_bundle)
    init = at_path(args.init)
    layout = at_path(args.layout) if args.layout is not None else None
    receipt = _audit(args.kernel_bundle)
    request: Request = {
        "protocol": PROTOCOL,
        "action": action,
        "kernel_bundle": bundle,
        "receipt": receipt,
        "init": init,
        "init_sha256": args.init_sha256,
        "kernel_format": args.kernel_format,
        "layout": layout,
        "cmdline": args.cmdline,
    }
    if args.phoenix_stock_header:
        request["phoenix_stock_header"] = True
    return invoke(request)


def main(argv: Sequence[str] | None = None) -> int:
    args = Parsed()
    cli().parse_args(argv, namespace=args)
    try:
        print(json.dumps(run(args), indent=2, sort_keys=True))
        return 0
    except BootImageError as exc:
        print(f"frico bootimg: {exc}", file=sys.stderr)
    except OSError:
        print("frico bootimg: could not write the verification report", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
