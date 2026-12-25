# SPDX-License-Identifier: MIT
"""Run pinned system-volume and the isolated read-only Btrfs composition guest."""

from __future__ import annotations

import argparse
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from typing import Literal, NoReturn

from ._board_layer import open_verified_board_layer
from ._session_binding import SessionBinding
from ._system_observation import SystemObservation
from .guest_compose import SHA256, ComposeError, directory, read_at
from .guest_compose_btrfs import (
    Bootstrap,
    BtrfsReport,
    TargetSnapshot,
    VerifiedVolume,
    compose_verified_volume,
    compose_verified_volume_with_board_layer,
    empty_report,
    private_work_dir,
)
from .guest_compose_btrfs_receiver import SelectionPins, _receive
from .runner import _terminate_process_group

MAX_SELECTOR_BYTES = 16 * 1024 * 1024


@dataclass(frozen=True)
class Selector:
    executable: Path
    sha256: str
    image: Path
    partition_name: str
    pins: SelectionPins


def _copy_pinned_selector(selection: Selector, scratch: Path) -> Path:
    try:
        with directory(selection.executable.parent) as parent:
            payload, _ = read_at(parent, selection.executable.name, MAX_SELECTOR_BYTES)
    except (OSError, ComposeError) as exc:
        raise ComposeError("selector_input") from exc
    if hashlib.sha256(payload).hexdigest() != selection.sha256:
        raise ComposeError("selector_pin")
    if not payload.startswith(b"\x7fELF"):
        raise ComposeError("selector_format")
    output = scratch / "system-volume"
    with output.open("xb") as stream:
        stream.write(payload)
        stream.flush()
        os.fchmod(stream.fileno(), 0o500)
    return output


def _start_selector(
    executable: Path, selection: Selector, sender: socket.socket
) -> subprocess.Popen[bytes]:
    child = Path(__file__).with_name("_guest_compose_selector_child.py")
    return subprocess.Popen(
        [
            sys.executable,
            "-I",
            "-S",
            "-B",
            str(child),
            str(executable),
            str(sender.fileno()),
            str(selection.image.absolute()),
            selection.pins.source_sha256,
            selection.partition_name,
            str(selection.pins.partition_offset_bytes),
            str(selection.pins.volume_bytes),
        ],
        cwd=executable.parent,
        env={"LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        pass_fds=(sender.fileno(),),
        start_new_session=True,
    )


def _wait_selector(proc: subprocess.Popen[bytes], deadline: float) -> None:
    try:
        code = proc.wait(timeout=max(0.0, deadline - time.monotonic()))
    except subprocess.TimeoutExpired as exc:
        raise ComposeError("selector_timeout") from exc
    if code != 0:
        raise ComposeError("selector_failed")


@contextmanager
def _select_volume(
    executable: Path, selection: Selector, *, timeout: int
) -> Generator[VerifiedVolume, None, None]:
    sender, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    with sender, peer:
        deadline = time.monotonic() + timeout
        proc = _start_selector(executable, selection, sender)
        try:
            sender.close()
            with _receive(
                peer, selection.pins, timeout=timeout, deadline=deadline
            ) as volume:
                _wait_selector(proc, deadline)
                yield volume
        except ComposeError as exc:
            if str(exc) == "handoff_missing":
                _wait_selector(proc, deadline)
            raise
        finally:
            _terminate_process_group(proc)


def _validate_compose_mode(
    *,
    target_stage: Path | None,
    target_manifest_sha256: str | None,
    board_layer: Path | None,
    board_bundle: Path | None,
    board_manifest_sha256: str | None,
    session_binding_pins: Path | None,
    session_binding_sha256: str | None,
    system_observation_profile: Path | None,
    system_observation_sha256: str | None,
) -> Literal["target", "board"]:
    has_any_target = target_stage is not None or target_manifest_sha256 is not None
    has_all_target = target_stage is not None and target_manifest_sha256 is not None
    has_any_board = (
        board_layer is not None
        or board_bundle is not None
        or board_manifest_sha256 is not None
    )
    has_all_board = (
        board_layer is not None
        and board_bundle is not None
        and board_manifest_sha256 is not None
    )
    if has_any_target and has_any_board:
        raise ComposeError("invalid_arguments")
    if not has_any_target and not has_any_board:
        raise ComposeError("invalid_arguments")
    if has_any_target:
        if not has_all_target:
            raise ComposeError("invalid_arguments")
        return "target"
    if not has_all_board:
        raise ComposeError("invalid_arguments")
    if (
        session_binding_pins is not None
        or session_binding_sha256 is not None
        or system_observation_profile is not None
        or system_observation_sha256 is not None
    ):
        raise ComposeError("board_incompatible_options")
    return "board"


def compose_with_selector(
    selection: Selector,
    bootstrap: Bootstrap,
    *,
    target_stage: Path | None = None,
    target_manifest_sha256: str | None = None,
    board_layer: Path | None = None,
    board_bundle: Path | None = None,
    board_manifest_sha256: str | None = None,
    work_dir: Path,
    selector_timeout: int = 120,
    guest_timeout: int = 35,
    metadata_fixture: bool = False,
    session_binding_pins: Path | None = None,
    session_binding_sha256: str | None = None,
    system_observation_profile: Path | None = None,
    system_observation_sha256: str | None = None,
) -> BtrfsReport:
    """Launch a pinned selector and compose a verified target or board-layer ext4."""
    result = empty_report()
    phase = "selector"
    try:
        mode = _validate_compose_mode(
            target_stage=target_stage,
            target_manifest_sha256=target_manifest_sha256,
            board_layer=board_layer,
            board_bundle=board_bundle,
            board_manifest_sha256=board_manifest_sha256,
            session_binding_pins=session_binding_pins,
            session_binding_sha256=session_binding_sha256,
            system_observation_profile=system_observation_profile,
            system_observation_sha256=system_observation_sha256,
        )
        if mode == "board":
            result["compose_mode"] = "btrfs-board"
            result["board_byte_identical"] = False
            result["board_layer_executed"] = False
        if not 1 <= selector_timeout <= 180 or not 1 <= guest_timeout <= 80:
            raise ComposeError("invalid_timeout")
        work_dir = private_work_dir(work_dir)
        if mode == "board":
            assert board_layer is not None
            assert board_bundle is not None
            assert board_manifest_sha256 is not None
            phase = "board_layer"
            with (
                tempfile.TemporaryDirectory(
                    prefix="btrfs-board-", dir=work_dir
                ) as board_tmp,
                open_verified_board_layer(
                    board_layer,
                    bundle=board_bundle,
                    expected_manifest_sha256=board_manifest_sha256,
                    scratch=Path(board_tmp),
                ) as verified_board,
            ):
                phase = "selector"
                with tempfile.TemporaryDirectory(
                    prefix="btrfs-selector-", dir=work_dir
                ) as temporary:
                    executable = _copy_pinned_selector(selection, Path(temporary))
                    with _select_volume(
                        executable, selection, timeout=selector_timeout
                    ) as volume:
                        phase = "guest"
                        return compose_verified_volume_with_board_layer(
                            volume,
                            bootstrap,
                            verified_board,
                            work_dir,
                            timeout=guest_timeout,
                            metadata_fixture=metadata_fixture,
                        )

        assert target_stage is not None
        assert target_manifest_sha256 is not None
        if (session_binding_pins is None) != (session_binding_sha256 is None):
            raise ComposeError("session_pins")
        binding = None
        if session_binding_pins is not None and session_binding_sha256 is not None:
            binding = SessionBinding.read(
                session_binding_pins, session_binding_sha256, target_manifest_sha256
            )
        if (system_observation_profile is None) != (system_observation_sha256 is None):
            raise ComposeError("system_observation_profile")
        observation = None
        if (
            system_observation_profile is not None
            and system_observation_sha256 is not None
        ):
            observation = SystemObservation.read(
                system_observation_profile,
                system_observation_sha256,
                target_manifest_sha256,
            )
        snapshot = TargetSnapshot.from_verified_target(
            target_stage, target_manifest_sha256
        )
        with tempfile.TemporaryDirectory(
            prefix="btrfs-selector-", dir=work_dir
        ) as temporary:
            executable = _copy_pinned_selector(selection, Path(temporary))
            with _select_volume(
                executable, selection, timeout=selector_timeout
            ) as volume:
                phase = "guest"
                return compose_verified_volume(
                    volume,
                    bootstrap,
                    snapshot,
                    work_dir,
                    timeout=guest_timeout,
                    metadata_fixture=metadata_fixture,
                    session_binding=binding,
                    observation_profile=observation,
                )
    except ComposeError as exc:
        result["error"] = str(exc)
    except (OSError, ValueError, RuntimeError):
        result["error"] = f"{phase}_failed"
    return result


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise ComposeError("invalid_arguments")


def _pin(value: str) -> str:
    if not SHA256.fullmatch(value):
        raise argparse.ArgumentTypeError("expected lowercase SHA-256")
    return value


def _number(value: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise argparse.ArgumentTypeError("expected an explicit decimal integer")
    return int(value)


def build_parser() -> argparse.ArgumentParser:
    parser = _Parser(description=__doc__, allow_abbrev=False)
    parser.add_argument(
        "--selector",
        type=Path,
        required=True,
        help="trusted prebuilt system-volume ELF",
    )
    parser.add_argument(
        "--selector-sha256",
        type=_pin,
        required=True,
        help="independent selector SHA-256",
    )
    parser.add_argument(
        "--image", type=Path, required=True, help="private whole .img or .img.bz2"
    )
    parser.add_argument(
        "--image-sha256",
        type=_pin,
        required=True,
        help="independent original file SHA-256",
    )
    parser.add_argument(
        "--partition-name", required=True, help="exact GPT partition name"
    )
    parser.add_argument(
        "--partition-offset-bytes",
        type=_number,
        required=True,
        help="exact GPT byte offset",
    )
    parser.add_argument(
        "--volume-bytes",
        type=_number,
        required=True,
        help="exact selected partition length, up to 5 GiB",
    )
    parser.add_argument(
        "--volume-sha256",
        type=_pin,
        required=True,
        help="independent raw partition SHA-256",
    )
    parser.add_argument(
        "--subvolid",
        type=_number,
        required=True,
        help="explicit numeric Btrfs subvolume ID",
    )
    parser.add_argument(
        "--kernel",
        type=Path,
        required=True,
        help="published Phoenix Image.gz (built-in pin)",
    )
    parser.add_argument(
        "--init", type=Path, required=True, help="trusted static ARM64 compose-init ELF"
    )
    parser.add_argument(
        "--init-sha256",
        type=_pin,
        required=True,
        help="independent compose-init SHA-256",
    )
    parser.add_argument("--target-stage", type=Path, help="verified frico_target stage")
    parser.add_argument(
        "--target-manifest-sha256",
        type=_pin,
        help="independent target manifest SHA-256",
    )
    parser.add_argument(
        "--board-layer",
        type=Path,
        help="verified frico_native board-layer export directory",
    )
    parser.add_argument(
        "--board-bundle",
        type=Path,
        help="verified native bundle corresponding to --board-layer",
    )
    parser.add_argument(
        "--board-manifest-sha256",
        type=_pin,
        help="independent SHA-256 of board-layer.manifest.json",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        required=True,
        help="private 0700 scratch parent outside the checkout",
    )
    parser.add_argument(
        "--selector-timeout",
        type=_number,
        default=120,
        help="selector budget in seconds (1–180)",
    )
    parser.add_argument(
        "--guest-timeout",
        type=_number,
        default=35,
        help="QEMU budget in seconds (1–80)",
    )
    parser.add_argument(
        "--metadata-fixture",
        action="store_true",
        help="add the stricter inert fixture metadata assertions",
    )
    parser.add_argument(
        "--session-binding-pins",
        type=Path,
        help="opt in with the five synthetic main digests",
    )
    parser.add_argument(
        "--session-binding-sha256",
        type=_pin,
        help="independent SHA-256 of the synthetic pins file",
    )
    parser.add_argument(
        "--system-observation-profile",
        type=Path,
        help="opt in with a pinned system observation profile (steam-frame-system-observation-v1 or steam-frame-packaged-session-v1)",
    )
    parser.add_argument(
        "--system-observation-sha256",
        type=_pin,
        help="independent SHA-256 of the system observation profile file",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    try:
        args = build_parser().parse_args(argv)
        _validate_compose_mode(
            target_stage=args.target_stage,
            target_manifest_sha256=args.target_manifest_sha256,
            board_layer=args.board_layer,
            board_bundle=args.board_bundle,
            board_manifest_sha256=args.board_manifest_sha256,
            session_binding_pins=args.session_binding_pins,
            session_binding_sha256=args.session_binding_sha256,
            system_observation_profile=args.system_observation_profile,
            system_observation_sha256=args.system_observation_sha256,
        )
    except ComposeError as exc:
        report = empty_report()
        report["error"] = str(exc)
    else:
        pins = SelectionPins(
            args.image_sha256,
            args.partition_offset_bytes,
            args.volume_bytes,
            args.volume_sha256,
            args.subvolid,
        )
        report = compose_with_selector(
            Selector(
                args.selector,
                args.selector_sha256,
                args.image,
                args.partition_name,
                pins,
            ),
            Bootstrap(args.kernel, args.init, args.init_sha256),
            target_stage=args.target_stage,
            target_manifest_sha256=args.target_manifest_sha256,
            board_layer=args.board_layer,
            board_bundle=args.board_bundle,
            board_manifest_sha256=args.board_manifest_sha256,
            work_dir=args.work_dir,
            selector_timeout=args.selector_timeout,
            guest_timeout=args.guest_timeout,
            metadata_fixture=args.metadata_fixture,
            session_binding_pins=args.session_binding_pins,
            session_binding_sha256=args.session_binding_sha256,
            system_observation_profile=args.system_observation_profile,
            system_observation_sha256=args.system_observation_sha256,
        )
    print(json.dumps(report, sort_keys=True))
    return 0 if report["passed"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
