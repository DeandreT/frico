# SPDX-License-Identifier: MIT
"""Feed a temporary Phoenix root or attach to a guarded installed trial."""

import argparse
from array import array
from collections.abc import Callable, Generator
from contextlib import contextmanager, nullcontext
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import sys
import termios
import time
import tty
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import feed
import root_acm
from wait_root import _fastboot, wait_root

sys.path.insert(0, str(HERE.parent / "root-status"))
import client

_RETURN_SECONDS = 30.0
# Full strict request budget in the paired client.hands().
_HANDS_SECONDS = 12.0
_PLATFORM_SECONDS = 8.0


def _setup_window(
    fd: int, minutes: int, check: Callable[[], None], finish: Callable[[], bool]
) -> None:
    """Keep the installed connection until the final scheduled sample."""
    start = time.monotonic()
    deadline = start + minutes * 60
    print(f"setup-window started minutes={minutes}", flush=True)
    while True:
        check()
        timeout = 5
        status_deadline = time.monotonic() + timeout
        state = client.status_once(fd, timeout=timeout)
        if time.monotonic() >= status_deadline:
            raise TimeoutError("installed status exceeded its deadline")
        check()
        print(f"setup-window systemd state={state}", flush=True)
        now = time.monotonic()
        if finish() or now >= deadline:
            reason = "early" if now < deadline else "elapsed"
            print(f"setup-window {reason} seconds={now - start:.1f}", flush=True)
            return
        # Keep checks on the original clock grid. Never replay a missed check.
        due = min(deadline, start + ((now - start) // 30 + 1) * 30)
        while not finish() and (remaining := due - time.monotonic()) > 0:
            time.sleep(min(1.0, remaining))


def _psi_window(
    slot: int, current: dict[str, int], previous: tuple[int, dict[str, int]] | None
) -> dict[str, object]:
    result: dict[str, object] = {"sample_us": current, "delta_us": None}
    if previous is None:
        return {**result, "interval": "baseline"}
    index, old = previous
    if slot != index + 1 or current["end_us"] - old["start_us"] > 10_000_000:
        return {**result, "interval": "gap"}
    if current["start_us"] <= old["end_us"]:
        return {**result, "interval": "clock"}
    delta = {key: current[key] - old[key] for key in client.PSI_TOTALS}
    if min(delta.values()) < 0:
        return {**result, "interval": "reset"}
    return {
        **result,
        "interval": "adjacent",
        "elapsed_min_us": current["start_us"] - old["end_us"],
        "elapsed_max_us": current["end_us"] - old["start_us"],
        "delta_us": delta,
    }


def _interface_window(
    slot: int, current: dict[str, int], previous: tuple[int, dict[str, int]] | None
) -> dict[str, object]:
    start, end = current["start_us"], current["end_us"]
    result: dict[str, object] = {
        "start_us": start,
        "end_us": end,
        "carrier": current.get("carrier"),
        "carrier_changes": current["carrier_changes"],
        "delta": None,
        "clock_step_us": None,
    }
    if previous is None:
        return {**result, "interval": "baseline"}
    index, old = previous
    low, high = start - old["end_us"], end - old["start_us"]
    if slot != index + 1 or high > 10_000_000:
        return {**result, "interval": "gap"}
    if low <= 0:
        return {**result, "interval": "clock"}
    result.update(elapsed_min_us=low, elapsed_max_us=high)
    shift = current["shift_us"] - old["shift_us"]
    # Allow both sequential clock-read brackets and subsecond corrections.
    result["clock_step_us"] = shift if abs(shift) > 1_000_000 + high - low else 0
    delta = {
        key: current[key] - old[key] for key in client.observations.INTERFACE_TOTALS
    }
    if current["replaced"] or min(delta.values()) < 0:
        return {**result, "interval": "reset"}
    if delta["carrier_changes"]:
        return {**result, "interval": "carrier-change"}
    if "carrier" not in current or "carrier" not in old:
        return {**result, "interval": "unknown"}
    if current["carrier"] != old["carrier"]:
        return {**result, "interval": "carrier-change"}
    return {**result, "interval": "adjacent", "delta": delta}


def _rejections(report: dict[str, Any]) -> set[int]:
    # Only SteamVR service stdout can also be in PLATFORM's selection.
    return {
        event["ms"]
        for key in ("journal_first", "journal_last")
        for event in report.get(key) or []
        if event["source"] == "steamvr" and event["event"] == "platform_rejection"
    }


def _early_window(markers: set[int], evidence: dict[str, Any]) -> dict[str, Any]:
    """Compare window bounds only. A shared millisecond cannot identify a row."""
    count = evidence["matches"]
    first = evidence["first"]
    last = evidence["last"]
    if count is None:
        timing = "unavailable"
    elif not count:
        timing = "missed"
    else:
        lo = first["monotonic_us"] // 1000
        hi = last["monotonic_us"] // 1000
        if (
            not any(lo <= ms <= hi for ms in markers)
            or count == 2
            and lo not in markers
            and hi not in markers
        ):
            timing = "unrelated"
        elif len(markers) > 1 or count > 1:
            timing = "ambiguous"
        else:
            timing = "same_ms"
    return {
        "marker_ms": sorted(markers),
        "timing": timing,
        "coverage": evidence["coverage"],
        "rows": evidence["rows"],
        "skipped": evidence["skipped"],
        "matches": count,
        "classes": evidence["classes"],
        "first": first
        and {"monotonic_us": first["monotonic_us"], "class": first["class"]},
        "last": last and {"monotonic_us": last["monotonic_us"], "class": last["class"]},
    }


def _prepare_capture(directory: Path) -> Callable[[int], str]:
    if not directory.is_absolute() or directory.resolve().is_relative_to(
        HERE.parents[1]
    ):
        raise ValueError(
            "use an absolute private capture directory outside the checkout"
        )
    if not hasattr(client, "status_once"):
        raise ValueError("use the matching root-status/client.py for capture")
    sys.path.insert(0, str(HERE.parent / "ufs"))
    try:
        from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm  # ty: ignore[import-not-found]
        import receive
    except ImportError as exc:
        raise ValueError(
            "UFS capture requires bringup/ufs/receive.py and cryptography"
        ) from exc
    finally:
        sys.path.pop(0)
    if not hasattr(receive, "load_recipient"):
        raise ValueError("use the matching ufs/receive.py for capture")

    digest_path = directory / "installed.json.sha256"

    def fresh() -> None:
        if not directory.is_dir() or not os.access(directory, os.W_OK | os.X_OK):
            raise ValueError("expected a writable capture directory")
        if any(
            os.path.lexists(p)
            for p in (directory / "images", directory / "inventory-only", digest_path)
        ):
            raise ValueError("capture directory already used; select a fresh recipient")

    fresh()
    try:
        receive.load_recipient(directory)
    except (TypeError, UnsupportedAlgorithm) as exc:
        raise ValueError("invalid UFS recipient") from exc

    def capture(fd: int) -> str:
        fresh()
        try:
            kind = receive.receive(fd, directory, paced=True)
        except (InvalidTag, TypeError, UnsupportedAlgorithm) as exc:
            raise ValueError(
                "UFS recipient or encrypted record verification failed"
            ) from exc
        if kind == "images":
            manifest = (directory / "images/installed.json").read_bytes()
            digest = hashlib.sha256(manifest).hexdigest()
            with os.fdopen(
                os.open(digest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400), "w"
            ) as out:
                out.write(digest + "\n")
                out.flush()
                os.fsync(out.fileno())
        elif kind != "inventory-only":
            raise ValueError("unexpected UFS result")
        return kind

    return capture


def _return(fd: int, port: str, check: Callable[[], None] | None = None) -> str:
    # The paired client restores the incoming tty mode immediately after
    # writing the challenged command. Keep that mode raw until USB removal.
    device = root_acm._SYS / "bus/usb/devices" / port
    generation = device.stat().st_ino
    original = termios.tcgetattr(fd)
    try:
        tty.setraw(fd, termios.TCSANOW)
        if check is None:
            state = client.reboot_bootloader(fd)
        else:
            check()
            state = client.reboot_bootloader(fd, before_return=check)
        start = time.monotonic()
        queued = array("i", [1])
        while True:
            try:
                if device.stat().st_ino != generation:
                    return state
            except FileNotFoundError:
                return state
            elapsed = time.monotonic() - start
            if queued[0] and os.isatty(fd):
                fcntl.ioctl(fd, termios.TIOCOUTQ, queued)
                if queued[0] and elapsed >= 2:
                    raise TimeoutError("root return output did not drain")
            if elapsed >= _RETURN_SECONDS:
                raise TimeoutError("root USB still present; return unconfirmed")
            time.sleep(0.05)
    finally:
        if os.isatty(fd):
            termios.tcsetattr(fd, termios.TCSANOW, original)


_KMS = (
    "unchecked",
    "verified",
    "unavailable",
    "route",
    "inactive",
    "geometry",
    "timing",
    "no-primary",
    "ambiguous",
    "no-framebuffer",
    "destination",
    "no-mode",
    "refresh",
)


def _direct(payload: str) -> dict[str, object]:
    state, *parts = payload.split(" ")
    if state in ("pending", "timeout", "unavailable") and not parts:
        return {"state": state}
    stage, reason, vk, hz, ack, kms, release, legacy = parts
    if (
        state not in ("passed", "failed", "pending", "timeout")
        or not re.fullmatch(
            r"(?:[0-9]|10) (?:[0-9]|1[01]) (?:\?|0|-?[1-9][0-9]{0,9}) (?:0|90) [0-3] (?:[0-9]|1[0-2]) [0-3] [0-2]",
            " ".join(parts),
        )
        or (vk != "?" and not -(2**31) <= int(vk) < 2**31)
        or (kms == "0" and legacy != "0")
        or (legacy == "0" and kms not in ("0", "2", "3"))
        or (reason == "9" and (stage != "6" or int(kms) < 2 or ack not in ("1", "3")))
        or (reason == "1" and " ".join(parts[:-1]) != "10 1 ? 90 3 1 2")
        or (state == "passed" and reason != "1")
        or (state == "failed" and int(reason) < 2)
    ):
        raise ValueError("invalid direct reply")
    return {
        "state": state,
        "stage": int(stage),
        "reason": int(reason),
        "vk": None if vk == "?" else int(vk),
        "hz": int(hz),
        "ack": int(ack),
        "kms": int(kms),
        "kms_result": _KMS[int(kms)],
        "legacy_fb": (None, False, True)[int(legacy)],
        "release": int(release),
    }


def observe_direct(fd: int) -> bool:
    """Wait for the automatic one-shot, never request a start."""
    end = time.monotonic() + 120
    previous = None
    sampled = False
    while True:
        report = _direct(client._query(fd, 6, False, b"DIRECT2", strict=True))
        if previous != report:
            print("direct", json.dumps(report), flush=True)
            previous = report
        done = report["state"] != "pending"
        if done or (report.get("stage") == 7 and not sampled):
            print(
                "display final" if done else "display after-stage-7",
                json.dumps(client.display(fd)),
                flush=True,
            )
            sampled = True
        if done:
            return report["state"] == "passed"
        if time.monotonic() >= end:
            print(
                "direct: observation deadline; no final result",
                file=sys.stderr,
                flush=True,
            )
            return False
        time.sleep(1)


@contextmanager
def _upload(stream: Path, pin_file: Path) -> Generator[tuple[Path, str], None, None]:
    if not pin_file.is_file() or not stream.is_file():
        raise ValueError("expected regular pin and stream files")
    if pin_file.stat().st_size > 128:
        raise ValueError("expected a small root.sha256 file")
    pin = pin_file.read_text("ascii").strip()
    if not re.fullmatch("[0-9a-f]{64}", pin):
        raise ValueError("expected root SHA-256")
    with stream.open("rb") as source:
        if source.read(2) != b"\x1f\x8b":
            raise ValueError("expected a gzip stream")
        # Keep the checked inode available to feed across the transition.
        yield Path(f"/proc/self/fd/{source.fileno()}"), pin


@contextmanager
def _installed(port: str, seconds: int) -> Generator[int, None, None]:
    # The streamed receiver uses the same descriptors. Never attach to a
    # pre-existing root or send its greeting as a way of probing the peer.
    previous = None
    try:
        device = root_acm.direct_device(port)
    except FileNotFoundError:
        pass
    else:
        previous = root_acm.connection(device)
        if not _fastboot(device) or root_acm.connection(device) != previous:
            raise ValueError(
                "arm before the installed trial on an empty port or Fastboot"
            )
    print(f"Waiting for installed trial on {port}", flush=True)
    with wait_root(port, seconds) as fd:
        if root_acm.connection(root_acm.direct_device(port)) == previous:
            raise ValueError("expected a fresh installed trial connection")
        original = termios.tcgetattr(fd)
        try:
            tty.setraw(fd, termios.TCSANOW)
            yield fd
        finally:
            if os.isatty(fd):
                termios.tcsetattr(fd, termios.TCSANOW, original)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("port", help="direct Linux USB port, e.g. 1-3")
    parser.add_argument("stream", nargs="?", type=Path, help="unpadded root.gz")
    parser.add_argument(
        "pin", nargs="?", type=Path, help="root.sha256 from the matching pack"
    )
    parser.add_argument(
        "--installed-trial",
        action="store_true",
        help="attach on fresh enumeration without a stream or pin (default wait 7200s)",
    )
    parser.add_argument(
        "--extra-minutes",
        type=int,
        metavar="N",
        help="hold an installed observation 1–60 extra minutes before the last login; SIGUSR1 finishes the hold",
    )
    persistence = getattr(client, "persistence", None)
    if callable(persistence):
        parser.add_argument(
            "--persistence",
            action="store_true",
            help="read one installed trial persistence result before any return",
        )
    parser.set_defaults(persistence=False)
    start = parser.add_mutually_exclusive_group()
    start.add_argument(
        "--wait", action="store_true", help="wait for Enter before opening"
    )
    start.add_argument(
        "--wait-root",
        type=int,
        metavar="SECONDS",
        help="wait 1–300 seconds for root enumeration (up to 7200 for installed trials)",
    )
    parser.add_argument("--feed-only", action="store_true", help="skip OS status")
    parser.add_argument(
        "--login", action="store_true", help="sample login twice by default, 30s apart"
    )
    parser.add_argument(
        "--login-samples",
        type=int,
        metavar="COUNT",
        help="take 2–11 login samples with 30s pauses before probes or return (implies --login)",
    )
    parser.add_argument("--power", action="store_true", help="sample battery and fan")
    parser.add_argument(
        "--direct",
        action="store_true",
        help="observe an isolated RAM display test and its final display state",
    )
    parser.add_argument(
        "--display",
        action="store_true",
        help="sample crash, panel and memory evidence after each login (requires matching responder)",
    )
    parser.add_argument(
        "--services", action="store_true", help="query units after login samples"
    )
    parser.add_argument(
        "--steamvr", action="store_true", help="read SteamVR boot journal markers"
    )
    parser.add_argument(
        "--turnip", action="store_true", help="query graphics after login samples"
    )
    parser.add_argument(
        "--vkd3d", action="store_true", help="query VKD3D-Proton prerequisites"
    )
    parser.add_argument(
        "--psi",
        action="store_true",
        help="sample system pressure after --startup when time permits",
    )
    parser.add_argument(
        "--interface-progress",
        action="store_true",
        help="include passive interface counters in the existing --psi slot",
    )
    parser.add_argument("--audio", action="store_true", help="observe audio routing")
    parser.add_argument("--hands", action="store_true", help="read controller states")
    parser.add_argument(
        "--hands-on-display",
        action="store_true",
        help="move --hands into the first eligible --display window with 12 seconds left",
    )
    parser.add_argument(
        "--startup",
        action="store_true",
        help="sample early VR and Steam evidence during --display windows",
    )
    parser.add_argument(
        "--startup2",
        action="store_true",
        help="replace --startup requests with paired named allocation observations",
    )
    parser.add_argument(
        "--platform",
        action="store_true",
        help="classify platform evidence after --steamvr",
    )
    parser.add_argument(
        "--early-platform",
        action="store_true",
        help="sample PLATFORM on new SteamVR journal rejection markers during --startup",
    )
    parser.add_argument(
        "--aborts", action="store_true", help="request terminal compositor abort counts"
    )
    parser.add_argument(
        "--volume-metadata",
        action="store_true",
        help="request final passive split-key metadata on a matched engineering build",
    )
    parser.add_argument(
        "--sharp-panel",
        action="store_true",
        help="read Sharp panel history once after other normal probes",
    )
    parser.add_argument(
        "--sharp-order",
        action="store_true",
        help="with --sharp-panel, distinguish timestamp failures on matched peers",
    )
    parser.add_argument(
        "--tracking",
        action="store_true",
        help="read bounded tracking milestones after immediate --startup and eligible HANDS",
    )
    tracking_mode = parser.add_mutually_exclusive_group()
    parser.add_argument(
        "--tracking-detail",
        action="store_true",
        help="include per-hand optical evidence in --tracking2 or --stock-tracking",
    )
    tracking_mode.add_argument(
        "--tracking2",
        action="store_true",
        help="replace --tracking with interval evidence from a tracking2 responder",
    )
    tracking_mode.add_argument(
        "--stock-tracking",
        action="store_true",
        help="replace --tracking with stock feed metadata from a stock-tracking responder",
    )
    parser.add_argument(
        "--capture-ufs",
        type=Path,
        metavar="DIRECTORY",
        help="receive one paced V2 UFS capture in a prepared private directory after login and probes",
    )
    parser.add_argument(
        "--reboot-bootloader", action="store_true", help="request trial return last"
    )
    parser.add_argument(
        "--return-on-unavailable",
        action="store_true",
        help="with --reboot-bootloader, continue after explicit unavailable replies and exit nonzero",
    )
    parser.add_argument(
        "--xcpu", action="store_true", help="terminal compositor SIGXCPU limits"
    )
    parser.add_argument(
        "--present-summary",
        action="store_true",
        help="read two optional claim-order hints after installed display observations",
    )
    args = parser.parse_args(argv)
    if args.extra_minutes is not None and (
        not args.installed_trial
        or args.persistence
        or not 1 <= args.extra_minutes <= 60
        or not callable(getattr(client, "status_once", None))
    ):
        parser.error(
            "--extra-minutes requires 1–60, --installed-trial and the matching client; excludes --persistence"
        )
    if args.present_summary and (
        not args.installed_trial
        or not args.display
        or not callable(getattr(client, "present_summary", None))
        or not callable(
            getattr(getattr(client, "observations", None), "present_summary", None)
        )
    ):
        parser.error(
            "--present-summary requires --installed-trial --display and the matching kit"
        )
    if args.psi and (not args.startup or not callable(getattr(client, "psi", None))):
        parser.error("--psi requires --startup and the matching client")
    if args.interface_progress and (
        not args.psi
        or not callable(getattr(client, "psi2", None))
        or not callable(
            getattr(getattr(client, "observations", None), "interface_sample", None)
        )
    ):
        parser.error("--interface-progress requires --psi and the matching host kit")
    if args.xcpu and not callable(getattr(client, "xcpu", None)):
        parser.error("--xcpu requires the matching client")
    if args.startup2 and (
        not args.startup or not callable(getattr(client, "startup2", None))
    ):
        parser.error("--startup2 requires --startup and the matching client")
    strict = args.return_on_unavailable
    if args.volume_metadata and not callable(getattr(client, "volume_metadata", None)):
        parser.error("--volume-metadata requires the matching client")
    if args.early_platform and (not args.startup or not hasattr(client, "platform")):
        parser.error("--early-platform requires --startup and the matching client")
    if args.aborts and not hasattr(client, "aborts"):
        parser.error("--aborts requires the matching client")
    if args.platform and (not args.steamvr or not hasattr(client, "platform")):
        parser.error("--platform requires --steamvr and the matching client")
    if args.sharp_order and (
        not args.sharp_panel or not callable(getattr(client, "panel_order", None))
    ):
        parser.error("--sharp-order requires --sharp-panel and the matching client")
    if args.sharp_panel and not hasattr(client, "panel"):
        parser.error("--sharp-panel needs the matching root-status/client.py")
    if strict and not (
        args.reboot_bootloader
        and (
            args.direct
            or args.volume_metadata
            or args.aborts
            or args.xcpu
            or args.display
            or args.steamvr
            or args.sharp_panel
            or args.turnip
            or args.vkd3d
            or args.hands
        )
    ):
        parser.error(
            "--return-on-unavailable requires --reboot-bootloader and --display, --steamvr, --sharp-panel, --aborts, --xcpu, --volume-metadata, --turnip, --vkd3d or --hands (or --direct)"
        )
    if strict and not hasattr(client, "StationUnavailable"):
        parser.error("--return-on-unavailable needs the matching root-status/client.py")
    if args.display and not hasattr(client, "display"):
        parser.error("--display needs the matching root-status/client.py")
    if (args.display or args.direct) and not getattr(client, "HAS_OBSERVATIONS", True):
        parser.error(
            "--display and --direct need status_observations.py beside client.py"
        )
    if args.hands_on_display and not (
        args.display and args.hands and hasattr(client, "StationUnavailable")
    ):
        parser.error(
            "--hands-on-display requires --display --hands and the matching client"
        )
    if args.startup and (not args.display or not hasattr(client, "startup")):
        parser.error(
            "--startup requires --display and the matching root-status/client.py"
        )
    if args.tracking and (not args.startup or not hasattr(client, "tracking")):
        parser.error("--tracking requires --display --startup and the matching client")
    if args.tracking2 and (
        not args.tracking or not callable(getattr(client, "tracking2", None))
    ):
        parser.error("--tracking2 requires --tracking and the matching client")
    if args.stock_tracking and (
        not args.tracking or not callable(getattr(client, "stock_tracking", None))
    ):
        parser.error("--stock-tracking requires --tracking and the matching client")
    if args.tracking_detail and (
        not (args.tracking2 or args.stock_tracking)
        or not callable(getattr(client, "tracking_detail", None))
    ):
        parser.error(
            "--tracking-detail requires --tracking2 or --stock-tracking and the matching client"
        )
    if args.persistence and not args.installed_trial:
        parser.error("--persistence requires --installed-trial")
    if args.installed_trial:
        if (
            args.stream is not None
            or args.pin is not None
            or args.feed_only
            or args.wait
            or args.direct
            or args.capture_ufs is not None
        ):
            parser.error(
                "--installed-trial excludes stream, pin, --feed-only, --wait, --direct and --capture-ufs"
            )
    elif args.stream is None or args.pin is None:
        parser.error("stream and pin are required without --installed-trial")
    limit = 7200 if args.installed_trial else 300
    if args.wait_root is not None and not 1 <= args.wait_root <= limit:
        parser.error(f"--wait-root requires 1–{limit} seconds")
    if args.login_samples is not None and not 2 <= args.login_samples <= 11:
        parser.error("--login-samples requires a count from 2 to 11")
    login = any(
        (
            args.login,
            args.extra_minutes is not None,
            args.display,
            args.login_samples is not None,
            args.power,
            args.services,
            args.steamvr,
            args.turnip,
            args.vkd3d,
            args.audio,
            args.hands,
            args.capture_ufs is not None,
        )
    )
    if args.direct:
        if any(
            (
                args.feed_only,
                args.volume_metadata,
                args.aborts,
                args.xcpu,
                args.login,
                args.login_samples is not None,
                args.display,
                args.startup,
                args.sharp_panel,
                args.services,
                args.steamvr,
                args.turnip,
                args.vkd3d,
                args.audio,
                args.hands,
                args.capture_ufs is not None,
            )
        ):
            parser.error("--direct permits only power and return observations")
        login = False
    if args.feed_only and (
        login
        or args.sharp_panel
        or args.aborts
        or args.xcpu
        or args.volume_metadata
        or args.reboot_bootloader
    ):
        parser.error("--feed-only cannot include observations or a return request")

    incomplete: list[str] = []
    options = (
        {"strict": True}
        if strict
        or args.installed_trial
        or args.direct
        or args.display
        or args.platform
        or args.aborts
        or args.xcpu
        or args.volume_metadata
        or args.sharp_panel
        or args.capture_ufs is not None
        else {}
    )

    def unavailable(name: str, message: str) -> None:
        if not strict and not (args.hands_on_display and name == "hands"):
            raise RuntimeError(message)
        incomplete.append(name)
        print(f"{name}: incomplete: {message}", file=sys.stderr, flush=True)

    hands_pending = args.hands
    stage = "UFS preflight"

    def observe_hands(
        fd: int,
        sample: int | None = None,
        displayed: float | None = None,
        deadline: float | None = None,
    ) -> None:
        nonlocal hands_pending, stage
        before = time.monotonic()
        if deadline is not None and before + _HANDS_SECONDS > deadline:
            return
        stage = "hands"
        hands_pending = False
        message = None
        try:
            states = client.hands(fd, **options)
        except RuntimeError as exc:
            if not (strict or args.hands_on_display) or not isinstance(
                exc, client.StationUnavailable
            ):
                raise
            states = None
            message = str(exc)
        if args.hands_on_display:
            timing = {
                "display_sample": sample,
                "after_display_ms": None
                if displayed is None
                else round((before - displayed) * 1000),
                "duration_ms": round((time.monotonic() - before) * 1000),
                "result": "answered" if states is not None else "unavailable",
            }
            print("hands-window", json.dumps(timing), flush=True)
        if message is not None:
            unavailable(stage, message)
        else:
            print(stage, json.dumps(states), flush=True)

    finish_requested = False

    def finish_setup(_signum: int, _frame: object) -> None:
        nonlocal finish_requested
        finish_requested = True

    previous_handler = None
    try:
        if args.extra_minutes is not None:
            previous_handler = signal.signal(signal.SIGUSR1, finish_setup)
        capture = (
            _prepare_capture(args.capture_ufs) if args.capture_ufs is not None else None
        )
        stage = "local inputs"
        inputs = (
            nullcontext() if args.installed_trial else _upload(args.stream, args.pin)
        )
        with inputs as upload:
            if upload is None:
                opener = _installed(args.port, args.wait_root or 7200)
            else:
                if args.wait:
                    input("Inputs ready. Press Enter at the root USB transition: ")
                print(f"Waiting for Phoenix root on {args.port}", flush=True)
                opener = (
                    wait_root(args.port, args.wait_root)
                    if args.wait_root is not None
                    else root_acm.open_root(args.port)
                )
            stage = "root ACM"
            with opener as fd:
                check = None
                if (
                    strict
                    or args.installed_trial
                    or args.direct
                    or args.display
                    or args.aborts
                    or args.xcpu
                    or args.volume_metadata
                    or capture is not None
                ):
                    connection = root_acm.connection(root_acm.direct_device(args.port))
                    endpoint = root_acm._endpoint(args.port, connection)

                    def check_endpoint() -> None:
                        if (
                            root_acm._endpoint(args.port, connection) != endpoint
                            or os.fstat(fd).st_rdev != endpoint[1]
                        ):
                            raise ValueError("root endpoint changed")

                    check = check_endpoint
                if upload is None:
                    assert check is not None
                    check()
                else:
                    stage = "root transfer"
                    print("Root ACM open; starting transfer", flush=True)
                    feed.feed(fd, *upload)
                    print("Root verified in RAM; OS startup unconfirmed", flush=True)
                    if args.feed_only:
                        return 0
                stage = "systemd status"
                print("Waiting for systemd status", flush=True)
                print(f"systemd state={client.status(fd, **options)}", flush=True)
                if args.direct:
                    stage = "direct"
                    if not observe_direct(fd):
                        unavailable(stage, "display test did not pass")
                if login:
                    delay = 30.0
                    previous_ms: int | None = None
                    previous_sample = 0
                    count = args.login_samples or 2
                    seen: set[int] = set()
                    pending: set[int] = set()
                    previous_psi: tuple[int, dict[str, int]] | None = None
                    previous_interface: tuple[int, dict[str, int]] | None = None
                    for sample in range(1, count + 1):
                        early_sent = False
                        if sample > 1:
                            time.sleep(delay)
                        extended = sample == count and args.extra_minutes is not None
                        if extended:
                            stage = "installed setup window"
                            assert check is not None
                            _setup_window(
                                fd, args.extra_minutes, check, lambda: finish_requested
                            )
                            previous_psi = previous_interface = None
                            # Retain the last clock for regression checks only.
                            previous_sample = 0
                        stage = f"login {sample}"
                        print(
                            stage, json.dumps(client.login(fd, **options)), flush=True
                        )
                        if args.display:
                            stage = f"display {sample}"
                            started = time.monotonic()
                            evidence = client.display(fd)
                            displayed = time.monotonic()
                            print(stage, json.dumps(evidence), flush=True)
                            if evidence["journal"] == "unavailable":
                                unavailable(stage, "display journal unavailable")
                            eligible = (
                                args.hands_on_display
                                and hands_pending
                                and all(
                                    evidence[key] is True
                                    for key in (
                                        "vrserver_live",
                                        "monado_mapped",
                                        "station_socket",
                                    )
                                )
                            )
                            if eligible and not args.startup:
                                observe_hands(fd, sample, displayed, started + 30)
                            if args.startup:
                                # Start once after DISPLAY. Reserve the entire host
                                # timeout before the next LOGIN; skip missed slots.
                                last = None
                                for slot in range(6 if sample < count else 1):
                                    now = time.monotonic()
                                    due = started + slot * 5
                                    if slot and (
                                        now > due
                                        or (last is not None and due - last < 4.5)
                                    ):
                                        continue
                                    if due > now:
                                        time.sleep(due - now)
                                    if (
                                        sample < count
                                        and time.monotonic() + 4.5 > started + 30
                                    ):
                                        if slot == 0 and args.tracking:
                                            print(
                                                f"tracking {sample} skipped_budget",
                                                flush=True,
                                            )
                                        break
                                    last = time.monotonic()
                                    stage = f"startup {sample}.{slot}"
                                    report = (
                                        client.startup2(fd)
                                        if args.startup2
                                        else client.startup(fd)
                                    )
                                    print(stage, json.dumps(report), flush=True)
                                    if args.early_platform:
                                        new = _rejections(report) - seen
                                        pending.update(new)
                                        seen.update(new)
                                    if "unavailable" in (
                                        report["file_probe"],
                                        report["system_probe"],
                                    ):
                                        unavailable(
                                            stage, "startup evidence incomplete"
                                        )
                                    if slot == 0 and eligible:
                                        observe_hands(
                                            fd, sample, displayed, started + 30
                                        )
                                    if slot == 0 and args.tracking:
                                        stage = f"tracking {sample}"
                                        if time.monotonic() + 4.5 > started + 30:
                                            print(stage, "skipped_budget", flush=True)
                                            break
                                        baseline = None if extended else previous_ms
                                        observation: dict[str, Any] = dict(
                                            client.tracking_detail(
                                                fd, baseline, args.stock_tracking
                                            )
                                            if args.tracking_detail
                                            else client.stock_tracking(fd, baseline)
                                            if args.stock_tracking
                                            else client.tracking2(fd, baseline)
                                            if args.tracking2
                                            else client.tracking(fd, baseline)
                                        )
                                        if (
                                            extended
                                            and previous_ms is not None
                                            and observation["sample_ms"] is not None
                                            and observation["sample_ms"] <= previous_ms
                                        ):
                                            raise ValueError(
                                                "tracking clock did not advance"
                                            )
                                        interval_gap = observation.pop("gap", False)
                                        print(
                                            stage,
                                            json.dumps(
                                                {
                                                    "previous_sample": previous_sample
                                                    or None,
                                                    "gap": extended
                                                    or sample > previous_sample + 1
                                                    or interval_gap,
                                                    **observation,
                                                }
                                            ),
                                            flush=True,
                                        )
                                        if observation["sample_ms"] is not None:
                                            previous_ms = observation["sample_ms"]
                                            previous_sample = sample
                                        if observation.get(
                                            "incomplete"
                                        ) or "unavailable" in (
                                            observation.get("head"),
                                            observation.get("tail"),
                                        ):
                                            unavailable(
                                                stage,
                                                "stock observation incomplete"
                                                if args.stock_tracking
                                                else "tracking journal incomplete",
                                            )
                                    if (
                                        pending
                                        and not early_sent
                                        and time.monotonic() + _PLATFORM_SECONDS
                                        <= started + 30
                                    ):
                                        stage = f"early-platform {sample}.{slot}"
                                        early_sent = True
                                        window = _early_window(
                                            pending, client.platform(fd)
                                        )
                                        pending.clear()
                                        print(stage, json.dumps(window), flush=True)
                                        if window["coverage"] == "unavailable":
                                            unavailable(
                                                stage,
                                                "platform journal query unavailable",
                                            )
                                    if args.psi:
                                        stage = f"psi {sample}.{slot}"
                                        label = f"interface {sample}.{slot}"
                                        # Never reserve time ahead of another probe or catch up.
                                        deadline = started + (
                                            30 if sample == count else (slot + 1) * 5
                                        )
                                        if (
                                            time.monotonic() + client.PSI_SECONDS
                                            >= deadline
                                        ):
                                            print(stage, "skipped_budget", flush=True)
                                            if args.interface_progress:
                                                print(
                                                    label, "skipped_budget", flush=True
                                                )
                                            previous_psi = None
                                            previous_interface = None
                                            continue
                                        index = (sample - 1) * 6 + slot
                                        network = None
                                        if args.interface_progress:
                                            current, network = client.psi2(fd)
                                            if network is None:
                                                print(label, "unavailable", flush=True)
                                                previous_interface = None
                                            else:
                                                net_window = _interface_window(
                                                    index, network, previous_interface
                                                )
                                                print(
                                                    label,
                                                    json.dumps(net_window),
                                                    flush=True,
                                                )
                                                previous_interface = index, network
                                        else:
                                            current = client.psi(fd)
                                        if current is None:
                                            print(stage, "unavailable", flush=True)
                                            previous_psi = None
                                            unavailable(
                                                stage, "system pressure unavailable"
                                            )
                                        else:
                                            window_psi = _psi_window(
                                                index, current, previous_psi
                                            )
                                            print(
                                                stage,
                                                json.dumps(window_psi),
                                                flush=True,
                                            )
                                            previous_psi = index, current
                                        if args.interface_progress and network is None:
                                            unavailable(
                                                label, "interface counters unavailable"
                                            )
                            delay = max(0.0, 30 - (time.monotonic() - started))
                    if pending:
                        print(
                            "early-platform skipped_budget",
                            json.dumps({"marker_ms": sorted(pending)}),
                            flush=True,
                        )
                if args.power:
                    stage = "power"
                    print(stage, json.dumps(client.power(fd, **options)), flush=True)
                if args.services:
                    stage = "services"
                    print(stage, json.dumps(client.services(fd, **options)), flush=True)
                if args.steamvr:
                    stage = "steamvr"
                    markers = client.steamvr(fd, **options)
                    print(stage, json.dumps(markers), flush=True)
                    if markers["scope"] == "unavailable":
                        unavailable(stage, "SteamVR journal query unavailable")
                if args.platform:
                    stage = "platform"
                    evidence = client.platform(fd)
                    print(stage, json.dumps(evidence), flush=True)
                    if evidence["coverage"] == "unavailable":
                        unavailable(stage, "platform journal query unavailable")
                if args.turnip:
                    stage = "turnip"
                    graphics = client.turnip(fd, **options)
                    print(stage, json.dumps(graphics), flush=True)
                    if strict and graphics["turnip"] == "unknown":
                        unavailable(stage, "Turnip evidence unknown")
                if args.vkd3d:
                    stage = "vkd3d"
                    report = client.vkd3d(fd, **options)
                    print(stage, json.dumps(report), flush=True)
                    if report["vkd3d"] == "unknown":
                        unavailable(stage, "no usable VKD3D probe reply")
                    elif strict and report["vkd3d"] == "unavailable":
                        unavailable(stage, "VKD3D adapter unavailable")
                if args.audio:
                    stage = "audio"
                    try:
                        audio = client.audio(fd, **options)
                    except (ValueError, KeyError) as exc:
                        raise RuntimeError("invalid audio status reply") from exc
                    print(stage, json.dumps(audio), flush=True)
                if hands_pending:
                    observe_hands(fd)
                if args.sharp_panel:
                    stage = "sharp-panel"
                    panel = (
                        client.panel_order(fd) if args.sharp_order else client.panel(fd)
                    )
                    print(stage, json.dumps(panel), flush=True)
                    if panel["journal"] == "unavailable":
                        unavailable(stage, "Sharp panel journal unavailable")
                if args.aborts:
                    stage = "aborts"
                    counts = client.aborts(fd)
                    print(stage, json.dumps(counts), flush=True)
                    if counts is None:
                        unavailable(stage, "abort counts unavailable")
                if args.xcpu:
                    stage = "xcpu"
                    assert check is not None
                    check()
                    limits = client.xcpu(fd)
                    check()
                    print(stage, json.dumps(limits), flush=True)
                    if limits is None:
                        unavailable(stage, "compositor limits unavailable")
                if args.volume_metadata:
                    stage = "volume-metadata"
                    assert check is not None
                    check()
                    volume = client.volume_metadata(fd)
                    check()
                    print(stage, json.dumps(volume), flush=True)
                    if volume["main"] != "same":
                        unavailable(stage, "volume metadata incomplete")
                if args.installed_trial:
                    stage = "installed trial endpoint"
                    assert check is not None
                    check()
                    if args.present_summary:
                        stage = "present-summary"
                        summary = client.present_summary(fd)
                        check()
                        print(stage, json.dumps(summary), flush=True)
                    if args.persistence:
                        stage = "persistence"
                        assert callable(persistence)
                        result = persistence(fd)
                        check()
                        if result not in (
                            "written",
                            "verified",
                            "failed",
                            "unavailable",
                        ):
                            raise ValueError("invalid persistence result")
                        print(stage, result, flush=True)
                        if result in ("failed", "unavailable"):
                            incomplete.append(stage)
                if capture is not None:
                    stage = "UFS capture"
                    assert check is not None
                    check()
                    print("Receiving one paced UFS V2 capture", flush=True)
                    kind = capture(fd)
                    if kind == "images":
                        print(
                            "UFS images: four readbacks verified. Keep installed.json.sha256 "
                            "separately on private storage. After flashing the trial, "
                            "boot.img contains trial boot rather than original Android boot.",
                            flush=True,
                        )
                    else:
                        incomplete.append("UFS images")
                        print(
                            "UFS inventory-only: geometry received; no images",
                            flush=True,
                        )
                    stage = "post-capture systemd status"
                    check()
                    print(
                        f"post-capture systemd state={client.status_once(fd)}",
                        flush=True,
                    )
                if args.reboot_bootloader:
                    stage = "bootloader request"
                    state = _return(fd, args.port, check)
                    print(
                        f"Bootloader request sent (prior state={state}); "
                        "root USB detached; verify the next boot separately",
                        flush=True,
                    )
                if incomplete:
                    print(
                        "Incomplete observations: " + ", ".join(incomplete),
                        file=sys.stderr,
                        flush=True,
                    )
                    return 1
    except (
        EOFError,
        OSError,
        termios.error,
        ValueError,
        KeyError,
        RuntimeError,
    ) as exc:
        print(f"{stage}: {exc}", file=sys.stderr, flush=True)
        return 1
    finally:
        if previous_handler is not None:
            signal.signal(signal.SIGUSR1, previous_handler)
    return 0


if __name__ == "__main__":
    sys.exit(main())
