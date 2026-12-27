# SPDX-License-Identifier: MIT
"""Feed a temporary Phoenix root and observe startup on one direct USB port."""

import argparse
from array import array
from collections.abc import Callable
import fcntl
import json
import os
from pathlib import Path
import re
import sys
import termios
import time
import tty

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import feed
import root_acm
from wait_root import wait_root

sys.path.insert(0, str(HERE.parent / "root-status"))
import client

_RETURN_SECONDS = 30.0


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("port", help="direct Linux USB port, e.g. 1-3")
    parser.add_argument("stream", type=Path, help="unpadded root.gz")
    parser.add_argument("pin", type=Path, help="root.sha256 from the matching pack")
    start = parser.add_mutually_exclusive_group()
    start.add_argument(
        "--wait", action="store_true", help="wait for Enter before opening"
    )
    start.add_argument(
        "--wait-root",
        type=int,
        metavar="SECONDS",
        help="wait 1–300 seconds for Fastboot to give way to the root gadget",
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
    parser.add_argument("--audio", action="store_true", help="observe audio routing")
    parser.add_argument("--hands", action="store_true", help="read controller states")
    parser.add_argument(
        "--reboot-bootloader", action="store_true", help="request trial return last"
    )
    parser.add_argument(
        "--return-on-unavailable",
        action="store_true",
        help="with --reboot-bootloader, continue after explicit unavailable replies and exit nonzero",
    )
    args = parser.parse_args(argv)
    strict = args.return_on_unavailable
    if strict and not (
        args.reboot_bootloader
        and (args.steamvr or args.turnip or args.vkd3d or args.hands)
    ):
        parser.error(
            "--return-on-unavailable requires --reboot-bootloader and --steamvr, --turnip, --vkd3d or --hands"
        )
    if strict and not hasattr(client, "StationUnavailable"):
        parser.error("--return-on-unavailable needs the matching root-status/client.py")
    if args.wait_root is not None and not 1 <= args.wait_root <= 300:
        parser.error("--wait-root requires 1–300 seconds")
    if args.login_samples is not None and not 2 <= args.login_samples <= 11:
        parser.error("--login-samples requires a count from 2 to 11")
    login = any(
        (
            args.login,
            args.login_samples is not None,
            args.power,
            args.services,
            args.steamvr,
            args.turnip,
            args.vkd3d,
            args.audio,
            args.hands,
        )
    )
    if args.feed_only and (login or args.reboot_bootloader):
        parser.error("--feed-only cannot include observations or a return request")

    incomplete: list[str] = []
    options = {"strict": True} if strict else {}

    def unavailable(name: str, message: str) -> None:
        if not strict:
            raise RuntimeError(message)
        incomplete.append(name)
        print(f"{name}: incomplete: {message}", file=sys.stderr, flush=True)

    stage = "local inputs"
    try:
        if not args.pin.is_file() or not args.stream.is_file():
            raise ValueError("expected regular pin and stream files")
        if args.pin.stat().st_size > 128:
            raise ValueError("expected a small root.sha256 file")
        pin = args.pin.read_text("ascii").strip()
        if not re.fullmatch("[0-9a-f]{64}", pin):
            raise ValueError("expected root SHA-256")
        with args.stream.open("rb") as source:
            if source.read(2) != b"\x1f\x8b":
                raise ValueError("expected a gzip stream")
            # Keep the checked inode available to feed's Path API across the transition.
            stream = Path(f"/proc/self/fd/{source.fileno()}")
            if args.wait:
                input("Inputs ready. Press Enter at the root USB transition: ")
            stage = "root ACM"
            print(f"Waiting for Phoenix root on {args.port}", flush=True)
            opener = (
                wait_root(args.port, args.wait_root)
                if args.wait_root is not None
                else root_acm.open_root(args.port)
            )
            with opener as fd:
                check = None
                if strict:
                    connection = root_acm.connection(root_acm.direct_device(args.port))
                    endpoint = root_acm._endpoint(args.port, connection)

                    def check_endpoint() -> None:
                        if (
                            root_acm._endpoint(args.port, connection) != endpoint
                            or os.fstat(fd).st_rdev != endpoint[1]
                        ):
                            raise ValueError("root endpoint changed before return")

                    check = check_endpoint
                stage = "root transfer"
                print("Root ACM open; starting transfer", flush=True)
                feed.feed(fd, stream, pin)
                print("Root verified in RAM; OS startup unconfirmed", flush=True)
                if args.feed_only:
                    return 0
                stage = "systemd status"
                print("Waiting for systemd status", flush=True)
                print(f"systemd state={client.status(fd, **options)}", flush=True)
                if login:
                    for sample in range(1, (args.login_samples or 2) + 1):
                        if sample > 1:
                            time.sleep(30)
                        stage = f"login {sample}"
                        print(
                            stage, json.dumps(client.login(fd, **options)), flush=True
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
                if args.hands:
                    stage = "hands"
                    try:
                        print(
                            stage, json.dumps(client.hands(fd, **options)), flush=True
                        )
                    except RuntimeError as exc:
                        if not strict or not isinstance(exc, client.StationUnavailable):
                            raise
                        unavailable(stage, str(exc))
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
    return 0


if __name__ == "__main__":
    sys.exit(main())
