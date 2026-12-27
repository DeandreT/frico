# SPDX-License-Identifier: MIT
"""Feed a temporary Phoenix root and observe startup on one direct USB port."""

import argparse
import json
from pathlib import Path
import re
import sys
import termios
import time

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import feed
import root_acm

sys.path.insert(0, str(HERE.parent / "root-status"))
import client


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("port", help="direct Linux USB port, e.g. 1-3")
    parser.add_argument("stream", type=Path, help="unpadded root.gz")
    parser.add_argument("pin", type=Path, help="root.sha256 from the matching pack")
    parser.add_argument(
        "--wait", action="store_true", help="wait for Enter before opening"
    )
    parser.add_argument("--feed-only", action="store_true", help="skip OS status")
    parser.add_argument(
        "--login", action="store_true", help="sample login twice, 30s apart"
    )
    parser.add_argument(
        "--services", action="store_true", help="query units after login samples"
    )
    parser.add_argument(
        "--turnip", action="store_true", help="query graphics after login samples"
    )
    parser.add_argument(
        "--reboot-bootloader", action="store_true", help="request trial return last"
    )
    args = parser.parse_args(argv)
    login = args.login or args.services or args.turnip
    if args.feed_only and (login or args.reboot_bootloader):
        parser.error("--feed-only cannot include observations or a return request")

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
            with root_acm.open_root(args.port) as fd:
                stage = "root transfer"
                print("Root ACM open; starting transfer", flush=True)
                feed.feed(fd, stream, pin)
                print("Root verified in RAM; OS startup unconfirmed", flush=True)
                if args.feed_only:
                    return 0
                stage = "systemd status"
                print("Waiting for systemd status", flush=True)
                print(f"systemd state={client.status(fd)}", flush=True)
                if login:
                    stage = "login 1"
                    print(stage, json.dumps(client.login(fd)), flush=True)
                    time.sleep(30)
                    stage = "login 2"
                    print(stage, json.dumps(client.login(fd)), flush=True)
                if args.services:
                    stage = "services"
                    print(stage, json.dumps(client.services(fd)), flush=True)
                if args.turnip:
                    stage = "turnip"
                    print(stage, json.dumps(client.turnip(fd)), flush=True)
                if args.reboot_bootloader:
                    stage = "bootloader request"
                    state = client.reboot_bootloader(fd)
                    print(
                        f"Bootloader request sent (prior state={state}); "
                        "verify the next boot separately",
                        flush=True,
                    )
    except (EOFError, OSError, termios.error, ValueError, KeyError) as exc:
        print(f"{stage}: {exc}", file=sys.stderr, flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
