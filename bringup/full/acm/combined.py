# SPDX-License-Identifier: MIT
"""Diskless Linux USB trial. Observe actual writes without supplying replies."""

from contextlib import redirect_stderr, redirect_stdout
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import sys
import time

from acm.sender import configured, guest_mode


def main() -> None:
    if guest_mode() != "combined":
        raise RuntimeError("expected combined guest")
    sys.path.insert(0, "/repo/bringup/full")
    import transfer

    sys.path.insert(0, "/repo/bringup/ufs")
    from acm_capture import inputs

    capture, source, geometry, records = inputs()
    Path("/case").write_text("images")
    pid, monitor, _ = configured()
    os.close(monitor)
    tty = Path("/sys/class/tty/ttyACM0").resolve(strict=True)
    port = tty.parents[2].name
    dev = Path("/dev/ttyACM0").stat().st_rdev
    opens = []
    requests: list[tuple[bytes, float]] = []
    credits = 0
    descriptors: set[int] = set()
    write = os.write

    def audit(event: str, args: tuple[object, ...]) -> None:
        if event == "open" and args[0] == "/dev/ttyACM0":
            opens.append(time.monotonic())

    def trace(fd: int, data: bytes, /) -> int:
        nonlocal credits
        if os.fstat(fd).st_rdev == dev:
            descriptors.add(fd)
            # Linux TIOCGEXCL, including the greeting and final return.
            assert fcntl.ioctl(fd, 0x80045440, bytes(4)) == (1).to_bytes(4, "little")
            if data == b"\x06":
                credits += 1
            elif isinstance(data, bytes):
                requests.append((data.strip(), time.monotonic()))
        return write(fd, data)

    probes = ["power", "services", "steamvr", "turnip", "vkd3d", "audio", "hands"]
    args = [port, "/good.gz", "/pin", "--login-samples", "2"]
    args.extend("--" + name for name in probes)
    args.extend(
        [
            "--capture-ufs",
            str(capture),
            "--reboot-bootloader",
            "--return-on-unavailable",
        ]
    )
    sys.addaudithook(audit)
    log = io.StringIO()
    os.write = trace  # ty: ignore[invalid-assignment]
    try:
        with redirect_stdout(log), redirect_stderr(log):
            code = transfer.main(args)
    finally:
        os.write = write
        print(log.getvalue())
    assert code == 1 and "Incomplete observations:" in log.getvalue()
    assert (
        "hands: incomplete:" in log.getvalue() and "root USB detached" in log.getvalue()
    )
    assert os.waitpid(pid, 0) == (pid, 0)
    assert not tty.parents[2].exists()
    assert Path("/requests").read_text().splitlines() == [
        "show --property=SystemState --value",
    ] * 3 + ["--no-block --reboot-argument=bootloader reboot"]
    assert len(opens) == len(descriptors) == 1
    commands = [
        line.split()[0].removeprefix(b"FRICO_OS_").decode() for line, _ in requests
    ]
    first = commands.index("LOGIN")
    print(
        "commands",
        commands,
        "credits",
        credits,
        "login spacing",
        requests[first + 1][1] - requests[first][1],
    )
    assert commands == ["STATUS"] * first + [
        "LOGIN",
        "LOGIN",
        *(p.upper() for p in probes),
        "FRICO_UFS_V2",
        "STATUS",
        "STATUS_BOOTLOADER",
        "REBOOT_BOOTLOADER",
    ]
    assert first >= 1 and requests[first + 1][1] - requests[first][1] >= 30
    assert requests[-3][0].split()[1] != requests[first - 1][0].split()[1]
    assert requests[-1][0].split()[1] == requests[-2][0].split()[1]
    assert credits == 128
    images = capture / "images"
    assert (images / "geometry.txt").read_bytes() == geometry
    manifest = (images / "installed.json").read_bytes()
    assert json.loads(manifest) == records
    assert (capture / "installed.json.sha256").read_text() == hashlib.sha256(
        manifest
    ).hexdigest() + "\n"
    for role in records:
        assert (images / f"{role}.img").read_bytes() == (source / role).read_bytes()
    print(
        "One exclusive ACM open, verified images, incomplete probes, delivered return and dummy USB detach"
    )


if __name__ == "__main__":
    main()
