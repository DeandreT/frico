# SPDX-License-Identifier: MIT
"""Export only public, pinned source files into an empty private directory."""

import argparse
from pathlib import Path
import subprocess

HERE = Path(__file__).resolve().parent
PROTON = HERE.parent
BRINGUP = PROTON.parents[1]
REPAIR = "6df22a491655554c15c76726e9b45503cce693b6"
CAPTURE = "44987bc32d6a3ad7c9fe2ce61196cb685ca3a556"
OBSERVE = "75edcc3207843746cfc9772167392396776e3011"
PAUSED = "4fc0aeac4978aea3f8ab813950053d39e3f79783"
CALLER = "9be05e89db5953fbd941f7eb9257db3cf292fceb"
EVENTS = "5ce679e17f4679e8875a2f136ef8d0ddd737fe4f"
GATE = "834ef8f09b76364522036fd8db31171c63265c25"


def diagnostic_client(data: bytes) -> bytes:
    """Annotate only the exported copy. Leave framing, clocks and matching intact."""
    text = data.decode()
    for anchor, replacement in (
        (
            "    blocking = os.get_blocking(fd)\n",
            "    blocking = os.get_blocking(fd)\n    completed = False\n",
        ),
        (
            """        yield
    finally:
        os.set_blocking(fd, blocking)
        if original is not None:
            termios.tcsetattr(fd, termios.TCSANOW, original)""",
            """        yield
        completed = True
    finally:
        try:
            os.set_blocking(fd, blocking)
            if original is not None:
                termios.tcsetattr(fd, termios.TCSANOW, original)
        except (OSError, termios.error):
            if completed:
                raise""",
        ),
        (
            "    discover: bool = True,\n",
            "    discover: bool = True,\n    evidence=None,\n",
        ),
        (
            "            data = os.read(fd, 512)\n",
            (
                "            data = os.read(fd, 512)\n"
                "            if data and evidence is not None:\n"
                "                evidence.received = 'unmatched'\n"
            ),
        ),
        (
            "                        if request_reboot:\n",
            (
                "                        if evidence is not None:\n"
                "                            evidence.received = 'challenge'\n"
                "                        if request_reboot:\n"
            ),
        ),
        (
            'raise TimeoutError("Phoenix write timed out")',
            'raise WriteTimeout("Phoenix write timed out")',
        ),
        (
            "def _send(fd: int, data: bytes, deadline: float)",
            (
                "class WriteTimeout(TimeoutError):\n    pass\n\n\n"
                "def _send(fd: int, data: bytes, deadline: float, evidence)"
            ),
        ),
        (
            '+ kind + b" " + token + b"\\n", deadline)',
            '+ kind + b" " + token + b"\\n", deadline, evidence)',
        ),
        (
            'command + token + b"\\n", deadline)',
            'command + token + b"\\n", deadline, evidence)',
        ),
        (
            "written = os.write(fd, data)",
            "written = os.write(fd, data) if evidence is None else evidence.write(fd, data)",
        ),
        (
            "def login(fd: int, timeout: float = 30, *, strict: bool = False)",
            "def login(fd: int, timeout: float = 30, *, strict: bool = False, evidence=None)",
        ),
        (
            '_query(fd, timeout, False, b"LOGIN", strict=strict)',
            '_query(fd, timeout, False, b"LOGIN", strict=strict, evidence=evidence)',
        ),
        (
            "def status(fd: int, timeout: float = 120, *, strict: bool = False)",
            "def status(fd: int, timeout: float = 120, *, strict: bool = False, evidence=None)",
        ),
        (
            "return _query(fd, timeout, False, strict=strict)",
            "return _query(fd, timeout, False, strict=strict, evidence=evidence)",
        ),
        (
            "def reboot(fd: int, timeout: float = 10)",
            "def reboot(fd: int, timeout: float = 10, *, evidence=None)",
        ),
        (
            "return _query(fd, timeout, True)\n",
            "return _query(fd, timeout, True, evidence=evidence)\n",
        ),
    ):
        if text.count(anchor) != 1:
            raise ValueError("unexpected serial client")
        text = text.replace(anchor, replacement)
    return text.encode()


def diagnostic_swap(data: bytes) -> bytes:
    """Opt in only the application wrapper; mark existing log extents at A/B."""
    launch = b"target], stdout=log, stderr=log"
    ready = b'                event("ready", ready)'
    if data.count(launch) != 1 or data.count(ready) != 1:
        raise ValueError("unexpected swap caller")
    return data.replace(
        launch, launch + b', env={**os.environ, "VK_LOADER_DEBUG": "layer"}'
    ).replace(
        ready,
        ready
        + b"""
                try:
                    extent = os.fstat(log.fileno()).st_size
                except OSError:
                    extent = "unavailable"
                event("wsi-boundary", ready, extent)""",
    )


def export(dest: Path, *, wsi: bool = False) -> None:
    dest.mkdir(mode=0o700)
    for revision, directory, names in (
        (REPAIR, "steam-repair", ("stage.py", "repair.py")),
        (CAPTURE, "full", ("seat_capture.py", "seat_capture.c")),
        (
            OBSERVE,
            "full",
            ("welcome_observer.py", "seat_memory.py", "seat_foreground.py"),
        ),
        (
            PAUSED,
            "full",
            (
                "installed_release.py",
                "installed_witness.py",
                "release-fixture/usr/lib/frico/state_refs.py",
            ),
        ),
        (GATE, "full", ("seat-login-gate.sh", "seat-login-failed.service")),
        (CALLER, "root-status", ("client.py",)),
        (
            CALLER,
            "steam-play/proton",
            (
                "seat_identity.py",
                "seat_swap.sh",
                "swap12.c",
            ),
        ),
        (
            EVENTS,
            "steam-play/proton",
            (
                "seat_swap.py",
                "seat_pixels.py",
                "d3d12.py",
            ),
        ),
    ):
        for name in names:
            data = subprocess.check_output(
                ["git", "show", f"{revision}:bringup/{directory}/{name}"], cwd=HERE
            )
            if name == "client.py":
                (dest / "installed_client.py").write_bytes(diagnostic_client(data))
            if wsi and name == "seat_swap.py":
                data = diagnostic_swap(data)
            (dest / Path(name).name).write_bytes(data)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("dest", type=Path)
    parser.add_argument("--wsi", action="store_true")
    args = parser.parse_args()
    export(args.dest, wsi=args.wsi)
