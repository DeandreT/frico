# SPDX-License-Identifier: MIT
"""Classify ordinary diagnostics after the pinned raw-hand observer returns."""

from collections import Counter
from pathlib import Path
import re
import runpy
import subprocess
import time

ASSERT = re.compile(r"\bassert(?:ion)?\b.*\b(?:failed|failure)\b", re.IGNORECASE)
SOURCE = {
    "fixture": r"\b(?:pico_sensors|hand_transport|raw_hands)\.c:",
    "driver": r"\b(?:ovrd_driver\.cpp|pico4_\w+\.c):",
    "pulse": r"(?:pulse(?:core)?/mainloop\.c:|mainloop\.c:.*mainloop_defer_enable)",
    "libc": r"\b(?:malloc|pthread_mutex_\w+|tpp)\.c:",
    "runtime": r"\b(?:vrserver|vrclient)/[\w./-]+\.(?:cpp|cc|c):",
}
MODULE = {
    "driver": "driver_monado.so",
    "fixture": "sensors.so",
    "server": "vrserver",
    "client": "raw_hands",
    "runtime-client": "vrclient.so",
    "pulse": "libpulse.so",
    "libc": "libc.so",
    "loader": "ld-linux-aarch64.so",
}
WORKER = {
    "controller-start": "Starting controller pose update thread",
    "controller-stop": "Stopping controller pose update thread",
    "hmd-start": "Starting HMD pose update thread",
    "hmd-stop": "Stopping HMD pose update thread",
    "station-open": "FIXTURE station open",
    "station-close": "FIXTURE station close",
    "ssc-open": "FIXTURE SSC open",
    "ssc-close": "FIXTURE SSC close",
    "graceful": "Graceful exit",
}


def categories(text: str) -> dict[str, int]:
    counts: Counter[str] = Counter()
    for line in text.splitlines():
        for label, marker in WORKER.items():
            if marker in line:
                counts[label] += 1
        if ASSERT.search(line):
            matches = [
                key
                for key, pat in SOURCE.items()
                if re.search(pat, line, re.IGNORECASE)
            ]
            counts["assert-" + (matches[0] if len(matches) == 1 else "unknown")] += 1
        signal = re.search(r"\b(SIGSEGV|SIGABRT|SIGILL|SIGBUS|SIGKILL)\b", line)
        if signal:
            counts[signal[1]] += 1
        if signal or re.search(
            r"\b(?:segfault|unhandled (?:fault|exception))\b", line, re.IGNORECASE
        ):
            # A nearby library name, loaded object or stack entry is insufficient.
            modules = re.findall(
                r"(?:\bSIG(?:SEGV|ILL|BUS|ABRT) in |"
                r"\bsegfault at [\da-fx]+(?: (?:ip|sp|error) [\da-fx]+)* in |"
                r"\bfaulting module[:=]\s*)([\w./+-]+)",
                line,
                re.IGNORECASE,
            )
            label = "unknown"
            if len(modules) == 1:
                name = modules[0].rsplit("/", 1)[-1]
                for key, basename in MODULE.items():
                    if name == basename or (
                        basename.endswith(".so")
                        and re.fullmatch(re.escape(basename) + r"(?:\.\d+)+", name)
                    ):
                        label = key
                        break
            counts["fault-module-" + label] += 1
    return dict(counts)


def report() -> None:
    logs = Path(".local/share/Steam/logs")
    for source, path in (
        ("stdio", Path("server.log")),
        ("runtime", logs / "vrserver.txt"),
    ):
        if path.is_file():
            print("PASSIVE", source, categories(path.read_text(errors="replace")))
        else:
            print("PASSIVE", source, "unavailable")
    try:
        result = subprocess.run(["dmesg"], capture_output=True, timeout=2, check=False)
    except (OSError, subprocess.TimeoutExpired):
        result = None
    if result is None or result.returncode:
        print("PASSIVE kernel unavailable")
        return
    # Only ordinary guest reports that identify a relevant process on that line.
    for comm in ("vrserver", "raw_hands"):
        lines = [
            line
            for line in result.stdout.decode(errors="replace").splitlines()
            if re.search(rf"\b{comm}\[\d+\]", line)
        ]
        print("PASSIVE kernel", comm, categories("\n".join(lines)))


if __name__ == "__main__":
    if Path("/run/hand_recovery.py").is_file():
        print("HANDS passive-entry ns", time.monotonic_ns())
    if (
        any(Path("/run", flag).exists() for flag in ("hand-pulse", "audio"))
        or not Path("/run/pico-test").is_file()
    ):
        raise SystemExit(2)
    try:
        runpy.run_path("/run/hand_guest.py", run_name="__main__")
    finally:
        report()
