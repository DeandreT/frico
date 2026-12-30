# SPDX-License-Identifier: MIT
"""Read the optional local report. Only fixed summaries reach the renderer."""

import os
from pathlib import Path
import re
from selectors import EVENT_READ, DefaultSelector
import signal
import subprocess
from threading import Event
import time

COMMAND = Path("/usr/bin/frico-setup-report")
LIMIT = 2048
TIMEOUT = 35
Page = tuple[str, list[str]]


def available() -> bool:
    return (
        os.getuid() == os.geteuid() == 1000
        and COMMAND.is_file()
        and os.access(COMMAND, os.X_OK)
    )


def read(previous: bool, cancel: Event, stopping: Event) -> bytes | None:
    if not available() or cancel.is_set() or stopping.is_set():
        return None
    deadline = time.monotonic() + TIMEOUT
    with (
        DefaultSelector() as selector,
        subprocess.Popen(
            [str(COMMAND), "--previous" if previous else "--current"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        ) as child,
    ):
        assert child.stdout
        data = bytearray()
        try:
            selector.register(child.stdout, EVENT_READ)
            while (
                not cancel.is_set()
                and not stopping.is_set()
                and time.monotonic() < deadline
            ):
                if not selector.select(0.1):
                    continue
                part = os.read(child.stdout.fileno(), LIMIT + 1 - len(data))
                if not part:
                    if child.poll() is not None:
                        return bytes(data) if child.returncode == 0 else None
                    cancel.wait(0.05)
                    continue
                data.extend(part)
                if len(data) > LIMIT:
                    return None
        finally:
            if child.returncode is None:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            # Popen's context manager closes the pipe and waits for the child.
    return None


def markers(value: str) -> str:
    if value == "changed during read (partial)":
        return "CHANGED DURING READ - PARTIAL"
    prefix = "appeared during read (partial): "
    suffix = " (partial)"
    partial = value.startswith(prefix) or value.endswith(suffix)
    value = value.removeprefix(prefix).removesuffix(suffix)
    summary = {
        "no usable data": "NO DATA",
        "no recognized markers": "NO MARKERS",
        "absent": "NO LOG",
    }.get(value)
    if not summary:
        groups = {
            "CHECK": {"check", "metadata-request", "response"},
            "TRANSFER": {
                "manifest-download",
                "package-download",
                "downloaded",
                "bundle-transfer",
            },
            "INSTALL": {"installing", "installed", "updated"},
            "ERROR": {
                "manifest-failed",
                "download-failed",
                "fetch-failed",
                "rejected",
                "install-failed",
                "failed",
                "slot-A-lookup-error",
                "slot-B-lookup-error",
                "boot-state-error",
            },
        }
        tokens = set(value.split(", "))
        if tokens.difference(*groups.values()):
            return "UNAVAILABLE"
        summary = ", ".join(name for name, group in groups.items() if group & tokens)
    return summary + (" - PARTIAL" if partial else "")


def compositor(value: str) -> str:
    if value == "no data":
        return "NO DATA"
    if re.fullmatch(
        r"verified; report-us=(?:[0-9]+|unknown) CPU-seconds=[a-z0-9/]+ RT-us=[a-z0-9/]+ \(soft/hard\)",
        value,
    ):
        return "VERIFIED REPORT"
    match = re.fullmatch(
        r"candidates=([1-8]) verified=([0-8]); limits withheld( \(partial: capped\))?",
        value,
    )
    if not match:
        return "UNAVAILABLE"
    result = "CANDIDATES ONLY" if match[2] == "0" else "VERIFIED REPORT SEEN"
    return result + (" - PARTIAL" if match[3] else "")


def summarize(data: bytes, previous: bool) -> list[Page]:
    lines = data.decode("ascii").splitlines()
    scope = "previous retained" if previous else "current"
    if not lines or lines[0] != "Boot: " + scope or not data.endswith(b"\n"):
        return []

    def field(label: str) -> str:
        values = [line.removeprefix(label) for line in lines if line.startswith(label)]
        return values[0] if len(values) == 1 else ""

    journal = ["SYSTEM JOURNAL UNAVAILABLE."]
    if field("System journal: ") == "limited to visible retained tails":
        journal = [
            "STEAMOS UPDATE MARKERS - LIMITED LOG TAILS",
            "ATOMUPD: " + markers(field("atomupd: ")),
            "RAUC: " + markers(field("RAUC: ")),
            "COMPOSITOR SIGXCPU: " + compositor(field("vrcompositor SIGXCPU: ")),
        ]
    if previous:
        return [("PREVIOUS RETAINED BOOT", journal)]
    history = markers(field("Steam bootstrap history (boot unknown): "))
    mixer = re.fullmatch(
        r"([0-9]{1,3}\.[0-9]{2}) muted=(true|false)", field("Current default sink: ")
    )
    level = "UNAVAILABLE"
    if mixer:
        level = mixer[1] + (" MUTED" if mixer[2] == "true" else " UNMUTED")
    setting = field("Current steam.service MainPID STEAM_ENABLE_VOLUME_HANDLER: ")
    handler = {"0": "0", "1": "1", "other": "OTHER", "unset": "UNSET"}.get(
        setting, "UNAVAILABLE"
    )
    return [
        ("CURRENT BOOT", journal),
        (
            "STEAM HISTORY AND AUDIO",
            [
                "STEAM UPDATE MARKERS - BOOT AND DATE UNKNOWN",
                history,
                "CURRENT MIXER: " + level,
                "STEAM VOLUME HANDLER SETTING: " + handler,
            ],
        ),
    ]


def report(previous: bool, cancel: Event, stopping: Event) -> list[Page]:
    try:
        return summarize(read(previous, cancel, stopping) or b"", previous)
    except (OSError, UnicodeError):
        return []
