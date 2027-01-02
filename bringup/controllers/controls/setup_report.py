# SPDX-License-Identifier: MIT
"""Read the optional local report. Only fixed summaries reach the renderer."""

from collections.abc import Sequence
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


GROUPS = {
    "ATOMUPD": {
        " PROGRESS": {
            "CHECK": {"metadata-request", "response"},
            "INSTALL": {"installing"},
        },
        "": {
            "FETCH FAILED": {"fetch-failed"},
            "REJECTED": {"rejected"},
            "INSTALL FAILED": {"install-failed"},
        },
    },
    "RAUC": {
        " STATUS ERRORS": {
            "SLOT A": {"slot-A-lookup-error"},
            "SLOT B": {"slot-B-lookup-error"},
            "BOOT STATE": {"boot-state-error"},
        },
        " PROGRESS": {
            "TRANSFER": {"bundle-transfer"},
            "INSTALL": {"installing", "installed"},
        },
        "": {"INSTALL FAILED": {"failed"}, "REJECTED": {"rejected"}},
    },
    "CLIENT": {
        " PROGRESS": {
            "CHECK": {"check"},
            "TRANSFER": {"manifest-download", "package-download", "downloaded"},
            "INSTALL": {"installing", "updated"},
        },
        "": {
            "MANIFEST FAILED": {"manifest-failed"},
            "DOWNLOAD FAILED": {"download-failed"},
        },
    },
}


def markers(value: str, source: str) -> list[str]:
    if source == "CLIENT" and value == "changed during read (partial)":
        return ["CLIENT: CHANGED DURING READ - PARTIAL"]
    prefix = "appeared during read (partial): "
    suffix = " (partial)"
    appeared = source == "CLIENT" and value.startswith(prefix)
    tail = " - PARTIAL" if appeared or value.endswith(suffix) else ""
    if appeared:
        value = value.removeprefix(prefix)
    value = value.removesuffix(suffix)
    summary = {
        "no usable data": "NO DATA",
        "no recognized markers": "NO MARKERS",
        "absent": "NO LOG" if source == "CLIENT" else "UNAVAILABLE",
    }.get(value)
    if summary:
        return [source + ": " + summary + tail]
    tokens = set(value.split(", "))
    rows = []
    for category, groups in GROUPS[source].items():
        matches = [name for name, group in groups.items() if group & tokens]
        tokens.difference_update(*groups.values())
        if matches:
            rows.append(source + category + ": " + ", ".join(matches) + tail)
    return [source + ": UNAVAILABLE"] if tokens else rows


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


CHECK = {
    "error": "ERROR",
    "available": "OFFERED",
    "none": "NO OFFER",
    "unknown": "UNKNOWN",
}
APPLY = {"started": "STARTED", "unknown": "UNKNOWN"}
SCOPE = {
    "periodic": "PERIODIC CHECK",
    "check": "CHECK - TRIGGER UNKNOWN",
    "unknown": "CHECK TYPE UNKNOWN",
}
COVERAGE = {"observed": "OBSERVED", "partial": "PARTIAL", "unknown": "UNKNOWN"}


def manager_history(lines: Sequence[str]) -> list[str]:
    manager = "Steam manager history (boot unknown):"
    apply = "Steam apply history (boot unknown):"
    if not any(line.startswith((manager, apply)) for line in lines):
        return []

    def fields(prefix: str, pattern: str) -> tuple[str, ...]:
        rows = [line.removeprefix(prefix) for line in lines if line.startswith(prefix)]
        grammar = re.compile(pattern)
        match = grammar.fullmatch(rows[0]) if len(rows) == 1 else None
        if match:
            return match.groups("unknown")
        # Coverage is last. Missing and malformed sections are independent.
        return ("unknown",) * (grammar.groups - 1) + ("partial" if rows else "unknown",)

    # Check results cannot establish whether an apply was attempted.
    checks = r" os-check=(error|available|none|unknown) client-check=(error|available|none|unknown)"
    coverage = r" coverage=(observed|partial|unknown)"
    scope, os_check, client_check, seen = fields(
        manager, r" scope=(periodic|check|unknown)" + checks + coverage
    )
    os_job, client_job, os_apply, apply_coverage = fields(
        apply,
        checks + r" os-apply=(started|unknown) client-apply=unknown" + coverage,
    )
    if os_apply == "started" and (os_job != "available" or apply_coverage == "unknown"):
        os_job = client_job = os_apply = "unknown"
        apply_coverage = "partial"
    note = "CHECKS DO NOT CONFIRM INSTALLATION."
    if os_apply == "started":
        note = "OS APPLY STARTED - FINAL OUTCOME UNKNOWN."
    elif apply_coverage == "partial":
        note = "PARTIAL ALONE DOES NOT CONFIRM AN APPLY ATTEMPT."
    return [
        "UNDATED - BOOT AND DIALOG UNKNOWN",
        SCOPE[scope] + " - COVERAGE: " + COVERAGE[seen],
        "OS: " + CHECK[os_check] + "   STEAM CLIENT: " + CHECK[client_check],
        "APPLY HISTORY - COVERAGE: " + COVERAGE[apply_coverage],
        "OS: CHECK " + CHECK[os_job] + ", APPLY " + APPLY[os_apply],
        "STEAM CLIENT: CHECK " + CHECK[client_job] + ", APPLY UNKNOWN",
        note,
    ]


def fan_snapshot(value: str) -> list[str]:
    unavailable = ["FAN DATA UNAVAILABLE."]
    status = {
        "stale": "STALE DATA OR CLOCK CHANGE.",
        "sleep": "SLEEP MODE - NO CURRENT READINGS.",
        "mcu-error": "FAN CONTROLLER ERROR - READINGS WITHHELD.",
    }
    if value in status:
        return [status[value]]
    match = re.fullmatch(
        r"(table|hold|boost|failsafe) duty=([0-9]{1,3}) target=([0-9]{1,3}) "
        r"rpm=(unknown|[0-9]{1,5}) sensors=([0-9]{1,2}) peak=(unknown|[0-9]{1,3}\.[0-9])",
        value,
    )
    if not match:
        return unavailable
    reason, duty, target, rpm, count, peak = match.groups()
    if (
        max(int(duty), int(target)) > 100
        or (rpm != "unknown" and int(rpm) > 65535)
        or int(count) > 14
        or (peak != "unknown" and (count != "14" or not 0 < float(peak) <= 110))
    ):
        return unavailable
    explanation = {
        "table": "TABLE - TEMPERATURE CURVE",
        "hold": "HOLD - KEEPING THE PRIOR SETTING",
        "boost": "BOOST - HIGH TEMPERATURE PROTECTION",
        "failsafe": "FAILSAFE - NO USABLE TEMPERATURE MEAN",
    }
    peak_line = f"HOTTEST READING: {peak} C"
    if peak == "unknown":
        peak_line = (
            "PEAK UNAVAILABLE"
            if count == "14"
            else "INCOMPLETE SENSOR DATA - PEAK UNKNOWN"
        )
    return [
        explanation[reason],
        f"ACKNOWLEDGED: {duty} PCT   TARGET: {target} PCT",
        "SPEED UNAVAILABLE" if rpm == "unknown" else f"LAST REPORTED SPEED: {rpm} RPM",
        f"CPU AND GPU READINGS: {count} OF 14",
        peak_line,
        "REOPEN CURRENT FOR A NEW SNAPSHOT.",
    ]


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
            *markers(field("atomupd: "), "ATOMUPD"),
            *markers(field("RAUC: "), "RAUC"),
            "COMPOSITOR SIGXCPU: " + compositor(field("vrcompositor SIGXCPU: ")),
        ]
    if previous:
        return [("PREVIOUS RETAINED BOOT", journal)]
    history = markers(field("Steam bootstrap history (boot unknown): "), "CLIENT")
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
    pages: list[Page] = [
        ("CURRENT BOOT", journal),
        (
            "STEAM HISTORY AND AUDIO",
            [
                "STEAM UPDATE MARKERS - BOOT AND DATE UNKNOWN",
                *history,
                "CURRENT MIXER: " + level,
                "STEAM VOLUME HANDLER SETTING: " + handler,
            ],
        ),
    ]
    if manager := manager_history(lines):
        pages.append(("STEAM MANAGER HISTORY", manager))
    if any(line.startswith("Current fan:") for line in lines):
        pages.append(("FAN SNAPSHOT", fan_snapshot(field("Current fan: "))))
    return pages


def report(previous: bool, cancel: Event, stopping: Event) -> list[Page]:
    try:
        return summarize(read(previous, cancel, stopping) or b"", previous)
    except (OSError, UnicodeError):
        return []
