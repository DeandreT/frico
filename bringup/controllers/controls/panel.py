# SPDX-License-Identifier: MIT
"""Local Phoenix dashboard. Only the existing helpers talk to the hardware."""

from __future__ import annotations

from collections.abc import Callable
from concurrent.futures import Executor, Future
import re
import subprocess
from threading import Event
import time
from typing import cast

from model_check import ModelCheck

STATION = "/usr/libexec/frico/controls/pico-station"
LENS = "/usr/bin/pico4-lens"
READ_TIMEOUT = 4
IPD_JITTER = 2  # Hundredths of a mm, as documented by pico4_hmd.c.
HANDS = ("left", "right")
STATES = ("unknown", "away", "connected")
Hands = tuple[str, str] | None
HandResult = tuple[str, Hands]
MoveResult = tuple[str, int | None]
Result = HandResult | MoveResult | int | None


def call(tool: str, *args: str, timeout: int) -> str | None:
    try:
        result = subprocess.run(
            [tool, *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            check=True,
        )
        return result.stdout.decode("ascii").removesuffix("\n")
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return None


def hands() -> Hands:
    fields = (call(STATION, "status", timeout=8) or "").split(" ")
    if len(fields) == 2 and all(s in STATES for s in fields):
        return fields[0], fields[1]
    return None


def pair(hand: str, stopping: Event) -> HandResult:
    states = hands()
    if hand not in HANDS or not states or states[HANDS.index(hand)] != "unknown":
        return "HAND KNOWN OR STATUS UNAVAILABLE", states
    if stopping.is_set():
        return "CANCELLED", states
    # pico-station rechecks the same socket and hand after 20 seconds.
    result = call(STATION, hand, timeout=110)
    messages = {
        "connected": "RECONNECTED",
        "away": "REMEMBERED - WAKE IT",
        "paired": "DRIVER REPORTED PAIRED",
        "timeout": "LISTEN TIMED OUT",
        "busy": "STATION BUSY",
        "refused": "REQUEST REFUSED",
        "noreply": "NO REPLY",
        "stop-failed": "LISTEN MAY STILL BE ACTIVE",
    }
    return hand.upper() + ": " + messages.get(result, "OUTCOME UNKNOWN"), hands()


def position(text: str | None) -> int | None:
    if text and re.fullmatch(r"[0-9]{2}\.[0-9]{2}", text):
        value = int(text.replace(".", ""))
        if 5700 <= value <= 7300:
            return value
    return None


def measure() -> int | None:
    # Count suspend time too: don't accept a reply from a stalled pre-suspend read.
    start = time.clock_gettime(time.CLOCK_BOOTTIME)
    value = position(call(LENS, timeout=READ_TIMEOUT))
    if time.clock_gettime(time.CLOCK_BOOTTIME) - start >= READ_TIMEOUT:
        return None
    return value


def mm(value: int | None) -> str:
    return "UNAVAILABLE" if value is None else f"{value / 100:.2f} MM"


def move(before: int, target: int, warned: bool, stopping: Event) -> MoveResult:
    if (
        not 5700 <= before <= 7300
        or not 5800 <= target <= 7200
        or target == before
        or (target < 6200 and not warned)
    ):
        return "INVALID REQUEST", None
    current = measure()
    if stopping.is_set():
        return "CONTROLS STOPPING - NO MOVE", current
    if current is None:
        return "READING UNAVAILABLE - NO MOVE", None
    if (
        abs(current - before) > IPD_JITTER
        or (current < 6200) != (before < 6200)
        or (target - before) * (target - current) <= 0
    ):
        return "READING CHANGED - NO MOVE", current
    reported = position(call(LENS, "set", f"{target / 100:.2f}", timeout=25))
    actual = measure()
    if reported is None or actual is None or abs(reported - actual) > 30:
        return "MOVE UNCONFIRMED - CHECK LENSES", actual
    if abs(actual - target) > 30:
        return "STOPPED SHORT OF TARGET", actual
    return "POSITION VERIFIED", actual


class Panel:
    """Only actions present on the displayed page can dispatch a job."""

    def __init__(self, pool: Executor) -> None:
        self.pool = pool
        self.stopping = Event()
        self.job: Future[Result] | None = None
        self.hand = ""
        self.before = self.target = 0
        self.warned = False
        self.home()

    def show(self, title: str, lines: list[str], *buttons: str) -> None:
        self.title, self.lines, self.buttons = title, lines, buttons

    def home(self) -> None:
        self.models: ModelCheck | None = None
        self.show(
            "PICO CONTROLS",
            [
                "NO HANDS CONNECTED: AIM WITH YOUR HEAD.",
                "VOLUME UP SELECTS. VOLUME DOWN TOGGLES MENU.",
                "WITH A CONNECTED HAND: POINT AND USE TRIGGER.",
            ],
            "CONTROLLERS",
            "LENS IPD",
        )

    def hide(self) -> None:
        if self.job is None and self.models is None:
            self.home()

    def start(self, title: str, lines: list[str], work: Callable[[], Result]) -> None:
        self.show(title, lines)
        self.started = time.monotonic()
        self.job = self.pool.submit(work)

    def tick(self) -> bool:
        if not self.job:
            return False
        if not self.job.done():
            if self.title == "RECONNECT THEN PAIR":
                remaining = max(0, 25 - int(time.monotonic() - self.started))
                prompt = self.hand.upper() + (
                    f": RECONNECT FIRST. WAIT {remaining} S."
                    if remaining
                    else ": HOLD TRIGGER + HOME FOR 6 SECONDS."
                )
                if self.lines[0] != prompt:
                    self.lines[0] = prompt
                    return True
            return False
        title = self.title
        result = self.job.result()
        self.job = None
        if title in ("CHECKING HANDS", "RECONNECT THEN PAIR"):
            message, states = cast(HandResult, result)
            lines = [message]
            buttons = ["BACK"]
            if states:
                lines += [
                    f"LEFT: {states[0]}     RIGHT: {states[1]}",
                    "AWAY: WAKE IT. UNKNOWN MAY STILL BE BONDED.",
                ]
                for hand, state in zip(HANDS, states, strict=True):
                    if state == "unknown":
                        buttons.append("PAIR " + hand.upper())
            else:
                lines.append("STATION UNAVAILABLE. CHECK STEAMVR.")
            self.show("CONTROLLERS", lines, *buttons, "MODEL CHECK")
        elif title == "READING IPD":
            if not isinstance(result, int):
                self.show("IPD UNAVAILABLE", ["CHECK LENS TOOL AND UART LOCK."], "BACK")
            else:
                self.before = result
                self.target = max(5800, min(7200, round(result / 50) * 50))
                self.adjust()
        else:
            message, actual = cast(MoveResult, result)
            self.show(
                "LENS RESULT",
                [message, "REQUESTED: " + mm(self.target), "READBACK: " + mm(actual)],
                "BACK",
            )
        return True

    def adjust(self) -> None:
        self.show(
            "LENS SPACING",
            [
                "MEASURED: " + mm(self.before),
                "TARGET: " + mm(self.target),
                "RANGE 58 TO 72 MM. REVIEW BEFORE MOVING.",
            ],
            "BACK",
            "- 0.5",
            "+ 0.5",
            "REVIEW",
        )

    def click(self, label: str) -> None:
        if self.stopping.is_set() or self.job or label not in self.buttons:
            return
        if label == "BACK":
            self.home()
        elif label == "CONTROLLERS":
            self.start(
                "CHECKING HANDS",
                ["WAIT FOR THE STATION."],
                lambda: ("WAKE BOTH HANDS BEFORE PAIRING.", hands()),
            )
        elif label == "MODEL CHECK":
            self.models = ModelCheck()
            self.show("MODEL CHECK", [], "BACK", "CHECK HIDDEN")
        elif label == "CHECK HIDDEN" and self.models:
            self.models.arm()
        elif label.startswith("PAIR "):
            self.hand = label.split()[1].lower()
            self.show(
                "MISSING " + self.hand.upper() + " HAND?",
                [
                    "WAKE BOTH NOW. ALLOW ORDINARY RECONNECT FIRST.",
                    "LISTENING CAN ERASE A SLEEPING BOND EVEN ON TIMEOUT.",
                    "CONFIRM ONLY IF THIS HAND IS REALLY MISSING.",
                ],
                "CONFIRM " + self.hand.upper(),
                "BACK",
            )
        elif label.startswith("CONFIRM "):
            self.start(
                "RECONNECT THEN PAIR",
                [
                    self.hand.upper() + " ONLY. WAIT 25 SECONDS AFTER CONFIRMING.",
                    "USE ONLY THE SELECTED HAND WHEN PROMPTED.",
                    "LISTENING LASTS UP TO 60 SECONDS. WAIT FOR RESULT.",
                ],
                lambda: pair(self.hand, self.stopping),
            )
        elif label == "LENS IPD":
            self.start("READING IPD", ["WAIT FOR THE LENS MEASUREMENT."], measure)
        elif label in ("- 0.5", "+ 0.5"):
            self.target = min(
                7200, max(5800, self.target + (50 if label[0] == "+" else -50))
            )
            self.adjust()
        elif label == "REVIEW":
            if self.target == self.before:
                self.lines[2] = "CHOOSE A DIFFERENT TARGET FIRST."
                return
            self.warned = False
            if self.target < 6200:
                self.show(
                    "PRESSURE WARNING",
                    [
                        "BELOW 62 MM THE LENSES MAY PRESS ON YOUR NOSE.",
                        "TARGET: " + mm(self.target),
                        "CONTINUE ONLY IF SAFE AND COMFORTABLE.",
                    ],
                    "BACK",
                    "ACCEPT RISK",
                )
            else:
                self.confirm_move()
        elif label == "ACCEPT RISK":
            self.warned = True
            self.confirm_move()
        elif label == "MOVE LENSES":
            self.start(
                "MOVING LENSES",
                ["WAIT FOR READBACK. DO NOT TOUCH LENSES."],
                lambda: move(self.before, self.target, self.warned, self.stopping),
            )

    def confirm_move(self) -> None:
        self.show(
            "CONFIRM LENS MOVE",
            [
                "FROM " + mm(self.before) + " TO " + mm(self.target),
                "KEEP FINGERS CLEAR. REMOVE HEADSET IF UNCOMFORTABLE.",
            ],
            "MOVE LENSES",
            "BACK",
        )
