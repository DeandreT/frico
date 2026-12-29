# SPDX-License-Identifier: MIT
"""Local Phoenix dashboard. Only the existing helpers talk to the hardware."""

import re
import subprocess
import time

STATION = "/usr/libexec/frico/controls/pico-station"
LENS = "/usr/bin/pico4-lens"
HANDS = ("left", "right")
STATES = ("unknown", "away", "connected")


def call(tool, *args, timeout):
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


def hands():
    fields = (call(STATION, "status", timeout=8) or "").split(" ")
    if len(fields) == 2 and all(s in STATES for s in fields):
        return tuple(fields)
    return None


def pair(hand):
    states = hands()
    if hand not in HANDS or not states or states[HANDS.index(hand)] != "unknown":
        return "HAND KNOWN OR STATUS UNAVAILABLE", states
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


def position(text):
    if text and re.fullmatch(r"[0-9]{2}\.[0-9]{2}", text):
        value = int(text.replace(".", ""))
        if 5700 <= value <= 7300:
            return value
    return None


def measure():
    return position(call(LENS, timeout=4))


def mm(value):
    return "UNAVAILABLE" if value is None else f"{value / 100:.2f} MM"


def move(before, target, warned):
    if (
        before is None
        or not 5800 <= target <= 7200
        or target == before
        or (target < 6200 and not warned)
    ):
        return "INVALID REQUEST", None
    current = measure()
    if current != before:
        return "READING CHANGED OR UNAVAILABLE - NO MOVE", current
    reported = position(call(LENS, "set", f"{target / 100:.2f}", timeout=25))
    actual = measure()
    if reported is None or actual is None or abs(reported - actual) > 30:
        return "MOVE UNCONFIRMED - CHECK LENSES", actual
    if abs(actual - target) > 30:
        return "STOPPED SHORT OF TARGET", actual
    return "POSITION VERIFIED", actual


class Panel:
    """Only actions present on the displayed page can dispatch a job."""

    def __init__(self, pool):
        self.pool = pool
        self.job = None
        self.home()

    def show(self, title, lines, *buttons):
        self.title, self.lines, self.buttons = title, lines, buttons

    def home(self):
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

    def hide(self):
        if self.job is None:
            self.home()

    def start(self, title, lines, work, *args):
        self.show(title, lines)
        self.started = time.monotonic()
        self.job = self.pool.submit(work, *args)

    def tick(self):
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
            message, self.states = result
            lines = [message]
            buttons = ["BACK"]
            if self.states:
                lines += [
                    f"LEFT: {self.states[0]}     RIGHT: {self.states[1]}",
                    "AWAY: WAKE IT. UNKNOWN MAY STILL BE BONDED.",
                ]
                for hand, state in zip(HANDS, self.states, strict=True):
                    if state == "unknown":
                        buttons.append("PAIR " + hand.upper())
            else:
                lines.append("STATION UNAVAILABLE. CHECK STEAMVR.")
            self.show("CONTROLLERS", lines, *buttons)
        elif title == "READING IPD":
            self.before = result
            if result is None:
                self.show("IPD UNAVAILABLE", ["CHECK LENS TOOL AND UART LOCK."], "BACK")
            else:
                self.target = max(5800, min(7200, round(result / 50) * 50))
                self.adjust()
        else:
            message, actual = result
            self.show(
                "LENS RESULT",
                [message, "REQUESTED: " + mm(self.target), "READBACK: " + mm(actual)],
                "BACK",
            )
        return True

    def adjust(self):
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

    def click(self, label):
        if self.job or label not in self.buttons:
            return
        if label == "BACK":
            self.home()
        elif label == "CONTROLLERS":
            self.start(
                "CHECKING HANDS",
                ["WAIT FOR THE STATION."],
                lambda: ("WAKE BOTH HANDS BEFORE PAIRING.", hands()),
            )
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
                pair,
                self.hand,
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
                move,
                self.before,
                self.target,
                self.warned,
            )

    def confirm_move(self):
        self.show(
            "CONFIRM LENS MOVE",
            [
                "FROM " + mm(self.before) + " TO " + mm(self.target),
                "KEEP FINGERS CLEAR. REMOVE HEADSET IF UNCOMFORTABLE.",
            ],
            "MOVE LENSES",
            "BACK",
        )
