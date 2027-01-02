# SPDX-License-Identifier: MIT
"""Engineering-only view of the session user's bounded CPU summary."""

import os
from pathlib import Path
import re
import stat

from maintenance_panel import MaintenancePanel
from setup_report import Page

DIRECTORY = Path("/run/user/1000/frico-startup-cpu")
LIMIT = 160
PEAK = re.compile(
    r"([12]) (start-pre|activating|active|transition) ([0-9]{1,3}) "
    r"([0-9]{1,3}) ([0-9]{1,7}) (advanced|unchanged|unavailable)"
)


def decode(data: bytes) -> list[str]:
    header, first, second, end = data.decode("ascii").split("\n")
    match = re.fullmatch(r"CPU1 ([0-2]) ([0-9]{1,6}) ([0-2])", header)
    if not match or end:
        raise ValueError
    lives, gaps, discarded = map(int, match.groups())
    if discarded > min(lives, gaps):
        raise ValueError
    lines = [f"LIFETIMES {lives} OF 2   GAPS {gaps}   DISCARDED {discarded}"]
    for life, row in enumerate((first, second), 1):
        if row == "-":
            lines.append(f"LIFE {life}: NO VERIFIED PAIR")
            continue
        peak = PEAK.fullmatch(row)
        if not peak or life > lives or int(peak[1]) > life:
            raise ValueError
        elapsed, cpu, switches = map(int, peak.group(3, 4, 5))
        if not 1 <= elapsed <= 100 or cpu > elapsed + 20:
            raise ValueError
        lines.extend(
            [
                f"LIFE {life} UNIT {peak[1]} {peak[2].upper()}   MSM {peak[6].upper()}",
                f"CPU {cpu} MS IN {elapsed} MS   VOLUNTARY SWITCHES {switches}",
            ]
        )
    return lines + [
        "PARTIAL SAMPLES. MSM IS CLIENT GPU WORK.",
        "DISPLAY AND SIGNAL CAUSE UNKNOWN.",
    ]


def read_summary() -> list[Page]:
    try:
        parent = os.open(DIRECTORY, os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            folder = os.fstat(parent)
            if folder.st_uid != os.getuid() or stat.S_IMODE(folder.st_mode) != 0o700:
                raise ValueError
            fd = os.open(
                "summary", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent
            )
            try:
                info = os.fstat(fd)
                if (
                    not stat.S_ISREG(info.st_mode)
                    or info.st_uid != folder.st_uid
                    or stat.S_IMODE(info.st_mode) != 0o600
                    or info.st_nlink != 1
                    or not 0 < info.st_size <= LIMIT
                ):
                    raise ValueError
                data = os.read(fd, LIMIT + 1)
                if len(data) != info.st_size:
                    raise ValueError
            finally:
                os.close(fd)
        finally:
            os.close(parent)
        lines = decode(data)
    except (OSError, ValueError):
        lines = [
            "NOT READY OR UNAVAILABLE.",
            "REOPEN AFTER STARTUP. COVERAGE UNKNOWN.",
        ]
    return [("STARTUP CPU PEAKS", lines)]


class StartupPanel(MaintenancePanel):
    def _scope(self) -> None:
        super()._scope()
        self.buttons += ("STARTUP CPU",)

    def click(self, label: str) -> None:
        if (
            label == "STARTUP CPU"
            and label in self.buttons
            and not self.stopping.is_set()
        ):
            self.pages = read_summary()
            self._report_page(0)
        else:
            super().click(label)
