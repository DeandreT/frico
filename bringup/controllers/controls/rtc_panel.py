# SPDX-License-Identifier: MIT
"""Read the permanent engineering init's single, volatile rtc0 observation."""

import os
from pathlib import Path
import re
import stat
import time

from wifi_panel import WifiPanel

SAMPLE = Path("/run/frico-rtc")
LIMIT = 128
ROW = re.compile(
    rb"RTC1 rtc-pm8xxx ([01]) ([0-9]{1,10}) ([0-9]{1,15}) ([0-9]{1,15}) ([0-9]{1,15})\n"
)


def decode(data: bytes, now: int) -> list[str]:
    if data == b"RTC1 unsupported\n":
        return ["RTC0 DRIVER UNSUPPORTED."]
    match = ROW.fullmatch(data)
    if not match:
        raise ValueError
    selected, seconds, start, real, end = map(int, match.groups())
    if seconds > 0xFFFFFFFF or not start <= end <= now < 10**15:
        raise ValueError
    return [
        f"RTC0 RTC-PM8XXX   HCTOSYS {selected}",
        f"RTC SECONDS {seconds}",
        f"REALTIME MS {real}",
        f"BOOTTIME MS {start} TO {end}",
        f"PAGE OPEN BOOTTIME MS {now}",
        f"AGE MS {max(0, now - end - 1)} TO {now - start + 1}",
        "REOPEN TO REFRESH. UTC UNVERIFIED.",
    ]


def read_sample() -> list[str]:
    try:
        fd = os.open(SAMPLE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != 0o644
                or info.st_nlink != 1
                or not 0 < info.st_size <= LIMIT
            ):
                raise ValueError
            data = os.read(fd, LIMIT + 1)
            if len(data) != info.st_size:
                raise ValueError
        finally:
            os.close(fd)
        return decode(data, time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000)
    except (OSError, ValueError):
        return ["EARLY SAMPLE UNAVAILABLE."]


class RtcPanel(WifiPanel):
    def _scope(self) -> None:
        super()._scope()
        self.buttons += ("EARLY RTC",)

    def click(self, label: str) -> None:
        if (
            label == "EARLY RTC"
            and label in self.buttons
            and not self.stopping.is_set()
        ):
            self.pages = [("EARLY RTC", read_sample())]
            self._report_page(0)
        else:
            super().click(label)
