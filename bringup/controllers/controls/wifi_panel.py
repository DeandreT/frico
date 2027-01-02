# SPDX-License-Identifier: MIT
"""Permanent Controls: explicit Wi-Fi selection and local, masked entry."""

from __future__ import annotations

from concurrent.futures import Executor, Future
import ctypes
from string import punctuation
from threading import Event
from typing import TYPE_CHECKING

from maintenance_panel import MaintenancePanel
import wifi

if TYPE_CHECKING:
    from collections.abc import Callable

# Extra 5x7 columns for exact, case-sensitive ASCII names and keys.
GLYPHS = """
    2054545478 7f48444438 3844444420 384444487f 3854545418 087e090102
    0c5252523e 7f08040478 00447d4000 2040443d00 7f10284400 00417f4000
    7c04180478 7c08040478 3844444438 7c14141408 081414187c 7c08040408
    4854545420 043f444020 3c4040207c 1c2040201c 3c4030403c 4428102844
    0c5050503c 4464544c44
    00005f0000 0007000700 147f147f14 242a7f2a12 2313086462 3649552250
    0000030000 001c224100 0041221c00 14083e0814 2010080402 0050360000
    0814224100 1414141414 0041221408 324979413e 007f414100 0204081020
    0041417f00 0402010204 4040404040 0001020400 0008364100 00007f0000
    0041360800 0804081008
"""
EXTRA = dict(
    zip(
        "abcdefghijklmnopqrstuvwxyz" + """!"#$%&'()*/;<=>@[\\]^_`{|}~""",
        map(bytes.fromhex, GLYPHS.split()),
        strict=True,
    )
)

Target = tuple[str, int, int, int, int]
KEYS = ("1234567890", "qwertyuiop", "asdfghjkl", "zxcvbnm")
SYMBOLS = tuple(punctuation[i : i + 8] for i in range(0, len(punctuation), 8))


def protect_entry() -> bool:
    # PR_SET_DUMPABLE: inherited dashboard permissions stay unchanged.
    return int(ctypes.CDLL(None).prctl(4, 0, 0, 0, 0)) == 0


class WifiPanel(MaintenancePanel):
    def __init__(self, pool: Executor) -> None:
        self.password = bytearray()
        self.pending: Future[wifi.Result] | None = None
        self.cancel_browse = Event()
        self.uncertain = False
        self.result = wifi.Result("")
        self.offset = 0
        super().__init__(pool)

    def home(self) -> None:
        wifi.clear(self.password)
        self.wifi_targets: list[Target] = []
        self.selected: wifi.Network | None = None
        self.mode = ""
        super().home()
        if not self.confirmed:
            self.buttons += ("WI-FI",)

    def hide(self) -> None:
        if self.mode:
            self.cancel_browse.set()
            self.home()
        else:
            super().hide()

    def _show(self, mode: str, title: str, lines: list[str], *buttons: str) -> None:
        self.mode = mode
        self.show(title, lines, *buttons)
        self.wifi_targets = [
            (label, 32 + i * 264, 456, 248, 104) for i, label in enumerate(buttons)
        ]

    def _browse(self, refresh: bool = False) -> None:
        self.offset = 0
        self._show("read", "WI-FI", ["CHECKING WI-FI STATUS..."], "BACK")
        if self.pending is None:
            self.cancel_browse = Event()
            self.pending = self.pool.submit(wifi.request, self.cancel_browse, refresh)

    def _list(self) -> None:
        items = self.result.networks
        nav = ["BACK", "REFRESH"]
        if self.offset:
            nav.append("PREVIOUS")
        if self.offset + 3 < len(items):
            nav.append("NEXT")
        self._show(
            "list",
            "WI-FI",
            [
                "DISCONNECTED   CHOOSE A WPA2 PERSONAL NETWORK."
                if items
                else "NO VISIBLE NETWORKS. REFRESH TO SCAN."
            ],
            *nav,
        )
        for i, item in enumerate(items[self.offset : self.offset + 3]):
            label = f"ROW {i}"
            if not item.unsupported:
                self.buttons += (label,)
            self.wifi_targets.append((label, 32, 144 + i * 98, 1040, 84))

    def _keyboard(self) -> None:
        assert self.selected
        self.mode = "entry"
        targets: list[Target] = []
        for row, keys in enumerate(SYMBOLS if self.symbols else KEYS):
            start = 36 + (10 - len(keys)) * 53
            targets.extend(
                (key, start + col * 106, 118 + row * 84, 94, 72)
                for col, key in enumerate(keys.upper() if self.upper else keys)
            )
        tools = [
            "CANCEL",
            "abc" if self.upper else "ABC",
            "LETTERS" if self.symbols else "#+=",
            "SPACE",
            "DELETE",
            "REVIEW",
        ]
        targets.extend(
            (label, 32 + i * 176, 466, 164, 94) for i, label in enumerate(tools)
        )
        self.wifi_targets = targets
        count = len(self.password)
        self.show(
            "PASSWORD",
            [self.selected.name, f"{'*' * min(count, 12)}  {count} OF 63"],
            *(t[0] for t in targets),
        )

    def _review(self) -> None:
        assert self.selected
        self._show(
            "review",
            "CONNECT TO WI-FI?",
            [
                self.selected.name,
                "USE SAVED SETTINGS."
                if self.selected.profile
                else "SAVE WITH NETWORKMANAGER AFTER CONNECTION.",
                "CONNECT REQUESTS WI-FI ACCESS ONLY.",
                "INTERNET ACCESS IS NOT CHECKED.",
            ],
            "CANCEL",
            "CONNECT",
        )
        # Separate Connect from Review and the keyboard's character targets.
        self.wifi_targets[-1] = ("CONNECT", 560, 456, 248, 104)

    def _submit(self) -> None:
        assert self.selected
        secret, self.password = self.password, bytearray()
        self._show(
            "connecting",
            "CONNECTING...",
            [self.selected.name, "BACK LEAVES THE REQUEST WITH NETWORKMANAGER."],
            "BACK",
        )
        # A confirmed request outlives the tab, including its preflight checks.
        self.pending = self.pool.submit(
            wifi.request, Event(), False, self.selected, secret
        )

    def click(self, label: str) -> None:
        if self.stopping.is_set() or label not in self.buttons:
            return
        if label == "WI-FI":
            self._browse()
        elif not self.mode:
            super().click(label)
        elif label in ("BACK", "CANCEL"):
            self.hide()
        elif label == "REFRESH":
            self._browse(True)
        elif self.mode == "list":
            if label in ("PREVIOUS", "NEXT"):
                self.offset += 3 if label == "NEXT" else -3
                self._list()
                return
            self.selected = self.result.networks[self.offset + int(label[-1])]
            if self.selected.profile:
                self._review()
            elif protect_entry():
                self.upper = self.symbols = False
                self._keyboard()
            else:
                self._show(
                    "result",
                    "ENTRY UNAVAILABLE",
                    ["COULD NOT PROTECT LOCAL ENTRY."],
                    "BACK",
                )
        elif self.mode == "entry":
            if label == "REVIEW":
                if len(self.password) >= 8:
                    self._review()
                return
            if label in ("ABC", "abc"):
                self.upper = not self.upper
                self.symbols = False
            elif label in ("#+=", "LETTERS"):
                self.symbols = not self.symbols
            elif label == "DELETE":
                if self.password:
                    self.password[-1] = 0
                    self.password.pop()
            elif len(self.password) < 63:
                self.password.append(32 if label == "SPACE" else ord(label))
            self._keyboard()
        elif self.mode == "review" and label == "CONNECT":
            self._submit()

    def tick(self) -> bool:
        if not self.pending or not self.pending.done():
            return super().tick()
        job, self.pending = self.pending, None
        self.result = (
            wifi.Result("OUTCOME UNKNOWN", uncertain=True)
            if job.exception()
            else job.result()
        )
        self.uncertain |= self.result.uncertain
        if not self.mode:
            return super().tick()
        if self.result.status == "DISCONNECTED" and not self.uncertain:
            self._list()
        elif self.result.status.startswith("CONNECTED"):
            self._show(
                "result",
                self.result.status,
                [
                    self.result.name or "NETWORK NAME UNAVAILABLE",
                    "WI-FI LINK ACTIVE. INTERNET NOT CHECKED.",
                ],
                "BACK",
                "REFRESH",
            )
        elif self.uncertain:
            self._show(
                "result",
                "OUTCOME UNKNOWN",
                ["CHECK STATUS. DO NOT RETRY."],
                "BACK",
                "REFRESH",
            )
        else:
            self._show(
                "result",
                self.result.status,
                ["CHECK WI-FI STATUS BEFORE TRYING AGAIN."],
                "BACK",
                "REFRESH",
            )
        return True

    def draw_wifi(
        self,
        rect: Callable[[int, int, int, int, bytes], None],
        text: Callable[..., None],
    ) -> None:
        teal = b"\x16\x66\x76\xff"
        slate = b"\x26\x3d\x54\xff"
        mint = b"\x0b\x78\x61\xff"
        rect(32, 28, 8, 44, mint)
        if self.mode == "entry":
            text(56, 36, "PASSWORD", 4)
            text(296, 40, self.lines[0], 3, EXTRA)
            text(56, 82, "8-63 CHARACTERS", 2)
            text(296, 80, self.lines[1], 3, EXTRA)
        else:
            text(56, 32, self.title, 5)
            for i, line in enumerate(self.lines):
                text(40, 98 if self.mode == "list" else 144 + 62 * i, line, 3, EXTRA)
        for label, x, y, width, height in self.wifi_targets:
            if label.startswith("ROW "):
                item = self.result.networks[self.offset + int(label[-1])]
                rect(x, y, width, height, slate if item.unsupported else teal)
                text(x + 24, y + 30, item.name or "NAME NOT DISPLAYABLE", 3, EXTRA)
                state = item.unsupported or (
                    "SAVED" if item.profile else "WPA2 PERSONAL"
                )
                text(x + width - 24 - len(state) * 18, y + 30, state, 3)
                continue
            disabled = label == "REVIEW" and len(self.password) < 8
            color = (
                slate
                if disabled or label in ("CANCEL", "BACK", "DELETE")
                else mint
                if label in ("CONNECT", "REVIEW")
                else teal
            )
            rect(x, y, width, height, color)
            scale = 5 if len(label) == 1 else 3
            text(
                x + (width - len(label) * 6 * scale) // 2,
                y + (height - 7 * scale) // 2,
                label,
                scale,
                EXTRA,
            )
