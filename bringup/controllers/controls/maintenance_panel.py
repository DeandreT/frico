# SPDX-License-Identifier: MIT
"""Optional panel for permanently installed Frico."""

from concurrent.futures import Executor, Future
from threading import Event

import maintenance
from panel import Panel
import setup_report
import steam_update


class _Decision:
    """One rendezvous between the worker and the dashboard event loop."""

    def __init__(self, stopping: Event) -> None:
        self.stopping = stopping
        self.cancelled = Event()
        self.waiting = Event()
        self.answer = Event()

    def confirm(self) -> bool:
        self.waiting.set()
        while not self.answer.wait(0.05):
            if self.stopping.is_set():
                self.cancelled.set()
                return False
        return not self.cancelled.is_set() and not self.stopping.is_set()

    def decline(self) -> None:
        self.cancelled.set()
        self.answer.set()


class MaintenancePanel(Panel):
    def __init__(self, pool: Executor) -> None:
        self.request: Future[maintenance.Result] | None = None
        self.update: Future[steam_update.Result] | None = None
        self.checking: Future[steam_update.Status] | None = None
        self.starting: Future[steam_update.StartResult] | None = None
        self.reading: Future[list[setup_report.Page]] | None = None
        self.pages: list[setup_report.Page] = []
        self.confirmed = False
        self.unread = False
        super().__init__(pool)

    def home(self) -> None:
        self.pages.clear()
        super().home()
        if not self.confirmed:
            self.buttons += ("MAINTENANCE",)
            if steam_update.available():
                self.buttons += ("STEAM UPDATE",)

    def hide(self) -> None:
        if self.checking is not None:
            self.checking.cancel()
            self.checking = None
            self.home()
            return
        if self.starting is not None:
            return
        if self.reading is not None:
            self.cancel_read.set()
            self.show("CLOSING REPORT", [])
            return
        if self.update is not None:
            return
        if self.request is None:
            if not self.unread:
                super().hide()
        elif not self.confirmed:
            self._cancel()

    def _cancel(self) -> None:
        self.decision.decline()
        self.show("CANCELLING", ["NO RESTART REQUESTED."])

    def _scope(self) -> None:
        self.pages.clear()
        self.show(
            "SETUP REPORT",
            [
                "READ ONLY. MARKERS DO NOT CONFIRM AN UPDATE.",
                "CURRENT: STEAM HISTORY, AUDIO AND FAN IF AVAILABLE.",
                "PREVIOUS USES THE LAST VISIBLE RETAINED BOOT.",
                "MISSING BOOTS MAY BE SKIPPED.",
            ],
            "BACK",
            "CURRENT",
            "PREVIOUS",
        )

    def _report_page(self, index: int) -> None:
        buttons = ["BACK"]
        if index != 0:
            buttons.append("BOOT LOG")
        if (
            len(self.pages) >= 3
            and self.pages[2][0] == "STEAM MANAGER HISTORY"
            and index != 2
        ):
            buttons.append("MANAGER")
        if self.pages[-1][0] == "FAN SNAPSHOT" and index != len(self.pages) - 1:
            buttons.append("FAN")
        if len(self.pages) >= 2 and index != 1:
            buttons.append("STEAM+AUDIO" if len(buttons) == 3 else "HISTORY + AUDIO")
        self.show(*self.pages[index], *buttons)

    def click(self, label: str) -> None:
        if self.stopping.is_set() or self.job or label not in self.buttons:
            return
        if self.request is not None:
            if label == "CANCEL":
                self._cancel()
            elif label == "YES, RESTART":
                self.confirmed = True
                self.show("REQUESTING RESTART", ["WAIT FOR THE RESULT."])
                self.decision.answer.set()
            return
        if self.reading is not None:
            self.hide()
        elif label == "SETUP REPORT" or (label == "BACK" and self.pages):
            self._scope()
        elif label in ("CURRENT", "PREVIOUS"):
            self.cancel_read = Event()
            self.show("READING REPORT", ["READING LOCAL EVIDENCE."], "CANCEL")
            self.reading = self.pool.submit(
                setup_report.report,
                label == "PREVIOUS",
                self.cancel_read,
                self.stopping,
            )
        elif label in ("HISTORY + AUDIO", "STEAM+AUDIO"):
            self._report_page(1)
        elif label == "FAN":
            self._report_page(len(self.pages) - 1)
        elif label == "MANAGER":
            self._report_page(2)
        elif label == "BOOT LOG":
            self._report_page(0)
        elif label == "STEAM UPDATE":
            if steam_update.recovery_profile():
                self.show("CHECKING STEAM", ["NO REQUEST SENT."], "CANCEL")
                self.checking = self.pool.submit(steam_update.status)
            else:
                self._steam_page("running")
        elif label == "START STEAM":
            self.show("REQUESTING START", ["WAIT FOR THE RESULT."])
            self.starting = self.pool.submit(steam_update.start_failed, self.stopping)
        elif label == "CANCEL" and self.checking is not None:
            self.hide()
        elif label == "CANCEL":
            self.home()
        elif label == "RESTART STEAM":
            self.show("REQUESTING RESTART", ["WAIT FOR STEAM."])
            self.update = self.pool.submit(steam_update.request)
        elif label == "MAINTENANCE" or (
            label == "BACK" and self.title == "SETUP REPORT"
        ):
            self.show(
                "MAINTENANCE",
                [
                    "FOR PERMANENT FRICO INSTALLS ONLY.",
                    "NEVER USE IF ANDROID IS THE DEFAULT BOOT.",
                    "CHECK AVAILABILITY BEFORE CONFIRMING.",
                ],
                "BACK",
                "RESTART TO FASTBOOT",
            )
            if setup_report.available():
                self.buttons += ("SETUP REPORT",)
        elif label == "RESTART TO FASTBOOT":
            self.decision = _Decision(self.stopping)
            self.show("CHECKING RESTART", ["NO RESTART REQUESTED."], "CANCEL")
            self.request = self.pool.submit(
                maintenance.request_bootloader,
                confirm=self.decision.confirm,
                cancelled=self.decision.cancelled,
            )
        else:
            self.unread = False
            super().click(label)

    def _steam_page(self, state: steam_update.Status) -> None:
        if state == "running":
            lines = [
                "RESTART STEAM TO CHECK FOR A CLIENT UPDATE.",
                "SETUP MAY BE INTERRUPTED.",
                "SAVE YOUR WORK AND CONNECT POWER.",
            ]
            if not steam_update.time_confirmed():
                lines.append("NETWORK TIME UNCONFIRMED. UPDATE MAY FAIL.")
            self.show("RESTART STEAM?", lines, "CANCEL", "RESTART STEAM")
        elif state == "failed":
            self.show(
                "START STEAM?",
                [
                    "STEAM FAILED TO START OR EXITED WITH AN ERROR.",
                    "CHECK YOUR CONNECTION BEFORE STARTING.",
                    "NORMAL REPAIR AND UPDATE CHECKS STILL APPLY.",
                ],
                "CANCEL",
                "START STEAM",
            )
        elif state == "stopped":
            self.show(
                "STEAM STOPPED", ["NO FAILURE DETECTED. NO START REQUESTED."], "BACK"
            )
        elif state == "busy":
            self.show(
                "STEAM BUSY", ["WAIT FOR THE CURRENT OPERATION TO FINISH."], "BACK"
            )
        else:
            self.show(
                "STEAM UNAVAILABLE", ["CANNOT VERIFY THE CLIENT OR SERVICE."], "BACK"
            )

    def tick(self) -> bool:
        if self.checking is not None:
            if not self.checking.done():
                return False
            check, self.checking = self.checking, None
            self._steam_page("unavailable" if check.exception() else check.result())
            return True
        if self.starting is not None:
            if not self.starting.done():
                return False
            start, self.starting = self.starting, None
            self.unread = True
            outcome = "unknown" if start.exception() else start.result()
            title, message = {
                "accepted": ("START REQUEST ACCEPTED", "CHECK STEAM FOR PROGRESS."),
                "busy": ("STEAM BUSY", "STEAM IS RUNNING OR AN OPERATION IS PENDING."),
                "unavailable": ("START UNAVAILABLE", "NO START REQUEST SENT."),
                "limited": (
                    "START RATE LIMITED",
                    "WAIT BEFORE REQUESTING ANOTHER START.",
                ),
                "refused": (
                    "STEAM START FAILED",
                    "A START LIMIT MAY APPLY. WAIT BEFORE RETRYING.",
                ),
                "unknown": ("START REQUEST UNCERTAIN", "CHECK STEAM. DO NOT RETRY."),
            }[outcome]
            self.show(title, [message], "BACK")
            return True
        if self.reading is not None:
            if not self.reading.done():
                return False
            job, self.reading = self.reading, None
            if self.cancel_read.is_set():
                self.home()
                return True
            self.pages = [] if job.exception() else job.result()
            if not self.pages:
                self.pages = [
                    ("REPORT UNAVAILABLE", ["COULD NOT READ THE LOCAL REPORT."])
                ]
            self._report_page(0)
            return True
        if self.update is not None:
            if not self.update.done():
                return False
            job, self.update = self.update, None
            self.unread = True
            status = "unknown" if job.exception() else job.result()
            title, message = {
                "requested": (
                    "STEAM RESTART REQUESTED",
                    "CHECK STEAM FOR UPDATE PROGRESS.",
                ),
                "unavailable": (
                    "UPDATE UNAVAILABLE",
                    "COULD NOT START THE UPDATE SERVICE.",
                ),
                "unknown": ("UPDATE REQUEST UNCERTAIN", "CHECK STEAM. DO NOT RETRY."),
            }[status]
            self.show(title, [message], "BACK")
            return True
        if self.request is None:
            return super().tick()
        if self.request.done():
            future, self.request = self.request, None
            self.unread = self.confirmed
            if future.exception() is not None:
                if self.confirmed:
                    self.show(
                        "OUTCOME UNKNOWN",
                        [
                            "RESTART MAY ALREADY BE IN PROGRESS.",
                            "A LATER RESTART MAY BE AFFECTED.",
                            "DO NOT RETRY.",
                        ],
                        "BACK",
                    )
                else:
                    self.show("CHECK FAILED", ["NO RESTART REQUESTED."], "BACK")
            else:
                self._result(future.result())
            return True
        if (
            self.decision.waiting.is_set()
            and not self.decision.answer.is_set()
            and "YES, RESTART" not in self.buttons
        ):
            self.show(
                "RESTART TO FASTBOOT?",
                [
                    "UNSAVED WORK MAY BE LOST.",
                    "THE SYSTEM MAY RESTART NORMALLY INSTEAD.",
                    "IF THE REQUEST FAILS, A LATER RESTART MAY",
                    "STILL ENTER FASTBOOT.",
                ],
                "CANCEL",
                "YES, RESTART",
            )
            return True
        return False

    def _result(self, result: maintenance.Result) -> None:
        status, selection = result
        if status == "cancelled":
            self.home()
            return
        if status == "accepted":
            self.show(
                "REQUEST ACCEPTED",
                ["FASTBOOT ENTRY IS NOT CONFIRMED.", "A NORMAL RESTART IS POSSIBLE."],
                "BACK",
            )
            return
        title = {
            "blocked": "RESTART BLOCKED",
            "busy": "RESTART BUSY",
            "unavailable": "CHECK UNAVAILABLE",
            "setter-refused": "SELECTION REFUSED",
            "setter-uncertain": "SELECTION UNCERTAIN",
            "stopped": "RESTART STOPPED",
            "reboot-refused": "RESTART REFUSED",
            "reboot-uncertain": "RESTART UNCERTAIN",
        }[status]
        lines = [
            {
                "reboot-uncertain": "RESTART MAY ALREADY BE IN PROGRESS.",
                "reboot-refused": "RESTART REQUEST REFUSED.",
            }.get(status, "NO RESTART REQUESTED.")
        ]
        if selection != "unknown" or status not in ("blocked", "busy", "unavailable"):
            lines.append(
                {
                    "bootloader": "FASTBOOT SELECTION STILL PENDING.",
                    "other": "ANOTHER RESTART SELECTION IS PENDING.",
                    "empty": "NO SELECTION SEEN AT LAST CHECK.",
                    "unknown": "RESTART SELECTION UNKNOWN.",
                }[selection]
            )
            if selection != "empty" or status.endswith("-uncertain"):
                lines.append("A LATER RESTART MAY BE AFFECTED.")
        if self.confirmed:
            lines.append("DO NOT RETRY.")
        self.show(title, lines, "BACK")
