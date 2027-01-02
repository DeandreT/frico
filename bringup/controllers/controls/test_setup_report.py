# SPDX-License-Identifier: MIT
"""Generated command and dashboard fixtures. No session or journal access."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from itertools import pairwise
import os
from pathlib import Path
from select import select
from subprocess import Popen
import sys
import tempfile
from threading import Event
import unittest
from unittest.mock import patch

import dashboard
import maintenance
from maintenance_panel import MaintenancePanel
import panel
import setup_report as report
import steam_update

CURRENT = """Boot: current
System journal: limited to visible retained tails
atomupd: metadata-request, fetch-failed, installing (partial)
RAUC: no recognized markers
vrcompositor SIGXCPU: no data
Steam bootstrap history (boot unknown): check, downloaded, updated, download-failed (partial)
Current steam.service MainPID STEAM_ENABLE_VOLUME_HANDLER: 1
Current default sink: 0.42 muted=true
"""
PREVIOUS = """Boot: previous retained
System journal: limited to visible retained tails
atomupd: unavailable
RAUC: installed (partial)
vrcompositor SIGXCPU: candidates=8 verified=0; limits withheld (partial: capped)
"""
PERIODIC = "Steam manager history (boot unknown): scope=periodic os-check=error client-check=none coverage=observed\n"
PERIODIC_OFFER = "Steam manager history (boot unknown): scope=periodic os-check=available client-check=none coverage=observed\n"
APPLY = "Steam apply history (boot unknown): os-check=unknown client-check=unknown os-apply=unknown client-apply=unknown coverage=unknown\n"
APPLY_STARTED = "Steam apply history (boot unknown): os-check=available client-check=none os-apply=started client-apply=unknown coverage=partial\n"
STATUS = CURRENT.replace(
    "metadata-request, fetch-failed, installing (partial)", "no usable data (partial)"
).replace(
    "no recognized markers",
    "slot-A-lookup-error, slot-B-lookup-error, boot-state-error (partial)",
)
MIXED = """Boot: current
System journal: limited to visible retained tails
atomupd: metadata-request, response, fetch-failed, rejected, installing, install-failed (partial)
RAUC: installing, installed, failed, rejected, bundle-transfer, slot-A-lookup-error, slot-B-lookup-error, boot-state-error (partial)
vrcompositor SIGXCPU: candidates=8 verified=0; limits withheld (partial: capped)
Steam bootstrap history (boot unknown): check, manifest-download, package-download, downloaded, installing, updated, manifest-failed, download-failed (partial)
Current steam.service MainPID STEAM_ENABLE_VOLUME_HANDLER: unset
Current default sink: unavailable
"""


class SetupReport(unittest.TestCase):
    def test_fan_navigation(self) -> None:
        fan = "Current fan: table duty=45 target=45 rpm=7784 sensors=14 peak=74.2\n"
        current = MIXED + PERIODIC + APPLY + fan
        self.script(f"print({current!r}, end='')")
        self.click("MAINTENANCE", "SETUP REPORT", "CURRENT")
        self.complete()
        self.tool.unlink()
        for label in ("FAN", "STEAM+AUDIO", "MANAGER", "BOOT LOG", "FAN"):
            boxes = list(dashboard.boxes(self.ui.buttons))
            for left, right in pairwise(boxes):
                self.assertLess(left[1] + left[3], right[1])
            self.assertLessEqual(boxes[-1][1] + boxes[-1][3], dashboard.WIDTH)
            self.click(label)
        self.assertIn("HOTTEST READING: 74.2 C", self.ui.lines)
        self.assertIn("LAST REPORTED SPEED: 7784 RPM", self.ui.lines)
        self.click("BACK")
        self.assertFalse(self.ui.pages)
        self.assertEqual(
            report.summarize((PREVIOUS + fan).encode(), True),
            report.summarize(PREVIOUS.encode(), True),
        )
        self.assertEqual(
            report.summarize((CURRENT + fan * 2).encode(), False)[-1][1],
            ["FAN DATA UNAVAILABLE."],
        )
        self.fastboot.assert_not_called()
        self.steam.assert_not_called()

    def test_wake_and_unconfirmed_peak(self) -> None:
        fan = "table duty=45 target=45 rpm=unknown sensors=14 peak=unknown"
        current = CURRENT + PERIODIC + APPLY + "Current fan: " + fan + "\n"
        self.script(f"print({current!r}, end='')")
        self.click("MAINTENANCE", "SETUP REPORT", "CURRENT")
        self.complete()
        self.click("FAN")
        self.assertEqual(
            self.ui.lines[:5],
            [
                "TABLE - TEMPERATURE CURVE",
                "ACKNOWLEDGED: 45 PCT   TARGET: 45 PCT",
                "SPEED UNAVAILABLE",
                "CPU AND GPU READINGS: 14 OF 14",
                "PEAK UNAVAILABLE",
            ],
        )
        self.assertIn(
            "LAST REPORTED SPEED: 0 RPM",
            report.fan_snapshot(fan.replace("rpm=unknown", "rpm=0")),
        )
        self.assertEqual(
            report.fan_snapshot(fan.replace("rpm=unknown", "rpm=null")),
            ["FAN DATA UNAVAILABLE."],
        )

    def test_fan_evidence(self) -> None:
        for status in ("unavailable", "mcu-error", "stale", "sleep"):
            lines = report.fan_snapshot(status)
            self.assertEqual(len(lines), 1)
            self.assertNotIn("RPM", lines[0])
        for reason in ("table", "hold", "boost", "failsafe"):
            value = reason + " duty=100 target=100 rpm=65535 sensors=13 peak=unknown"
            lines = report.fan_snapshot(value)
            self.assertIn(reason.upper(), lines[0])
            self.assertIn("INCOMPLETE", lines[4])
            self.assertNotIn("HOTTEST", str(lines))
            for bad in (
                "private",
                value.replace("65535", "65536"),
                value.replace("unknown", "74.1"),
                value.replace("13", "15"),
                value.replace("100", "101"),
            ):
                self.assertEqual(report.fan_snapshot(bad), ["FAN DATA UNAVAILABLE."])

    def setUp(self) -> None:
        stack = ExitStack()
        self.addCleanup(stack.close)
        root = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.tool = root / "generated"
        stack.enter_context(patch.object(report, "COMMAND", self.tool))
        for name in ("getuid", "geteuid"):
            stack.enter_context(patch.object(os, name, return_value=1000))
        self.fastboot = stack.enter_context(
            patch.object(maintenance, "request_bootloader")
        )
        self.steam = stack.enter_context(patch.object(steam_update, "request"))
        stack.enter_context(patch.object(steam_update, "available", return_value=True))
        self.ui = MaintenancePanel(stack.enter_context(ThreadPoolExecutor(1)))
        self.addCleanup(self.ui.stopping.set)
        self.script(
            f"print({{'--current':{CURRENT!r}, '--previous':{PREVIOUS!r}}}[sys.argv[1]], end='')"
        )

    def script(self, body: str) -> None:
        self.tool.write_text(
            f"#!{sys.executable} -I\nimport sys, time\nassert len(sys.argv)==2\n{body}\n"
        )
        self.tool.chmod(0o700)

    def click(self, *labels: str) -> None:
        for label in labels:
            self.assertIn(label, self.ui.buttons)
            self.ui.click(label)
            dashboard.frame(self.ui)

    def complete(self) -> None:
        assert self.ui.reading
        self.ui.reading.result(timeout=3)
        self.assertTrue(self.ui.tick())
        self.assertIsNone(self.ui.reading)
        dashboard.frame(self.ui)

    def test_navigation(self) -> None:
        self.click("MAINTENANCE")
        boxes = list(dashboard.boxes(self.ui.buttons))
        self.assertEqual(boxes[:2], list(dashboard.boxes(self.ui.buttons[:2])))
        self.assertLess(boxes[1][1] + boxes[1][3], boxes[2][1])
        self.click("SETUP REPORT", "CURRENT")
        self.ui.click("CURRENT")
        self.complete()
        self.assertEqual(self.ui.title, "CURRENT BOOT")
        self.assertEqual(self.ui.buttons, ("BACK", "HISTORY + AUDIO"))
        self.assertIn("ATOMUPD PROGRESS: CHECK, INSTALL - PARTIAL", self.ui.lines)
        self.assertIn("ATOMUPD: FETCH FAILED - PARTIAL", self.ui.lines)
        self.click("HISTORY + AUDIO")
        self.assertIn(
            "CLIENT PROGRESS: CHECK, TRANSFER, INSTALL - PARTIAL", self.ui.lines
        )
        self.assertIn("CLIENT: DOWNLOAD FAILED - PARTIAL", self.ui.lines)
        self.assertIn("CURRENT MIXER: 0.42 MUTED", self.ui.lines)
        self.click("BOOT LOG", "BACK", "PREVIOUS")
        self.complete()
        self.assertEqual(self.ui.title, "PREVIOUS RETAINED BOOT")
        self.assertIn("COMPOSITOR SIGXCPU: CANDIDATES ONLY - PARTIAL", self.ui.lines)
        self.assertEqual(self.ui.buttons, ("BACK",))
        for label in (
            "STEAM UPDATE",
            "RESTART STEAM",
            "RESTART TO FASTBOOT",
            "YES, RESTART",
        ):
            self.ui.click(label)
        self.click("BACK", "BACK", "BACK")
        self.assertEqual(self.ui.title, "PICO CONTROLS")
        self.fastboot.assert_not_called()
        self.steam.assert_not_called()
        with patch.object(panel, "hands", return_value=("unknown", "away")):
            self.click("CONTROLLERS")
            assert self.ui.job
            self.ui.job.result(timeout=3)
            self.assertTrue(self.ui.tick())
            self.assertIn("PAIR LEFT", self.ui.buttons)

    def test_manager_navigation(self) -> None:
        current = MIXED + PERIODIC + APPLY
        self.script(f"print({current!r}, end='')")
        self.click("MAINTENANCE", "SETUP REPORT", "CURRENT")
        self.complete()
        self.tool.unlink()  # All three pages reuse one bounded read.
        for label in ("MANAGER", "HISTORY + AUDIO", "BOOT LOG", "MANAGER"):
            boxes = list(dashboard.boxes(self.ui.buttons))
            for left, right in pairwise(boxes):
                self.assertLess(left[1] + left[3], right[1])
            self.assertLessEqual(boxes[-1][1] + boxes[-1][3], dashboard.WIDTH)
            self.click(label)
        self.assertEqual(self.ui.title, "STEAM MANAGER HISTORY")
        self.assertEqual(
            self.ui.lines,
            [
                "UNDATED - BOOT AND DIALOG UNKNOWN",
                "PERIODIC CHECK - COVERAGE: OBSERVED",
                "OS: ERROR   STEAM CLIENT: NO OFFER",
                "APPLY HISTORY - COVERAGE: UNKNOWN",
                "OS: CHECK UNKNOWN, APPLY UNKNOWN",
                "STEAM CLIENT: CHECK UNKNOWN, APPLY UNKNOWN",
                "CHECKS DO NOT CONFIRM INSTALLATION.",
            ],
        )
        self.click("HISTORY + AUDIO", "MANAGER", "BOOT LOG", "MANAGER", "BACK")
        self.assertFalse(self.ui.pages)
        self.assertEqual(self.ui.title, "SETUP REPORT")
        self.fastboot.assert_not_called()
        self.steam.assert_not_called()

    def test_manager_independent_sections(self) -> None:
        prior = (
            APPLY.replace("os-check=unknown", "os-check=none")
            .replace("client-check=unknown", "client-check=available")
            .replace("coverage=unknown", "coverage=partial")
        )
        unattributed = PERIODIC.replace("periodic", "check").replace(
            "client-check=none", "client-check=available"
        )
        for check in (unattributed, PERIODIC, ""):
            data = (MIXED + prior + check).encode()
            data += b"x" * (report.LIMIT - len(data) - 1) + b"\n"
            self.assertEqual(len(data), report.LIMIT)
            self.script(f"sys.stdout.buffer.write({data!r})")
            self.click("MAINTENANCE", "SETUP REPORT", "CURRENT")
            self.complete()
            self.click("MANAGER")
            self.assertEqual(
                self.ui.lines[3:6],
                [
                    "APPLY HISTORY - COVERAGE: PARTIAL",
                    "OS: CHECK NO OFFER, APPLY UNKNOWN",
                    "STEAM CLIENT: CHECK OFFERED, APPLY UNKNOWN",
                ],
            )
            if check == unattributed:
                self.assertIn(
                    "CHECK - TRIGGER UNKNOWN - COVERAGE: OBSERVED", self.ui.lines
                )
                self.assertIn("OS: ERROR   STEAM CLIENT: OFFERED", self.ui.lines)
            self.ui.hide()
            self.assertFalse(self.ui.pages)
        self.assertEqual(
            report.summarize((PREVIOUS + prior + PERIODIC).encode(), True),
            report.summarize(PREVIOUS.encode(), True),
        )

    def test_manager_invalid_or_missing(self) -> None:
        old = report.summarize(CURRENT.encode(), False)
        self.assertEqual(len(old), 2)
        limited = "Boot: current\nSystem journal unavailable (access limited or no visible current boot)\n"
        pages = report.summarize((limited + PERIODIC + APPLY).encode(), False)
        self.assertEqual(pages[0][1], ["SYSTEM JOURNAL UNAVAILABLE."])
        self.assertIn("OS: ERROR   STEAM CLIENT: NO OFFER", pages[2][1])
        for bad in (
            PERIODIC * 2,
            PERIODIC.replace("error", "private"),
            PERIODIC.replace("observed", "success"),
            PERIODIC.replace("periodic", "apply"),
            PERIODIC.replace("none", "none extra=private"),
            "",
        ):
            pages = report.summarize((CURRENT + bad + APPLY).encode(), False)
            self.assertEqual(pages[:2], old)
            self.assertEqual(
                pages[2][1][1:3],
                [
                    "CHECK TYPE UNKNOWN - COVERAGE: "
                    + ("PARTIAL" if bad else "UNKNOWN"),
                    "OS: UNKNOWN   STEAM CLIENT: UNKNOWN",
                ],
            )
        for bad in (
            APPLY * 2,
            APPLY.replace("os-apply=unknown", "os-apply=success"),
            APPLY.replace("os-apply=unknown", "os-apply=failed"),
            APPLY.replace("client-apply=unknown", "client-apply=started"),
            APPLY.replace("os-apply=unknown", "os-apply=started"),
            APPLY.replace("os-apply=unknown", "os-apply=started").replace(
                "coverage=unknown", "coverage=partial"
            ),
            APPLY_STARTED.replace("coverage=partial", "coverage=unknown"),
            APPLY_STARTED.replace("os-check=available", "os-check=none"),
            APPLY.replace("coverage=unknown", "coverage=private"),
            "",
        ):
            rows = report.manager_history((PERIODIC + bad).splitlines())
            self.assertEqual(
                rows[3],
                "APPLY HISTORY - COVERAGE: " + ("PARTIAL" if bad else "UNKNOWN"),
            )
            self.assertNotIn("PRIVATE", str(rows).upper())
            self.assertIn("OS: CHECK UNKNOWN, APPLY UNKNOWN", rows)
            self.assertIn("OS: ERROR   STEAM CLIENT: NO OFFER", rows)
        partial = APPLY.replace("coverage=unknown", "coverage=partial")
        rows = report.manager_history((PERIODIC + partial).splitlines())
        self.assertEqual(
            rows[3:],
            [
                "APPLY HISTORY - COVERAGE: PARTIAL",
                "OS: CHECK UNKNOWN, APPLY UNKNOWN",
                "STEAM CLIENT: CHECK UNKNOWN, APPLY UNKNOWN",
                "PARTIAL ALONE DOES NOT CONFIRM AN APPLY ATTEMPT.",
            ],
        )

    def test_manager_os_apply_started_distinguished_from_offer_and_partial(
        self,
    ) -> None:
        fan = "Current fan: table duty=45 target=45 rpm=7784 sensors=14 peak=74.2\n"
        current = MIXED + PERIODIC_OFFER + APPLY_STARTED + fan
        self.assertLessEqual(len(current.encode()), report.LIMIT)
        self.script(f"print({current!r}, end='')")
        self.click("MAINTENANCE", "SETUP REPORT", "CURRENT")
        self.complete()
        self.click("MANAGER")
        dashboard.frame(self.ui)
        self.assertEqual(self.ui.title, "STEAM MANAGER HISTORY")
        self.assertEqual(
            self.ui.lines,
            [
                "UNDATED - BOOT AND DIALOG UNKNOWN",
                "PERIODIC CHECK - COVERAGE: OBSERVED",
                "OS: OFFERED   STEAM CLIENT: NO OFFER",
                "APPLY HISTORY - COVERAGE: PARTIAL",
                "OS: CHECK OFFERED, APPLY STARTED",
                "STEAM CLIENT: CHECK NO OFFER, APPLY UNKNOWN",
                "OS APPLY STARTED - FINAL OUTCOME UNKNOWN.",
            ],
        )
        self.ui.hide()
        # Ordinary periodic offer alone leaves apply unknown.
        offer_only = report.manager_history((PERIODIC_OFFER + APPLY).splitlines())
        self.assertEqual(
            offer_only,
            [
                "UNDATED - BOOT AND DIALOG UNKNOWN",
                "PERIODIC CHECK - COVERAGE: OBSERVED",
                "OS: OFFERED   STEAM CLIENT: NO OFFER",
                "APPLY HISTORY - COVERAGE: UNKNOWN",
                "OS: CHECK UNKNOWN, APPLY UNKNOWN",
                "STEAM CLIENT: CHECK UNKNOWN, APPLY UNKNOWN",
                "CHECKS DO NOT CONFIRM INSTALLATION.",
            ],
        )
        # Apply started without any standalone check still renders cleanly.
        apply_only = report.manager_history([APPLY_STARTED.strip()])
        self.assertEqual(
            apply_only[:4],
            [
                "UNDATED - BOOT AND DIALOG UNKNOWN",
                "CHECK TYPE UNKNOWN - COVERAGE: UNKNOWN",
                "OS: UNKNOWN   STEAM CLIENT: UNKNOWN",
                "APPLY HISTORY - COVERAGE: PARTIAL",
            ],
        )
        self.assertEqual(apply_only[4], "OS: CHECK OFFERED, APPLY STARTED")
        self.assertEqual(apply_only[6], "OS APPLY STARTED - FINAL OUTCOME UNKNOWN.")
        # Previous stays journal-only even if apply-started lines are appended.
        self.assertEqual(
            report.summarize(
                (PREVIOUS + PERIODIC_OFFER + APPLY_STARTED).encode(), True
            ),
            report.summarize(PREVIOUS.encode(), True),
        )

    def test_status_and_mixed_pages(self) -> None:
        status = "RAUC STATUS ERRORS: SLOT A, SLOT B, BOOT STATE - PARTIAL"
        for sample in (STATUS, MIXED):
            previous = sample.split("Steam bootstrap")[0].replace(
                "Boot: current", "Boot: previous retained"
            )
            self.script(
                f"print({{'--current':{sample!r}, '--previous':{previous!r}}}[sys.argv[1]], end='')"
            )
            self.click("MAINTENANCE", "SETUP REPORT")
            for scope in ("CURRENT", "PREVIOUS"):
                self.click(scope)
                self.complete()
                dashboard.frame(self.ui)
                self.assertIn(status, self.ui.lines)
                self.assertEqual(len(self.ui.pages), 2 if scope == "CURRENT" else 1)
                if sample == STATUS:
                    self.assertNotIn("INSTALL", " ".join(self.ui.lines))
                else:
                    self.assertEqual(len(self.ui.lines), 7)
                    self.assertEqual(
                        self.ui.lines[1:6],
                        [
                            "ATOMUPD PROGRESS: CHECK, INSTALL - PARTIAL",
                            "ATOMUPD: FETCH FAILED, REJECTED, INSTALL FAILED - PARTIAL",
                            status,
                            "RAUC PROGRESS: TRANSFER, INSTALL - PARTIAL",
                            "RAUC: INSTALL FAILED, REJECTED - PARTIAL",
                        ],
                    )
                    if scope == "CURRENT":
                        self.click("HISTORY + AUDIO")
                        self.assertIn(
                            "CLIENT: MANIFEST FAILED, DOWNLOAD FAILED - PARTIAL",
                            self.ui.lines,
                        )
                        self.click("BOOT LOG")
                self.click("BACK")
            self.click("BACK", "BACK")

    def test_fixed_labels_only(self) -> None:
        for token, label in (
            ("slot-A-lookup-error", "RAUC STATUS ERRORS: SLOT A"),
            ("slot-B-lookup-error", "RAUC STATUS ERRORS: SLOT B"),
            ("boot-state-error", "RAUC STATUS ERRORS: BOOT STATE"),
            ("failed", "RAUC: INSTALL FAILED"),
            ("rejected", "RAUC: REJECTED"),
            ("installed", "RAUC PROGRESS: INSTALL"),
            ("bundle-transfer", "RAUC PROGRESS: TRANSFER"),
            ("failed, private", "RAUC: UNAVAILABLE"),
            ("fetch-failed", "RAUC: UNAVAILABLE"),
        ):
            self.assertEqual(report.markers(token, "RAUC"), [label])
        self.assertEqual(
            report.markers("appeared during read (partial): manifest-failed", "CLIENT"),
            ["CLIENT: MANIFEST FAILED - PARTIAL"],
        )

    def test_unavailable(self) -> None:
        with patch.object(os, "geteuid", return_value=0):
            self.assertFalse(report.available())
        self.click("MAINTENANCE", "SETUP REPORT")
        self.tool.unlink()
        self.click("CURRENT")
        self.complete()
        self.assertEqual(self.ui.title, "REPORT UNAVAILABLE")
        self.ui.hide()
        self.assertFalse(self.ui.pages)
        self.click("MAINTENANCE")
        self.assertNotIn("SETUP REPORT", self.ui.buttons)

    def test_failures(self) -> None:
        for body in (
            f"print({CURRENT!r});sys.exit(1)",
            f"print({CURRENT!r}+'x'*4096)",
            "sys.stdout.buffer.write(b'\\xff')",
            "time.sleep(60)",
        ):
            self.script(body)
            with patch.object(report, "TIMEOUT", 0.3):
                self.assertEqual(report.report(False, Event(), Event()), [])

    def test_cancel_hide_stop(self) -> None:
        children: list[Popen[bytes]] = []

        def start(
            args: list[str],
            *,
            stdin: int,
            stdout: int,
            stderr: int,
            start_new_session: bool,
        ) -> Popen[bytes]:
            child = Popen(
                args,
                stdin=stdin,
                stdout=stdout,
                stderr=stderr,
                start_new_session=start_new_session,
            )
            children.append(child)
            return child

        # The inner command holds this pipe until exit. Wait for it to start
        # before cancelling, then require EOF well before its own deadline.
        ready = self.tool.with_name("query")
        os.mkfifo(ready)
        query = f"import time; f=open({str(ready)!r}, 'wb'); f.write(b'R'); f.flush(); time.sleep(10)"
        self.script(
            "import subprocess\n"
            "subprocess.run(['/usr/bin/timeout', '--foreground', '-k', '1', '4', "
            "'/usr/bin/prlimit', '--as=268435456', '--', sys.executable, '-I', "
            f"'-c', {query!r}], check=True)"
        )
        for action in ("cancel", "hide", "stop"):
            children.clear()
            with (
                patch.object(report.subprocess, "Popen", side_effect=start),
                os.fdopen(
                    os.open(ready, os.O_RDONLY | os.O_NONBLOCK), "rb", buffering=0
                ) as pipe,
            ):
                self.click("MAINTENANCE", "SETUP REPORT", "CURRENT")
                self.assertTrue(select([pipe], [], [], 2)[0])
                self.assertEqual(pipe.read(1), b"R")
                self.assertFalse(self.ui.tick())
                if action == "hide":
                    self.ui.hide()
                elif action == "cancel":
                    self.click("CANCEL")
                else:
                    self.ui.stopping.set()
                self.complete()
                self.assertTrue(select([pipe], [], [], 1)[0])
                self.assertEqual(pipe.read(1), b"")
                self.assertIsNotNone(children[0].returncode)
                assert children[0].stdout
                self.assertTrue(children[0].stdout.closed)
                if action != "stop":
                    self.assertEqual(self.ui.title, "PICO CONTROLS")

    def test_verified_timestamp(self) -> None:
        for stamp in ("unknown", "0", "123", "UNKNOWN", "unknown1", "-1", "", "1.2"):
            with self.subTest(stamp=stamp):
                value = f"verified; report-us={stamp} CPU-seconds=absent RT-us=absent (soft/hard)"
                data = CURRENT.replace("SIGXCPU: no data", "SIGXCPU: " + value)
                pages = report.summarize(data.encode(), False)
                expected = (
                    "VERIFIED REPORT"
                    if stamp in ("unknown", "0", "123")
                    else "UNAVAILABLE"
                )
                self.assertIn("COMPOSITOR SIGXCPU: " + expected, pages[0][1])

    def test_private_and_partial(self) -> None:
        self.assertFalse(report.summarize(CURRENT.encode(), True))
        data = (
            CURRENT.replace("no data", "private")
            .replace("0.42", "private")
            .replace("check,", "private,")
        )
        pages = report.summarize(data.encode(), False)
        self.assertNotIn("PRIVATE", str(pages).upper())
        self.assertIn("UNAVAILABLE", str(pages))
        self.assertEqual(
            report.markers("appeared during read (partial): check", "CLIENT"),
            ["CLIENT PROGRESS: CHECK - PARTIAL"],
        )
        self.assertEqual(
            report.compositor(
                "verified; report-us=12 CPU-seconds=0/1 RT-us=absent (soft/hard)"
            ),
            "VERIFIED REPORT",
        )
        pages = report.summarize(
            b"Boot: previous retained\nPrevious system journal unavailable (no distinct retained boot visible)\n",
            True,
        )
        self.assertEqual(pages[0][1], ["SYSTEM JOURNAL UNAVAILABLE."])
