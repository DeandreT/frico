# SPDX-License-Identifier: MIT
"""Generated setup-window checks without a connector."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

import transfer
import wait_root

client = transfer.client


class SetupProgressTests(unittest.TestCase):
    def test_requires_matching_options_before_open(self) -> None:
        args = [
            "1-3",
            "--installed-trial",
            "--display",
            "--startup",
            "--setup-progress",
        ]
        hold = ["--extra-minutes", "25"]
        net = ["--psi", "--interface-progress"]
        with (
            redirect_stderr(io.StringIO()),
            patch.object(transfer, "_installed", side_effect=AssertionError),
        ):
            for flags in ([], hold, net, hold + net[:1], hold + net[1:]):
                with self.subTest(flags=flags), self.assertRaises(SystemExit):
                    transfer.main(args + flags)
            for field in ("psi2", "status_once", "PSI_SECONDS"):
                with patch.object(client, field, None), self.assertRaises(SystemExit):
                    transfer.main(args + hold + net)

    def test_isolated_host_import(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for folder, files in (
                ("full", "feed root_acm transfer wait_root"),
                ("root-status", "client status_observations"),
            ):
                (root / folder).mkdir()
                for name in files.split():
                    shutil.copyfile(
                        transfer.HERE.parent / folder / f"{name}.py",
                        root / folder / f"{name}.py",
                    )
            help_text = subprocess.check_output(
                [sys.executable, "-IB", "full/transfer.py", "--help"],
                cwd=root,
                text=True,
            )
            self.assertIn("--setup-progress", help_text)
            self.assertIn("--setup-power", help_text)

    def test_interval_guards(self) -> None:
        old = client.observations.interface_sample("100 110 0 0 1 9 8 7 6 5 4 3")
        assert old
        new = dict(old, start_us=30_000_100, end_us=30_000_120, shift_us=-2_000_000)
        totals = client.observations.INTERFACE_TOTALS
        row = wait_root.interface_window(1, new, (0, old), totals, setup=True)
        self.assertEqual(row["elapsed_min_us"], 29_999_990)
        self.assertEqual(row["elapsed_max_us"], 30_000_020)
        self.assertEqual(row["clock_step_us"], -2_000_000)
        self.assertEqual(row["delta"], dict.fromkeys(totals, 0))
        self.assertEqual(
            transfer._interface_window(1, new, (0, old))["interval"], "gap"
        )
        unknown = new.copy()
        del unknown["carrier"]
        for before, after, reason in (
            (old, dict(new, replaced=1), "reset"),
            (old, dict(new, rx_bytes=0), "reset"),
            (old, dict(new, carrier_changes=11), "carrier-change"),
            (old, dict(new, carrier=0), "carrier-change"),
            (dict(old, carrier=0), dict(new, carrier=0), "carrier-down"),
            (old, unknown, "unknown"),
            (old, dict(new, start_us=110), "clock"),
            (old, dict(new, end_us=60_000_101), "gap"),
        ):
            row = wait_root.interface_window(1, after, (0, before), totals, setup=True)
            self.assertEqual(row["interval"], reason)
            self.assertIsNone(row["delta"])

    def test_budget_and_finish(self) -> None:
        for mode in ("full", "missed", "budget", "late", "finish", "inflight"):
            with self.subTest(mode=mode):
                self.schedule(mode)

    def schedule(self, mode: str) -> None:
        now = 0.0
        finished = False
        status: list[float] = []
        probes: list[float] = []

        def sleep(seconds: float) -> None:
            nonlocal now
            if now == 0 and mode in ("missed", "budget"):
                now = 73.0 if mode == "missed" else 59.5
            else:
                now += seconds

        def check_status(fd: int, timeout: int) -> str:
            nonlocal finished
            self.assertEqual((fd, timeout), (7, 5))
            status.append(now)
            finished = finished or mode == "finish"
            return "running"

        def probe(fd: int) -> tuple[dict[str, int], dict[str, int]]:
            nonlocal now, finished
            self.assertFalse(finished)
            probes.append(now)
            if mode == "late":
                now += 0.5
            if mode == "inflight":
                finished = True
            us = int(now * 1_000_000)
            data = dict.fromkeys(client.observations.INTERFACE_TOTALS, 2**64 - 1)
            data.update(start_us=us, end_us=us + 10, carrier=1, replaced=0, shift_us=0)
            return {}, data

        with (
            patch.object(transfer, "time") as clock,
            patch.object(client, "status_once", check_status),
            patch.object(client, "psi2", probe),
            redirect_stdout(io.StringIO()) as out,
        ):
            clock.monotonic.side_effect = lambda: now
            clock.sleep.side_effect = sleep
            progress = wait_root.SetupProgress(Mock(side_effect=AssertionError))
            if mode == "late":
                with self.assertRaisesRegex(TimeoutError, "PSI2"):
                    transfer._setup_window(7, 1, Mock(), lambda: finished, progress)
                return
            minutes = 60 if mode == "full" else 2
            transfer._setup_window(7, minutes, Mock(), lambda: finished, progress)
        rows = [
            s for s in out.getvalue().splitlines() if s.startswith("setup-progress ")
        ]
        self.assertTrue(all(len(s) < 1024 for s in rows))
        if mode == "full":
            self.assertEqual(status, list(range(0, 3601, 30)))
            self.assertEqual(probes, status[:-1])
            self.assertEqual(len(rows), 120)
        elif mode == "missed":
            self.assertEqual(probes, [0, 73, 90])
            self.assertEqual(json.loads(rows[1].split(" ", 2)[2])["interval"], "gap")
        elif mode == "budget":
            self.assertEqual(probes, [0, 60, 90])
            self.assertEqual(rows[1], "setup-progress 1 skipped_budget")
            self.assertEqual(
                json.loads(rows[2].split(" ", 2)[2])["interval"], "baseline"
            )
        else:
            self.assertEqual(probes, [] if mode == "finish" else [0])
            self.assertEqual(status, [0] if mode == "finish" else [0, 0])
