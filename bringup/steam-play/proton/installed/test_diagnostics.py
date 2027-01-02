# SPDX-License-Identifier: MIT
"""Generated observer, stage, verifier and receipt controls. No QEMU or guest."""

from collections.abc import Sequence
from contextlib import chdir, redirect_stderr, redirect_stdout
import errno
import io
import os
from pathlib import Path
import signal
import subprocess as sp
import sys
import tempfile
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import evidence
import host
import seat_identity
import seat_swap
import system_observer as observer
from test_wsi import INSERT, pair, stream


class Diagnostics(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_nonzero_invocation_survives_handback(self) -> None:
        drive = self.tmp / "compat/pfx/drive_c"
        drive.mkdir(parents=True)
        run = seat_swap.begin_exchange(drive)
        rows = [
            "1.0 APPLICATION-DRAIN-RETURN 0",
            "1.0 first 0 window b'42' match True changed -1 duplicate False",
            "1.0 first 0 pixmap b'42' match False changed -1 duplicate False",
            "1.0 first 0 full unavailable TimeoutError",
            "1.0 first 1 window unavailable PRIVATE_CANARY mixed text",
            "4.0 second 0 full b'42' match False changed -1 duplicate False",
            "0040:trace:loaddll: Loaded C:\\steam.exe",
            "0040:trace:process: exit_code 0, process_exiting 1",
            "0050:trace:loaddll: Loaded C:\\swap12.exe",
            "0050:trace:process: exit_code 23, process_exiting 1",
        ]
        for phase, (name, ack) in enumerate(seat_swap.STAGES, 1):
            receipt = f"PRESENT fence={phase} wrong=0 adapter=llvmpipe"
            (drive / (name + ".present")).write_bytes(
                receipt.encode() + b" run=" + run + b"\n"
            )
            (drive / ack).touch()
            rows.extend(
                f"{phase * 2}.0 {reader} {receipt}" for reader in ("runtime", "seat")
            )
            rows.append(f"{phase * 2 + 1}.0 ack {ack}")
        output = self.observation("\n".join(rows).encode(), 23)
        self.assertNotIn("PRIVATE_CANARY", output)
        self.assertIn("SWAP_ADAPTER llvmpipe", output)
        console = output.encode().splitlines(keepends=True) + [b"SWAP_RESULT 23\n"]
        with (
            patch.object(host.shutil, "which", return_value=os.devnull),
            patch.object(host.sp, "Popen") as launch,
            patch.object(host.release, "monitor", return_value=True),
            redirect_stdout(io.StringIO()) as summary,
        ):
            vm = launch.return_value.__enter__.return_value
            vm.stdout = console
            vm.wait.return_value = 0
            errors, adapters = host.boot(uuid4())
        self.assertIn("observer", errors)
        self.assertEqual(adapters, ["llvmpipe"])
        self.assertIn("detail samples MDU????????D??????", summary.getvalue())
        self.assertIn("detail wine zero nonzero", summary.getvalue())
        self.assertIn("detail steamvr failed", summary.getvalue())
        self.assertIn("detail stop passed", summary.getvalue())
        self.assertIn("stage APPLICATION-DRAIN-RETURN 0\n", summary.getvalue())
        self.assertIn("stage APPLICATION-RETURN unknown\n", summary.getvalue())
        self.check_detached_eligibility(errors, adapters)

    def observation(
        self,
        merged: bytes,
        rc: int,
        *,
        success: bool = False,
        failure: str = "",
        cleanup: bool = False,
        expired: bool = False,
    ) -> str:
        process = Mock(returncode=rc)
        process.communicate.return_value = (merged, None)
        launch = Mock(return_value=process)
        error = RuntimeError("PRIVATE_CANARY")
        combined = rc or int(not success)
        marker = self.tmp / "guest"
        marker.unlink(missing_ok=True)
        with (
            patch.object(observer, "HOME", self.tmp),
            patch.object(observer, "GUEST_MARKER", marker),
            patch.object(observer.state_refs, "main") as refs,
            patch.object(
                observer,
                "ready",
                return_value=("1", 2, (3, "4"), (5, "6"), "/cg", "same"),
            ),
            patch.object(
                observer.base, "command", return_value="GAMESCOPE_WAYLAND_DISPLAY=test"
            ),
            patch.object(observer.sp, "Popen", launch),
            patch.object(observer.os, "killpg"),
            patch.object(observer.base, "owner") as owner,
            patch.object(observer, "graphics") as graphics,
            patch.object(seat_identity, "snapshot", return_value="same") as snapshot,
            patch.object(observer.base, "verify_helper") as helper,
            patch.object(
                observer,
                "unit",
                return_value={
                    "ActiveState": "failed",
                    "Result": "exit-code",
                    "ExecMainStatus": "1",
                    "NRestarts": "0",
                },
            ) as vr,
            patch.object(observer, "stop") as stop,
            redirect_stdout(io.StringIO()) as output,
            redirect_stderr(io.StringIO()),
        ):
            if failure == "post-state":
                refs.side_effect = [None, error]
            elif failure == "identity":
                snapshot.return_value = "other"
            elif failure:
                {
                    "foreground": owner,
                    "graphics": graphics,
                    "snapshot": snapshot,
                    "helper": helper,
                }[failure].side_effect = error
            if cleanup:
                vr.side_effect = stop.side_effect = error
            if expired:
                process.communicate.side_effect = sp.TimeoutExpired(
                    "fixture", 1800, output=merged
                )
            (self.tmp / ".swap730").touch()
            self.assertEqual(observer.run(), combined)
            process.communicate.assert_called_once_with(timeout=1800)
            stop.assert_called_once_with("/cg", (5, "6"))
            self.assertIn(f"APP_EXIT {rc}", output.getvalue())
            result = host.Outcome()
            for row in output.getvalue().encode().splitlines():
                result.read(row)
            result.read(f"SWAP_RESULT {combined}\n".encode())
            self.assertFalse(result.invalid)
            self.assertEqual(result.combined, combined)
            self.assertEqual(result.passed(), success)
            self.assertNotIn("PRIVATE_CANARY", output.getvalue())
        return output.getvalue()

    def complete_exchange(self) -> str:
        """Use the frozen readers and event writer against generated phase files."""
        drive = self.tmp / "compat/pfx/drive_c"
        drive.mkdir(parents=True)
        run = seat_swap.begin_exchange(drive)
        rows = [
            "0.1 VERIFY-START",
            "1.0 VERIFY-RETURN 0",
            "1.1 BOOTSTRAP-RETURN 0",
            "1.2 BOOTSTRAP-DRAIN-RETURN 0",
            "BOOTSTRAP-DRAINED",
        ]
        previous: dict[str, bytes] = {}
        with (
            redirect_stderr(io.StringIO()) as events,
            patch.object(time, "monotonic", side_effect=[2.0, 2.1, 3.0, 4.0, 4.1, 5.0]),
        ):
            for phase, (name, ack) in enumerate(seat_swap.STAGES):
                present = f"PRESENT fence={phase + 1} wrong=0 adapter=llvmpipe run="
                (drive / (name + ".present")).write_bytes(
                    present.encode() + run + b"\n"
                )
                for reader in ("runtime", "seat"):
                    previous[reader] = seat_swap.check_present(
                        drive, phase, run, previous.get(reader), reader
                    )
                print("PACKAGED-VKD3D-PROTON", file=events)
                for surface in ("window", "pixmap", "full"):
                    print(
                        f"{phase * 2 + 2}.5 {name} 0 {surface} b'42' match True changed {120000 if phase else -1} duplicate False",
                        file=events,
                    )
                (drive / ack).touch()
                seat_swap.event("ack", ack)
        rows.extend(events.getvalue().splitlines())
        rows.extend(
            [
                "5.1 SEAT-PIXELS-PASS",
                "5.2 SWAP12-CHILD-EXITED",
                "5.3 WRAPPER-EXIT 0",
                "5.4 APPLICATION-RETURN 0",
                "5.5 APPLICATION-DRAIN-RETURN 0",
                "D3D12-DRAINED",
                "0040:trace:loaddll: Loaded C:\\steam.exe",
                "0040:trace:process: exit_code 0, process_exiting 1",
                "0050:trace:loaddll: Loaded C:\\swap12.exe",
                "0050:trace:process: exit_code 0, process_exiting 1",
                "5.6 INNER-RETURN 0",
                "5.7 ENTRY-RETURN 0",
                "5.8 SEAT-RETURN 0",
                "5.9 INNER-COMPLETED True",
                "6.0 APP-RETURN 0",
            ]
        )
        return "\n".join(rows) + "\n"

    def test_optional_route_after_qualification(self) -> None:
        data = stream(True)
        rows = pair(len(data))
        text = self.complete_exchange()
        for index in (0, 4):
            present = rows[index + 1].partition(" ")[2]
            line = next(row for row in text.splitlines() if row.endswith(present))
            text = text.replace(
                line, "\n".join([rows[index], line, *rows[index + 2 : index + 4]])
            )
        log = self.tmp / "readback.log"
        log.write_bytes(data)
        output = self.observation(text.encode(), 0, success=True)
        self.assertIn("SWAP_DETAIL wsi override-requested\n", output)
        report = self.verifier_report(*output.encode().splitlines(keepends=True))
        self.assertIn("detail wsi override-requested\n", report)
        self.assertNotIn("wsi-rejection", report)
        self.assertNotIn("SWAP_DETAIL wsi", self.observation(text.encode(), 1))
        log.write_bytes(
            data.replace(b"flip: true", b"flip: ????") + b"PRIVATE_CANARY\n"
        )
        output = self.observation(text.encode(), 0, success=True)
        self.assertNotIn("PRIVATE_CANARY", output)
        report = self.verifier_report(*output.encode().splitlines(keepends=True))
        self.assertIn("detail wsi unknown\ndetail wsi-rejection swapchain\n", report)
        self.assertNotIn("wsi-insert", report)
        bad_insert = data.replace(
            INSERT,
            b'[Vulkan Loader] INFO | LAYER:   Insert instance layer "VK_LAYER_MESA_device_select" (/PRIVATE_CANARY.so)\n'
            + INSERT,
        )
        text_bad = text.replace(
            f"first {len(data)}", f"first {len(bad_insert)}"
        ).replace(f"second {len(data)}", f"second {len(bad_insert)}")
        log.write_bytes(bad_insert)
        output = self.observation(text_bad.encode(), 0, success=True)
        self.assertNotIn("PRIVATE_CANARY", output)
        self.assertIn("SWAP_DETAIL wsi unknown insertion-layer\n", output)
        self.assertIn("SWAP_DETAIL wsi-insert pre mesa-select 110011\n", output)
        report = self.verifier_report(*output.encode().splitlines(keepends=True))
        self.assertIn(
            "detail wsi unknown\n"
            "detail wsi-rejection insertion-layer\n"
            "detail wsi-insert context pre kind mesa-select gamescope 1 other 1 syntax 0 late 0 instances 1 devices 1\n",
            report,
        )
        log.unlink()
        self.assertIn(
            "SWAP_DETAIL wsi unknown log\n",
            self.observation(text.encode(), 0, success=True),
        )

    def test_wsi_rejection_transport(self) -> None:
        self.assertNotIn("detail wsi", self.verifier_report())
        row = b"SWAP_DETAIL wsi unknown device\r\n"
        for records in (
            (row, row),
            (row.rstrip(),),
            (row.replace(b"device", b"PRIVATE_CANARY"),),
            (row.replace(b"unknown", b"direct"),),
            (b"SWAP_DETAIL wsi unknown\n",),
        ):
            report = self.verifier_report(*records)
            self.assertIn("detail wsi unknown\n", report)
            self.assertNotIn("wsi-rejection", report)
            self.assertNotIn("wsi-insert", report)
            self.assertNotIn("PRIVATE_CANARY", report)
        ins_row = b"SWAP_DETAIL wsi unknown insertion-layer\r\n"
        det_row = b"SWAP_DETAIL wsi-insert pre mesa-select 110011\r\n"
        for records in (
            (ins_row,),
            (ins_row, det_row, det_row),
            (ins_row, det_row.rstrip()),
            (ins_row, det_row.replace(b"mesa-select", b"PRIVATE_CANARY")),
        ):
            report = self.verifier_report(*records)
            self.assertIn("detail wsi unknown\n", report)
            self.assertIn("detail wsi-rejection insertion-layer\n", report)
            self.assertIn("detail wsi-insert unknown\n", report)
            self.assertNotIn("PRIVATE_CANARY", report)

    def test_primary_and_cleanup(self) -> None:
        text = self.complete_exchange().encode()
        for failure in (
            "",
            "post-state",
            "foreground",
            "graphics",
            "snapshot",
            "identity",
            "helper",
        ):
            with self.subTest(failure=failure):
                console = self.observation(
                    text, 0, success=not failure, failure=failure, cleanup=bool(failure)
                )
                report = self.verifier_report(
                    *console.encode().splitlines(keepends=True)
                )
                self.assertIn("detail primary " + (failure or "passed"), report)
                self.assertIn("detail gates passed", report)
                self.assertIn(
                    "detail validated-adapter "
                    + ("unknown" if failure else "llvmpipe"),
                    report,
                )
                self.assertIn(
                    "detail validation " + ("skipped" if failure else "passed"), report
                )
                self.assertIn(
                    "detail vrquery " + ("failed" if failure else "passed"), report
                )
                self.assertIn(
                    "detail stop " + ("unverified" if failure else "passed"), report
                )
        console = self.observation(text, 0, cleanup=True)
        self.assertIn("SWAP_DETAIL primary passed", console)
        self.assertIn("APP_EXIT 0 OBSERVER_EXIT 1 OBSERVE_RC 1", console)
        console = self.observation(text, 0, expired=True)
        self.assertIn("SWAP_DETAIL primary invocation-timeout", console)
        self.assertIn(
            "detail gates failed within-invocation",
            self.verifier_report(*console.encode().splitlines(keepends=True)),
        )

    def test_zero_returns_rejected(self) -> None:
        text = self.complete_exchange()
        for old, new, reason in (
            ("3.0 ack seen", "", "A-ack-missing"),
            ("5.0 ack checked", "5.0 ack checked\n5.1 ack checked", "B-ack-duplicate"),
            ("5.0 ack", "5..0 ack", "B-ack-time"),
            ("2.0 runtime", "2.0 unrelated", "A-runtime-missing"),
            ("2.1 seat", "3.0 seat", "A-seat-late"),
            ("4.0 runtime", "2.9 runtime", "B-runtime-before-previous"),
            ("4.1 seat", "4..1 seat", "B-seat-time"),
            (
                "4.1 seat",
                "4.1 seat PRESENT fence=2 wrong=0 adapter=llvmpipe\n4.1 seat",
                "B-seat-duplicate",
            ),
            (
                "2.1 seat PRESENT fence=1 wrong=0 adapter=llvmpipe",
                "2.1 seat PRESENT fence=1 wrong=0 adapter=lavapipe",
                "A-seat-adapter",
            ),
            ("SEAT-PIXELS-PASS", "", "acceptance"),
            ("PACKAGED-VKD3D-PROTON", "timeout: sending signal", "acceptance"),
        ):
            with self.subTest(reason=reason):
                console = self.observation(text.replace(old, new, 1).encode(), 0)
                report = self.verifier_report(
                    *console.encode().splitlines(keepends=True)
                )
                self.assertIn("detail primary " + reason + "\n", report)
                self.assertIn("APP_EXIT 0 OBSERVER_EXIT 1 OBSERVE_RC 1", console)
                self.assertEqual(report.count("-RETURN 0\n"), 9)
                self.assertIn("stage WRAPPER-EXIT 0", report)
                self.assertIn("detail samples MMM??????MMM??????", report)
                self.assertIn("detail wine zero zero", report)
                if reason == "acceptance":
                    self.assertIn("detail validated-adapter llvmpipe", report)
                    self.assertIn(
                        "detail gates failed "
                        + (
                            "SEAT-PIXELS-PASS"
                            if old == "SEAT-PIXELS-PASS"
                            else "renderer-pair, no-timeout-message"
                        ),
                        report,
                    )
                else:
                    self.assertIn("detail agreement unknown", report)
                    self.assertIn("detail gates passed", report)
        drive = self.tmp / "compat/pfx/drive_c"
        for filename, reason in (
            ("seat.run", "run"),
            ("first.present", "A-stat"),
            ("second.present", "B-stat"),
            ("seen", "A-ack"),
            ("checked", "B-ack"),
            ("first.present", "A-present"),
        ):
            path = drive / filename
            saved = path.read_bytes()
            path.unlink()
            if reason.endswith("present"):
                path.write_bytes(b"PRIVATE_CANARY")
            console = self.observation(text.encode(), 0)
            path.write_bytes(saved)
            report = self.verifier_report(*console.encode().splitlines(keepends=True))
            self.assertIn("detail primary receipt-" + reason + "\n", report)
            self.assertIn("detail agreement llvmpipe", report)
            self.assertIn("detail validation failed", report)
            self.assertIn("detail validated-adapter unknown", report)

    def check_detached_eligibility(
        self, errors: list[str], adapters: list[str]
    ) -> None:
        for storage in ([], ["needs-recovery"], ["fsck-unobserved"]):
            work = Path(tempfile.mkdtemp(dir=self.tmp))
            with (
                self.subTest(storage=storage),
                chdir(work),
                patch.object(sys, "argv", ["host.py", "compare"]),
                patch.object(host.signal, "alarm"),
                patch.object(host, "boot", return_value=(errors, adapters)),
                patch.object(host.release, "SIZE", 64),
                patch.object(host.release, "copy_range"),
                patch.object(host.witness, "detached_errors", return_value=storage),
                patch.object(host, "detached_receipts") as readback,
                redirect_stdout(io.StringIO()) as report,
            ):
                Path("state.spec").write_text(str(uuid4()))
                with Path("one.raw").open("xb") as disk:
                    disk.truncate((8 << 20) + 64)
                self.assertEqual(host.main(), 1)
                if storage:
                    readback.assert_not_called()
                    self.assertIn(
                        "detached-receipts skipped storage", report.getvalue()
                    )
                else:
                    readback.assert_called_once_with(Path("detached.ext4"), "llvmpipe")
                    self.assertIn(
                        "detached-receipts checking\ndetached-receipts passed",
                        report.getvalue(),
                    )

    def test_detached_verdict(self) -> None:
        self.complete_exchange()
        drive = self.tmp / "compat/pfx/drive_c"

        def dump(args: list[str], **kwargs: object) -> None:
            _, src, dest = args[2].split()
            Path(dest).write_bytes((drive / Path(src).name).read_bytes())

        for verdict in ("passed", "failed", "skipped adapter", "unknown"):
            work = Path(tempfile.mkdtemp(dir=self.tmp))
            eligible = verdict != "skipped adapter"
            stats = [f"Inode: {i} Type: regular\nLinks: 1\n" for i in range(5)]
            if verdict == "failed":
                stats[-1] = stats[0]
            with (
                self.subTest(verdict=verdict),
                chdir(work),
                patch.object(sys, "argv", ["host.py", "compare"]),
                patch.object(host.signal, "alarm"),
                patch.object(
                    host,
                    "boot",
                    return_value=(
                        [] if eligible else ["observer"],
                        ["llvmpipe"] if eligible else [],
                    ),
                ),
                patch.object(host.release, "SIZE", 64),
                patch.object(
                    host.release,
                    "copy_range",
                    side_effect=OSError("PRIVATE_CANARY")
                    if verdict == "unknown"
                    else None,
                ),
                patch.object(host.witness, "detached_errors", return_value=[]),
                patch.object(host.sp, "check_output", side_effect=stats) as query,
                patch.object(host.sp, "run", side_effect=dump),
                redirect_stdout(io.StringIO()) as output,
                redirect_stderr(io.StringIO()),
            ):
                Path("state.spec").write_text(str(uuid4()))
                with Path("one.raw").open("xb") as disk:
                    disk.truncate((8 << 20) + 64)
                if verdict in ("failed", "unknown"):
                    with self.assertRaises(
                        ValueError if verdict == "failed" else OSError
                    ):
                        host.main()
                else:
                    self.assertEqual(host.main(), int(not eligible))
                self.assertEqual(
                    query.call_count, 5 if verdict in ("passed", "failed") else 0
                )
                self.assertIn("detached-receipts " + verdict + "\n", output.getvalue())
                self.assertNotIn("PRIVATE_CANARY", output.getvalue())

    def test_diagnostic_transport(self) -> None:
        for key, value in (
            ("primary", "B-runtime-late"),
            ("agreement", "llvmpipe"),
            ("validation", "passed"),
            ("gates", "1" * len(evidence.GATES)),
            ("vrquery", "failed"),
            ("startup420", "within"),
            ("stop-info", "done zero zero ok " + "1" * len(evidence.STOP_GATES)),
        ):
            row = f"SWAP_DETAIL {key} {value}\r\n".encode()
            for records in (
                (row, row),
                (row.rstrip(),),
                (row.replace(value.encode(), b"PRIVATE_CANARY"),),
                (row + b"x" * 100,),
            ):
                report = self.verifier_report(*records)
                self.assertIn("detail " + key + " unknown\n", report)
                self.assertNotIn("PRIVATE_CANARY", report)

    def test_stop_localization_and_races(self) -> None:
        def stat_row(state: str, start: str = "6", exit_code: int = 0) -> list[str]:
            fields = ["0"] * 50
            fields[0] = state
            fields[19] = start
            fields[49] = str(exit_code)
            return fields

        good_unit = {
            "ActiveState": "inactive",
            "SubState": "dead",
            "Result": "success",
            "MainPID": "0",
            "ExecMainCode": "1",
            "ExecMainStatus": "0",
            "NRestarts": "0",
        }
        deactivating = {
            **good_unit,
            "ActiveState": "deactivating",
            "SubState": "stop-post",
        }
        failed_timeout = {
            "ActiveState": "failed",
            "SubState": "failed",
            "Result": "timeout",
            "MainPID": "0",
            "ExecMainCode": "2",
            "ExecMainStatus": "9",
            "NRestarts": "0",
        }

        def run_stop(
            *,
            group: str = "/user.slice/steam.service",
            helper: tuple[int, str] | None = (5, "6"),
            polls: Sequence[int | None] | None = None,
            rc: int = 0,
            popen_exc: Exception | None = None,
            statuses: Sequence[list[str] | Exception] | None = None,
            units: Sequence[dict[str, str] | Exception] | None = None,
            pids_list: Sequence[list[int] | Exception] | None = None,
            journals: Sequence[str | Exception] | None = None,
            times: Sequence[float] | None = None,
            cgroup_root: Path | None = None,
            expect_ok: bool = False,
            expect_exc: type[Exception] = ValueError,
        ) -> tuple[str, str, Mock]:
            proc = Mock()
            poll_seq = list(polls if polls is not None else [None, 0, 0])
            poll_last = poll_seq[-1]

            def do_poll() -> int | None:
                return poll_seq.pop(0) if poll_seq else poll_last

            proc.poll.side_effect = do_poll
            proc.wait.return_value = rc
            popen = (
                Mock(side_effect=popen_exc) if popen_exc else Mock(return_value=proc)
            )

            def stepper(seq: Sequence[object]) -> object:
                items = list(seq)
                last = items[-1] if items else None

                def fn(*_args: object, **_kwargs: object) -> object:
                    val = items.pop(0) if items else last
                    if isinstance(val, Exception):
                        raise val
                    return val

                return fn

            cg_base = cgroup_root or (self.tmp / "cg-default")
            if cgroup_root is None and group:
                cg_dir = cg_base / group.lstrip("/")
                cg_dir.mkdir(parents=True, exist_ok=True)
                (cg_dir / "cgroup.events").write_text("populated 0\n")

            with (
                patch.object(observer.base, "CGROUP", cg_base),
                patch.object(observer.sp, "Popen", popen),
                patch.object(
                    observer.base,
                    "status",
                    side_effect=stepper(
                        list(statuses)
                        if statuses is not None
                        else [stat_row("S"), stat_row("Z", exit_code=0)]
                    ),
                ),
                patch.object(
                    observer,
                    "unit",
                    side_effect=stepper(
                        list(units) if units is not None else [good_unit]
                    ),
                ),
                patch.object(
                    observer.base,
                    "pids",
                    side_effect=stepper(
                        list(pids_list) if pids_list is not None else [[]]
                    ),
                ),
                patch.object(
                    observer.base,
                    "command",
                    side_effect=stepper(
                        list(journals)
                        if journals is not None
                        else ["SWAP_STOP success exited 0\n"]
                    ),
                ),
                patch.object(
                    observer,
                    "clock",
                    side_effect=stepper(list(times) if times is not None else [10.0]),
                ),
                patch.object(observer, "sleep"),
                redirect_stdout(io.StringIO()) as out,
            ):
                if expect_ok:
                    observer.stop(group, helper)
                    print("SWAP_DETAIL stop passed", flush=True)
                else:
                    with self.assertRaises(expect_exc):
                        observer.stop(group, helper)
                    print("SWAP_DETAIL stop unverified", flush=True)
            console = out.getvalue()
            self.assertNotIn("PRIVATE_CANARY", console)
            for row in console.encode().splitlines(keepends=True):
                if b"SWAP_DETAIL " in row:
                    self.assertLessEqual(len(row), 80)
            report = self.verifier_report(*console.encode().splitlines(keepends=True))
            return console, report, proc

        # 1. Clean pass resolving helper-poll, deactivating transition, cgroup removal (ENOENT/ENODEV) and journal-flush races.
        cg_removed = self.tmp / "cg-removed"
        cg_removed.mkdir()
        console, report, _ = run_stop(
            polls=[
                0,
                0,
                0,
            ],  # command exits before loop body runs; post-wait poll catches Z!
            statuses=[stat_row("S"), stat_row("Z", exit_code=0)],
            units=[deactivating, good_unit, good_unit],
            journals=["", "SWAP_STOP success exited 0\n"],
            times=[10.0, 10.1, 10.2, 10.5, 10.8, 11.0, 11.2, 11.5],
            cgroup_root=cg_removed,
            expect_ok=True,
        )
        self.assertIn(
            "SWAP_DETAIL stop-info done zero zero ok 111111111111111\n", console
        )
        self.assertIn("detail stop passed\n", report)
        self.assertIn(
            "detail stop-info step done command zero helper zero post ok gates passed\n",
            report,
        )

        # ENODEV race during kernfs read after rmdir succeeds only when dir is gone.
        cg_enodev = self.tmp / "cg-enodev"
        cg_enodev.mkdir()
        real_read = Path.read_text

        def enodev_read(path: Path) -> str:
            if path.name == "cgroup.events":
                raise OSError(errno.ENODEV, "removed")
            return real_read(path)

        with patch.object(Path, "read_text", enodev_read):
            _, report, _ = run_stop(cgroup_root=cg_enodev, expect_ok=True)
        self.assertIn("detail stop passed\n", report)
        self.assertIn("gates passed\n", report)

        # Unexpected cgroup error (EACCES) fails at step cgroup without leaking details.
        def eacces_read(path: Path) -> str:
            if path.name == "cgroup.events":
                raise PermissionError(errno.EACCES, "PRIVATE_CANARY")
            return real_read(path)

        with patch.object(Path, "read_text", eacces_read):
            _, report, _ = run_stop(expect_exc=PermissionError)
        self.assertIn(
            "detail stop-info step cgroup command zero helper zero post ? "
            "unreached drain-time, cgroup-empty, stop-post\n",
            report,
        )

        drain_timeout = [10.0, 10.1, 10.2, 10.3, 10.4, 50.0]

        # ENOENT while cgroup directory still exists stays fail-closed (cgroup-empty=0).
        cg_survives = self.tmp / "cg-survives"
        (cg_survives / "user.slice/steam.service").mkdir(parents=True)
        _, report, _ = run_stop(
            cgroup_root=cg_survives,
            times=drain_timeout,
        )
        self.assertIn("detail stop unverified\n", report)
        self.assertIn("cgroup-empty", report)

        # 2. Helper outcomes: missed, pre-gone, alive, exited, sigterm, sigkill, signal, absent.
        for label, helper, statuses, expected_helper in (
            ("missed-gone", (5, "6"), [stat_row("S"), FileNotFoundError()], "missed"),
            (
                "missed-reused",
                (5, "6"),
                [stat_row("S"), stat_row("S", start="99")],
                "missed",
            ),
            ("pre-gone", (5, "6"), [ProcessLookupError()], "pre-gone"),
            ("alive", (5, "6"), [stat_row("S")], "alive"),
            (
                "exited",
                (5, "6"),
                [stat_row("S"), stat_row("Z", exit_code=256)],
                "exited",
            ),
            (
                "sigterm",
                (5, "6"),
                [stat_row("S"), stat_row("Z", exit_code=signal.SIGTERM)],
                "sigterm",
            ),
            (
                "sigkill",
                (5, "6"),
                [stat_row("S"), stat_row("Z", exit_code=signal.SIGKILL)],
                "sigkill",
            ),
            (
                "signal",
                (5, "6"),
                [stat_row("S"), stat_row("Z", exit_code=signal.SIGSEGV)],
                "signal",
            ),
            ("absent", None, [], "absent"),
        ):
            with self.subTest(helper_case=label):
                _, report, _ = run_stop(helper=helper, statuses=statuses)
                self.assertIn("detail stop unverified\n", report)
                self.assertIn(
                    f"detail stop-info step done command zero helper {expected_helper} post ok failed helper-zero\n",
                    report,
                )

        # Final poll after drain catches exit/reap during unit/pids/cgroup/journal.
        for label, final_status, ok, expected_line in (
            (
                "exit-zero",
                stat_row("Z", exit_code=0),
                True,
                "detail stop-info step done command zero helper zero post ok gates passed\n",
            ),
            (
                "reaped",
                FileNotFoundError(),
                False,
                "detail stop-info step done command zero helper missed post ok failed helper-zero\n",
            ),
            (
                "sigterm",
                stat_row("Z", exit_code=signal.SIGTERM),
                False,
                "detail stop-info step done command zero helper sigterm post ok failed helper-zero\n",
            ),
        ):
            with self.subTest(final_poll=label):
                _, report, _ = run_stop(
                    statuses=[
                        stat_row("S"),
                        stat_row("S"),
                        stat_row("S"),
                        stat_row("S"),
                        final_status,
                    ],
                    expect_ok=ok,
                )
                self.assertIn(expected_line, report)

        _, report, _ = run_stop(
            statuses=[
                stat_row("S"),
                stat_row("S"),
                stat_row("S"),
                stat_row("S"),
                FileNotFoundError(),
            ],
            pids_list=[[99]],
            times=drain_timeout,
        )
        self.assertIn(
            "helper missed post ok failed helper-zero, drain-time, no-survivors\n",
            report,
        )

        # 3. systemd TimeoutStopUSec SIGKILL settles immediately without burning drain window.
        _, report, _ = run_stop(
            statuses=[stat_row("S"), stat_row("Z", exit_code=signal.SIGKILL)],
            units=[failed_timeout],
            journals=["SWAP_STOP timeout killed KILL\n"],
            times=[10.0, 20.0, 20.1, 20.2, 20.3],
        )
        self.assertIn(
            "detail stop-info step done command zero helper sigkill post timeout-kill "
            "failed helper-zero, inactive, dead, result-success, main-exited, main-status-zero, stop-post\n",
            report,
        )

        # 4. Stop-post variants and canary redaction.
        for journal_text, expected_post in (
            ("SWAP_STOP success killed TERM\n", "sigterm"),
            ("SWAP_STOP exit-code exited 2\n", "exit-code"),
            ("SWAP_STOP success exited 0\nSWAP_STOP success exited 0\n", "duplicate"),
            ("SWAP_STOP PRIVATE_CANARY\n", "other"),
            ("", "missing"),
        ):
            with self.subTest(post=expected_post):
                times = (
                    [10.0, 10.1, 10.2, 10.3, 10.4, 10.5, 50.0]
                    if expected_post == "missing"
                    else [10.0]
                )
                _, report, _ = run_stop(journals=[journal_text], times=times)
                self.assertIn(f"post {expected_post} failed stop-post\n", report)

        # 5. Stop command timeout at exact deadline kills child and records cmd-time + cmd-zero.
        _, report, proc = run_stop(
            polls=[None, None, None],
            rc=-9,
            times=[10.0, 45.0, 45.1, 45.2],
        )
        proc.kill.assert_called_once()
        self.assertIn("command timeout ", report)
        self.assertIn("failed cmd-time, cmd-zero", report)

        # 6. Nonzero command exit, survivors, empty group and step exceptions.
        _, report, _ = run_stop(rc=1)
        self.assertIn("command nonzero ", report)
        self.assertIn("failed cmd-zero", report)

        _, report, _ = run_stop(
            pids_list=[[99]],
            times=drain_timeout,
        )
        self.assertIn("failed drain-time, no-survivors", report)

        _, report, _ = run_stop(
            group="",
            times=drain_timeout,
        )
        self.assertIn("failed drain-time, cgroup-known, cgroup-empty", report)

        for step_name, report in (
            (
                "command",
                run_stop(popen_exc=OSError("PRIVATE_CANARY"), expect_exc=OSError)[1],
            ),
            (
                "unit",
                run_stop(
                    units=[RuntimeError("PRIVATE_CANARY")], expect_exc=RuntimeError
                )[1],
            ),
            (
                "pids",
                run_stop(
                    pids_list=[RuntimeError("PRIVATE_CANARY")], expect_exc=RuntimeError
                )[1],
            ),
            (
                "journal",
                run_stop(
                    journals=[RuntimeError("PRIVATE_CANARY")], expect_exc=RuntimeError
                )[1],
            ),
        ):
            with self.subTest(exception_step=step_name):
                self.assertIn(f"detail stop-info step {step_name} ", report)
                self.assertIn("unreached ", report)

        # Early exceptions leave still-alive helper unreached, but keep explicit helper failures.
        console, report, _ = run_stop(
            popen_exc=OSError("PRIVATE_CANARY"), expect_exc=OSError
        )
        self.assertIn(
            "SWAP_DETAIL stop-info command ? alive ? "
            + "?" * len(evidence.STOP_GATES)
            + "\n",
            console,
        )
        self.assertIn(
            "detail stop-info step command command ? helper alive post ? unreached cmd-time, cmd-zero, helper-zero,",
            report,
        )
        self.assertNotIn("failed ", report)

        for label, helper_arg, statuses_arg, expected_helper in (
            ("absent", None, [], "absent"),
            ("pre-gone", (5, "6"), [ProcessLookupError()], "pre-gone"),
            (
                "nonzero-initial",
                (5, "6"),
                [stat_row("Z", exit_code=signal.SIGKILL)],
                "sigkill",
            ),
        ):
            with self.subTest(early_helper_failure=label):
                _, report, _ = run_stop(
                    helper=helper_arg,
                    statuses=statuses_arg,
                    popen_exc=OSError("PRIVATE_CANARY"),
                    expect_exc=OSError,
                )
                self.assertIn(
                    f"detail stop-info step command command ? helper {expected_helper} post ? "
                    "failed helper-zero unreached cmd-time, cmd-zero, drain-time,",
                    report,
                )

        _, report, _ = run_stop(
            statuses=[stat_row("S")],
            units=[RuntimeError("PRIVATE_CANARY")],
            expect_exc=RuntimeError,
        )
        self.assertIn(
            "detail stop-info step unit command zero helper alive post ? unreached helper-zero, drain-time,",
            report,
        )
        self.assertNotIn("failed ", report)

        _, report, _ = run_stop(
            statuses=[stat_row("S"), FileNotFoundError()],
            units=[RuntimeError("PRIVATE_CANARY")],
            expect_exc=RuntimeError,
        )
        self.assertIn(
            "detail stop-info step unit command zero helper missed post ? failed helper-zero unreached drain-time,",
            report,
        )

        # Exception during helper wait reaps an active stop command cleanly.
        _, report, proc = run_stop(
            polls=[None, None],
            statuses=[stat_row("S"), RuntimeError("PRIVATE_CANARY")],
            times=[10.0, 10.1, 10.2],
            expect_exc=RuntimeError,
        )
        proc.kill.assert_called_once()
        proc.wait.assert_called_once()
        self.assertIn(
            "detail stop-info step helper command ? helper alive post ? unreached cmd-time, cmd-zero, helper-zero,",
            report,
        )
        self.assertNotIn("failed ", report)

        # Worst-case stop-info wire row stays within 80 bytes.
        worst = (
            b"SWAP_DETAIL stop-info command timeout pre-gone timeout-kill "
            + b"0" * len(evidence.STOP_GATES)
            + b"\r\n"
        )
        self.assertLessEqual(len(worst), 80)
        self.assertIn(
            "step command command timeout helper pre-gone post timeout-kill",
            self.verifier_report(worst),
        )

    def test_drawable_unavailable(self) -> None:
        window = ["/usr/bin/python3", "seat_pixels.py", "window"]
        pixmap = ["/usr/bin/python3.13", "seat_pixels.py", "pixmap"]
        with redirect_stderr(io.StringIO()) as log:
            seat_swap.event(
                "first", 0, "window", "unavailable", ValueError("XID changed")
            )
            seat_swap.event(
                "first", 0, "pixmap", "unavailable", sp.CalledProcessError(1, pixmap)
            )
            seat_swap.event("first", 0, "full", "unavailable", "TimeoutError")
            seat_swap.event(
                "second", 2, "window", "unavailable", sp.TimeoutExpired(window, 7.875)
            )
            seat_swap.event(
                "second", 2, "pixmap", "unavailable", sp.CalledProcessError(-9, pixmap)
            )
        rows = log.getvalue().splitlines()
        self.assertEqual(evidence.samples(rows), "UUU" + "?" * 12 + "UU?")
        # Cross-version positive exit status controls: <=3.14 quoted and 3.15+ unquoted.
        for row, expected in (
            (
                f"1.0 first 0 pixmap unavailable Command '{pixmap}' returned non-zero exit status 1.",
                "?U" + "?" * 16,
            ),
            (
                f"1.0 first 0 pixmap unavailable Command {pixmap} returned non-zero exit status 1.",
                "?U" + "?" * 16,
            ),
            (
                f"1.0 first 0 window unavailable Command '{window}' returned non-zero exit status 255.",
                "U" + "?" * 17,
            ),
            (
                f"1.0 first 0 window unavailable Command {window} returned non-zero exit status 255.",
                "U" + "?" * 17,
            ),
        ):
            self.assertEqual(evidence.samples([row]), expected)
        for bad in (
            rows[0] + " PRIVATE_CANARY",
            rows[0].replace("XID changed", "arbitrary text"),
            rows[1].replace("seat_pixels.py", "other.py"),
            rows[1].replace("status 1.", "status 0."),
            rows[1].replace("status 1.", "status 256."),
            rows[3].replace("7.875", "9"),
            rows[3].replace("'window'", "'pixmap'"),
            rows[3].replace("window unavailable", "full unavailable"),
            rows[3] + "x" * 512,
            f"1.0 first 0 pixmap unavailable Command '{pixmap} returned non-zero exit status 1.",
            f"1.0 first 0 pixmap unavailable Command {pixmap}' returned non-zero exit status 1.",
            f"1.0 first 0 pixmap unavailable Command {pixmap} returned non-zero exit status 0.",
            f"1.0 first 0 pixmap unavailable Command {pixmap} returned non-zero exit status 256.",
            f"1.0 first 0 pixmap unavailable Command {['/usr/bin/python3.13', 'other.py', 'pixmap']} returned non-zero exit status 1.",
            f"1.0 first 0 window unavailable Command {pixmap} returned non-zero exit status 1.",
            f"1.0 first 0 pixmap unavailable Command {pixmap} returned non-zero exit status 1. PRIVATE_CANARY",
            f"1.0 second 2 window unavailable Command {window} timed out after 7.875 seconds",
            f"1.0 second 2 pixmap unavailable Command {pixmap} died with <Signals.SIGKILL: 9>.",
        ):
            self.assertEqual(evidence.samples([bad]), "?" * 18)
        self.assertEqual(evidence.samples([rows[0], rows[0]]), "?" * 18)

    def stage_report(self, *records: bytes) -> dict[str, str]:
        details = host.Details()
        for row in records:
            details.read(row)
        with redirect_stdout(io.StringIO()) as report:
            details.report()
        self.assertNotIn("PRIVATE_CANARY", report.getvalue())
        rows = [
            row.split()
            for row in report.getvalue().splitlines()
            if row.startswith("stage ")
        ]
        self.assertEqual([name for _, name, _ in rows], list(evidence.RETURNS))
        return {name: value for _, name, value in rows}

    def stage_record(self, text: str) -> bytes:
        summary = evidence.stage_summary(text, evidence.outcomes(text))
        return f"SWAP_DETAIL stages {summary}\r\n".encode()

    def test_launcher_timeouts(self) -> None:
        # Exercise both real return paths with a disposable process, no runtime.
        expire = [
            "timeout",
            "0.1",
            sys.executable,
            "-c",
            "import signal; signal.pause()",
        ]
        for verifier in (True, False):
            home = self.tmp / str(verifier)
            (home / "SteamLinuxRuntime_4-arm64").mkdir(parents=True)
            with redirect_stderr(io.StringIO()) as events:
                rc = seat_swap.launch(
                    expire if verifier else ["true"], expire, ["false"], home
                )
                seat_swap.event("APP-RETURN", rc)
            self.assertEqual(rc, 124)
            fields = self.stage_report(self.stage_record(events.getvalue()))
            self.assertEqual(fields["VERIFY-RETURN"], "124" if verifier else "0")
            self.assertEqual(fields["ENTRY-RETURN"], "skipped" if verifier else "124")
            self.assertEqual(fields["SEAT-RETURN"], "skipped")
            self.assertEqual(fields["APP-RETURN"], "124")
            self.assertEqual(fields["APPLICATION-RETURN"], "unknown")

    def verifier_report(self, *records: bytes) -> str:
        details = host.Details()
        for row in records:
            details.read(row)
        with redirect_stdout(io.StringIO()) as report:
            details.report()
        return report.getvalue()

    def test_verifier_processes(self) -> None:
        # Run the pinned launch function in a child so its events and GNU
        # timeout's own stderr really share the observer's pipe.
        command = "pressure-vessel/bin/pv-verify"
        program = f"""
from pathlib import Path
import seat_swap
rc = seat_swap.launch(
    ["timeout", "--verbose", "-k", "0.2", "0.5", "{command}"],
    ["true"], ["false"], Path.cwd())
seat_swap.event("APP-RETURN", rc)
raise SystemExit(rc)
"""
        for script, code, attempts in (
            ("exit 0", "0", "N N"),
            ("exit 124", "124", "N N"),
            ("exec sleep 5", "124", "Y N"),
            ("trap '' TERM\nexec sleep 5", "-9", "Y Y"),
        ):
            with self.subTest(script=script):
                home = Path(tempfile.mkdtemp(dir=self.tmp))
                tool = home / "SteamLinuxRuntime_4-arm64" / command
                tool.parent.mkdir(parents=True)
                tool.write_text("#!/bin/sh\n" + script + "\n")
                tool.chmod(0o700)
                process = sp.run(
                    [sys.executable, "-Buc", program],
                    cwd=home,
                    check=False,
                    env={
                        "PATH": "/usr/bin",
                        "LC_ALL": "C",
                        "PYTHONPATH": str(Path(seat_swap.__file__).parent),
                    },
                    stdout=sp.PIPE,
                    stderr=sp.STDOUT,
                    timeout=8,
                )
                text = process.stdout.decode()
                self.assertIn(f"VERIFY-RETURN {code}\n", text)
                summary = evidence.verifier_summary(text, False)
                self.assertRegex(summary, rf"^C \d+ \d+ {attempts}$")
                if attempts == "Y N":
                    self.assertEqual(process.returncode, 124)
                    console = self.observation(process.stdout, process.returncode)
                    self.assertNotIn("SWAP_ADAPTER", console)
                    self.assertLess(
                        console.index("SWAP_DETAIL verifier"),
                        console.index("observer-failure"),
                    )
                    report = self.verifier_report(
                        *console.encode().splitlines(keepends=True)
                    )
                    self.assertIn("stage VERIFY-RETURN 124", report)
                    self.assertIn("stage ENTRY-RETURN skipped", report)
                    self.assertIn("stage SEAT-RETURN skipped", report)
                    self.assertIn("TERM attempted KILL absent", report)
                    self.assertIn("detail stop passed", report)

    def test_verifier_records(self) -> None:
        start = "1.2 VERIFY-START\n"
        end = "91.201 VERIFY-RETURN 124\n"
        term = (
            "timeout: sending signal TERM to command 'pressure-vessel/bin/pv-verify'\n"
        )
        kill = term.replace("TERM", "KILL")
        for text, summary in (
            ("", "C ? ? ? ?"),
            (end, "C ? 91201 ? ?"),
            (start, "C 1200 ? ? ?"),
            (start + term + end, "C 1200 91201 Y N"),
            (start + term + end.rstrip(), "T 1200 ~ Y ~"),
            (start + term.rstrip(), "T 1200 ~ ~ ~"),
            (start + term + term + end, "C 1200 91201 * N"),
            (start + term + kill * 2 + end, "C 1200 91201 Y *"),
            (start + term + end + end.replace("124", "0"), "C 1200 * * *"),
            (end + start, "C * 91201 * *"),
            (start + kill + term + end, "C 1200 91201 * *"),
            (start + end + term, "C 1200 91201 * *"),
            (start * 2 + end, "C * 91201 * *"),
            (start + end * 2, "C 1200 * * *"),
            (start + end.replace("91.", "0."), "C 1200 * * *"),
            (start + end.replace("124", "999"), "C 1200 ! ? ?"),
            (start.replace("1.2", "9" * 5000 + ".0") + end, "C ! 91201 ? ?"),
            (
                start + term.replace("'\n", "' PRIVATE_CANARY\n") + end,
                "C 1200 91201 ! N",
            ),
            (start + term.replace("TERM", "PRIVATE_CANARY") + end, "C 1200 91201 ! !"),
            (start + term.replace("verify", "verify-other") + end, "C 1200 91201 N N"),
            (
                start
                + term.replace("pressure-vessel/bin/pv-verify", "./_v2-entry-point")
                + end,
                "C 1200 91201 N N",
            ),
        ):
            self.assertEqual(evidence.verifier_summary(text, False), summary)
        self.assertEqual(evidence.verifier_summary(start + term, True), "T 1200 ~ Y ~")
        self.assertEqual(
            evidence.verifier_summary(start + end, True), "T 1200 91201 ~ ~"
        )
        record = b"SWAP_DETAIL verifier C 1200 91201 Y N\r\n"
        self.assertIn(
            "start-ms 1200 return-ms 91201 elapsed-ms 90001",
            self.verifier_report(record),
        )
        for records, label in (
            ((), "unknown"),
            ((record, record), "ambiguous"),
            ((record.replace(b"C ", b"T "),), "ambiguous"),
            ((record.replace(b"91201", b"0"),), "ambiguous"),
            ((record.rstrip(),), "truncated"),
            ((record.replace(b"1200", b"PRIVATE_CANARY"),), "malformed"),
        ):
            report = self.verifier_report(*records)
            self.assertIn("detail verifier " + label, report)
            self.assertNotIn("PRIVATE_CANARY", report)

    def test_partial_stages(self) -> None:
        text = (
            "1.0 APPLICATION-RETURN 124\n2.0 APPLICATION-DRAIN-RETURN 0\n"
            "3.0 WRAPPER-EXIT unknown: wait timed out\n4.0 INNER-RETURN -9\n"
            "5.0 SEAT-SKIPPED\n6.0 SEAT-RETURN 0\n"
        )
        fields = self.stage_report(self.stage_record(text))
        self.assertEqual(fields["APPLICATION-RETURN"], "124")
        self.assertEqual(fields["APPLICATION-DRAIN-RETURN"], "0")
        self.assertEqual(fields["WRAPPER-EXIT"], "wait-timeout")
        self.assertEqual(fields["INNER-RETURN"], "-9")
        self.assertEqual(fields["SEAT-RETURN"], "invalid")
        for bad in ("124", "0", "256", "PRIVATE_CANARY", "1" * 5000):
            fields = self.stage_report(
                self.stage_record(text + "7.0 APPLICATION-RETURN " + bad + "\n")
            )
            self.assertEqual(fields["APPLICATION-RETURN"], "invalid")
            self.assertEqual(fields["APPLICATION-DRAIN-RETURN"], "0")
        fields = self.stage_report(
            self.stage_record("1.0 VERIFY-RETURN 0\n2.0 ENTRY-SKIPPED SEAT-SKIPPED\n")
        )
        self.assertEqual(fields["ENTRY-RETURN"], "invalid")
        for bad in (
            "1.0 ENTRY-RETURN 12",
            "1.0 ENTRY-RETURN 256\n",
            "1.0 ENTRY-RETURN 0 PRIVATE_CANARY\n",
            "1.0 VERIFY-RETURN 124\n2.0 ENTRY-RETURN 0\n",
        ):
            self.assertEqual(
                self.stage_report(self.stage_record(bad))["ENTRY-RETURN"], "invalid"
            )

    def test_stage_transport(self) -> None:
        row = self.stage_record("".join(f"1.0 {name} 0\n" for name in evidence.RETURNS))
        self.assertEqual(set(self.stage_report(row).values()), {"0"})
        for bad in (
            row[:-2],
            row.replace(b" 0", b" T", 1),
            row.replace(b" 0", b" 256", 1),
            row.replace(b" 0", b" PRIVATE_CANARY", 1),
            row + b"x" * 200,
        ):
            self.assertEqual(set(self.stage_report(bad).values()), {"invalid"})
        self.assertEqual(set(self.stage_report(row, row).values()), {"invalid"})
        self.assertEqual(set(self.stage_report().values()), {"unknown"})

    def test_closed_diagnostics(self) -> None:
        valid = "1.0 first 0 window b'42' match True changed -1 duplicate False"
        for bad in (valid, valid + " PRIVATE_CANARY", valid + "x" * 600):
            self.assertEqual(evidence.samples([valid, bad]), "?" * 18)
        self.assertEqual(
            evidence.samples(
                ["1.0 second 2 full None match True changed 120000 duplicate False"]
            ),
            "?" * 17 + "M",
        )
        loaded = "0040:trace:loaddll: Loaded C:\\steam.exe"
        exited = "0040:trace:process: exit_code 0, process_exiting 1"
        for rows in (
            [loaded],
            [loaded, exited, exited],
            [loaded, exited.replace("code 0", "code x")],
        ):
            self.assertIsNone(evidence.wine_exits(rows)["steam"])
        for bad in (
            b"SWAP_DETAIL stop passed\n",
            b"SWAP_DETAIL stop passed PRIVATE_CANARY\n",
            b"SWAP_DETAIL stop passed",
            b"SWAP_DETAIL stop " + b"x" * 500 + b"\n",
        ):
            details = host.Details()
            details.read(b"SWAP_DETAIL stop passed\n")
            details.read(bad)
            details.read(b"SWAP_DETAIL wine zero unknown\r\n")
            details.read(b"SWAP_DETAIL steamvr failed\n")
            details.read(b"SWAP_DETAIL samples PRIVATE_CANARY\n")
            details.read(b"SWAP_ADAPTER llvmpipe\n")
            details.read(b"SWAP_ADAPTER llvmpipe\n")
            self.assertFalse(details.adapter)
            with redirect_stdout(io.StringIO()) as report:
                details.report()
            self.assertEqual(
                report.getvalue().splitlines(),
                [
                    *(f"stage {key} unknown" for key in evidence.RETURNS),
                    "detail verifier unknown",
                    "detail samples unknown",
                    "detail wine zero unknown",
                    "detail steamvr failed",
                    "detail stop unknown",
                    "detail stop-info unknown",
                    "detail startup420 unknown",
                    "detail primary unknown",
                    "detail agreement unknown",
                    "detail validation unknown",
                    "detail vrquery unknown",
                    "detail gates unknown",
                    "detail validated-adapter unknown",
                ],
            )
        for fragment in (
            b"SWAP_ADAPTER llvmpipe",
            b"PRIVATE_CANARY SWAP_ADAPTER lavapipe\n",
        ):
            details = host.Details()
            details.read(fragment)
            details.read(b"SWAP_ADAPTER llvmpipe\n")
            self.assertFalse(details.adapter)
