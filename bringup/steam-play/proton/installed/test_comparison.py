# SPDX-License-Identifier: MIT
"""Generated data only. No QEMU, guest, graphical clients or downloaded packages."""

from collections.abc import Callable
from contextlib import chdir, redirect_stderr, redirect_stdout
import hashlib
import io
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import assemble
import evidence
import host
import placement
import seat_identity
from seat_pixels import expected
import seat_swap
import system_observer as observer


class Comparison(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def responder(self) -> bytes:
        # Inert protocol bytes. Only the external frico-rs boundary is mocked.
        binary = b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00FRICO_OS_V1 FRICO_LOGIN_V1 "
        assemble.put(self.tmp, "frico-root-status", binary)
        assemble.put(self.tmp, "root-status.sha256", hashlib.sha256(binary).hexdigest())
        return binary

    def test_responder_identity(self) -> None:
        binary = self.responder()
        for wrong in (
            binary.replace(b"\xb7\x00", b"\x3e\x00"),
            binary.replace(b"FRICO_LOGIN_V1", b"unrelated"),
            b"truncated",
        ):
            with self.subTest(wrong=wrong):
                (self.tmp / "frico-root-status").write_bytes(wrong)
                (self.tmp / "root-status.sha256").write_text(
                    hashlib.sha256(wrong).hexdigest()
                )
                with self.assertRaisesRegex(ValueError, "ARM64 status/login"):
                    assemble.stage_responder(self.tmp)
        self.assertFalse((self.tmp / "status-overlay").exists())

    def test_collision(self) -> None:
        src, home = self.tmp / "payload", self.tmp / "user"
        src.mkdir()
        home.mkdir()
        (src / "a").write_bytes(b"a")
        (src / "b").write_bytes(b"b")
        roots = ("a", "b")
        expected_hash = placement.fingerprint(placement.inventory(src, roots))
        (home / "b").symlink_to("missing")
        with self.assertRaisesRegex(ValueError, "collision"):
            placement.place(src, home, expected_hash, roots)
        self.assertTrue((src / "a").exists())
        self.assertTrue((home / "b").is_symlink())
        (home / "b").unlink()
        placement.place(src, home, expected_hash, roots)
        self.assertEqual((home / "b").read_bytes(), b"b")

    def test_real_ext4_readback(self) -> None:
        tree = self.tmp / "content"
        payload = tree / "home/.swap-payload"
        payload.mkdir(parents=True)
        (tree / "frame.btrfs").write_bytes(b"fixture")
        (payload / "a").write_bytes(b"file")
        (payload / "link").symlink_to("a")
        disk = self.tmp / "generated.ext4"
        roots = ("a", "link")
        assemble.image(tree, disk, uuid4(), 32 << 20)
        self.assertEqual(
            assemble.readback(disk, self.tmp / "read", roots),
            placement.inventory(payload, roots),
        )

    def test_precedence(self) -> None:
        unit = "[Service]\nEnvironmentFile=/usr/share/deckard/mesavars.sh\n"
        fragments = {
            "99-seat.conf": assemble.GRAPHICS,
            assemble.LATE: assemble.OVERRIDE,
            "disable_bootstrapper.conf": "[Service]\nEnvironment=STEAM_EXTRA_ARGS=-skipinitialbootstrap\n",
        }
        assemble.controls(unit, fragments)
        self.assertEqual(
            assemble.effective(unit, fragments)["MESA_GL_VERSION_OVERRIDE"], "4.3"
        )
        for extra in (
            "EnvironmentFile=/unexpected",
            "UnsetEnvironment=STEAM_EXTRA_ARGS",
            "Environment=STEAM_EXTRA_ARGS=lost",
            "UnsetEnvironment=",
        ):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                assemble.controls(
                    unit, {**fragments, "zzz.conf": "[Service]\n" + extra}
                )
        with self.assertRaises(ValueError):
            assemble.controls(
                unit, {**fragments, "disable_bootstrapper.conf": "[Service]\n"}
            )

    def test_prepare_interface(self) -> None:
        deps = Path(assemble.stage.__file__).parent
        (self.tmp / "deps").symlink_to(deps)
        payload = self.tmp / "payload"
        for name in placement.SCRIPTS:
            assemble.put(payload, name, (deps / name).read_bytes())
        for name in ("swap12.exe", "sw/libvulkan_lvp.so", placement.TOOL + "/proton"):
            assemble.put(payload, name, "generated")
        (payload / placement.RUNTIME).mkdir()
        for name in ("pe", "lavapipe"):
            assemble.put(
                self.tmp, name + ".sha256", placement.digest(payload / "swap12.exe")
            )
        assemble.put(
            self.tmp, "seat-capture", b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00"
        )
        base = self.tmp / "base"
        assemble.put(base, "usr/share/deckard/RUNSTEAM.sh", "$STEAM_EXTRA_ARGS")
        pin = assemble.env.PACKAGED_MESAVARS_PIN
        mesa = base / pin.vpath
        assemble.put(base, pin.vpath, "generated")
        calls = []

        def digest(path: Path) -> str:
            if path == payload / placement.TOOL / "proton":
                return (
                    "196712088843f8b29e8d5c73f68df509aa414213d5cc030590613ba1b381674e"
                )
            if path == mesa:
                calls.append(path)
                if path.read_bytes() == b"generated":
                    return pin.sha256
            return placement.digest(path)

        # Stop at the first absent Frame input, after real comparison layer assembly.
        binary = self.responder()
        with (
            patch.object(assemble.pack, "verify_static_aarch64_elf") as verify,
            patch.object(assemble.stage, "stage"),
            patch.object(assemble, "digest", digest),
            patch.object(assemble, "COUNT", len(placement.inventory(payload))),
            patch.object(os, "getuid", return_value=1000),
        ):
            with self.assertRaises(FileNotFoundError) as missing:
                assemble.prepare(self.tmp)
            self.assertEqual(missing.exception.filename, str(self.tmp / "frame.btrfs"))
            verify.assert_called_once_with("exec_4m", binary)
            self.assertEqual(calls, [mesa])
            self.assertTrue(
                (self.tmp / "comparison/usr/libexec/swap.inventory").is_file()
            )
            mesa.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "packaged environment"):
                assemble.prepare(self.tmp)

    def test_actual_pack_imports(self) -> None:
        deps = Path(assemble.stage.__file__).parent
        layer = self.tmp / "layer"
        # Inert placeholder for the separately checked ELF; never execute it.
        assemble.overlay(layer, deps, deps / "seat_capture.c", "synthetic")
        entries = assemble.pack.entries(None, [layer])
        archive = assemble.packed(assemble.encode_cpio_newc(entries))
        for key, (mode, data) in archive.items():
            if key.startswith("private/usr/libexec/"):
                assemble.put(self.tmp, key, data, mode & 0o777)
        lib = self.tmp / "private/usr/libexec"
        self.assertEqual((lib / "seat-capture").stat().st_mode & 0o777, 0o755)
        self.assertEqual(
            (lib / "seat_capture.py").read_bytes(),
            (deps / "seat_capture.py").read_bytes(),
        )
        sp.run(
            [
                sys.executable,
                "-B",
                "-c",
                "import system_observer, seat_capture, placement",
            ],
            cwd=lib,
            env={"PATH": os.environ["PATH"]},
            check=True,
        )
        sp.run(["bash", "-n", lib / "compare-seat"], check=True)
        self.assertIn(
            b"TimeoutStartSec=300",
            archive["private/etc/systemd/system/swap-place.service"][1],
        )

    def test_packed_precedence_and_tamper(self) -> None:
        binary = self.responder()
        verify = self.enterContext(
            patch.object(assemble.pack, "verify_static_aarch64_elf")
        )
        assemble.stage_responder(self.tmp)
        base = self.tmp / "base"
        unit = "[Service]\nEnvironmentFile=/usr/share/deckard/mesavars.sh\n"
        for service in ("steam", "gamescope-session", "steamvr"):
            assemble.put(base, f"usr/lib/systemd/user/{service}.service", unit)
        assemble.put(
            base,
            "usr/lib/systemd/user/steam.service.d/disable_bootstrapper.conf",
            "[Service]\nEnvironment=STEAM_EXTRA_ARGS=-skipinitialbootstrap\n",
        )
        assemble.put(
            self.tmp / "repair", assemble.stage.UNIT, unit + "ExecStart=/generated\n"
        )
        (self.tmp / "graphics").mkdir()
        deps = Path(assemble.stage.__file__).parent
        assemble.overlay(
            self.tmp / "comparison", deps, deps / "seat_capture.c", "synthetic"
        )
        entries = assemble.pack.entries(None, assemble.layers(self.tmp))
        assemble.precedence(base, assemble.layer_files(entries))
        assemble.put(self.tmp, "state.spec", "fixture")
        entries.append(assemble.CpioEntry("state.spec", 0o100400, b"fixture"))
        for name in ("busybox", "guest-start", "early/module"):
            assemble.put(self.tmp / "early", name, "generated")
        data = assemble.encode_cpio_newc(entries)
        assemble.put(self.tmp, "local/initramfs.gz", assemble.gzip.compress(data))
        verify.reset_mock()
        assemble.finish(self.tmp)
        verify.assert_called_once_with("exec_4m", binary)
        self.assertTrue((self.tmp / "ram").read_bytes().startswith(data))
        (self.tmp / "ram").unlink()
        self.check_status_failures(entries, binary)
        broken = data.replace(b"disable-gpu-compositing", b"disable-gpu-compositinX")
        (self.tmp / "local/initramfs.gz").write_bytes(assemble.gzip.compress(broken))
        with self.assertRaisesRegex(ValueError, "packed comparison"):
            assemble.finish(self.tmp)

    def check_status_failures(
        self, entries: list[assemble.CpioEntry], binary: bytes
    ) -> None:
        units = "private/etc/systemd/system/"
        service = "frico-root-status.service"
        drop = units + service + ".d/"
        exe = "private/usr/lib/frico/root-status"
        bad = [
            (exe, 0o100644, binary),
            (exe, 0o100755, binary + b"changed"),
            (units + service, 0o100644, b"[Service]\n"),
            (units + "sysinit.target.wants/" + service, 0o120777, b"../wrong.service"),
            (
                units + "sysinit.target.wants/" + service,
                0o100644,
                b"../frico-root-status.service",
            ),
            (
                drop + "zz-swap.conf",
                0o100644,
                assemble.GUEST_STATUS.replace(b"AMA1", b"AMA0"),
            ),
            (drop + "trial.conf", 0o100644, b"[Service]\n"),
        ]
        names = {e.path for e in entries}
        for name, mode, payload in bad:
            others = [e for e in entries if e.path != name]
            cases = [others + [assemble.CpioEntry(name, mode, payload)]]
            if name in names:
                cases.append(others)
            for case in cases:
                with self.subTest(name=name, missing=case is others):
                    (self.tmp / "local/initramfs.gz").write_bytes(
                        assemble.gzip.compress(assemble.encode_cpio_newc(case))
                    )
                    with self.assertRaisesRegex(ValueError, "root-status"):
                        assemble.finish(self.tmp)
                    self.assertFalse((self.tmp / "ram").exists())

    def test_paused_profile(self) -> None:
        args = host.graphical_command(13)
        self.assertIn("-S", args)
        self.assertEqual(args.count("-serial"), 2)
        self.assertEqual(args[args.index("-nic") + 1], "none")
        self.assertEqual(args[args.index("-icount") + 1], "shift=1,sleep=off")
        self.assertEqual(args[args.index("-smp") + 1], "4")
        self.assertEqual(args[args.index("-m") + 1], "7680")
        kernel = args[args.index("-append") + 1]
        self.assertNotIn("systemd.unit=", kernel)
        self.assertNotIn("mask=sddm", kernel)
        self.assertIn("frico.swap=once", kernel)

    def test_readiness(self) -> None:
        pair = {(1, 2), (1, 3)}
        for changed in [
            (2, True, pair),
            (1, False, pair),
            (1, True, set()),
            (1, True, {(1, 3), (1, 4)}),
        ]:
            state = evidence.Stable(0)
            self.assertFalse(state.sample(1, 1, False, pair))
            self.assertFalse(state.sample(810, 1, True, pair))
            with self.assertRaises(ValueError):
                state.sample(899, *changed)
        state = evidence.Stable(0)
        self.assertFalse(state.sample(810, 1, True, pair))
        self.assertFalse(state.sample(899.9, 1, True, pair))
        self.assertTrue(state.sample(900, 1, True, pair))
        with self.assertRaises(ValueError):
            state.sample(900.1, 1, True, pair)

    def test_missing_completion_each_phase(self) -> None:
        for missing in (0, 1):
            drive = self.tmp / str(missing)
            drive.mkdir()
            run = seat_swap.begin_exchange(drive)
            for phase, (name, _) in enumerate(seat_swap.STAGES, 1):
                (drive / (name + ".present")).write_bytes(
                    f"PRESENT fence={phase} wrong=0 adapter=llvmpipe run=".encode()
                    + run
                    + b"\n"
                )
                (drive / (name + ".xid")).write_bytes(b"42")
                (drive / name).touch()
            calls = []

            def phase(drive: Path = drive) -> int:
                return int((drive / "seen").exists())

            def capture(
                runtime: Path,
                timeout: float,
                report: Callable[[dict[str, object]], None],
                *,
                calls: list[int] = calls,
                phase: Callable[[], int] = phase,
                missing: int = missing,
            ) -> bytes:
                calls.append(phase())
                bad = phase() == missing
                report(
                    {
                        "request": 1,
                        "first": None,
                        "completion": None if bad else 2,
                        "exit": 3,
                        "cleanup": 4,
                        "forced": bad,
                        "bytes": 10,
                        "returncode": -9 if bad else 0,
                        "outcome": "timeout" if bad else "ok",
                    }
                )
                if bad:
                    raise TimeoutError
                return b"generated"

            with (
                self.subTest(missing=missing),
                patch.object(seat_swap, "DRIVE", drive),
                patch.object(seat_swap, "HOME", drive),
                patch.object(seat_swap.time, "sleep"),
                patch.dict(os.environ, XDG_RUNTIME_DIR=str(drive)),
                patch.object(
                    seat_swap, "load_capture", return_value=Mock(capture=capture)
                ),
                patch.object(seat_swap.sp, "check_output", return_value=expected(0)),
                patch.object(
                    seat_swap,
                    "sample",
                    lambda *args, phase=phase: b"42 1\n" + expected(phase()),
                ),
                redirect_stderr(io.StringIO()) as logs,
                self.assertRaises(SystemExit),
            ):
                seat_swap.seat()
            self.assertEqual(calls, list(range(missing + 1)))
            self.assertTrue(all((drive / a).exists() for _, a in seat_swap.STAGES))
            self.assertEqual(logs.getvalue().count("seat PRESENT"), 2)
            self.assertNotIn("SEAT-PIXELS-PASS", logs.getvalue())
            scores = evidence.samples(logs.getvalue().splitlines())
            self.assertEqual(scores[:3], "MMU" if missing == 0 else "MMM")
            self.assertEqual(scores[9:12], "MMU")

    def test_results(self) -> None:
        lines = [f"1.0 {key} 0" for key in evidence.RETURNS]
        lines += [
            "1.0 SEAT-PIXELS-PASS",
            "1.0 SWAP12-CHILD-EXITED",
            "1.0 INNER-COMPLETED True",
            "BOOTSTRAP-DRAINED",
            "D3D12-DRAINED",
            "PACKAGED-VKD3D-PROTON",
            "PACKAGED-VKD3D-PROTON",
        ]
        wine = evidence.wine_exits(
            [
                "0040:trace:loaddll: Loaded C:\\steam.exe",
                "0040:trace:process: exit_code 0, process_exiting 1",
                "0050:trace:loaddll: Loaded C:\\swap12.exe",
                "0050:trace:process: exit_code 0, process_exiting 1",
            ]
        )
        success = evidence.outcomes("\n".join(lines))
        self.assertTrue(evidence.accepted(0, success, wine))
        self.assertEqual(
            evidence.gate_summary(False, 0, success, wine), "1" * len(evidence.GATES)
        )
        for index, key in enumerate(evidence.GATES):
            changed = success.copy()
            exits = wine.copy()
            rc = 1 if key == "application-zero" else 0
            expired = key == "within-invocation"
            if key in evidence.RETURNS:
                changed[key] = None
            elif key in evidence.MARKERS:
                changed[key] = False
            elif key == "renderer-pair":
                changed["renderer"] = False
            elif key == "no-timeout-message":
                changed["timeout"] = True
            elif key in ("steam-zero", "swap12-zero"):
                exits[key.split("-")[0]] = None
            with self.subTest(key=key):
                bits = evidence.gate_summary(expired, rc, changed, exits)
                self.assertEqual(bits.count("0"), 1)
                self.assertEqual(bits[index], "0")
                self.assertFalse(not expired and evidence.accepted(rc, changed, exits))
        for stage in evidence.RETURNS:
            self.assertFalse(evidence.accepted(0, {**success, stage: 17}, wine))
        self.assertFalse(evidence.accepted(0, success, {**wine, "swap12": False}))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(seat_identity.observation_status(17, 0), 17)
            self.assertEqual(seat_identity.observation_status(None, 0), 1)
            self.assertEqual(seat_identity.observation_status(0, 1), 1)

    def test_observer_failure_still_stops(self) -> None:
        with (
            patch.object(observer.state_refs, "main"),
            patch.object(observer, "HOME", self.tmp),
            patch.object(observer, "ready", side_effect=TimeoutError),
            patch.object(observer, "unit", return_value={}),
            patch.object(observer, "stop") as stop,
            redirect_stdout(io.StringIO()),
        ):
            (self.tmp / ".swap730").touch()
            self.assertEqual(observer.run(), 1)
            stop.assert_called_once()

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
        for bad in (
            rows[0] + " PRIVATE_CANARY",
            rows[0].replace("XID changed", "arbitrary text"),
            rows[1].replace("seat_pixels.py", "other.py"),
            rows[1].replace("status 1.", "status 0."),
            rows[3].replace("7.875", "9"),
            rows[3].replace("'window'", "'pixmap'"),
            rows[3].replace("window unavailable", "full unavailable"),
            rows[3] + "x" * 512,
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

    def test_pipe_outlives_group(self) -> None:
        # Hold the same pipe in a second session, as an escaped descendant can.
        read, write = os.pipe()
        with os.fdopen(write, "wb") as writer, os.fdopen(read, "rb") as reader:
            holder = sp.Popen(
                [sys.executable, "-c", "import time; time.sleep(8)"],
                stdout=writer,
                start_new_session=True,
            )
            try:
                app = sp.Popen(
                    [sys.executable, "-c", "raise SystemExit(23)"],
                    stdout=writer,
                    start_new_session=True,
                )
                app.stdout = reader
                writer.close()
                start = time.monotonic()
                _, expired = observer.collect(app, timeout=0.5)
                self.assertTrue(expired)
                self.assertLess(time.monotonic() - start, 4)
                self.assertEqual(app.returncode, 23)
                self.assertTrue(reader.closed)
                self.assertIsNone(holder.poll())
                with self.assertRaises(ChildProcessError):
                    os.waitpid(app.pid, os.WNOHANG)
            finally:
                holder.kill()
                holder.wait(timeout=3)
        app = sp.Popen(
            [sys.executable, "-c", "import time; time.sleep(8)"],
            start_new_session=True,
            stdout=sp.PIPE,
        )
        self.assertTrue(observer.collect(app, timeout=0.2)[1])
        self.assertEqual(app.returncode, -9)

    def test_producer_to_console(self) -> None:
        def consume(lines: list[bytes]) -> host.Outcome:
            status = host.Outcome()
            for row in lines:
                status.read(row)
            return status

        for app, obs in ((0, 0), (0, 1), (23, 0), (-9, 1), (None, 1)):
            with redirect_stdout(io.StringIO()) as output:
                observer.log("application-status", app, "observer-status", obs)
                rc = seat_identity.observation_status(app, obs)
                print("SWAP_RESULT", rc % 256)
            lines = output.getvalue().encode().splitlines()
            status = consume(lines)
            self.assertFalse(status.invalid)
            self.assertEqual(status.combined, rc)
            self.assertEqual(status.passed(), app == obs == 0)
            if rc == 0:
                a, b, c = lines
                for bad in (
                    [a, c],
                    [a, b, b, c],
                    [a, b, c, b"APP_EXIT 0"],
                    [a, b.split(b" ", 1)[1], c],
                    [a, b, b"SWAP_RESULT 1"],
                    [a, b.replace(b"OBSERVE_RC 0", b"OBSERVE_RC 1"), c],
                    [a.replace(b"observer-status 0", b"observer-status 1"), b, c],
                    [a, b.replace(b"APP_EXIT 0", b"APP_EXIT None"), c],
                ):
                    self.assertFalse(consume(bad).passed())

    def test_serial_reserve_without_login(self) -> None:
        marks = []
        with (
            patch.object(host.client, "reboot") as reboot,
            patch.object(host.client, "status") as status,
        ):
            host.serial(
                Mock(), os.devnull, threading.Event(), threading.Event(), 0, marks
            )
            status.assert_not_called()
            reboot.assert_called_once()
            self.assertEqual(marks, ["reserve", "requested"])

    def test_managed_start(self) -> None:
        unit = {
            "ActiveState": "active",
            "SubState": "running",
            "NRestarts": "0",
            "InactiveExitTimestampMonotonic": "1000000",
            "ActiveEnterTimestampMonotonic": "761000000",
        }
        with (
            patch.object(observer, "unit", return_value=unit),
            redirect_stdout(io.StringIO()) as report,
        ):
            self.assertEqual(observer.startup("steam", 760)[1], 761)
            self.assertIn("within-420 False", report.getvalue())
            self.assertIn("SWAP_DETAIL startup420 over", report.getvalue())
            unit["ActiveEnterTimestampMonotonic"] = "421000000"
            observer.startup("steam", 760)
            self.assertIn("SWAP_DETAIL startup420 within", report.getvalue())
            unit["ActiveEnterTimestampMonotonic"] = "761000001"
            with self.assertRaisesRegex(ValueError, "startup bound"):
                observer.startup("steam", 760)

    def test_automatic_login_before_unit(self) -> None:
        user = "User=1000\nName=steamos\nSeat=seat0\nActive=yes\nRemote=no\nClass=user"
        greeter = "Name=sddm\nSeat=seat0\nRemote=no\nClass=greeter"
        now = [100.0]

        def advance(seconds: float) -> None:
            now[0] += seconds

        with (
            patch.object(observer, "clock", lambda: now[0]),
            patch.object(observer, "sleep", advance),
            patch.object(observer.sp, "check_output") as query,
            redirect_stdout(io.StringIO()),
        ):
            query.side_effect = ["", "c1", greeter, "c2", user, "c2"]
            self.assertEqual(observer.automatic_login(106), "c2")
            self.assertEqual(now[0], 104)
            pending = {
                "ActiveState": "activating",
                "SubState": "start",
                "NRestarts": "0",
                "InactiveExitTimestampMonotonic": "104000000",
            }
            with (
                patch.object(observer, "unit", return_value=pending),
                self.assertRaises(TimeoutError),
            ):
                observer.startup("gamescope-session", 540, deadline=106)
            self.assertEqual(now[0], 106)
            for replies in (
                ["c2", user.replace("1000", "1001"), "c2"],
                ["c2", user, "c3"],
                ["c1", greeter.replace("sddm", "other")],
            ):
                query.side_effect = replies
                with self.assertRaises(ValueError):
                    observer.automatic_login(110)
            query.side_effect = ["", ""]
            with self.assertRaises(TimeoutError):
                observer.automatic_login(109)
            self.assertEqual(now[0], 109)

    def test_receipt_before_ack(self) -> None:
        rows = []
        for phase, (_, ack) in enumerate(seat_swap.STAGES, 1):
            for reader in ("runtime", "seat"):
                rows.append(
                    f"{phase * 2} {reader} PRESENT fence={phase} wrong=0 adapter=llvmpipe"
                )
            rows.append(f"{phase * 2 + 1} ack {ack}")
        text = "\n".join(rows)
        self.assertEqual(evidence.reported(text), "llvmpipe")
        for bad in (
            text.replace("4 seat", "6 seat"),
            text.replace("runtime", "other"),
            text.replace("llvmpipe", "lavapipe", 1),
        ):
            with self.assertRaises(ValueError):
                evidence.reported(bad)
