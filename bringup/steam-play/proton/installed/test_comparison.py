# SPDX-License-Identifier: MIT
"""Generated data only. No QEMU, guest, graphical clients or downloaded packages."""
from contextlib import redirect_stderr, redirect_stdout
import io
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

import assemble
import evidence
import host
import placement
import seat_identity
import seat_swap
from seat_pixels import expected
import system_observer as observer


class Comparison(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_collision(self):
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

    def test_real_ext4_readback(self):
        tree = self.tmp / "content"
        payload = tree / "home/.swap-payload"
        payload.mkdir(parents=True)
        (tree / "frame.btrfs").write_bytes(b"fixture")
        (payload / "a").write_bytes(b"file")
        (payload / "link").symlink_to("a")
        disk = self.tmp / "generated.ext4"
        roots = ("a", "link")
        assemble.image(tree, disk, uuid4(), 32 << 20)
        self.assertEqual(assemble.readback(disk, self.tmp / "read", roots),
                         placement.inventory(payload, roots))

    def test_precedence(self):
        unit = "[Service]\nEnvironmentFile=/usr/share/deckard/mesavars.sh\n"
        fragments = {"99-seat.conf": assemble.GRAPHICS, assemble.LATE: assemble.OVERRIDE,
                     "disable_bootstrapper.conf": "[Service]\nEnvironment=STEAM_EXTRA_ARGS=-skipinitialbootstrap\n"}
        assemble.controls(unit, fragments)
        self.assertEqual(assemble.effective(unit, fragments)["MESA_GL_VERSION_OVERRIDE"], "4.3")
        for extra in ("EnvironmentFile=/unexpected", "UnsetEnvironment=STEAM_EXTRA_ARGS",
                      "Environment=STEAM_EXTRA_ARGS=lost", "UnsetEnvironment="):
            with self.subTest(extra=extra), self.assertRaises(ValueError):
                assemble.controls(unit, {**fragments, "zzz.conf": "[Service]\n" + extra})
        with self.assertRaises(ValueError):
            assemble.controls(unit, {**fragments, "disable_bootstrapper.conf": "[Service]\n"})

    def test_actual_pack_imports(self):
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
        self.assertEqual((lib / "seat_capture.py").read_bytes(), (deps / "seat_capture.py").read_bytes())
        sp.run([sys.executable, "-B", "-c", "import system_observer, seat_capture, placement"],
               cwd=lib, env={"PATH": os.environ["PATH"]}, check=True)
        sp.run(["bash", "-n", lib / "compare-seat"], check=True)
        self.assertIn(b"TimeoutStartSec=300", archive["private/etc/systemd/system/swap-place.service"][1])

    def test_packed_precedence_and_tamper(self):
        base = self.tmp / "base"
        unit = "[Service]\nEnvironmentFile=/usr/share/deckard/mesavars.sh\n"
        for service in ("steam", "gamescope-session", "steamvr"):
            assemble.put(base, f"usr/lib/systemd/user/{service}.service", unit)
        assemble.put(base, "usr/lib/systemd/user/steam.service.d/disable_bootstrapper.conf",
                     "[Service]\nEnvironment=STEAM_EXTRA_ARGS=-skipinitialbootstrap\n")
        assemble.put(self.tmp / "repair", assemble.stage.UNIT, unit + "ExecStart=/generated\n")
        (self.tmp / "graphics").mkdir()
        deps = Path(assemble.stage.__file__).parent
        assemble.overlay(self.tmp / "comparison", deps, deps / "seat_capture.c", "synthetic")
        entries = assemble.pack.entries(None, assemble.layers(self.tmp))
        assemble.precedence(base, assemble.layer_files(entries))
        assemble.put(self.tmp, "state.spec", "fixture")
        entries.append(assemble.CpioEntry("state.spec", 0o100400, b"fixture"))
        for name in ("busybox", "guest-start", "early/module"):
            assemble.put(self.tmp / "early", name, "generated")
        data = assemble.encode_cpio_newc(entries)
        assemble.put(self.tmp, "local/initramfs.gz", assemble.gzip.compress(data))
        assemble.finish(self.tmp)
        self.assertTrue((self.tmp / "ram").read_bytes().startswith(data))
        broken = data.replace(b"disable-gpu-compositing", b"disable-gpu-compositinX")
        (self.tmp / "local/initramfs.gz").write_bytes(assemble.gzip.compress(broken))
        with self.assertRaisesRegex(ValueError, "packed comparison"):
            assemble.finish(self.tmp)

    def test_paused_profile(self):
        args = host.graphical_command(13)
        self.assertIn("-S", args)
        self.assertEqual(args.count("-serial"), 2)
        self.assertEqual(args[args.index("-nic")+1], "none")
        self.assertEqual(args[args.index("-icount")+1], "shift=1,sleep=off")
        self.assertEqual(args[args.index("-smp")+1], "4")
        self.assertEqual(args[args.index("-m")+1], "7680")
        kernel = args[args.index("-append")+1]
        self.assertNotIn("systemd.unit=", kernel)
        self.assertNotIn("mask=sddm", kernel)
        self.assertIn("frico.swap=once", kernel)

    def test_readiness(self):
        pair = {(1, 2), (1, 3)}
        for changed in [(2, True, pair), (1, False, pair), (1, True, set()),
                        (1, True, {(1, 3), (1, 4)})]:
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

    def test_missing_completion_each_phase(self):
        for missing in (0, 1):
            drive = self.tmp / str(missing)
            drive.mkdir()
            run = seat_swap.begin_exchange(drive)
            for phase, (name, _) in enumerate(seat_swap.STAGES, 1):
                (drive / (name + ".present")).write_bytes(
                    f"PRESENT fence={phase} wrong=0 adapter=llvmpipe run=".encode() + run + b"\n")
                (drive / (name + ".xid")).write_bytes(b"42")
                (drive / name).touch()
            calls = []

            def phase():
                return int((drive / "seen").exists())

            def capture(runtime, timeout, report):
                calls.append(phase())
                bad = phase() == missing
                report(dict(request=1, first=None, completion=None if bad else 2, exit=3,
                            cleanup=4, forced=bad, bytes=10, returncode=-9 if bad else 0,
                            outcome="timeout" if bad else "ok"))
                if bad:
                    raise TimeoutError
                return b"generated"

            with (self.subTest(missing=missing), patch.object(seat_swap, "DRIVE", drive),
                  patch.object(seat_swap, "HOME", drive), patch.object(seat_swap.time, "sleep"),
                  patch.dict(os.environ, XDG_RUNTIME_DIR=str(drive)),
                  patch.object(seat_swap, "load_capture", return_value=Mock(capture=capture)),
                  patch.object(seat_swap.sp, "check_output", return_value=expected(0)),
                  patch.object(seat_swap, "sample", lambda *args: b"42 1\n" + expected(phase())),
                  redirect_stderr(io.StringIO()) as logs, self.assertRaises(SystemExit)):
                seat_swap.seat()
            self.assertEqual(calls, list(range(missing+1)))
            self.assertTrue(all((drive / a).exists() for _, a in seat_swap.STAGES))
            self.assertEqual(logs.getvalue().count("seat PRESENT"), 2)
            self.assertNotIn("SEAT-PIXELS-PASS", logs.getvalue())

    def test_results(self):
        lines = [f"1.0 {key} 0" for key in evidence.RETURNS]
        lines += ["1.0 SEAT-PIXELS-PASS", "1.0 SWAP12-CHILD-EXITED", "1.0 INNER-COMPLETED True",
                  "BOOTSTRAP-DRAINED", "D3D12-DRAINED", "PACKAGED-VKD3D-PROTON",
                  "PACKAGED-VKD3D-PROTON"]
        wine = evidence.wine_exits(["0040:trace:loaddll: Loaded C:\\steam.exe",
                                    "0040:trace:process: exit_code 0, process_exiting 1",
                                    "0050:trace:loaddll: Loaded C:\\swap12.exe",
                                    "0050:trace:process: exit_code 0, process_exiting 1"])
        success = evidence.outcomes("\n".join(lines))
        self.assertTrue(evidence.accepted(0, success, wine))
        for stage in evidence.RETURNS:
            self.assertFalse(evidence.accepted(0, {**success, stage: 17}, wine))
        self.assertFalse(evidence.accepted(0, success, {**wine, "swap12": False}))
        with redirect_stdout(io.StringIO()):
            self.assertEqual(seat_identity.observation_status(17, 0), 17)
            self.assertEqual(seat_identity.observation_status(None, 0), 1)
            self.assertEqual(seat_identity.observation_status(0, 1), 1)

    def test_observer_failure_still_stops(self):
        with (patch.object(observer.state_refs, "main"), patch.object(observer, "HOME", self.tmp),
              patch.object(observer, "ready", side_effect=TimeoutError),
              patch.object(observer, "unit", return_value={}), patch.object(observer, "stop") as stop,
              redirect_stdout(io.StringIO())):
            (self.tmp / ".swap730").touch()
            self.assertEqual(observer.run(), 1)
            stop.assert_called_once()

    def test_nonzero_invocation_survives_handback(self):
        process = Mock(returncode=23)
        process.communicate.return_value = (b"1.0 APPLICATION-DRAIN-RETURN 0\n", None)
        launch = Mock()
        launch.return_value.__enter__ = Mock(return_value=process)
        launch.return_value.__exit__ = Mock(return_value=False)
        with (patch.object(observer, "HOME", self.tmp),
              patch.object(observer, "GUEST_MARKER", self.tmp / "guest"),
              patch.object(observer.state_refs, "main"),
              patch.object(observer, "ready", return_value=("1", 2, (3, "4"), (5, "6"), "/cg", "same")),
              patch.object(observer.base, "command", return_value="GAMESCOPE_WAYLAND_DISPLAY=test"),
              patch.object(observer.sp, "Popen", launch),
              patch.object(observer.base, "owner"), patch.object(observer, "graphics"),
              patch.object(seat_identity, "snapshot", return_value="same"),
              patch.object(observer.base, "verify_helper"),
              patch.object(observer, "unit", return_value=dict(ActiveState="failed", Result="exit-code",
                                                             ExecMainStatus="1", NRestarts="0")),
              patch.object(observer, "stop") as stop, redirect_stdout(io.StringIO()) as output):
            (self.tmp / ".swap730").touch()
            self.assertEqual(observer.run(), 23)
            process.communicate.assert_called_once_with(timeout=1800)
            stop.assert_called_once_with("/cg", (5, "6"))
            self.assertIn("APP_EXIT 23", output.getvalue())
            self.assertIn("APPLICATION-DRAIN-RETURN': 0", output.getvalue())

    def test_serial_reserve_without_login(self):
        marks = []
        with (patch.object(host.client, "reboot") as reboot, patch.object(host.client, "status") as status):
            host.serial(Mock(), os.devnull, threading.Event(), threading.Event(), 0, marks)
            status.assert_not_called()
            reboot.assert_called_once()
            self.assertEqual(marks, ["reserve", "requested"])

    def test_managed_start(self):
        unit = dict(ActiveState="active", SubState="running", NRestarts="0",
                    InactiveExitTimestampMonotonic="1000000", ActiveEnterTimestampMonotonic="761000000")
        with patch.object(observer, "unit", return_value=unit), redirect_stdout(io.StringIO()) as report:
            self.assertEqual(observer.startup("steam", 760)[1], 761)
            self.assertIn("within-420 False", report.getvalue())
            unit["ActiveEnterTimestampMonotonic"] = "761000001"
            with self.assertRaisesRegex(ValueError, "startup bound"):
                observer.startup("steam", 760)

    def test_receipt_before_ack(self):
        rows = []
        for phase, (_, ack) in enumerate(seat_swap.STAGES, 1):
            for reader in ("runtime", "seat"):
                rows.append(f"{phase*2} {reader} PRESENT fence={phase} wrong=0 adapter=llvmpipe")
            rows.append(f"{phase*2+1} ack {ack}")
        text = "\n".join(rows)
        self.assertEqual(evidence.reported(text), "llvmpipe")
        for bad in (text.replace("4 seat", "6 seat"), text.replace("runtime", "other"),
                    text.replace("llvmpipe", "lavapipe", 1)):
            with self.assertRaises(ValueError):
                evidence.reported(bad)
