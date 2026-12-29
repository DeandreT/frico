# SPDX-License-Identifier: MIT
"""Check the Frame-only unit policy in the actual initramfs input tree."""

from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from pack import display_profile, entries, frame_jobs, pack


class FrameJobTests(unittest.TestCase):
    def test_ram_display_target_is_separate(self) -> None:
        bringup = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as tmp:
            helper = Path(tmp) / "helper"
            helper.write_bytes(b"fixture")
            responder = Path(tmp) / "responder"
            responder.write_bytes(b"--display-supervisor FRICO_DIRECT2_V1")
            status = Path(tmp) / "status"
            subprocess.run(
                ["sh", bringup / "root-status/stage.sh", responder, status], check=True
            )
            archive = entries(
                None, [status, bringup / "graphics/overlay", bringup / "power/overlay"]
            )
            original = archive.copy()
            display_profile(archive, None, b"ordinary", False)
            self.assertEqual(archive, original)
            token = b"FRICO_DISPLAY_RAM_V1\n"
            for binary, path, ram in [
                (token, helper, False),
                (token, None, True),
                (b"ordinary", helper, True),
            ]:
                with self.assertRaises(ValueError):
                    display_profile(archive, path, binary, ram)
            with self.assertRaisesRegex(ValueError, "matching helper"):
                display_profile(archive, helper, token, True)
            helper.write_bytes(b"FRICO_PRESENT_V2")
            display_profile(archive, helper, token, True)
            tree = {e.path: e for e in archive}
            self.assertEqual(tree["display-test.spec"].data, token)
            units = "private/etc/systemd/system/"
            self.assertEqual(
                tree[units + "default.target"].data, b"frico-display-test.target"
            )
            for name in [
                "user@.service",
                "user@1000.service",
                "sddm.service",
                "graphical.target",
                "display-manager.service",
                "getty.target",
            ]:
                self.assertEqual(tree[units + name].data, b"/dev/null")
            for e in original:
                self.assertEqual(tree[e.path], e)
            unit = tree[units + "frico-display-test.service"].data.splitlines()
            for line in (
                b"User=steamos",
                b"NoNewPrivileges=yes",
                b"CapabilityBoundingSet=",
                b"Restart=no",
                b"TimeoutStartSec=30s",
                b"TimeoutStopSec=2s",
                b"KillMode=control-group",
                b"Requires=frico-pico4-panel.service",
                b"ExecStart=/usr/lib/frico/root-status --display-supervisor",
            ):
                self.assertIn(line, unit)
            with self.assertRaises(ValueError):
                display_profile(archive, None, b"ordinary", True)

    def test_pipewire_can_start_before_gamescope_notifies(self) -> None:
        directory = "private/etc/systemd/user/pipewire.service.d"
        name = directory + "/pipewire-steamvr.conf"
        tree = {e.path: e for e in frame_jobs(set())}
        self.assertEqual(tree[directory].mode, 0o40755)
        self.assertEqual(tree[name].mode, 0o100644)
        self.assertEqual(
            [
                line
                for line in tree[name].data.splitlines()
                if not line.startswith(b"#")
            ],
            [b"[Unit]"],
        )
        self.assertFalse(any("wireplumber" in p or "pipewire-pulse" in p for p in tree))
        self.assertNotIn(directory, {e.path for e in frame_jobs({directory})})
        with self.assertRaisesRegex(ValueError, "PipeWire startup ordering"):
            frame_jobs({name})

    def test_frame_masks_only_incompatible_board_jobs(self) -> None:
        units = "private/etc/systemd/system/"
        jobs = {
            "steamvr-program-ble.service",
            "deckard-fpga.service",
            "deckard-fpga-resume.service",
            "deckard-boot-images.service",
        }
        masks = {
            e.path: (e.mode, e.data)
            for e in frame_jobs(set())
            if e.path.startswith(units) and e.path.endswith(".service")
        }
        self.assertEqual(masks, {units + job: (0o120777, b"/dev/null") for job in jobs})

    def test_cv_exclusion_adds_only_the_frame_dsp_mask(self) -> None:
        name = "private/etc/systemd/system/dsp_service.service"
        selected = frame_jobs(set(), cv_excluded=True)
        self.assertEqual([e for e in selected if e.path != name], frame_jobs(set()))
        self.assertEqual(
            [(e.mode, e.data) for e in selected if e.path == name],
            [(0o120777, b"/dev/null")],
        )
        with self.assertRaisesRegex(ValueError, "dsp_service"):
            frame_jobs({name}, cv_excluded=True)

    def test_cv_exclusion_requires_graphical_frame_ram(self) -> None:
        path = Path("unused")
        for kind, gib, spec, display in (
            ("ext4", None, None, None),
            ("btrfs", 8, None, None),
            ("btrfs", None, path, None),
            ("btrfs", None, None, path),
        ):
            with (
                self.subTest(kind=kind, gib=gib, spec=spec, display=display),
                self.assertRaisesRegex(ValueError, "graphical Frame RAM"),
            ):
                pack(
                    path,
                    path,
                    "",
                    path,
                    None,
                    path,
                    kind,
                    path,
                    False,
                    [],
                    cv_excluded=True,
                    state_gib=gib,
                    state_spec=spec,
                    display_test=display,
                )

    def test_trace_stop_uses_daemon_cleanup(self) -> None:
        directory = "private/etc/systemd/system/gpu-trace.service.d"
        name = directory + "/70-phoenix-stop.conf"
        tree = {e.path: e for e in frame_jobs(set())}
        self.assertEqual(tree[directory].mode, 0o40755)
        self.assertEqual(tree[name].mode, 0o100644)
        section, reset, wait, signal, mode = tree[name].data.decode().splitlines()
        self.assertEqual((section, reset), ("[Service]", "ExecStop="))
        self.assertEqual((signal, mode), ("KillSignal=SIGINT", "KillMode=mixed"))
        # The ':' prefix leaves shell variables for bash, not systemd.
        self.assertTrue(wait.startswith("ExecStop=:"))
        args = shlex.split(wait.removeprefix("ExecStop=:"))
        self.assertEqual(
            args[:-1], ["/usr/bin/timeout", "-k", "1", "15", "/usr/bin/bash", "-c"]
        )
        probe = "/usr/bin/gpu-trace --get-tracing-status --logfile /dev/null"
        self.assertIn(probe, args[-1])
        with tempfile.TemporaryDirectory() as tmp:

            def check(reply: str, seconds: str = "2") -> int:
                command = args[-1].replace(probe, reply)
                return subprocess.run(
                    [*args[:3], seconds, *args[4:-1], command],
                    cwd=tmp,
                    check=False,
                    timeout=4,
                ).returncode

            self.assertEqual(check("echo 0"), 0)
            self.assertEqual(check("echo 1"), 0)
            self.assertEqual(
                check("if [[ -e ready ]]; then echo 0; else touch ready; exit 1; fi"), 0
            )
            for reply in ("echo invalid", "echo 1; exit 1", "sleep 5"):
                self.assertEqual(check(reply, "0.4"), 124)
        self.assertNotIn(directory, {e.path for e in frame_jobs({directory})})
        with self.assertRaisesRegex(ValueError, "GPU trace stop"):
            frame_jobs({name})

    def test_loopback_provider_for_running_release(self) -> None:
        directory = "private/etc/systemd/system/steamvr-v4l2loopback.service.d"
        name = directory + "/70-phoenix-provider.conf"
        tree = {e.path: e for e in frame_jobs(set())}
        self.assertEqual(tree[directory].mode, 0o40755)
        self.assertEqual(tree[name].mode, 0o100644)
        section, condition = tree[name].data.decode().splitlines()
        self.assertEqual(section, "[Service]")
        self.assertTrue(condition.startswith("ExecCondition="))
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            registered = base / "registered"
            current = base / "current/updates/dkms"
            current.mkdir(parents=True)
            (base / "old").mkdir()
            (base / "old/v4l2loopback.ko").touch()
            (current / "v4l2loopback.ko.old").touch()
            # Only synthetic paths and lookup results; never call modprobe.
            args = shlex.split(condition.split("=", 1)[1])
            command = (
                args[-1]
                .replace("/sys/module/v4l2loopback", str(registered))
                .replace("/usr/lib/modules/%v", str(base / "current"))
            )

            def check(indexed: bool = False) -> int:
                lookup = "/usr/bin/true" if indexed else "/usr/bin/false"
                script = command.replace("/usr/bin/modinfo", lookup)
                return subprocess.run(
                    [*args[:-1], script], check=False, capture_output=True
                ).returncode

            self.assertEqual(check(), 1)
            self.assertEqual(check(indexed=True), 0)
            registered.mkdir()
            self.assertEqual(check(), 0)
            registered.rmdir()
            for suffix in ("", ".xz", ".gz", ".zst"):
                module = current / ("v4l2loopback.ko" + suffix)
                module.touch()
                self.assertEqual(check(), 0)
                module.unlink()
        with self.assertRaisesRegex(ValueError, "loopback provider"):
            frame_jobs({name})

    def test_camera_only_with_virtual_output(self) -> None:
        user = "private/etc/systemd/user"
        directory = user + "/steamvr-v4l2cam.service.d"
        name = directory + "/70-phoenix-loopback.conf"
        tree = {e.path: e for e in frame_jobs({user, directory})}
        self.assertNotIn(user, tree)
        self.assertNotIn(directory, tree)
        self.assertEqual(tree[name].mode, 0o100644)
        self.assertEqual(
            tree[name].data.splitlines(),
            [
                b"[Unit]",
                b"ConditionPathExists=/sys/module/v4l2loopback",
                b"ConditionPathExists=/sys/devices/virtual/video4linux/video99",
                b"ConditionPathExists=/dev/video99",
            ],
        )
        with self.assertRaisesRegex(ValueError, "camera condition"):
            frame_jobs({name})

    def test_rejects_overlay_reactivating_programmer(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            unit = Path(tmp) / "etc/systemd/system/steamvr-program-ble.service"
            unit.parent.mkdir(parents=True)
            unit.symlink_to("/usr/lib/systemd/system/steamvr-program-ble.service")
            with self.assertRaisesRegex(ValueError, "steamvr-program-ble"):
                frame_jobs({e.path for e in entries(None, [Path(tmp)])})
