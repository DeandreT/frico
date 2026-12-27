# SPDX-License-Identifier: MIT
"""Check the Frame-only unit policy in the actual initramfs input tree."""

from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from pack import entries, frame_jobs


class FrameJobTests(unittest.TestCase):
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
