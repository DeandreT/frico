# SPDX-License-Identifier: MIT
"""Check the Frame-only unit policy in the actual initramfs input tree."""

from pathlib import Path
import tempfile
import unittest

from pack import entries, frame_jobs


class FrameJobTests(unittest.TestCase):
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
            if e.path.startswith(units)
        }
        self.assertEqual(masks, {units + job: (0o120777, b"/dev/null") for job in jobs})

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
