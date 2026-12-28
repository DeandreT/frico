# SPDX-License-Identifier: MIT
"""Generated inputs only; never read the user's Steam configuration."""

import json
from pathlib import Path
import tempfile
import unittest

from frame_selection import check_package, motion_choice, motion_value, prepare_motion


class Motion(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.path = self.home / ".local/share/Steam/config/steamvr.vrsettings"
        self.path.parent.mkdir(parents=True)
        self.registry = self.home / ".config/openvr/openvrpaths.vrpath"
        self.registry.parent.mkdir(parents=True)
        self.registry.write_text(
            json.dumps({"config": [str(self.path.parent)], "runtime": ["/opt/steamvr"]})
        )
        self.seed = b'{"steamvr":{"motionSmoothing" : false,"other":false}}\n'
        self.path.write_bytes(self.seed)

    def test_control_marker(self) -> None:
        marker = self.home / "motion"
        package = self.home / "package"
        package.touch()
        for data in ("false", "false\n"):
            marker.write_text(data)
            self.assertEqual(motion_choice(marker, package, observe=True), "false")
        marker.write_text("true")
        with self.assertRaises(ValueError):
            motion_choice(marker, package, observe=True)
        self.assertEqual(motion_choice(marker, package, observe=False), "true")

    def test_pair(self) -> None:
        self.assertEqual(prepare_motion(self.home, "false"), self.path)
        self.assertEqual(self.path.read_bytes(), self.seed)
        prepare_motion(self.home, "true")
        self.assertEqual(
            self.path.read_bytes(), self.seed.replace(b"false", b"true", 1)
        )
        self.assertEqual(motion_value(self.path), "true")
        with self.assertRaises(ValueError):
            prepare_motion(self.home, "true")

    def test_package(self) -> None:
        root = self.home.resolve()
        bins = root / "bin/linuxarm64"
        bins.mkdir(parents=True)
        for name in ("vrstartup", "vrserver", "vrcompositor"):
            (bins / name).touch(mode=0o755)
        cv = root / "drivers/cv"
        cv.parent.mkdir()
        config = json.loads(self.seed)
        config["driver_cv"] = {"enable": False}
        self.path.write_text(json.dumps(config))
        check_package(root, self.path)
        cv.mkdir()
        check_package(root, self.path)
        (cv / "dangling").symlink_to("absent")
        with self.assertRaises(ValueError):
            check_package(root, self.path)
        (cv / "dangling").unlink()
        cv.rmdir()
        cv.symlink_to("absent")
        with self.assertRaises(ValueError):
            check_package(root, self.path)
        cv.unlink()
        config["driver_cv"]["enable"] = True
        self.path.write_text(json.dumps(config))
        with self.assertRaises(ValueError):
            check_package(root, self.path)

    def test_unknown(self) -> None:
        for data in (b"{", b"{}", b'{"steamvr":{"motionSmoothing":1}}'):
            self.path.write_bytes(data)
            self.assertEqual(motion_value(self.path), "unknown")
        self.path.unlink()
        self.assertEqual(motion_value(self.path), "unknown")

    def test_other_location(self) -> None:
        self.registry.write_text('{"config":["/unexpected"]}')
        with self.assertRaises(ValueError):
            prepare_motion(self.home, "true")
        self.assertEqual(self.path.read_bytes(), self.seed)
