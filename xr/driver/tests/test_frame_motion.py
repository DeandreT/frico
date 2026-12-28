# SPDX-License-Identifier: MIT
"""Generated inputs only; never read the user's Steam configuration."""

import json
from pathlib import Path
import tempfile
import unittest

from frame_selection import motion_value, prepare_motion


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
