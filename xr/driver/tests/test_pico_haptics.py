# SPDX-License-Identifier: MIT
"""Check opt-in binding isolation without starting a runtime."""

import json
from pathlib import Path
import shutil
import tempfile
import unittest

import frame_kms_guest as guest


class PicoHapticsTests(unittest.TestCase):
    def test_requires_synthetic_pico_mode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "synthetic PICO"):
                guest.initramfs(root, root, True, steamrt=True, haptics=True)
            self.assertFalse((root / "tree").exists())

    def test_only_pulse_is_bound_and_inputs_are_unchanged(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            actions = root / "pico_game_actions.json"
            bindings = root / "pico_game_bindings.json"
            for path in (actions, bindings):
                shutil.copyfile(guest.HERE / path.name, path)
            before = json.loads(actions.read_text())
            inputs = json.loads(bindings.read_text())["bindings"]["/actions/test"]
            self.assertNotIn("haptics", inputs)
            self.assertFalse(any(a["type"] == "vibration" for a in before["actions"]))
            guest.add_haptics(root)
            self.assertTrue((root / "pico-haptics").exists())
            after = json.loads(actions.read_text())
            self.assertEqual(
                after["actions"],
                before["actions"]
                + [
                    {"name": "/actions/test/out/pulse", "type": "vibration"},
                    {"name": "/actions/test/out/unbound", "type": "vibration"},
                ],
            )
            group = json.loads(bindings.read_text())["bindings"]["/actions/test"]
            self.assertEqual(
                group.pop("haptics"),
                [
                    {
                        "path": f"/user/hand/{side}/output/haptic",
                        "output": "/actions/test/out/pulse",
                    }
                    for side in ("left", "right")
                ],
            )
            self.assertEqual(group, inputs)
