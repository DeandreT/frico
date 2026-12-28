# SPDX-License-Identifier: MIT
"""Exercise the installed helper against a private source registry."""

import json
from pathlib import Path
import runpy
import subprocess
import unittest
from unittest.mock import patch


class WearMuteTests(unittest.TestCase):
    def setUp(self) -> None:
        overlay = Path(__file__).parent / "overlay"
        unit = overlay / "usr/lib/systemd/user/frico-pico4-micmute.service"
        command = next(
            s for s in unit.read_text().splitlines() if s.startswith("ExecStart=")
        )
        helper = overlay / command.removeprefix("ExecStart=/")
        self.update = runpy.run_path(str(helper))["update"]
        self.owned: set[object] = set()
        self.server = "first"
        self.default = "A"
        self.sources = {10: ("A", False), 11: ("B", True)}
        self.writes: list[tuple[int, bool]] = []
        pulse = patch.dict(self.update.__globals__, pulse=self.pulse)
        pulse.start()
        self.addCleanup(pulse.stop)

    def pulse(self, *args: str) -> str:
        if args == ("info",):
            return json.dumps(
                {"cookie": self.server, "default_source_name": self.default}
            )
        if args == ("list", "sources"):
            return json.dumps(
                [
                    {
                        "index": index,
                        "name": name,
                        "mute": mute,
                        "properties": {"object.serial": str(index)},
                    }
                    for index, (name, mute) in self.sources.items()
                ]
            )
        self.assertEqual(args[0], "set-source-mute")
        index, mute = int(args[1]), bool(int(args[2]))
        self.writes.append((index, mute))
        self.sources[index] = self.sources[index][0], mute
        return ""

    def test_switch_preserves_prior_mute(self) -> None:
        self.update(self.owned, True)
        self.default = "B"
        self.update(self.owned, True)
        self.update(self.owned, False)
        self.assertEqual(self.writes, [(10, True), (10, False)])

    def test_new_default_while_off_head(self) -> None:
        self.update(self.owned, True)
        self.default = "B"
        self.sources[11] = ("B", False)
        self.update(self.owned, True)
        self.update(self.owned, False)
        self.assertEqual(
            self.writes, [(10, True), (11, True), (10, False), (11, False)]
        )

    def test_server_restart_or_replaced_source(self) -> None:
        self.update(self.owned, True)
        old = self.owned.copy()
        self.server = "next"
        self.update(self.owned, False)
        self.server = "first"
        self.sources[10] = ("replacement", True)
        self.update(old, False)
        self.assertEqual(self.writes, [(10, True)])

    def test_unmuted_former_default_loses_ownership(self) -> None:
        self.update(self.owned, True)
        self.default = "B"
        self.sources[10] = ("A", False)
        self.update(self.owned, True)
        self.sources[10] = ("A", True)
        self.update(self.owned, False)
        self.assertEqual(self.writes, [(10, True)])

    def test_failed_write_does_not_claim_mute(self) -> None:
        def fail(*args: str) -> str:
            if args[0] == "set-source-mute":
                raise subprocess.CalledProcessError(1, args)
            return self.pulse(*args)

        with (
            patch.dict(self.update.__globals__, pulse=fail),
            self.assertRaises(subprocess.CalledProcessError),
        ):
            self.update(self.owned, True)
        self.assertFalse(self.owned)
