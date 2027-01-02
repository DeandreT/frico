# SPDX-License-Identifier: MIT
"""Generated evidence for the isolated managed stop control."""

from pathlib import Path
import unittest
from unittest.mock import patch

from managed_stop import SHUTDOWN, dependency_matches, stop_ready

PROBE = """PICO init=0
PICO class=1 modelMatch=1 typeMatch=1 binding=0
PICO warm n=60 connected=60 valid=60 ok=60 yawSpan=0.200 hands=0 active=7 bits=1 error=0
"""
SERVER = "AUDIO: Pulse context ready\n"
CLIENT = '    application.process.id = "42"\n'
GENERATION = "ab" * 16
UNIT = {
    "InvocationID": GENERATION,
    "MainPID": "42",
    "NRestarts": "0",
    "ActiveState": "active",
    "SubState": "running",
    "Result": "success",
    "TimeoutStopUSec": "20s",
    "ExecStop": f"argv[]={SHUTDOWN} ; pid=0 ;\nargv[]=/usr/bin/touch marker ; pid=0 ;",
}


class StopTests(unittest.TestCase):
    def test_installed_manager(self) -> None:
        manager = Path("/usr/lib/steamos-manager")
        with patch.object(
            Path, "resolve", autospec=True, return_value=manager
        ) as resolve:
            self.assertTrue(
                dependency_matches(
                    "steamos-manager", manager, "0::/steamos-manager.service"
                )
            )
            resolve.assert_called_once_with(manager, strict=True)

    def test_pulse_alias_still_requires_its_own_service(self) -> None:
        image = Path("/usr/bin/pipewire")
        group = "0::/user.slice/pipewire-pulse.service\n"
        with patch.object(
            Path, "resolve", autospec=True, return_value=image
        ) as resolve:
            self.assertTrue(dependency_matches("pipewire-pulse", image, group))
            resolve.assert_called_once_with(
                Path("/usr/bin/pipewire-pulse"), strict=True
            )
            self.assertFalse(
                dependency_matches("pipewire-pulse", image, "0::/pipewire.service")
            )
            self.assertFalse(
                dependency_matches("pipewire-pulse", Path("/other/pipewire"), group)
            )

    def ready(
        self,
        *,
        unit: dict[str, str] = UNIT,
        probe: str = PROBE,
        server: str = SERVER,
        clients: str = CLIENT,
        jobs: str = "",
        active: bool = True,
        live: bool = True,
    ) -> bool:
        return stop_ready(
            unit,
            42,
            GENERATION,
            clients,
            server,
            probe,
            jobs,
            dependencies_active=active,
            originals_live=live,
        )

    def test_registration(self) -> None:
        self.assertTrue(self.ready())
        self.assertFalse(self.ready(active=False))
        self.assertFalse(self.ready(live=False))
        self.assertFalse(self.ready(jobs="3 steamvr.service stop running"))
        for key, value in (
            ("MainPID", "142"),
            ("InvocationID", "cd" * 16),
            ("NRestarts", "1"),
            ("SubState", "stop"),
            ("Result", "signal"),
            ("TimeoutStopUSec", "30s"),
            ("ExecStop", UNIT["ExecStop"].replace("pid=0", "pid=1", 1)),
            ("ExecStop", UNIT["ExecStop"].replace("-shutdown", "")),
        ):
            self.assertFalse(self.ready(unit={**UNIT, key: value}))

    def test_live_evidence(self) -> None:
        self.assertFalse(self.ready(clients=CLIENT.replace("42", "142")))
        self.assertFalse(self.ready(server="Pulse Audio Initialized"))
        for line in (
            "Sending Quit event",
            "Shutting down server after",
            "Args: -shutdown",
            "Graceful exit",
        ):
            self.assertFalse(self.ready(server=SERVER + line))
        for probe in (
            "",
            PROBE + "PICO quit acknowledged\n",
            PROBE.replace("valid=60", "valid=2"),
            PROBE.replace("0.200", "0.000"),
            PROBE.replace("connected=60", "connected=59"),
        ):
            self.assertFalse(self.ready(probe=probe))
