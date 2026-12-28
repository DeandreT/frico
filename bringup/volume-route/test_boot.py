# SPDX-License-Identifier: MIT
from configparser import ConfigParser
from pathlib import Path
import subprocess
import unittest

HERE = Path(__file__).parent
REQUIRED = {
    "dbus.socket",
    "dbus.service",
    "systemd-udevd.service",
    "systemd-udev-trigger.service",
    "systemd-logind.service",
    "systemd-user-sessions.service",
}


class Manager(unittest.TestCase):
    def test_activation(self) -> None:
        worker = ConfigParser()
        worker.read(HERE / "idle-observe.service")
        for key in ("After", "Requires"):
            self.assertTrue(REQUIRED <= set(worker["Unit"][key].split()))
        self.assertEqual(worker["Service"]["User"], "steamos")
        self.assertEqual(worker["Service"]["PAMName"], "login")
        controller = (HERE / "idle-boot.service").read_text()
        self.assertIn("DefaultDependencies=no", controller)
        self.assertNotIn("Requires=", controller)
        self.assertIn("ExecStopPost=/usr/bin/bash /opt/idle/boot retire", controller)
        retire = (HERE / "boot").read_text().split("retire() {", 1)[1]
        self.assertLess(
            retire.index("report retire"),
            retire.index("/usr/bin/udevadm settle --timeout=6"),
        )
        self.assertIn("DRMBOOT retirement-settle=", retire)

    def test_manager_receipts(self) -> None:
        # Source only the functions, with no live systemctl or service probes.
        script = r"""
source ./boot
PATH=/nonexistent
timeout() { shift 3; "$@"; }
systemctl() {
    case "$1" in
    start) [[ $mode != dependency ]] ;;
    --system)
        echo "$*" >&2
        [[ $mode != unavailable ]] || return 124
        echo Id=dbus-broker.service
        echo ActiveState=active
        echo
        echo Id=systemd-logind.service
        if [[ $mode == dependency ]]; then echo ActiveState=failed; else echo ActiveState=active; fi ;;
    show)
        echo Result=success
        echo ConditionResult=yes
        echo SubState=exited
        echo ExecMainCode=1
        echo ExecMainStatus=0
        if [[ $mode == skipped ]]; then echo ExecMainStartTimestampMonotonic=0; else echo ExecMainStartTimestampMonotonic=42; fi ;;
    *) return 99 ;;
    esac
}
run
"""
        for mode in ("success", "dependency", "unavailable", "skipped"):
            with self.subTest(mode=mode):
                proc = subprocess.run(
                    ["/usr/bin/bash", "-c", script],
                    cwd=HERE,
                    env={"mode": mode},
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                self.assertEqual(proc.returncode == 0, mode == "success")
                self.assertIn("DRMBOOT prerequisites phase=run", proc.stdout)
                self.assertTrue(proc.stderr.startswith("--system show "))
                self.assertTrue(REQUIRED <= set(proc.stderr.split()))
                if mode == "dependency":
                    self.assertIn(
                        "DRMBOOT state Id=systemd-logind.service ActiveState=failed",
                        proc.stdout,
                    )
                if mode == "unavailable":
                    self.assertIn("query=124", proc.stdout)
