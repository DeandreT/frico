"""Exercise the deployed helper against temporary device state."""

from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

HELPER = Path(__file__).parent / "overlay/usr/libexec/frico/pico4-audio-start"


class AudioTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.audio = runpy.run_path(str(HELPER))

    def test_start_offline_only(self) -> None:
        state = self.root / "state"
        recovery = self.root / "recovery"
        recovery.write_text("enabled")
        state.write_text("offline")

        def started(_: float) -> None:
            self.assertEqual(state.read_text(), "start\n")
            state.write_text("running")

        with patch("time.sleep", side_effect=started) as sleep:
            self.audio["boot"](self.root)
            self.audio["boot"](self.root)
            sleep.assert_called_once()
        recovery.write_text("disabled")
        state.write_text("offline")
        with self.assertRaisesRegex(SystemExit, "recovery disabled"):
            self.audio["boot"](self.root)
        self.assertEqual(state.read_text(), "offline")

    def test_retry_only_unbound_device(self) -> None:
        bind = self.audio["bind"]
        device = self.root / "devices/3370000.codec"
        device.mkdir(parents=True)
        probe = self.root / "drivers_probe"
        driver = self.root / "drivers/va_macro"
        driver.mkdir(parents=True)

        def registered(_: float) -> None:
            self.assertEqual(probe.read_text(), "3370000.codec\n")
            (device / "driver").symlink_to(driver)
            probe.unlink()

        with (
            patch.dict(bind.__globals__, PLATFORM=self.root),
            patch("time.sleep", side_effect=registered),
        ):
            bind(device.name, driver.name, 2)
            self.assertFalse(probe.exists())
