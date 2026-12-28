"""Exercise the deployed helper against temporary device state."""

from pathlib import Path
import runpy
import shutil
import subprocess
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

    @unittest.skipUnless(shutil.which("systemd-tmpfiles"), "requires systemd-tmpfiles")
    def test_seed_packaged_audio_links_only_when_absent(self) -> None:
        rule = "usr/lib/tmpfiles.d/frico-ladspa.conf"
        config = self.root / rule
        config.parent.mkdir(parents=True)
        shutil.copyfile(Path(__file__).parent / "overlay" / rule, config)
        command = ["systemd-tmpfiles", f"--root={self.root}", "--create", config.name]
        subprocess.run(command, check=True)
        directory = self.root / "run/ladspa"
        for name in ("audiofilter.so", "libphonon.so", "vraudiocompositor.so"):
            self.assertEqual(
                (directory / name).readlink(),
                Path("/opt/steamvr/bin/linuxarm64") / name,
            )
        selected = directory / "vraudiocompositor.so"
        selected.unlink()
        selected.symlink_to("selected.so")
        subprocess.run(command, check=True)
        self.assertEqual(selected.readlink(), Path("selected.so"))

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
