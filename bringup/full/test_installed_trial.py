# SPDX-License-Identifier: MIT
"""Generated guarded repacks; no board, guest or existing state volume."""

from contextlib import nullcontext
import gzip
import hashlib
import os
from pathlib import Path
import stat
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import pack
from state_spec import StateSpec
from storage import verity_digest

STATUS = Path(__file__).resolve().parents[1] / "root-status"


class InstalledTrial(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.work = Path(tmp.name)
        self.overlay = self.work / "status"
        self.responder = self.work / "responder"
        self.responder.write_bytes(
            b"/sys/class/reboot-mode/qcom-pon/reboot_modes\0"
            b"/sys/kernel/config/usb_gadget/frico-root/functions/acm.root/port_num\0"
            b"FRICO_OS_BOOTLOADER_V1"
        )
        subprocess.run(
            ["sh", STATUS / "stage.sh", self.responder, self.overlay], check=True
        )
        self.units = self.overlay / "etc/systemd/system"
        self.drop = self.units / "frico-root-status.service.d/trial.conf"
        self.drop.parent.mkdir()
        self.drop.write_bytes(pack.TRIAL_DROP_IN)

    def test_explicit_profile(self) -> None:
        w = self.work
        for spec, pin, kernel in ((None, None, w), (w, None, w), (w, "a" * 64, None)):
            with self.assertRaisesRegex(ValueError, "guarded matching"):
                pack.pack(
                    w,
                    w,
                    "",
                    w,
                    None,
                    w,
                    "btrfs",
                    w,
                    False,
                    [],
                    state_spec=spec,
                    state_spec_sha256=pin,
                    cv_kernel=kernel,
                    installed_trial=True,
                )
        for binary, selected in ((pack.TRIAL_MARKER, False), (b"ordinary", True)):
            with self.assertRaisesRegex(ValueError, "matching"):
                pack.installed_trial_profile([], binary, selected)

    def test_exact_service(self) -> None:
        def reject() -> None:
            with self.assertRaisesRegex(ValueError, "installed trial"):
                pack.installed_trial_profile(
                    pack.entries(None, [self.overlay]), pack.TRIAL_MARKER, True
                )

        for path in [
            self.drop,
            self.units / "frico-root-status.service",
            self.units / "sysinit.target.wants/frico-root-status.service",
            self.overlay / "usr/lib/frico/root-status",
        ]:
            saved = self.work / "saved"
            path.rename(saved)
            reject()
            path.write_bytes(b"other")
            reject()
            path.unlink()
            saved.rename(path)
        exe = self.overlay / "usr/lib/frico/root-status"
        exe.write_bytes(b"--allow-bootloader FRICO_OS_BOOTLOADER_V1")
        reject()
        exe.write_bytes(self.responder.read_bytes())
        self.drop.with_name("guest.conf").write_text("[Unit]\nConditionPathExists=\n")
        reject()

    def test_generated_repack(self) -> None:
        self.repack(None)

    @unittest.skipUnless(
        os.getenv("FRICO_TRIAL_TEST_BIN"), "requires paired static binaries"
    )
    def test_static_repack(self) -> None:
        self.repack(Path(os.environ["FRICO_TRIAL_TEST_BIN"]))

    def test_graphical_repack(self) -> None:
        self.graphical(None)

    @unittest.skipUnless(
        os.getenv("FRICO_TRIAL_TEST_BIN"), "requires paired static binaries"
    )
    def test_static_graphical_repack(self) -> None:
        binaries = Path(os.environ["FRICO_TRIAL_TEST_BIN"])
        if not (binaries / "pico-station").exists():
            self.skipTest("requires the optional station helper")
        self.graphical(binaries)

    def graphical(self, binaries: Path | None) -> None:
        status = self.work / "graphical"
        witness = self.work / "witness"
        responder = binaries / "frico-root-status" if binaries else self.responder
        station = (binaries or self.work) / "pico-station"
        if not binaries:
            station.write_bytes(b"generated station helper")
        subprocess.run(
            ["sh", STATUS / "stage.sh", responder, status, station], check=True
        )
        drop = status / self.drop.relative_to(self.overlay)
        drop.parent.mkdir()
        drop.write_bytes(pack.TRIAL_DROP_IN)
        subprocess.run(["sh", STATUS / "stage-persistence.sh", witness], check=True)
        archive = self.repack(binaries, [status, witness])
        lib = "private/usr/lib/frico/"
        units = "private/etc/systemd/system/"
        probe = (witness / "usr/lib/frico/trial-persistence").read_bytes()
        self.assertRegex(probe, rb'TRIAL = "[0-9a-f]{32}"')
        expected = {
            "init": (
                0o100755,
                (
                    (binaries / "phoenix-root") if binaries else self.work / "init"
                ).read_bytes(),
            ),
            lib + "root-status": (0o100755, responder.read_bytes()),
            lib + "pico-station": (0o100755, station.read_bytes()),
            lib + "trial-persistence": (0o100755, probe),
            lib + "state_spec.py": (
                0o100644,
                (STATUS.parent / "full/state_spec.py").read_bytes(),
            ),
            units + "frico-root-status.service.d/trial.conf": (
                0o100644,
                pack.TRIAL_DROP_IN,
            ),
        }
        for target, unit in (
            ("sysinit", "frico-root-status.service"),
            ("multi-user", "frico-trial-persistence.service"),
        ):
            expected[units + unit] = (0o100644, (STATUS / unit).read_bytes())
            expected[units + target + ".target.wants/" + unit] = (
                stat.S_IFLNK | 0o777,
                b"../" + unit.encode(),
            )
        # Bind each payload to its own newc member, including link targets.
        offset = 0
        while True:
            header = archive[offset : offset + 110]
            self.assertEqual(header[:6], b"070701")
            size = int(header[54:62], 16)
            name_end = offset + 110 + int(header[94:102], 16)
            name = archive[offset + 110 : name_end - 1].decode()
            if name == "TRAILER!!!":
                break
            start = (name_end + 3) & ~3
            if name in expected:
                mode, data = expected.pop(name)
                self.assertEqual(int(header[14:22], 16), mode, name)
                self.assertEqual(archive[start : start + size], data, name)
            offset = (start + size + 3) & ~3
        self.assertFalse(expected.keys())

        # An additional layer must not silently replace the station helper.
        (witness / "usr/lib/frico/pico-station").write_bytes(b"conflicting helper")
        with self.assertRaisesRegex(
            ValueError, "overlay conflict: private/usr/lib/frico/pico-station"
        ):
            pack.entries(None, [status, witness])

    def repack(self, binaries: Path | None, layers: list[Path] | None = None) -> bytes:
        w = self.work
        root = w / "root"
        root.write_bytes(b"x" * 4096)
        pin = hashlib.sha256(root.read_bytes()).hexdigest()
        spec = w / "state.spec"
        raw = StateSpec("a" * 32, verity_digest(root), 64 << 20).encode()
        spec.write_bytes(raw)
        init = w / "init"
        if binaries:
            init = binaries / "phoenix-root"
            if layers is None:
                (self.overlay / "usr/lib/frico/root-status").write_bytes(
                    (binaries / "frico-root-status").read_bytes()
                )
        else:
            init.write_bytes(b"FRICO_STATE_V2 guard verified\n" + pack.TRIAL_MARKER)
        output = w / "repack"
        with (
            root.open("rb") as source,
            patch(
                "pack.open_verified_board_layer",
                return_value=nullcontext(
                    SimpleNamespace(
                        image_fd=source.fileno(), image_bytes=4096, image_sha256=pin
                    )
                ),
            ),
            patch("pack.kernel_inputs", return_value=(b"kernel", b"dtb")),
            nullcontext() if binaries else patch("pack.verify_static_aarch64_elf"),
            nullcontext() if binaries else patch("pack.wrap_boot"),
            patch("pack.cv_root.verify") as verify,
            patch("pack.prepare", side_effect=AssertionError("fresh state")),
        ):
            pack.pack(
                w,
                w,
                "",
                init,
                None,
                root,
                "btrfs",
                output,
                False,
                layers or [self.overlay],
                state_spec=spec,
                state_spec_sha256=hashlib.sha256(raw).hexdigest(),
                cv_kernel=w,
                installed_trial=True,
            )
            verify.assert_called_once_with(root, w, pin)
        self.assertEqual((output / "state.spec").read_bytes(), raw)
        self.assertFalse((output / "state.ext4").exists())
        archive = gzip.decompress((output / "initramfs.gz").read_bytes())
        for item in (
            b"installed-trial.spec\0",
            raw,
            pack.TRIAL_DROP_IN,
            b"/usb-gadget.target\0",
            b"/dsp_service.service\0",
            b"/steamvr-program-ble.service\0",
            b"What=/run/frico-home\n",
        ):
            self.assertIn(item, archive)
        return archive
