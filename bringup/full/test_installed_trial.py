# SPDX-License-Identifier: MIT
"""Generated guarded repacks; no board, guest or existing state volume."""

from contextlib import nullcontext
import gzip
import hashlib
import os
from pathlib import Path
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

    def repack(self, binaries: Path | None) -> None:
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
                [self.overlay],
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
