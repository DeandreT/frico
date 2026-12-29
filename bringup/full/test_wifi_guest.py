# SPDX-License-Identifier: MIT
import lzma
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import wifi_guest


class GuestModules(unittest.TestCase):
    def test_early_load_order(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in (
                "usr/bin/busybox",
                "usr/libexec/pico4/bt-address",
                "usr/libexec/pico4/wlan-address",
                "etc/NetworkManager/conf.d/50-pico4-wifi-address.conf",
                "etc/NetworkManager/conf.d/50-pico4-wifi-autoconnect.conf",
                "etc/iwd/main.conf",
                "usr/lib/systemd/network/10-pico4-wlan.link",
                "btvirt",
                "gamepad.exe",
            ):
                path = root / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.touch()
            radios = root / "radios"
            radios.mkdir()

            def dependencies(command: list[str | Path], *, text: bool) -> str:
                self.assertEqual(command[4], root / "usr")
                self.assertEqual(
                    command[5:8], ["-S", wifi_guest.RELEASE, "--show-depends"]
                )
                name = str(command[-1])
                self.assertNotEqual(name, "libdes")
                names = ["af_alg", name] if name.startswith("algif_") else [name]
                if name == "des_generic":
                    names = ["libdes", name]
                result = ""
                for mod in names:
                    path = root / "usr" / f"{mod}.ko.xz"
                    path.write_bytes(lzma.compress(mod.encode()))
                    result += f"insmod {path}\n"
                return result

            common = "virtio_blk virtio_rng btrfs ext4 overlay zram evdev ccm cmac gcm"
            crypto = "af_alg algif_hash algif_skcipher"
            hogp = f"hid_generic uhid hci_uart {crypto}"
            for mode, tail in (
                ("wifi", f"{crypto} libdes des_generic mac80211_hwsim"),
                ("bluetooth", f"hci_uart uhid {crypto}"),
                ("uhid", "hid_generic uhid"),
                ("hogp", hogp),
                ("proton", hogp),
            ):
                with (
                    self.subTest(mode=mode),
                    patch("subprocess.check_output", side_effect=dependencies),
                    patch.object(wifi_guest, "encode_cpio_newc") as pack,
                ):
                    wifi_guest.ramdisk(
                        root,
                        root,
                        radios,
                        bluetooth=mode == "bluetooth",
                        uhid=mode == "uhid",
                        btvirt=root / "btvirt" if mode in ("hogp", "proton") else None,
                        proton=root if mode == "proton" else None,
                    )
                    entries = {
                        entry.path: entry.data for entry in pack.call_args.args[0]
                    }
                    names = (common + " " + tail).split()
                    self.assertEqual(
                        entries["order"].decode().splitlines(),
                        [f"/early/{name}.ko" for name in names],
                    )
                    for name in names:
                        self.assertEqual(entries[f"early/{name}.ko"], name.encode())
