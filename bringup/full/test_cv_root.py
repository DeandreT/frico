# SPDX-License-Identifier: MIT
"""Small synthetic installed tree and real packer policy, without a VM."""

from contextlib import nullcontext
import gzip
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import cv_guest
from cv_guest import CV, exclude, measure, sha256
import cv_root
from pack import entries, pack, verified_cv_masks, verify_cv_layers
from state_spec import StateSpec
from storage import verity_digest


class Selection(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.cv = self.root / CV
        (self.cv / "bin").mkdir(parents=True)
        (self.cv / "bin/driver").write_bytes(b"excluded")
        self.keep = self.cv.with_name("cv_extra")
        self.keep.write_bytes(b"keep")
        (self.root / "linked").hardlink_to(self.keep)
        (self.root / "alias").symlink_to("linked")
        self.package = {
            CV: ("dir", ""),
            CV + "/bin": ("dir", ""),
            CV + "/bin/driver": ("file", sha256(self.cv / "bin/driver")),
            "opt/steamvr/drivers/cv_extra": ("file", sha256(self.keep)),
            "alias": ("link", "linked"),
        }

    def test_inventory(self) -> None:
        db = self.root / cv_guest.DEFAULT.database
        db.mkdir(parents=True)
        (db / "desc").write_bytes(b"pinned")
        (db / "files").write_text("%FILES%\ndir/\ndir/file\nalias\n")
        (db / "mtree").write_bytes(
            gzip.compress(
                b"#mtree\n/set type=file\n./.PKGINFO type=file\n./dir type=dir\n"
                b"./dir/file sha256digest=test\n./alias type=link link=dir/file\n"
            )
        )
        with self.assertRaisesRegex(ValueError, "desc"):
            cv_guest.inventory(self.root)
        with patch(
            "cv_guest.sha256",
            side_effect=[
                "a09ca57ce48e0bca4dcf731ea3a711070ce7d301cf01a3026d79e030e8898732",
                "e7331adc20865bc9f8be8bfbf15e24b161ccce1673f6acb1359a007c883f27f8",
                "3d8985c46bf32e2cb66ac5e77a3db9963545ea9e64594deba89707b649ae6199",
            ]
            * 2,
        ):
            self.assertEqual(
                cv_guest.inventory(self.root)["alias"], ("link", "dir/file")
            )
            (db / "files").write_text("%FILES%\ndir/\n")
            with self.assertRaisesRegex(ValueError, "disagree"):
                cv_guest.inventory(self.root)

    def test_new_profile_requires_all_three_installed_records(self) -> None:
        profile = cv_guest.FRAME_0511
        db = self.root / profile.database
        db.mkdir(parents=True)
        (db / "desc").write_bytes(b"synthetic")
        (db / "files").write_text(f"%FILES%\n{CV}/\n")
        (db / "mtree").write_bytes(gzip.compress(f"#mtree\n./{CV} type=dir\n".encode()))
        fixture = profile._replace(
            desc=sha256(db / "desc"),
            files=sha256(db / "files"),
            mtree=sha256(db / "mtree"),
        )
        self.assertEqual(cv_guest.inventory(self.root, fixture), {CV: ("dir", "")})
        for name in ("desc", "files", "mtree"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, name):
                cv_guest.inventory(
                    self.root, fixture._replace(**{name: getattr(profile, name)})
                )

    def test_profiles_do_not_auto_select_or_accept_stock(self) -> None:
        image = self.root / "stock"
        image.touch()
        output = self.root / "selection"
        with patch("cv_root.guest") as guest:
            for current, other in (
                (cv_guest.DEFAULT, cv_guest.FRAME_0511),
                (cv_guest.FRAME_0511, cv_guest.DEFAULT),
            ):
                os.truncate(image, current.size)
                with self.assertRaisesRegex(ValueError, "selected Frame"):
                    cv_root.verify(image, self.root, current.parent, profile=current)
                with self.assertRaisesRegex(ValueError, "regular Frame"):
                    cv_root.create(image, output, self.root, profile=other)
            with self.assertRaisesRegex(ValueError, "selected Frame"):
                cv_root.verify(image, self.root, "0" * 64)
            image.write_bytes(b"fake")
            with self.assertRaisesRegex(ValueError, "unexpected Frame parent"):
                cv_root.create(
                    image,
                    output,
                    self.root,
                    profile=cv_guest.FRAME_0511._replace(size=4),
                )
            self.assertFalse(output.exists())
            guest.assert_not_called()

    def test_only_children_change(self) -> None:
        before = measure(self.root, self.package, selected=False)
        with self.assertRaisesRegex(ValueError, "unexpected CV"):
            measure(self.root, self.package, selected=True)
        exclude(self.root, self.package)
        self.assertEqual(list(self.cv.iterdir()), [])
        self.assertEqual(before, measure(self.root, self.package, selected=True))
        self.assertTrue((self.root / "linked").samefile(self.keep))
        self.keep.chmod(0o700)
        changed = measure(self.root, self.package, selected=True)
        self.assertNotEqual(before, changed)
        os.setxattr(self.keep, "user.test", b"\x00\xff")
        self.assertNotEqual(changed, measure(self.root, self.package, selected=True))
        self.keep.write_bytes(b"oops")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            measure(self.root, self.package, selected=True)

    def test_unlisted_child_and_link_mismatch(self) -> None:
        (self.cv / "extra").touch()
        with self.assertRaisesRegex(ValueError, "unexpected CV"):
            measure(self.root, self.package, selected=False)
        (self.cv / "extra").unlink()
        (self.root / "alias").unlink()
        (self.root / "alias").symlink_to("elsewhere")
        with self.assertRaisesRegex(ValueError, "mismatch"):
            measure(self.root, self.package, selected=False)

    def test_overlay_boundary(self) -> None:
        with self.assertRaisesRegex(ValueError, "overlay"):
            verify_cv_layers(entries(None, [self.root]))
        exclude(self.root, self.package)
        verify_cv_layers(entries(None, [self.root]))
        self.cv.rmdir()
        self.cv.symlink_to("cv_extra")
        with self.assertRaisesRegex(ValueError, "overlay"):
            verify_cv_layers(entries(None, [self.root]))


class Packer(unittest.TestCase):
    def test_verified_mask_requires_directory_ancestors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            overlay = Path(tmp)
            for name in ("etc", "etc/systemd", "etc/systemd/system"):
                path = overlay / name
                for link in (False, True):
                    with self.subTest(name=name, link=link):
                        if link:
                            path.symlink_to("/elsewhere")
                        else:
                            path.touch()
                        with self.assertRaisesRegex(ValueError, "DSP mask ancestor"):
                            verify_cv_layers(entries(None, [overlay]))
                        path.unlink()
                path.mkdir()
            verify_cv_layers(entries(None, [overlay, overlay]))

    def test_verified_profile_restrictions(self) -> None:
        p = Path("unused")
        for kind, display, manual in (
            ("ext4", None, False),
            ("btrfs", p, False),
            ("btrfs", None, True),
        ):
            with self.assertRaisesRegex(ValueError, "verified CV"):
                pack(
                    p,
                    p,
                    "",
                    p,
                    None,
                    p,
                    kind,
                    p,
                    False,
                    [],
                    cv_kernel=p,
                    display_test=display,
                    cv_excluded=manual,
                )

    def test_persistent_0511_masks_follow_verification(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        kernel = Path(tmp.name) / "kernel"
        image = Path(tmp.name) / "selection"
        image.touch()
        os.truncate(image, cv_guest.FRAME_0511.size)
        pin = "a" * 64
        prefix = "private/etc/systemd/system/"
        expected = {
            prefix + name
            for name in (
                "swapfile.service",
                "home-swapfile.swap",
                "hibernate-prepare.service",
                "iio-sensor-proxy.service",
            )
        }
        archive = entries(None, [])
        with patch("cv_root.guest", return_value=pin) as guest:
            for persistent, profile in ((False, "0.5.11"), (True, "unknown")):
                with self.assertRaisesRegex(ValueError, "persistent Frame"):
                    verified_cv_masks(
                        archive,
                        image,
                        kernel,
                        pin,
                        persistent=persistent,
                        profile=profile,
                    )
            with self.assertRaisesRegex(ValueError, "selected Frame"):
                verified_cv_masks(archive, image, kernel, pin, persistent=True)
            guest.assert_not_called()
            masks = verified_cv_masks(
                archive, image, kernel, pin, persistent=True, profile="0.5.11"
            )
            guest.assert_called_once_with(
                image, kernel, create=False, profile=cv_guest.FRAME_0511
            )
            self.assertEqual({e.path for e in masks}, expected)
            for mask in masks:
                self.assertEqual((mask.mode, mask.data), (0o120777, b"/dev/null"))
                with self.assertRaisesRegex(ValueError, "conflicting system unit"):
                    verified_cv_masks(
                        [*archive, mask],
                        image,
                        kernel,
                        pin,
                        persistent=True,
                        profile="0.5.11",
                    )
            guest.return_value = "b" * 64
            with self.assertRaisesRegex(ValueError, "changed"):
                verified_cv_masks(
                    archive, image, kernel, pin, persistent=True, profile="0.5.11"
                )

    def test_root_binding_and_repack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            w = Path(tmp)
            root = w / "root"
            root.write_bytes(b"x" * 4096)
            pin = sha256(root)
            spec = w / "state.spec"
            spec.write_bytes(StateSpec("a" * 32, verity_digest(root)).encode())
            with (
                root.open("rb") as f,
                patch(
                    "pack.open_verified_board_layer",
                    side_effect=lambda *a, **kw: nullcontext(
                        SimpleNamespace(
                            image_fd=f.fileno(), image_bytes=4096, image_sha256=pin
                        )
                    ),
                ),
                patch("pack.kernel_inputs", return_value=(b"", b"")),
                patch("pack.verify_static_aarch64_elf"),
                patch("pack.wrap_boot"),
                patch.object(cv_guest.Profile, "size", 4096),
                patch("cv_root.guest", return_value=pin) as guest,
            ):
                with self.assertRaisesRegex(ValueError, "changed"):
                    cv_root.verify(root, w, "0" * 64)
                fresh = w / "verified"
                pack(
                    w,
                    w,
                    "",
                    root,
                    None,
                    root,
                    "btrfs",
                    fresh,
                    False,
                    [],
                    state_spec=spec,
                    cv_kernel=w,
                )
                guest.assert_called_with(
                    root, w, create=False, profile=cv_guest.DEFAULT
                )
                data = gzip.decompress((fresh / "initramfs.gz").read_bytes())
                self.assertIn(f"btrfs\n4096\n{pin}\n5\n".encode(), data)
                self.assertIn(b"/dsp_service.service\0", data)
                self.assertIn(b"/steamvr-program-ble.service\0", data)
                self.assertNotIn(b"/swapfile.service\0", data)
                self.assertNotIn(b"/iio-sensor-proxy.service\0", data)
                spec.write_bytes(StateSpec("a" * 32, "0" * 64).encode())
                with self.assertRaisesRegex(ValueError, "Frame root"):
                    pack(
                        w,
                        w,
                        "",
                        root,
                        None,
                        root,
                        "btrfs",
                        w / "wrong",
                        False,
                        [],
                        state_spec=spec,
                        cv_kernel=w,
                    )
