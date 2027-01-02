# SPDX-License-Identifier: MIT
"""Generated host round trip with the measured loader API and a stub CV guest."""

from contextlib import ExitStack, nullcontext
import gzip
from pathlib import Path
import stat
import tempfile
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch
import uuid

import measured_root
import pack
from provision import Layout
from state_spec import StateSpec
from storage import verity_digest
from test_measured_root import INIT_BYTES, _make_guarded_ext4


class GeneratedPack:
    """Inert host inputs for generated switch tests. Close the stack after write."""

    def __init__(
        self,
        stack: ExitStack,
        root: Path,
        selected: measured_root.MeasuredRoot,
        state: Path,
        state_pin: str,
        *,
        kernel: bytes = b"kernel-fixture",
        dtb: bytes = b"dtb-fixture",
    ) -> None:
        self.base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        self.root = root
        self.init = self.base / "init"
        self.init.write_bytes(pack.PERMANENT_MARKER + INIT_BYTES)
        self.cv = self.base / "kernel"
        self.options: dict[str, Any] = {
            "permanent_return": True,
            "cv_kernel": self.cv,
            "state_spec": state,
            "state_spec_sha256": state_pin,
            "measured_root_bytes": selected.length,
            "measured_root_sha256": selected.sha256,
            "measured_root_verity": selected.measurement,
            "measured_init_sha256": pack.digest(self.init.read_bytes()),
        }
        self.profile = pack.FRAME_0511._replace(size=selected.length)
        stack.enter_context(patch.object(pack, "FRAME_0511", self.profile))
        board = self.base / "board"
        board.write_bytes(b"generated")
        stream = stack.enter_context(board.open("rb"))
        sealed = SimpleNamespace(
            image_fd=stream.fileno(),
            image_bytes=9,
            image_sha256=pack.digest(b"generated"),
        )
        stack.enter_context(
            patch.object(
                pack, "open_verified_board_layer", return_value=nullcontext(sealed)
            )
        )
        stack.enter_context(
            patch.object(pack, "kernel_inputs", return_value=(kernel, dtb))
        )
        self.elf = stack.enter_context(patch.object(pack, "verify_static_aarch64_elf"))
        self.guest = stack.enter_context(
            patch.object(pack.cv_root, "guest", return_value=selected.sha256)
        )
        self.wrap = stack.enter_context(
            patch.object(pack, "wrap_boot", wraps=pack.wrap_boot)
        )

    def write(self, output: Path, **changes: object) -> None:
        options: dict[str, Any] = self.options | changes
        pack.pack(
            self.base,
            self.base,
            "",
            self.init,
            None,
            self.root,
            options.pop("kind", "btrfs"),
            output,
            options.pop("raw", False),
            options.pop("overlays", []),
            **options,
        )


class MeasuredPack(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.base / "selected"
        self.root.write_bytes(b"C" * 8192)
        self.pin = pack.digest(self.root.read_bytes())
        self.verity = verity_digest(self.root)
        self.prefix = 16 << 20
        self.original = StateSpec("a" * 32, "b" * 64, self.prefix)
        self.state = self.base / "previous"
        self.state.write_bytes(self.original.encode())
        self.state_pin = pack.digest(self.state.read_bytes())
        self.selected = measured_root.MeasuredRoot(8192, self.pin, self.verity)
        self.bound = measured_root.bind(
            self.original.encode(), self.state_pin, self.selected
        )
        self.fixture = GeneratedPack(
            self.enterContext(ExitStack()),
            self.root,
            self.selected,
            self.state,
            self.state_pin,
        )
        self.init = self.fixture.init
        self.elf = self.fixture.elf
        self.guest = self.fixture.guest
        self.wrap = self.fixture.wrap

    def run_pack(self, **changes: object) -> Path:
        output = self.base / f"result-{len(list(self.base.iterdir()))}"
        self.fixture.write(output, **changes)
        return output

    def test_compat_input_selection(self) -> None:
        import compat_kernel

        stock = self.run_pack()
        bundle = self.base / "candidate"
        pin = "c" * 64
        dtb = b"dtb-fixture"
        kernel = gzip.compress(b"candidate")
        files = {
            "Image.gz": kernel,
            compat_kernel.candidate.DT_NAME: dtb,
            "config": b"generated",
        }
        drivers = {"all_required_pico4_drivers_builtin": True}
        with (
            patch.object(
                compat_kernel.candidate, "pinned_payloads", return_value=files
            ) as audit,
            patch.object(compat_kernel.candidate, "audit_config"),
            patch.object(compat_kernel, "parse_dtb_bytes"),
            patch.object(compat_kernel, "audit_board"),
            patch.object(
                compat_kernel,
                "analyze_kernel_drivers_and_modules",
                return_value=drivers,
            ),
            patch.object(compat_kernel, "audit_kernel_config") as frame,
        ):
            frame.return_value.userspace_prereqs_met = True
            result = self.run_pack(
                compat_input_bundle=bundle, compat_input_manifest_sha256=pin
            )
            audit.assert_called_once_with(bundle, pin)
            media = (result / "boot.img").read_bytes()
            self.assertEqual(media[4096 : 4096 + len(kernel)], kernel)
            self.assertEqual(media[-4096:][: len(dtb)], dtb)
            self.assertEqual(
                (stock / "boot.img").read_bytes()[4096:4110], b"kernel-fixture"
            )
            self.assertEqual(
                (stock / "initramfs.gz").read_bytes(),
                (result / "initramfs.gz").read_bytes(),
            )
            self.assertEqual(measured_root.inspect_boot(result)[0], self.bound)
            with self.assertRaisesRegex(ValueError, "DTB"):
                compat_kernel.verified_kernel(bundle, pin, b"substitute")
            frame.return_value.userspace_prereqs_met = False
            with self.assertRaisesRegex(ValueError, "prerequisites"):
                compat_kernel.verified_kernel(bundle, pin, dtb)
            drivers["all_required_pico4_drivers_builtin"] = False
            with self.assertRaisesRegex(ValueError, "drivers"):
                compat_kernel.verified_kernel(bundle, pin, dtb)

    def test_compat_input_requires_complete_guarded_measured_selection(self) -> None:
        self.fixture.options.update(
            compat_input_bundle=self.base, compat_input_manifest_sha256="a" * 64
        )
        for changes in (
            {"compat_input_bundle": None},
            {"compat_input_manifest_sha256": None},
            {"compat_input_manifest_sha256": ""},
            {"raw": True},
            {
                "measured_root_bytes": None,
                "measured_root_sha256": None,
                "measured_root_verity": None,
                "measured_init_sha256": None,
            },
            {"permanent_return": False},
            {"installed_trial": True},
            {"stock_ram_trial": True},
            {"state_spec_sha256": None},
            {"cv_kernel": None},
            {"cv_excluded": True},
            {"state_gib": 2},
            {"display_test": self.base},
            {"kind": "ext4"},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                self.run_pack(**changes)
        self.guest.assert_not_called()
        self.wrap.assert_not_called()

    def test_release_epoch_is_explicit_and_reproducible(self) -> None:
        with self.assertRaisesRegex(ValueError, "compatible measured init"):
            self.run_pack(release_epoch_utc="1798848000")
        self.init.write_bytes(self.init.read_bytes() + pack.EPOCH_MARKER)
        self.fixture.options["measured_init_sha256"] = pack.digest(
            self.init.read_bytes()
        )
        default = self.run_pack()
        self.assertNotIn(
            pack.EPOCH_PATH,
            measured_root.read_cpio_entries((default / "initramfs.gz").read_bytes()),
        )
        a, b = (self.run_pack(release_epoch_utc="1798848000") for _ in range(2))
        raw = (a / "initramfs.gz").read_bytes()
        self.assertEqual(raw, (b / "initramfs.gz").read_bytes())
        self.assertEqual(
            measured_root.read_cpio_entries(raw)[pack.EPOCH_PATH],
            (stat.S_IFREG | 0o644, b"1798848000\n"),
        )
        self.assertEqual(measured_root.inspect_boot(a)[0], self.bound)
        for name in ("state.spec", "measured-root.spec", "root.sha256"):
            self.assertEqual((a / name).read_bytes(), (default / name).read_bytes())

    def test_release_epoch_refuses_wrong_profile_and_conflicts(self) -> None:
        with self.assertRaisesRegex(ValueError, "requires measured permanent"):
            self.run_pack(
                measured_root_bytes=None,
                measured_root_sha256=None,
                measured_root_verity=None,
                measured_init_sha256=None,
                release_epoch_utc="1798848000",
            )
        self.init.write_bytes(self.init.read_bytes() + pack.EPOCH_MARKER)
        self.fixture.options["measured_init_sha256"] = pack.digest(
            self.init.read_bytes()
        )
        for value in (
            "",
            "0",
            "0123456789",
            "1798848000\n",
            "+798848000",
            "１798848000",
        ):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "UTC"):
                self.run_pack(release_epoch_utc=value)
        layer = self.base / "layer"
        for name in ("usr/lib/clock-epoch", "var/lib/systemd/timesync/clock"):
            path = layer / name
            path.parent.mkdir(parents=True)
            path.write_bytes(b"1798848000\n")
            for value in (None, "1798848000"):
                with self.assertRaisesRegex(ValueError, "conflicting clock"):
                    self.run_pack(overlays=[layer], release_epoch_utc=value)
            path.unlink()
        for name in ("usr/lib", "var/lib/systemd/timesync"):
            ancestor = layer / name
            ancestor.rmdir()
            ancestor.symlink_to("/other")
            with self.assertRaisesRegex(ValueError, "conflicting clock ancestor"):
                self.run_pack(overlays=[layer], release_epoch_utc="1798848000")
            ancestor.unlink()
        self.guest.assert_not_called()
        self.wrap.assert_not_called()

    def test_selected_binding(self) -> None:
        with (
            patch.object(pack, "reuse", side_effect=AssertionError("legacy root")),
            patch.object(
                pack, "verified_cv_masks", wraps=pack.verified_cv_masks
            ) as masks,
        ):
            out = self.run_pack()
        self.elf.assert_called_once_with("exec_4m", self.init.read_bytes())
        masks.assert_called_once()
        self.assertEqual(
            masks.call_args.kwargs, {"persistent": True, "profile": "0.5.11"}
        )
        self.guest.assert_called_once_with(
            self.root, self.fixture.cv, create=False, profile=self.fixture.profile
        )
        self.wrap.assert_called_once()
        inspected, size, digest = measured_root.inspect_boot(
            out,
            root=self.root,
            expected_measured=self.selected,
            expected_state_spec_sha256=pack.digest(self.bound.state_spec),
        )
        self.assertEqual(inspected, self.bound)
        self.assertEqual(
            inspected.state, StateSpec(self.original.identity, self.verity, self.prefix)
        )
        boot = (out / "boot.img").read_bytes()
        self.assertEqual((size, digest), (len(boot), pack.digest(boot)))
        members = measured_root.read_cpio_entries((out / "initramfs.gz").read_bytes())
        for name, data in (
            ("permanent-return.spec", pack.PERMANENT_MARKER),
            ("root.spec", self.bound.root_spec),
            ("measured-root.spec", self.bound.measured_spec),
            ("state.spec", self.bound.state_spec),
        ):
            self.assertEqual(members[name], (stat.S_IFREG | 0o400, data))
        for name in ("state.spec", "measured-root.spec"):
            self.assertEqual((out / name).read_bytes(), members[name][1])
        self.assertEqual((out / "root.sha256").read_text(), self.pin + "\n")
        self.assertEqual(
            (out / "state.spec.sha256").read_text(),
            pack.digest(self.bound.state_spec) + "\n",
        )
        self.assertEqual(self.state.read_bytes(), self.original.encode())
        self.assertNotIn("installed-trial.spec", members)
        self.assertFalse((out / "state.ext4").exists())
        for unit in (
            "swapfile.service",
            "home-swapfile.swap",
            "hibernate-prepare.service",
            "iio-sensor-proxy.service",
            "dsp_service.service",
        ):
            self.assertEqual(
                members["private/etc/systemd/system/" + unit],
                (stat.S_IFLNK | 0o777, b"/dev/null"),
            )
        (out / "measured-root.spec").write_bytes(self.bound.measured_spec + b"\n")
        with self.assertRaisesRegex(ValueError, "specification differ"):
            measured_root.inspect_boot(out)
        (out / "measured-root.spec").unlink()
        with self.assertRaises(FileNotFoundError):
            measured_root.inspect_boot(out)

    def test_guarded_generation(self) -> None:
        out = self.run_pack()
        content = self.base / "content"
        content.mkdir()
        (content / "frame.btrfs").write_bytes(b"L" * 4096)
        (content / self.selected.name).write_bytes(self.root.read_bytes())
        for child in ("home", "upper", "work"):
            (content / child).mkdir()
            (content / f"state-{self.verity}" / child).mkdir(parents=True)
        disk = out / "state.ext4"
        tail = b"retained suffix" * 4096
        _make_guarded_ext4(
            content, disk, uuid.UUID(hex=self.original.identity), self.prefix, tail=tail
        )
        before = pack.digest(disk.read_bytes())
        layout = Layout(1 << 20, self.prefix + len(tail), "generated")
        with self.assertRaisesRegex(ValueError, "verity flag"):
            measured_root.inspect(
                out, layout, 0, root=self.root, expected_tail_bytes=len(tail)
            )
        # Offline mkfs cannot enable fs-verity on a file. Only relax the flag
        # for this generated disk after verifying strict inspection rejects it.
        report = measured_root.inspect(
            out,
            layout,
            0,
            root=self.root,
            expected_tail_bytes=len(tail),
            expected_state_spec_sha256=pack.digest(self.bound.state_spec),
            require_verity_flag=False,
        )
        self.assertEqual(report["root_name"], f"frame-{self.verity}.btrfs")
        self.assertEqual(
            report["state_dirs"],
            {name: f"state-{self.verity}/{name}" for name in ("home", "upper", "work")},
        )
        self.assertEqual(pack.digest(disk.read_bytes()), before)

    def test_conflicts(self) -> None:
        for name in self.fixture.options:
            with self.subTest(missing=name), self.assertRaises(ValueError):
                self.run_pack(**{name: None})
        for conflict in (
            {"installed_trial": True},
            {"stock_ram_trial": True},
            {"display_test": self.root},
            {"state_gib": 106},
            {"guarded_state": True},
            {"cv_excluded": True},
            {"wine_desktop": self.root},
            {"kind": "ext4"},
            {"measured_root_verity": self.pin},
        ):
            with self.subTest(conflict=conflict), self.assertRaises(ValueError):
                self.run_pack(**conflict)
        self.elf.assert_not_called()
        self.guest.assert_not_called()
        self.wrap.assert_not_called()

    def test_wrong_approval_or_capability(self) -> None:
        with self.assertRaisesRegex(ValueError, "init digest"):
            self.run_pack(measured_init_sha256="0" * 64)
        for binary in (
            pack.PERMANENT_MARKER,
            INIT_BYTES,
            pack.PERMANENT_MARKER + b"FRICO_STATE_V2 guard verified",
            self.init.read_bytes() + pack.TRIAL_MARKER,
            self.init.read_bytes() + b"FRICO_DISPLAY_RAM_V1\n",
        ):
            self.init.write_bytes(binary)
            with self.assertRaises(ValueError):
                self.run_pack(measured_init_sha256=pack.digest(binary))
        self.guest.assert_not_called()
        self.wrap.assert_not_called()

    def test_refuse_loader_and_measurement_errors(self) -> None:
        self.elf.side_effect = ValueError("refused")
        with self.assertRaisesRegex(ValueError, "refused"):
            self.run_pack()
        self.elf.side_effect = None
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            self.run_pack(state_spec_sha256="0" * 64)
        for wrong in (
            {"measured_root_sha256": "1" * 64},
            {"measured_root_verity": "2" * 64},
        ):
            with self.assertRaisesRegex(ValueError, "approved measured"):
                self.run_pack(**wrong)
        self.state.write_bytes(StateSpec(self.original.identity, self.verity).encode())
        with self.assertRaisesRegex(ValueError, "requires guarded state"):
            self.run_pack(state_spec_sha256=pack.digest(self.state.read_bytes()))
        self.guest.assert_not_called()
        self.wrap.assert_not_called()

    def test_cv_refusal(self) -> None:
        self.guest.return_value = "0" * 64
        with self.assertRaisesRegex(ValueError, "changed"):
            self.run_pack()
        self.wrap.assert_not_called()

    def test_invalid_files(self) -> None:
        self.root.write_bytes(b"short")
        with self.assertRaisesRegex(ValueError, "approved length"):
            self.run_pack()
        self.root.write_bytes(b"C" * self.selected.length)
        for data in (b"", b"x" * (pack.MAX_SPEC + 1)):
            self.state.write_bytes(data)
            with self.assertRaisesRegex(ValueError, "regular state"):
                self.run_pack()
        self.state.unlink()
        self.state.symlink_to(self.init)
        with self.assertRaisesRegex(ValueError, "regular state"):
            self.run_pack()
        self.wrap.assert_not_called()

    def test_extent_boundaries(self) -> None:
        import cv_guest

        maximum = 10 << 30
        self.assertEqual(cv_guest.FRAME_0511.size, maximum)
        with patch.object(pack, "FRAME_0511", cv_guest.FRAME_0511):
            for size in (4096, 6 << 30, maximum - 4096, maximum + 4096, maximum + 1):
                with self.assertRaisesRegex(ValueError, "exact size"):
                    self.run_pack(measured_root_bytes=size)
            with self.root.open("wb") as f:
                f.truncate(maximum)
            with (
                patch.object(
                    measured_root,
                    "measure_file",
                    side_effect=ValueError("measurement boundary"),
                ),
                self.assertRaisesRegex(ValueError, "measurement boundary"),
            ):
                self.run_pack(measured_root_bytes=maximum)
        self.fixture.options.clear()
        self.init.write_bytes(b"FRICO_STATE_V2 guard verified")
        for options in (
            {},
            {"state_spec": self.state, "state_spec_sha256": self.state_pin},
        ):
            for length in (maximum, (6 << 30) + 4096):
                with self.root.open("wb") as f:
                    f.truncate(length)
                with self.assertRaisesRegex(ValueError, "aligned whole"):
                    self.run_pack(**options)
            with self.root.open("wb") as f:
                f.truncate(6 << 30)
            with (
                patch("hashlib.file_digest", side_effect=ValueError("hash boundary")),
                self.assertRaisesRegex(ValueError, "hash boundary"),
            ):
                self.run_pack(**options)
        self.guest.assert_not_called()
        self.wrap.assert_not_called()
