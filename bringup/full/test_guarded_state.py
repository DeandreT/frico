# SPDX-License-Identifier: MIT
"""Generated host media only. No installed storage or board inputs."""

from contextlib import nullcontext
import hashlib
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from pack import pack
from provision import GIB, MIB, Layout, embedded, inspect
from state_spec import GUARD, StateSpec, parse
from storage import require_guarded_init, reuse, verity_digest


class GuardedState(unittest.TestCase):
    def test_repack(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.write_bytes(bytes(4096))
            spec = root.with_name("state.spec")
            state = StateSpec("a" * 32, verity_digest(root), 64 * MIB)
            raw = state.encode()
            pin = hashlib.sha256(raw).hexdigest()
            spec.write_bytes(raw)
            self.assertEqual(reuse(root, spec, pin), raw)
            for wrong in (None, "", "0" * 64, pin.upper()):
                with self.assertRaises(ValueError):
                    reuse(root, spec, wrong)
            for bad in (
                raw[:-1],
                raw.replace(b"V2", b"V3"),
                StateSpec(state.identity, state.measurement).encode(),
                StateSpec("b" * 32, state.measurement, state.prefix).encode(),
            ):
                spec.write_bytes(bad)
                with self.assertRaises(ValueError):
                    reuse(root, spec, pin)
            spec.write_bytes(raw)
            root.write_bytes(b"x" * 4096)
            with self.assertRaisesRegex(ValueError, "Frame root"):
                reuse(root, spec, pin)

    def test_explicit_selection(self) -> None:
        unused = Path("unused")
        with self.assertRaisesRegex(ValueError, "fresh"):
            pack(
                unused,
                unused,
                "",
                unused,
                None,
                unused,
                "btrfs",
                unused,
                False,
                [],
                guarded_state=True,
            )
        with self.assertRaisesRegex(ValueError, "compatible"):
            require_guarded_init(b"legacy FRICO_STATE_V2")

    @unittest.skipUnless(
        os.getenv("FRICO_GUARD_TEST_INIT"),
        "needs built ARM64 Phoenix init and media tools",
    )
    def test_generated_pair(self) -> None:
        # Exercise real pack, boot wrapper, ELF checks and ext4 inspection.
        # Supply inert kernel, DT and board bytes instead of a vendor bundle.
        init = Path(os.environ["FRICO_GUARD_TEST_INIT"])
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            root = work / "root"
            with root.open("xb") as out:
                out.truncate(MIB)
                out.seek(65536 + 64)
                out.write(b"_BHRfS_M")
            board = work / "board"
            board.write_bytes(b"generated")
            media = work / "fresh"
            rebuilt = work / "rebuilt"
            with (
                board.open("rb") as source,
                patch("pack.kernel_inputs", return_value=(b"kernel", b"dtb")),
                patch(
                    "pack.open_verified_board_layer",
                    return_value=nullcontext(
                        SimpleNamespace(
                            image_fd=source.fileno(),
                            image_bytes=9,
                            image_sha256=hashlib.sha256(b"generated").hexdigest(),
                        )
                    ),
                ),
            ):
                pack(
                    work,
                    board,
                    "",
                    init,
                    None,
                    root,
                    "btrfs",
                    media,
                    False,
                    [],
                    state_gib=2,
                    guarded_state=True,
                )
                spec = media / "state.spec"
                raw = spec.read_bytes()
                pin = hashlib.sha256(raw).hexdigest()
                self.assertEqual(parse(raw).prefix, 2 * GIB)
                self.assertEqual(
                    (media / "state.spec.sha256").read_bytes(), (pin + "\n").encode()
                )
                pack(
                    work,
                    board,
                    "",
                    init,
                    None,
                    root,
                    "btrfs",
                    rebuilt,
                    False,
                    [],
                    state_spec=spec,
                    state_spec_sha256=pin,
                )
                self.assertEqual(embedded(rebuilt, "state.spec"), raw)
                self.assertEqual((rebuilt / "state.spec").read_bytes(), raw)
                self.assertFalse((rebuilt / "state.ext4").exists())
            target = Layout(96 * MIB, 2 * GIB + MIB, "generated")
            report = inspect(media, root, target, 0)
            self.assertEqual(report["state_spec_sha256"], pin)
            self.assertEqual(report["volume_bytes"], 2 * GIB)
            self.assertEqual(report["filesystem_bytes"], 2 * GIB - len(GUARD))
            self.assertEqual(report["unused_partition_bytes"], MIB)
            spec.write_bytes(raw[:-1])
            with self.assertRaisesRegex(ValueError, "differ"):
                inspect(media, root, target, 0)
            spec.write_bytes(raw)
            with (media / "state.ext4").open("r+b") as disk:
                disk.seek(-len(GUARD), 2)
                self.assertEqual(disk.read(), GUARD)
                disk.seek(-1, 2)
                disk.write(b"X")
                disk.flush()
                with self.assertRaisesRegex(ValueError, "guard"):
                    inspect(media, root, target, 0)
                disk.truncate(2 * GIB - 1)
                with self.assertRaisesRegex(ValueError, "prefix length"):
                    inspect(media, root, target, 0)
